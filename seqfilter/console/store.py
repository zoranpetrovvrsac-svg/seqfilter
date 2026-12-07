"""Console storage (SQLite): users, sessions, rule changes, audit log, stats history.

The audit log is hash-chained: every entry stores the SHA-256 of its own content plus the
previous entry's hash, so editing or deleting an earlier entry breaks the chain and
`verify_audit()` reports where. A chain alone can be rebuilt by someone who can write the
database, so two optional protections close that gap:

  console.audit_key_file   every entry also carries an HMAC with a secret key kept outside
                           the database; without the key the chain cannot be rebuilt
  console.audit_forward    every entry is also sent as syslog (tcp://, tls://, udp://) to the
                           SIEM or a log server, where an attacker on this server cannot reach it
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import secrets
import socket
import sqlite3
import ssl
import threading
import time
from urllib.parse import urlsplit

ROLES = ("viewer", "editor", "approver", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
PBKDF2_ROUNDS = 310_000
SESSION_SECONDS = 8 * 3600

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY, role TEXT NOT NULL, salt BLOB NOT NULL, hash BLOB NOT NULL,
    created REAL NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL NOT NULL, author TEXT NOT NULL,
    comment TEXT NOT NULL, old_keep TEXT NOT NULL, old_drop TEXT NOT NULL,
    new_keep TEXT NOT NULL, new_drop TEXT NOT NULL, test_summary TEXT NOT NULL,
    status TEXT NOT NULL, decided REAL, decider TEXT, decision_note TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
    action TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history (
    ts REAL PRIMARY KEY, in_msgs INTEGER, in_bytes INTEGER, siem_msgs INTEGER,
    siem_bytes INTEGER, dropped_msgs INTEGER, dropped_bytes INTEGER, lost INTEGER,
    rejected INTEGER, connected INTEGER);
"""


def _pw_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)


def read_key(path):
    """The audit signing key: the first line of the file (at least 32 characters)."""
    with open(path, encoding="utf-8") as fh:
        key = fh.readline().strip()
    if len(key) < 32:
        raise ValueError(f"audit key in {path} is too short; create one with: seqfilter-console audit-key {path}")
    return key.encode()


def new_key(path):
    if os.path.exists(path):
        raise ValueError(f"{path} already exists; a new key would make the existing signatures unverifiable")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secrets.token_hex(32) + "\n")
    return path


class Forwarder:
    """Sends audit entries as syslog lines to another system, in the background."""

    def __init__(self, url, ca_file=None):
        u = urlsplit(url)
        if u.scheme not in ("tcp", "tls", "udp") or not u.hostname or not u.port:
            raise ValueError(f"console.audit_forward must be tcp://, tls:// or udp://host:port (got {url})")
        self.url, self.scheme, self.host, self.port, self.ca_file = url, u.scheme, u.hostname, u.port, ca_file
        self.q = queue.Queue(maxsize=10000)
        self.sent = self.failed = 0
        self.last_error = None
        self.sock = None
        threading.Thread(target=self._run, daemon=True).start()

    def send(self, entry):
        try:
            self.q.put_nowait(entry)
        except queue.Full:
            self.failed += 1

    def flush(self, timeout=10.0):
        """Wait until queued entries are sent (for short-lived commands)."""
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.05)
        return not self.q.unfinished_tasks

    def _line(self, e):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(e["ts"])) + f".{int(e['ts'] % 1 * 1000):03d}Z"
        # facility 13 (log audit), severity 6 (info): <110>
        return (f"<110>1 {ts} {socket.gethostname()} seqfilter-console - audit - "
                + json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n").encode()

    def _connect(self):
        if self.scheme == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect((self.host, self.port))
            return
        s = socket.create_connection((self.host, self.port), timeout=10)
        if self.scheme == "tls":
            ctx = ssl.create_default_context(cafile=self.ca_file or None)
            s = ctx.wrap_socket(s, server_hostname=self.host)
        self.sock = s

    def _run(self):
        backoff = 1
        while True:
            e = self.q.get()
            while True:
                try:
                    if not self.sock:
                        self._connect()
                    self.sock.sendall(self._line(e))
                    self.sent += 1
                    backoff = 1
                    break
                except OSError as err:
                    self.last_error = str(err)
                    try:
                        if self.sock:
                            self.sock.close()
                    except OSError:
                        pass
                    self.sock = None
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 60)
            self.q.task_done()


class Store:
    def __init__(self, path, key=None, forward=None):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        if "mac" not in [r[1] for r in self.db.execute("PRAGMA table_info(audit)")]:
            self.db.execute("ALTER TABLE audit ADD COLUMN mac TEXT")
        os.chmod(path, 0o600)
        self.key, self.forward = key, forward
        if key:
            self._sign_unsigned()

    def _mac(self, h):
        return hmac.new(self.key, h.encode(), hashlib.sha256).hexdigest()

    def _sign_unsigned(self):
        """Entries written before the key was configured get signed once, and that is recorded."""
        with self.lock:
            rows = self.db.execute("SELECT id, hash FROM audit WHERE mac IS NULL ORDER BY id").fetchall()
            for i, h in rows:
                self.db.execute("UPDATE audit SET mac=? WHERE id=?", (self._mac(h), i))
        if rows:
            self.audit("system", "audit.signing_started", {"signed_existing_entries": len(rows)})

    # ------------------------------------------------------------------ users
    def add_user(self, name, role, password, actor="system"):
        if role not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        if len(password) < 12:
            raise ValueError("password must have at least 12 characters")
        salt = os.urandom(16)
        with self.lock:
            self.db.execute("INSERT INTO users VALUES (?,?,?,?,?,0)",
                            (name, role, salt, _pw_hash(password, salt), time.time()))
        self.audit(actor, "user.add", {"name": name, "role": role})

    def set_password(self, name, password, actor):
        if len(password) < 12:
            raise ValueError("password must have at least 12 characters")
        salt = os.urandom(16)
        with self.lock:
            n = self.db.execute("UPDATE users SET salt=?, hash=? WHERE name=?",
                                (salt, _pw_hash(password, salt), name)).rowcount
        if not n:
            raise ValueError(f"no user {name}")
        self.db.execute("DELETE FROM sessions WHERE user=?", (name,))
        self.audit(actor, "user.password", {"name": name})

    def set_disabled(self, name, disabled, actor):
        with self.lock:
            self.db.execute("UPDATE users SET disabled=? WHERE name=?", (1 if disabled else 0, name))
            self.db.execute("DELETE FROM sessions WHERE user=?", (name,))
        self.audit(actor, "user.disable" if disabled else "user.enable", {"name": name})

    def users(self):
        rows = self.db.execute("SELECT name, role, created, disabled FROM users ORDER BY name").fetchall()
        return [{"name": n, "role": r, "created": c, "disabled": bool(d)} for n, r, c, d in rows]

    def check_password(self, name, password):
        row = self.db.execute("SELECT salt, hash, role, disabled FROM users WHERE name=?", (name,)).fetchone()
        if not row:
            _pw_hash(password, b"0" * 16)            # same time whether or not the user exists
            return None
        salt, h, role, disabled = row
        if disabled or not hmac.compare_digest(h, _pw_hash(password, salt)):
            return None
        return role

    # ------------------------------------------------------------------ sessions
    def new_session(self, user):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.db.execute("INSERT INTO sessions VALUES (?,?,?)",
                            (hashlib.sha256(token.encode()).hexdigest(), user, time.time() + SESSION_SECONDS))
        return token

    def session_user(self, token):
        if not token:
            return None
        row = self.db.execute(
            "SELECT s.user, u.role FROM sessions s JOIN users u ON u.name = s.user "
            "WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
            (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()
        return {"name": row[0], "role": row[1]} if row else None

    def end_session(self, token):
        with self.lock:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?",
                            (hashlib.sha256(token.encode()).hexdigest(),))

    # ------------------------------------------------------------------ audit
    def audit(self, user, action, details):
        with self.lock:
            last = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = last[0] if last else "0" * 64
            ts = time.time()
            body = json.dumps(details, sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256(f"{prev}|{ts!r}|{user}|{action}|{body}".encode()).hexdigest()
            mac = self._mac(h) if self.key else None
            cur = self.db.execute("INSERT INTO audit (ts, user, action, details, prev_hash, hash, mac) "
                                  "VALUES (?,?,?,?,?,?,?)", (ts, user, action, body, prev, h, mac))
        if self.forward:
            self.forward.send({"id": cur.lastrowid, "ts": ts, "user": user, "action": action,
                               "details": details, "hash": h, "mac": mac})

    def audit_entries(self, limit=500):
        rows = self.db.execute("SELECT id, ts, user, action, details, hash FROM audit ORDER BY id DESC LIMIT ?",
                               (limit,)).fetchall()
        return [{"id": i, "ts": ts, "user": u, "action": a, "details": json.loads(d), "hash": h}
                for i, ts, u, a, d, h in rows]

    def verify_audit(self):
        """(ok, entries checked, id of the first broken entry or None). With a key, every
        entry's signature is checked too, so a rebuilt chain is detected."""
        prev = "0" * 64
        n = 0
        for i, ts, user, action, body, p, h, mac in self.db.execute(
                "SELECT id, ts, user, action, details, prev_hash, hash, mac FROM audit ORDER BY id"):
            n += 1
            expect = hashlib.sha256(f"{prev}|{ts!r}|{user}|{action}|{body}".encode()).hexdigest()
            if p != prev or h != expect:
                return False, n, i
            if self.key and not (mac and hmac.compare_digest(mac, self._mac(h))):
                return False, n, i
            prev = h
        return True, n, None


    # ------------------------------------------------------------------ rule changes
    def propose(self, author, comment, old_keep, old_drop, new_keep, new_drop, test_summary):
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO changes (created, author, comment, old_keep, old_drop, new_keep, new_drop, "
                "test_summary, status) VALUES (?,?,?,?,?,?,?,?, 'pending')",
                (time.time(), author, comment, old_keep, old_drop, new_keep, new_drop, json.dumps(test_summary)))
            cid = cur.lastrowid
        self.audit(author, "change.propose", {"change": cid, "comment": comment,
                                               "keep_always": new_keep, "drop": new_drop})
        return cid

    def changes(self, limit=100):
        cols = ("id", "created", "author", "comment", "old_keep", "old_drop", "new_keep", "new_drop",
                "test_summary", "status", "decided", "decider", "decision_note", "result")
        rows = self.db.execute(f"SELECT {', '.join(cols)} FROM changes ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            d["test_summary"] = json.loads(d["test_summary"])
            out.append(d)
        return out

    def change(self, cid):
        for c in self.changes(10_000):
            if c["id"] == cid:
                return c
        return None

    def decide(self, cid, decider, status, note, result=""):
        with self.lock:
            n = self.db.execute("UPDATE changes SET status=?, decided=?, decider=?, decision_note=?, result=? "
                                "WHERE id=? AND status='pending'",
                                (status, time.time(), decider, note, result, cid)).rowcount
        if n:
            self.audit(decider, f"change.{status}", {"change": cid, "note": note, "result": result})
        return bool(n)

    # ------------------------------------------------------------------ stats history
    def add_history(self, s):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO history VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (s["updated"], s["in_msgs"], s["in_bytes"], s["siem_msgs"], s["siem_bytes"],
                             s["dropped_msgs"], s["dropped_bytes"], s.get("siem_lost_msgs", 0),
                             s.get("siem_rejected_msgs", 0),
                             None if s.get("siem_connected") is None else int(bool(s["siem_connected"]))))
            self.db.execute("DELETE FROM history WHERE ts < ?", (time.time() - 30 * 86400,))

    def history(self, since):
        rows = self.db.execute("SELECT ts, in_bytes, siem_bytes, in_msgs, siem_msgs FROM history "
                               "WHERE ts >= ? ORDER BY ts", (since,)).fetchall()
        return [{"ts": t, "in_bytes": ib, "siem_bytes": sb, "in_msgs": im, "siem_msgs": sm}
                for t, ib, sb, im, sm in rows]


_forwarders = {}


def open_store(cfg, cfg_path):
    """The console's store with the audit protections from [console] applied."""
    c = cfg.get("console", {}) if isinstance(cfg.get("console"), dict) else {}
    data = c.get("data", os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "console-data"))
    key = read_key(c["audit_key_file"]) if c.get("audit_key_file") else None
    fwd = None
    if c.get("audit_forward"):
        k = (c["audit_forward"], c.get("audit_forward_ca"))
        fwd = _forwarders.get(k) or _forwarders.setdefault(k, Forwarder(*k))
    return Store(os.path.join(data, "console.db"), key=key, forward=fwd)
