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
import contextlib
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
CREATE TABLE IF NOT EXISTS audit_end (
    one INTEGER PRIMARY KEY CHECK (one = 1), id INTEGER NOT NULL, hash TEXT NOT NULL, mac TEXT);
CREATE TABLE IF NOT EXISTS rule_history (
    ts REAL PRIMARY KEY, started REAL, rules TEXT NOT NULL);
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


class DatabaseBusy(Exception):
    """Another program held the console database for too long; nothing was changed."""


def _locked(e):
    m = str(e).lower()
    return "locked" in m or "busy" in m


class _RetryingDB:
    """The connection, with lock handling. SQLite waits up to BUSY_MS for a lock by itself;
    beyond that each statement is retried with growing pauses for up to `wait` seconds, then
    DatabaseBusy is raised. Other programs use this database too (doctor, repair, the
    command-line user tools), so a lock is normal and must never stop the console."""

    BUSY_MS = 15000

    def __init__(self, conn, wait):
        self.conn, self.wait = conn, wait

    def _retry(self, fn, *a):
        deadline, pause = time.monotonic() + self.wait, 0.05
        while True:
            try:
                return fn(*a)
            except sqlite3.OperationalError as e:
                if not _locked(e):
                    raise
                if time.monotonic() >= deadline:
                    raise DatabaseBusy("the console database is busy (another program is using it); "
                                       "nothing was changed, try again") from e
                time.sleep(pause)
                pause = min(pause * 2, 1.0)

    def execute(self, sql, params=()):
        return self._retry(self.conn.execute, sql, params)

    def executescript(self, sql):
        return self._retry(self.conn.executescript, sql)

    def __getattr__(self, name):
        return getattr(self.conn, name)


class Store:
    LOCK_WAIT = 60.0      # seconds a change may wait for another program before giving up

    def __init__(self, path, key=None, forward=None):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.RLock()
        conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None,
                               timeout=_RetryingDB.BUSY_MS / 1000)
        self.db = _RetryingDB(conn, self.LOCK_WAIT)      # writes, and reads inside tx()
        self._tx_thread = None
        self.db.execute(f"PRAGMA busy_timeout={_RetryingDB.BUSY_MS}")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        for table, column, decl in (("audit", "mac", "TEXT"),
                                    ("users", "source", "TEXT NOT NULL DEFAULT 'local'"),
                                    ("users", "totp_secret", "TEXT"), ("users", "totp_pending", "TEXT"),
                                    ("users", "totp_last", "INTEGER NOT NULL DEFAULT 0"),
                                    ("sessions", "stage", "TEXT NOT NULL DEFAULT 'full'"),
                                    ("sessions", "attempts", "INTEGER NOT NULL DEFAULT 0")):
            if column not in [r[1] for r in self.db.execute(f"PRAGMA table_info({table})")]:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        os.chmod(path, 0o600)
        self.read_lock = threading.Lock()
        self.read_db = self._open_reader()
        self.key, self.forward = key, forward
        if key:
            self._sign_unsigned()
        with self.tx():                  # a log from before 0.18.3 has no end mark yet
            n = self.db.execute("SELECT count(*) FROM audit").fetchone()[0]
            if n and not self.db.execute("SELECT 1 FROM audit_end").fetchone():
                self._mark_end(*self.db.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone())
                self.audit("system", "audit.end_recorded", {"entries": n})

    def _open_reader(self):
        db = _RetryingDB(sqlite3.connect(self.path, check_same_thread=False, isolation_level=None,
                                         timeout=_RetryingDB.BUSY_MS / 1000), self.LOCK_WAIT)
        db.execute("PRAGMA query_only=1")
        return db

    def read(self, sql, params=()):
        """All rows of a query. The console answers each request in its own thread, and threads
        that share a connection share its prepared statements: without the lock, one request can
        get the rows of another (for example another user's session). Fetching is therefore part
        of the locked step. Reads have their own connection, so they do not wait for a write
        that is itself waiting for another program. Inside tx() they see its own changes."""
        if self._tx_thread == threading.get_ident():
            return self.db.execute(sql, params).fetchall()
        with self.read_lock:
            return self.read_db.execute(sql, params).fetchall()

    def read_one(self, sql, params=()):
        rows = self.read(sql, params)
        return rows[0] if rows else None

    @contextlib.contextmanager
    def tx(self):
        """One write transaction: the write lock is taken at the start (BEGIN IMMEDIATE), so the
        steps inside (for example: read the last audit hash, then add the next entry) cannot be
        interleaved with another program's writes; everything is kept, or nothing."""
        with self.lock:
            if self.db.conn.in_transaction:      # nested: part of the outer transaction
                yield
                return
            self.db.wait = self.LOCK_WAIT
            self.db.execute("BEGIN IMMEDIATE")
            self._tx_thread = threading.get_ident()
            try:
                yield
            except BaseException:
                self.db.conn.rollback()
                raise
            else:
                try:
                    self.db.execute("COMMIT")
                except BaseException:
                    if self.db.conn.in_transaction:
                        self.db.conn.rollback()
                    raise
            finally:
                self._tx_thread = None

    def _mac(self, h):
        return hmac.new(self.key, h.encode(), hashlib.sha256).hexdigest()

    def _mark_end(self, i, h):
        """Remember the last entry, so that deleting the newest entries is noticed."""
        self.db.execute("INSERT OR REPLACE INTO audit_end VALUES (1,?,?,?)",
                        (i, h, self._mac(f"end|{i}|{h}") if self.key else None))

    def _sign_unsigned(self):
        """Entries written before the key was configured get signed once, and that is recorded."""
        with self.tx():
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
        with self.tx():
            self.db.execute("INSERT INTO users (name, role, salt, hash, created, disabled) VALUES (?,?,?,?,?,0)",
                            (name, role, salt, _pw_hash(password, salt), time.time()))
        self.audit(actor, "user.add", {"name": name, "role": role})

    def set_password(self, name, password, actor):
        if len(password) < 12:
            raise ValueError("password must have at least 12 characters")
        salt = os.urandom(16)
        with self.tx():
            n = self.db.execute("UPDATE users SET salt=?, hash=? WHERE name=?",
                                (salt, _pw_hash(password, salt), name)).rowcount
            self.db.execute("DELETE FROM sessions WHERE user=?", (name,))
        if not n:
            raise ValueError(f"no user {name}")
        self.audit(actor, "user.password", {"name": name})

    def set_disabled(self, name, disabled, actor):
        with self.tx():
            self.db.execute("UPDATE users SET disabled=? WHERE name=?", (1 if disabled else 0, name))
            self.db.execute("DELETE FROM sessions WHERE user=?", (name,))
        self.audit(actor, "user.disable" if disabled else "user.enable", {"name": name})

    def users(self):
        rows = self.read("SELECT name, role, created, disabled, source, totp_secret IS NOT NULL "
                         "FROM users ORDER BY name")
        return [{"name": n, "role": r, "created": c, "disabled": bool(d), "source": src, "two_factor": bool(t)}
                for n, r, c, d, src, t in rows]

    def user(self, name):
        return next((u for u in self.users() if u["name"] == name), None)

    def check_password(self, name, password):
        row = self.read_one("SELECT salt, hash, role, disabled, source FROM users WHERE name=?", (name,))
        if not row:
            _pw_hash(password, b"0" * 16)            # same time whether or not the user exists
            return None
        salt, h, role, disabled, source = row
        ok = hmac.compare_digest(h, _pw_hash(password, salt))
        if disabled or source != "local" or not ok:   # company accounts have no console password
            return None
        return role

    # ------------------------------------------------------------------ two-factor (TOTP)
    def totp_begin(self, name):
        from . import totp
        secret = totp.new_secret()
        with self.tx():
            self.db.execute("UPDATE users SET totp_pending=? WHERE name=?", (secret, name))
        return secret

    def totp_confirm(self, name, code):
        from . import totp
        row = self.read_one("SELECT totp_pending FROM users WHERE name=?", (name,))
        c = totp.verify(row[0], code) if row and row[0] else None
        if c is None:
            return False
        with self.tx():
            self.db.execute("UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_last=? WHERE name=?",
                            (c, name))
        self.audit(name, "user.2fa_enabled", {"name": name})
        return True

    def totp_check(self, name, code):
        from . import totp
        with self.tx():
            row = self.db.execute("SELECT totp_secret, totp_last FROM users WHERE name=?", (name,)).fetchone()
            c = totp.verify(row[0], code, row[1]) if row and row[0] else None
            if c is None:
                return False
            self.db.execute("UPDATE users SET totp_last=? WHERE name=?", (c, name))   # each code works once
        return True

    def totp_reset(self, name, actor):
        with self.tx():
            n = self.db.execute("UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last=0 WHERE name=?",
                                (name,)).rowcount
            self.db.execute("DELETE FROM sessions WHERE user=?", (name,))
        if not n:
            raise ValueError(f"no user {name}")
        self.audit(actor, "user.2fa_reset", {"name": name})

    # ------------------------------------------------------------------ company accounts
    def upsert_company_user(self, name, role):
        """A user signed in through the company's identity provider. Their role follows the
        provider's groups at every sign-in; a local account of the same name is never taken over."""
        row = self.read_one("SELECT source, role, disabled FROM users WHERE name=?", (name,))
        if row and row[0] != "oidc":
            raise ValueError(f"a local console account named {name} exists; rename or remove it first")
        if row and row[2]:
            raise ValueError(f"the console account {name} is disabled")
        with self.tx():
            if not row:
                self.db.execute("INSERT INTO users (name, role, salt, hash, created, disabled, source) "
                                "VALUES (?,?,?,?,?,0,'oidc')", (name, role, os.urandom(16), os.urandom(32), time.time()))
            elif row[1] != role:
                self.db.execute("UPDATE users SET role=? WHERE name=?", (role, name))
        if not row:
            self.audit("system", "user.add", {"name": name, "role": role, "source": "company sign-in"})
        elif row[1] != role:
            self.audit("system", "user.role", {"name": name, "role": role, "was": row[1], "source": "company groups"})

    # ------------------------------------------------------------------ sessions
    def new_session(self, user, stage="full", seconds=SESSION_SECONDS):
        """stage: full; totp (password given, code still needed); setup (two-factor must be set up first)."""
        token = secrets.token_urlsafe(32)
        with self.tx():
            self.db.execute("INSERT INTO sessions (token_hash, user, expires, stage) VALUES (?,?,?,?)",
                            (hashlib.sha256(token.encode()).hexdigest(), user, time.time() + seconds, stage))
        return token

    def session_user(self, token):
        if not token:
            return None
        row = self.read_one(
            "SELECT s.user, u.role, s.stage, u.source, u.totp_secret IS NOT NULL FROM sessions s "
            "JOIN users u ON u.name = s.user WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
            (hashlib.sha256(token.encode()).hexdigest(), time.time()))
        return ({"name": row[0], "role": row[1], "stage": row[2], "source": row[3], "two_factor": bool(row[4])}
                if row else None)

    def session_failed(self, token, limit=5):
        """Count a wrong code on a session; True when it has been closed for too many."""
        th = hashlib.sha256(token.encode()).hexdigest()
        with self.tx():
            self.db.execute("UPDATE sessions SET attempts=attempts+1 WHERE token_hash=?", (th,))
            row = self.db.execute("SELECT attempts FROM sessions WHERE token_hash=?", (th,)).fetchone()
            if row and row[0] >= limit:
                self.db.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
                return True
        return not row

    def end_session(self, token):
        with self.tx():
            self.db.execute("DELETE FROM sessions WHERE token_hash=?",
                            (hashlib.sha256(token.encode()).hexdigest(),))

    # ------------------------------------------------------------------ audit
    def audit(self, user, action, details):
        with self.tx():
            last = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            end = self.db.execute("SELECT id, hash FROM audit_end").fetchone()
            prev = last[0] if last else "0" * 64
            if end and self.db.execute("SELECT hash FROM audit WHERE id=?", (end[0],)).fetchone() != (end[1],):
                prev = end[1]      # the newest entries are gone: never close the gap over them
            ts = time.time()
            body = json.dumps(details, sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256(f"{prev}|{ts!r}|{user}|{action}|{body}".encode()).hexdigest()
            mac = self._mac(h) if self.key else None
            cur = self.db.execute("INSERT INTO audit (ts, user, action, details, prev_hash, hash, mac) "
                                  "VALUES (?,?,?,?,?,?,?)", (ts, user, action, body, prev, h, mac))
            self._mark_end(cur.lastrowid, h)
        if self.forward:
            self.forward.send({"id": cur.lastrowid, "ts": ts, "user": user, "action": action,
                               "details": details, "hash": h, "mac": mac})

    def audit_entries(self, limit=500):
        rows = self.read("SELECT id, ts, user, action, details, hash FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return [{"id": i, "ts": ts, "user": u, "action": a, "details": json.loads(d), "hash": h}
                for i, ts, u, a, d, h in rows]

    def verify_audit(self):
        """(ok, entries checked, id of the first broken entry or None). With a key, every
        entry's signature is checked too, so a rebuilt chain is detected. The end mark and
        SQLite's own counter show whether the newest entries were deleted; someone who can put
        back an older copy of the whole database is only caught by console.audit_forward."""
        prev = "0" * 64
        n = 0
        # a connection of its own: the log can be long, and sign-ins must not wait for it
        with contextlib.closing(self._open_reader()) as db:
            db.execute("BEGIN")            # one moment in time, also while entries are added
            end = db.execute("SELECT id, hash, mac FROM audit_end").fetchone()
            count = db.execute("SELECT seq FROM sqlite_sequence WHERE name='audit'").fetchone()
            i, end_seen = 0, not end
            for i, ts, user, action, body, p, h, mac in db.execute(
                    "SELECT id, ts, user, action, details, prev_hash, hash, mac FROM audit ORDER BY id"):
                n += 1
                expect = hashlib.sha256(f"{prev}|{ts!r}|{user}|{action}|{body}".encode()).hexdigest()
                if p != prev or h != expect:
                    return False, n, i
                if self.key and not (mac and hmac.compare_digest(mac, self._mac(h))):
                    return False, n, i
                prev = h
                end_seen = end_seen or (i, h) == end[:2]
        if not end_seen:
            return False, n, end[0]
        if end and self.key and not (end[2] and hmac.compare_digest(end[2], self._mac(f"end|{end[0]}|{end[1]}"))):
            return False, n, end[0]
        if count and count[0] > i:
            return False, n, count[0]
        return True, n, None


    # ------------------------------------------------------------------ rule changes
    def propose(self, author, comment, old_keep, old_drop, new_keep, new_drop, test_summary):
        with self.tx():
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
        rows = self.read(f"SELECT {', '.join(cols)} FROM changes ORDER BY id DESC LIMIT ?", (limit,))  # nosec B608 - cols is a fixed internal tuple, not user input; limit is bound via ?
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
        with self.tx():
            n = self.db.execute("UPDATE changes SET status=?, decided=?, decider=?, decision_note=?, result=? "
                                "WHERE id=? AND status='pending'",
                                (status, time.time(), decider, note, result, cid)).rowcount
        if n:
            self.audit(decider, f"change.{status}", {"change": cid, "note": note, "result": result})
        return bool(n)

    # ------------------------------------------------------------------ stats history
    def add_history(self, s):
        with self.tx():
            self.db.execute("INSERT OR REPLACE INTO history VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (s["updated"], s["in_msgs"], s["in_bytes"], s["siem_msgs"], s["siem_bytes"],
                             s["dropped_msgs"], s["dropped_bytes"], s.get("siem_lost_msgs", 0),
                             s.get("siem_rejected_msgs", 0),
                             None if s.get("siem_connected") is None else int(bool(s["siem_connected"]))))
            self.db.execute("DELETE FROM history WHERE ts < ?", (time.time() - 30 * 86400,))
            if s.get("drop_rules") is not None:
                self.db.execute("INSERT OR REPLACE INTO rule_history VALUES (?,?,?)",
                                (s["updated"], s.get("started"), json.dumps(s["drop_rules"])))
                self.db.execute("DELETE FROM rule_history WHERE ts < ?", (time.time() - 32 * 86400,))

    def rule_history(self, since):
        """Per-rule counter snapshots from `since` on, plus the last one before it."""
        rows = self.read("SELECT ts, started, rules FROM rule_history WHERE ts >= ? ORDER BY ts", (since,))
        before = self.read_one("SELECT ts, started, rules FROM rule_history WHERE ts < ? ORDER BY ts DESC LIMIT 1",
                               (since,))
        rows = ([before] if before else []) + list(rows)
        return [{"ts": t, "started": st, "rules": json.loads(r)} for t, st, r in rows]

    def history(self, since):
        rows = self.read("SELECT ts, in_bytes, siem_bytes, in_msgs, siem_msgs FROM history "
                         "WHERE ts >= ? ORDER BY ts", (since,))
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
