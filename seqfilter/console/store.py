"""Console storage (SQLite): users, sessions, rule changes, audit log, stats history.

The audit log is hash-chained: every entry stores the SHA-256 of its own content plus the
previous entry's hash, so editing or deleting an earlier entry breaks the chain and
`verify_audit()` reports where.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time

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


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        os.chmod(path, 0o600)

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
            self.db.execute("INSERT INTO audit (ts, user, action, details, prev_hash, hash) VALUES (?,?,?,?,?,?)",
                            (ts, user, action, body, prev, h))

    def audit_entries(self, limit=500):
        rows = self.db.execute("SELECT id, ts, user, action, details, hash FROM audit ORDER BY id DESC LIMIT ?",
                               (limit,)).fetchall()
        return [{"id": i, "ts": ts, "user": u, "action": a, "details": json.loads(d), "hash": h}
                for i, ts, u, a, d, h in rows]

    def verify_audit(self):
        """(ok, entries checked, id of the first broken entry or None)."""
        prev = "0" * 64
        n = 0
        for i, ts, user, action, body, p, h in self.db.execute(
                "SELECT id, ts, user, action, details, prev_hash, hash FROM audit ORDER BY id"):
            n += 1
            expect = hashlib.sha256(f"{prev}|{ts!r}|{user}|{action}|{body}".encode()).hexdigest()
            if p != prev or h != expect:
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
