"""Tests for seqfilter-console: sign-in, roles, four-eyes approval, CSRF header, audit chain."""
import http.client
import json
import os
import sqlite3
import threading
from http.server import ThreadingHTTPServer

import pytest

from seqfilter import gate
from seqfilter.console.server import Console, make_handler

CONFIG = """\
[input]
format = "kv"

[rules]
keep_always = '''
action = 'deny'
'''
drop = '''
type = 'traffic'
'''

[console]
data = "{data}"
sample = "{sample}"
"""

SAMPLE = "\n".join([
    "type=traffic action=accept srcip=10.0.0.1",
    "type=traffic action=deny srcip=10.0.0.2",
    "type=utm action=pass srcip=10.0.0.3",
    "type=traffic action=close srcip=10.0.0.4",
]) + "\n"

PW = "a-long-test-password"


@pytest.fixture
def env(tmp_path):
    sample = tmp_path / "sample.log"
    sample.write_text(SAMPLE)
    cfg = tmp_path / "gate.toml"
    cfg.write_text(CONFIG.format(data=tmp_path / "data", sample=sample))
    console = Console(str(cfg))
    for name, role in [("vera", "viewer"), ("ed", "editor"), ("ann", "approver"), ("bo", "approver")]:
        console.store.add_user(name, role, PW)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(console, False))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield console, httpd.server_address[1], cfg
    httpd.shutdown()
    httpd.server_close()


class Client:
    def __init__(self, port):
        self.port, self.cookie = port, None

    def req(self, method, path, body=None, csrf=True):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Content-Type": "application/json"}
        if csrf:
            h["X-Seqfilter"] = "1"
        if self.cookie:
            h["Cookie"] = self.cookie
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("Set-Cookie")
        if sc:
            self.cookie = sc.split(";")[0]
        c.close()
        try:
            return r.status, json.loads(data)
        except ValueError:
            return r.status, data

    def login(self, user, pw=PW):
        return self.req("POST", "/api/login", {"user": user, "password": pw})


def signed_in(port, user):
    c = Client(port)
    assert c.login(user)[0] == 200
    return c


def test_login_and_anonymous(env):
    _, port, _ = env
    c = Client(port)
    assert c.req("GET", "/api/overview")[0] == 401
    assert c.login("ed", "wrong")[0] == 401
    assert c.login("ed")[0] == 200
    assert c.req("GET", "/api/me")[1]["user"]["name"] == "ed"
    assert c.req("GET", "/api/overview")[0] == 200


def test_static_files_and_headers(env):
    _, port, _ = env
    for path in ("/", "/app.js", "/style.css", "/favicon.svg"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", path)
        r = conn.getresponse()
        r.read()
        assert r.status == 200, path
        assert "default-src 'self'" in r.getheader("Content-Security-Policy")
        conn.close()
    assert Client(port).req("GET", "/../gate.toml")[0] == 404


def test_post_needs_csrf_header(env):
    _, port, _ = env
    c = Client(port)
    assert c.req("POST", "/api/login", {"user": "ed", "password": PW}, csrf=False)[0] == 403


def test_login_rate_limit(env):
    _, port, _ = env
    c = Client(port)
    for _ in range(5):
        assert c.login("ed", "nope")[0] == 401
    assert c.login("ed")[0] == 429


def test_rule_test_on_sample(env):
    _, port, _ = env
    c = signed_in(port, "vera")
    st, r = c.req("POST", "/api/rules/test", {"keep_always": "action = 'deny'", "drop": "type = 'traffic'"})
    assert st == 200
    assert r["messages"] == 4 and r["to_siem"] == 2 and r["kept_out"] == 2 and r["rescued"] == 1
    st, r = c.req("POST", "/api/rules/test", {"keep_always": "", "drop": "type = = 'x'"})
    assert st == 400 and "error" in r


def test_roles_and_four_eyes(env):
    console, port, cfg = env
    viewer, editor, ann, bo = (signed_in(port, u) for u in ("vera", "ed", "ann", "bo"))
    proposal = {"keep_always": "action = 'deny'", "drop": "type IN ('traffic', 'utm')", "comment": "drop utm too"}
    assert viewer.req("POST", "/api/changes", proposal)[0] == 403
    assert editor.req("POST", "/api/changes", dict(proposal, comment=""))[0] == 400
    st, r = editor.req("POST", "/api/changes", proposal)
    assert st == 200
    cid = r["id"]
    assert editor.req("POST", f"/api/changes/{cid}/approve", {})[0] == 403
    # approver who proposes cannot approve their own change
    st, r2 = ann.req("POST", "/api/changes", dict(proposal, drop="type = 'utm'", comment="other"))
    assert st == 200
    assert ann.req("POST", f"/api/changes/{r2['id']}/approve", {})[0] == 403
    assert bo.req("POST", f"/api/changes/{r2['id']}/reject", {"note": "no"})[1]["status"] == "rejected"
    # a second person approves: config is rewritten
    st, r = bo.req("POST", f"/api/changes/{cid}/approve", {})
    assert st == 200 and r["status"] == "applied", r
    _, _, keep, drop = gate.load_config(str(cfg))
    assert drop.strip() == "type IN ('traffic', 'utm')"
    assert bo.req("POST", f"/api/changes/{cid}/approve", {})[0] == 409
    statuses = {ch["id"]: ch["status"] for ch in viewer.req("GET", "/api/changes")[1]}
    assert statuses == {cid: "applied", r2["id"]: "rejected"}


def test_stale_change_is_refused(env):
    console, port, cfg = env
    editor, bo = signed_in(port, "ed"), signed_in(port, "bo")
    a = editor.req("POST", "/api/changes", {"keep_always": "", "drop": "type = 'utm'", "comment": "a"})[1]["id"]
    b = editor.req("POST", "/api/changes", {"keep_always": "", "drop": "type = 'x'", "comment": "b"})[1]["id"]
    assert bo.req("POST", f"/api/changes/{a}/approve", {})[1]["status"] == "applied"
    st, r = bo.req("POST", f"/api/changes/{b}/approve", {})
    assert r["status"] == "failed"
    assert gate.load_config(str(cfg))[3].strip() == "type = 'utm'"


def test_audit_chain_detects_tampering(env):
    console, port, _ = env
    c = Client(port)
    c.login("ed", "wrong")
    c.login("ed")
    assert console.store.verify_audit()[0]
    db = sqlite3.connect(console.store.path)
    db.execute("UPDATE audit SET user = 'someone' WHERE id = (SELECT MIN(id) FROM audit)")
    db.commit()
    db.close()
    ok, _, broken = console.store.verify_audit()
    assert not ok and broken is not None
    assert signed_in(port, "vera").req("GET", "/api/audit")[1]["chain"]["ok"] is False


def test_rewrite_rules_roundtrip(tmp_path):
    text = "[input]\nformat = \"kv\"\n\n[rules]\ndrop = \"type = 'a'\"\n\n[siem]\ntype = \"syslog\"\n"
    out = gate.rewrite_rules(text, "action = 'deny'", "type = 'b'")
    p = tmp_path / "g.toml"
    p.write_text(out)
    _, _, keep, drop = gate.load_config(str(p))
    assert keep.strip() == "action = 'deny'" and drop.strip() == "type = 'b'"
    assert "[siem]" in out
    with pytest.raises(Exception):
        gate.rewrite_rules(text, "", "x = '''")


def test_health_screen(env):
    console, port, _ = env
    viewer = signed_in(port, "vera")
    st, r = viewer.req("GET", "/api/health")
    assert st == 200 and r["results"] and r["results"][0]["area"] == "config"
    assert viewer.req("GET", "/api/health/bundle")[0] == 403
    console.store.add_user("root", "admin", PW)
    admin = signed_in(port, "root")
    st, data = admin.req("GET", "/api/health/bundle")
    assert st == 200 and data[:2] == b"\x1f\x8b"


def test_health_repair_needs_admin_and_server_side_lookup(env):
    console, port, cfg = env
    text = cfg.read_text().replace('[console]', '[siem]\ntype = "syslog"\nurl = "stdout"\nsourctype = "fw"\n\n[console]')
    cfg.write_text(text)
    console.reload_config()
    viewer = signed_in(port, "vera")
    st, r = viewer.req("GET", "/api/health")
    rep = next(x["repair"] for x in r["results"] if x["code"] == "C03")
    assert viewer.req("POST", "/api/health/repair", {"key": rep["key"]})[0] == 403
    console.store.add_user("root", "admin", PW)
    admin = signed_in(port, "root")
    assert admin.req("POST", "/api/health/repair", {"key": "not-a-real-key"})[0] == 409
    st, res = admin.req("POST", "/api/health/repair", {"key": rep["key"]})
    assert st == 200 and "sourcetype" in res["message"]
    assert "sourcetype = " in cfg.read_text() and "sourctype" not in cfg.read_text()
    assert any(e["action"] == "repair.done" for e in console.store.audit_entries())


def test_signed_audit_detects_rebuilt_chain(tmp_path):
    import hashlib
    import sqlite3
    from seqfilter.console.store import Store, new_key, read_key
    kf = str(tmp_path / "audit.key")
    new_key(kf)
    with pytest.raises(ValueError):
        new_key(kf)                                  # never overwrite an existing key
    db = str(tmp_path / "c.db")
    plain = Store(db)
    plain.audit("ana", "login", {})                  # written before signing was enabled
    st = Store(db, key=read_key(kf))
    assert any(e["action"] == "audit.signing_started" for e in st.audit_entries())
    st.audit("ana", "change.propose", {"change": 1, "comment": "x"})
    assert st.verify_audit()[0]
    # an attacker edits an entry and rebuilds the whole chain, but has no key
    con = sqlite3.connect(db)
    rows = con.execute("SELECT id, ts, user, action, details FROM audit ORDER BY id").fetchall()
    prev = "0" * 64
    for i, ts, user, action, body in rows:
        if action == "change.propose":
            body = body.replace("x", "harmless")
        h = hashlib.sha256(f"{prev}|{ts!r}|{user}|{action}|{body}".encode()).hexdigest()
        con.execute("UPDATE audit SET details=?, prev_hash=?, hash=? WHERE id=?", (body, prev, h, i))
        prev = h
    con.execute("UPDATE audit_end SET hash=?", (prev,))
    con.commit()
    con.close()
    assert Store(db).verify_audit()[0]                # the chain alone looks fine ...
    ok, _, broken = Store(db, key=read_key(kf)).verify_audit()
    assert not ok and broken is not None              # ... the signatures do not


def test_audit_forwarded_as_syslog(tmp_path):
    import socket as so
    from seqfilter.console.store import Forwarder, Store
    srv = so.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    fwd = Forwarder(f"tcp://127.0.0.1:{srv.getsockname()[1]}")
    st = Store(str(tmp_path / "c.db"), forward=fwd)
    st.audit("marko", "change.approve", {"change": 7})
    conn, _ = srv.accept()
    conn.settimeout(5)
    line = conn.recv(4096).decode()
    assert line.startswith("<110>1 ") and '"action": "change.approve"' in line and line.endswith("\n")
    assert fwd.flush(5) and fwd.sent == 1
    conn.close()
    srv.close()
    with pytest.raises(ValueError):
        Forwarder("http://siem:80")


def test_packs_listed_for_signed_in_users(env):
    _, port, _ = env
    c = signed_in(port, "vera")
    st, r = c.req("GET", "/api/packs")
    assert st == 200
    names = {p["name"] for p in r}
    assert {"fortigate", "paloalto", "cisco-asa", "linux"} <= names
    assert all("samples" not in p and p["keep_always"] and p["drop"] for p in r)
