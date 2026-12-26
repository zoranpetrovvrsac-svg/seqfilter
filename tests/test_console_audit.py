"""Findings of the December 2026 console audit: guessing two-factor codes, attempts at the same
moment, sign-in limits behind a reverse proxy, the end of the audit log, decisions that race."""
import http.client
import json
import sqlite3
import threading
import time

import pytest

from seqfilter import core
from seqfilter.console.store import Store, new_key, read_key
import test_signin
from test_signin import PW, Client, enable_2fa


def start_console(tmp_path, extra=""):
    console, srv = test_signin.start_console(tmp_path, extra)
    return console, srv, srv.server_address[1]


@pytest.fixture
def two(tmp_path):
    console, srv, port = start_console(tmp_path)
    for n, r in (("ana", "editor"), ("mia", "approver"), ("root", "admin")):
        console.store.add_user(n, r, PW)
    yield console, port
    srv.shutdown()


def test_password_does_not_reset_the_code_limit(two):
    console, port = two
    c = Client(port)
    assert c.req("POST", "/api/login", {"user": "ana", "password": PW})[0] == 200
    enable_2fa(c)
    tried = 0
    for _ in range(6):                       # sign in with the password again before each limit
        c = Client(port)
        if c.req("POST", "/api/login", {"user": "ana", "password": PW})[0] != 200:
            break
        for _ in range(4):
            tried += c.req("POST", "/api/login/code", {"code": "000000"})[0] != 429
    assert tried <= 5


def test_code_limit_holds_across_addresses(tmp_path):
    console, srv, port = start_console(tmp_path, 'trusted_proxies = ["127.0.0.1"]')
    console.store.add_user("ana", "editor", PW)
    c = Client(port)
    c.req("POST", "/api/login", {"user": "ana", "password": PW})
    enable_2fa(c)
    tried = 0
    for i in range(10):
        c = Client(port)
        r = post(port, "/api/login", {"user": "ana", "password": PW}, [f"10.0.0.{i}"])
        tried += post(port, "/api/login/code", {"code": "000000"}, [f"10.0.0.{i}"], r[1])[0] != 429
    srv.shutdown()
    assert tried == 5


def test_many_connections_at_once_are_not_cut(two):
    console, port = two
    got = []

    def go():
        try:
            got.append(Client(port).req("POST", "/api/login", {"user": "ana", "password": "wrong-password"})[0])
        except OSError as e:
            got.append(e)
    for _ in range(10):
        ts = [threading.Thread(target=go) for _ in range(60)]
        [t.start() for t in ts]
        [t.join() for t in ts]
    assert len(got) == 600 and not [g for g in got if isinstance(g, OSError)]


def test_attempts_at_the_same_moment_are_all_counted(two):
    console, port = two
    got = []
    ts = [threading.Thread(target=lambda: got.append(
        Client(port).req("POST", "/api/login", {"user": "ana", "password": "wrong-password"})[0])) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert got.count(401) == 5 and got.count(429) == 15


def post(port, path, body, forwarded=(), cookie=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.putrequest("POST", path)
    data = json.dumps(body).encode()
    for k, v in [("X-Seqfilter", "1"), ("Content-Length", str(len(data)))] + [("X-Forwarded-For", f) for f in forwarded]:
        c.putheader(k, v)
    if cookie:
        c.putheader("Cookie", cookie)
    c.endheaders(data)
    r = c.getresponse()
    r.read()
    return r.status, (r.getheader("Set-Cookie") or "").split(";")[0]


BAD = {"user": "ana", "password": "wrong-password"}


def test_forwarded_header_is_ignored_by_default(two):
    console, port = two
    assert [post(port, "/api/login", BAD, [f"10.0.0.{i}"])[0] for i in range(6)] == [401] * 5 + [429]


def test_behind_a_trusted_proxy(tmp_path):
    console, srv, port = start_console(tmp_path, 'trusted_proxies = ["127.0.0.0/8", "10.9.0.0/16"]')
    try:
        # the client puts a made-up address first, in the same header or in one of its own
        for i in range(5):
            assert post(port, "/api/login", BAD, [f"1.1.1.{i}, 10.0.0.7, 10.9.0.1"] if i % 2 else [f"1.1.1.{i}", "10.0.0.7"])[0] == 401
        assert post(port, "/api/login", BAD, ["10.0.0.7"])[0] == 429
        assert post(port, "/api/login", BAD, ["10.0.0.8"])[0] == 401        # others can still sign in
        assert post(port, "/api/login", BAD, ["not an address"])[0] == 401
        ips = [e["details"]["ip"] for e in console.store.audit_entries() if e["action"] == "login.failed"]
        assert ips == ["127.0.0.1", "10.0.0.8"] + ["10.0.0.7"] * 5
    finally:
        srv.shutdown()


def test_bad_trusted_proxies(tmp_path):
    with pytest.raises((core.FilterError, ValueError), match="trusted_proxies"):
        start_console(tmp_path, 'trusted_proxies = ["proxy.bank.local"]')


@pytest.mark.parametrize("second", ["approve", "reject"])
def test_two_decisions_at_once(two, monkeypatch, second):
    """While one approval is being applied, another decision must wait and then be refused."""
    console, port = two
    ana, mia, root = Client(port), Client(port), Client(port)
    for c, n in ((ana, "ana"), (mia, "mia"), (root, "root")):
        assert c.req("POST", "/api/login", {"user": n, "password": PW})[0] == 200
    s, r, _ = ana.req("POST", "/api/changes", {"keep_always": "action = 'deny'", "drop": "type = 'utm'", "comment": "x"})
    assert s == 200, r
    real, started = console.apply_change, threading.Event()

    def slow(ch, who):
        started.set()
        time.sleep(0.6)
        return real(ch, who)
    monkeypatch.setattr(console, "apply_change", slow)
    cid = console.store.changes()[0]["id"]
    got = {}
    t = threading.Thread(target=lambda: got.update(a=mia.req("POST", f"/api/changes/{cid}/approve", {})[0]))
    t.start()
    started.wait(5)
    got["b"] = root.req("POST", f"/api/changes/{cid}/{second}", {})[0]
    t.join()
    assert got == {"a": 200, "b": 409}
    assert console.store.change(cid)["status"] == "applied" and console.store.change(cid)["decider"] == "mia"
    assert [e["action"] for e in console.store.audit_entries() if e["action"].startswith("change.")] == ["change.applied", "change.propose"]


# ---------------------------------------------------------------------- the end of the audit log
def log(tmp_path, key=True):
    k = read_key(new_key(str(tmp_path / "k"))) if key else None
    st = Store(str(tmp_path / "c.db"), key=k)
    for i in range(6):
        st.audit("ana", "x", {"i": i})
    assert st.verify_audit() == (True, 6, None)
    return st, k


def sql(tmp_path, *stmts):
    db = sqlite3.connect(tmp_path / "c.db")
    for s in stmts:
        db.execute(s)
    db.commit()
    db.close()


@pytest.mark.parametrize("key", [True, False])
@pytest.mark.parametrize("then", ["check", "restart", "append", "append, restart"])
@pytest.mark.parametrize("cut", ["id > 3", "id > 0"])
def test_last_entries_deleted(tmp_path, key, then, cut):
    st, k = log(tmp_path, key)
    sql(tmp_path, f"DELETE FROM audit WHERE {cut}")
    if "append" in then:
        st.audit("ana", "y", {})
        st.audit("ana", "z", {})
    if "restart" in then:
        st = Store(str(tmp_path / "c.db"), key=k)
    ok, _, at = st.verify_audit()
    assert not ok and at


def test_end_mark_cannot_be_moved_without_the_key(tmp_path):
    st, k = log(tmp_path)
    sql(tmp_path, "DELETE FROM audit WHERE id > 3",
        "UPDATE sqlite_sequence SET seq=3 WHERE name='audit'",
        "UPDATE audit_end SET id=3, hash=(SELECT hash FROM audit WHERE id=3), mac=(SELECT mac FROM audit WHERE id=3)")
    assert not st.verify_audit()[0]


def test_log_from_an_older_version(tmp_path):
    st, k = log(tmp_path)
    sql(tmp_path, "DROP TABLE audit_end")
    st = Store(str(tmp_path / "c.db"), key=k)
    assert st.audit_entries()[0]["action"] == "audit.end_recorded" and st.verify_audit()[0]
    n = len(st.audit_entries())
    assert len(Store(str(tmp_path / "c.db"), key=k).audit_entries()) == n        # said once


def test_older_program_still_running_is_not_an_alarm(tmp_path):
    st, k = log(tmp_path)
    sql(tmp_path, "CREATE TABLE keep AS SELECT * FROM audit_end")
    st.audit("ana", "from the old version", {})
    sql(tmp_path, "DELETE FROM audit_end", "INSERT INTO audit_end SELECT * FROM keep")    # it does not know the mark
    assert st.verify_audit()[0]
    st.audit("ana", "new again", {})
    assert st.verify_audit()[0]


def test_check_while_entries_are_added(tmp_path):
    st, k = log(tmp_path)
    stop, bad = threading.Event(), []

    def check():
        while not stop.is_set():
            if not st.verify_audit()[0]:
                bad.append(1)
    t = threading.Thread(target=check)
    t.start()
    for i in range(300):
        st.audit("ana", "x", {"i": i})
    stop.set()
    t.join()
    assert not bad
