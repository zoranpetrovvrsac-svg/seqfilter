"""The console's database is shared with other programs (doctor, repair, the command-line
user tools). A lock held by one of them must make the console wait, or answer "busy" for one
request; it must never stop the console, corrupt the audit chain or leave half a change."""
import multiprocessing as mp
import sqlite3
import threading
import time

import pytest

from seqfilter.console.store import DatabaseBusy, Store


def hold_lock(path, seconds):
    """Another program holding the write lock."""
    c = sqlite3.connect(path, isolation_level=None, timeout=10, check_same_thread=False)
    c.execute("BEGIN EXCLUSIVE")
    t = threading.Timer(seconds, lambda: (c.execute("COMMIT"), c.close()))
    t.start()
    return t


def test_waits_for_a_lock(tmp_path):
    path = str(tmp_path / "console.db")
    st = Store(path)
    st.audit("ana", "before", {})
    t = hold_lock(path, 1.5)
    t0 = time.monotonic()
    st.audit("ana", "during", {"x": 1})        # waits, then succeeds
    assert time.monotonic() - t0 >= 1.0
    t.join()
    ok, n, bad = st.verify_audit()
    assert ok and n == 2


def test_gives_up_cleanly_and_recovers(tmp_path):
    path = str(tmp_path / "console.db")
    st = Store(path)
    st.add_user("ana", "admin", "a-long-password-1")
    st.db.execute("PRAGMA busy_timeout=100")   # make the test quick
    st.LOCK_WAIT = 0.5
    t = hold_lock(path, 2.0)
    with pytest.raises(DatabaseBusy):
        st.set_disabled("ana", True, "root")   # two writes + audit: all or nothing
    t.join()
    assert st.users()[0]["disabled"] is False or st.users()[0]["disabled"] == 0
    assert not st.db.conn.in_transaction
    st.set_disabled("ana", True, "root")       # works again afterwards
    assert st.users()[0]["disabled"] in (True, 1)
    assert st.verify_audit()[0]


def _writer(path, who, n):
    st = Store(path)
    for i in range(n):
        st.audit(who, "write", {"i": i})


def test_programs_writing_at_once_keep_one_chain(tmp_path):
    """Four separate processes append to the audit log at the same time."""
    path = str(tmp_path / "console.db")
    Store(path)
    ctx = mp.get_context("spawn")
    procs = [ctx.Process(target=_writer, args=(path, f"p{k}", 60)) for k in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(120)
        assert p.exitcode == 0
    ok, n, bad = Store(path).verify_audit()
    assert ok, f"chain broken at entry {bad}"
    assert n == 240


def test_console_answers_busy_and_keeps_running(tmp_path):
    from http.server import ThreadingHTTPServer
    from seqfilter.console.server import Console, make_handler
    from test_console import Client, PW
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'''[input]
format = "kv"
[rules]
drop = "type = 'traffic'"
[siem]
url = "file:{tmp_path}/siem.log"
[console]
data = "{tmp_path}/cdata"
''')
    console = Console(str(cfg))
    console.store.add_user("ann", "approver", PW)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(console, False))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        port = httpd.server_address[1]
        ann = Client(port)
        assert ann.login("ann")[0] == 200
        console.store.db.execute("PRAGMA busy_timeout=100")
        console.store.LOCK_WAIT = 0.3
        t = hold_lock(console.store.path, 2.0)
        st, r = ann.req("POST", "/api/2fa/begin", {})
        assert st == 503 and "busy" in r["error"], (st, r)
        t.join()
        st, r = ann.req("POST", "/api/2fa/begin", {})
        assert st == 200, r                           # the same console, working again
        assert console.store.verify_audit()[0]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_collector_survives_database_errors(tmp_path):
    from seqfilter.console.server import Console
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'''[input]
format = "kv"
[rules]
drop = "type = 'traffic'"
[siem]
url = "file:{tmp_path}/siem.log"
[console]
data = "{tmp_path}/cdata"
''')
    console = Console(str(cfg))
    n = {"stats": 0, "fail": 2, "saved": 0}

    def stats():
        n["stats"] += 1
        return {"updated": n["stats"], "in_msgs": 1, "in_bytes": 1, "siem_msgs": 1, "siem_bytes": 1,
                "dropped_msgs": 0, "dropped_bytes": 0}
    real = console.store.add_history

    def flaky(s):
        if n["fail"]:
            n["fail"] -= 1
            raise DatabaseBusy("busy")
        n["saved"] += 1
        return real(s)
    console.stats, console.store.add_history = stats, flaky
    threading.Thread(target=console.collector, args=(0.01,), daemon=True).start()
    deadline = time.time() + 5
    while n["saved"] < 3 and time.time() < deadline:
        time.sleep(0.02)
    assert n["saved"] >= 3                           # kept going after two failures


def test_requests_at_once_never_mix_users(tmp_path):
    """Every request runs in its own thread. A session must always give its own user, and every
    query its own rows, also while other threads read and write."""
    st = Store(str(tmp_path / "console.db"))
    users = {"vera": "viewer", "root": "admin"}
    for name, role in users.items():
        st.add_user(name, role, "a-long-password-1")
    tokens = {name: st.new_session(name) for name in users}
    problems, stop = [], threading.Event()

    def run(fn):
        try:
            while not stop.is_set() and not problems:
                fn()
        except Exception as e:
            problems.append(repr(e))

    def session(name):
        u = st.session_user(tokens[name])
        if not u or (u["name"], u["role"]) != (name, users[name]):
            problems.append(f"{name}'s session gave {u}")

    def lists():
        if [u["name"] for u in st.users()] != sorted(users):
            problems.append("wrong user list")
        st.history(0), st.changes(), st.audit_entries(5)
        if not st.verify_audit()[0]:
            problems.append("audit chain reported as broken")

    jobs = [lambda n=n: session(n) for n in users for _ in range(3)]
    jobs += [lists, lists, lambda: (st.audit("root", "write", {}), time.sleep(0.005))]
    threads = [threading.Thread(target=run, args=(j,)) for j in jobs]
    for t in threads:
        t.start()
    time.sleep(3)
    stop.set()
    for t in threads:
        t.join(30)
    assert not problems, problems[:5]


def test_reads_do_not_wait_for_a_blocked_write(tmp_path):
    path = str(tmp_path / "console.db")
    st = Store(path)
    st.add_user("ana", "admin", "a-long-password-1")
    token = st.new_session("ana")
    lock = hold_lock(path, 2.0)
    w = threading.Thread(target=st.audit, args=("ana", "waits", {}))
    w.start()
    time.sleep(0.2)                              # the write now holds the store's write lock
    t0 = time.monotonic()
    assert st.session_user(token)["name"] == "ana"
    assert time.monotonic() - t0 < 1.0
    lock.join()
    w.join()
    with st.tx():                                # inside a transaction, reads see its changes
        st.db.execute("UPDATE users SET role='viewer' WHERE name='ana'")
        assert st.users()[0]["role"] == "viewer"
    assert st.verify_audit()[0]
