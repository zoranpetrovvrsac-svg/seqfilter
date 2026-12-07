"""Archive search and re-send."""
import calendar
import gzip
import os
import sys

import pytest

from seqfilter.archive import Archive, files_in_range, resend_config
from seqfilter.core import FilterError

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="seqfilter-gate targets Linux")
H = calendar.timegm((2026, 12, 7, 10, 0, 0))


def _setup(tmp_path, extra=""):
    arch = tmp_path / "archive"
    arch.mkdir()
    lines = {}
    for hour in (9, 10, 11):
        ls = [f"type=traffic action={'deny' if i % 5 == 0 else 'accept'} user=u{i} hour={hour} n={i}"
              for i in range(200)]
        lines[hour] = ls
        with gzip.open(arch / f"archive-20261207-{hour:02d}.log.gz", "wb") as fh:
            fh.write(("\n".join(ls) + "\n").encode())
    (arch / "unrelated.txt").write_text("x")
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'''[input]
format = "kv"
udp = 5514
[rules]
keep_always = "action = 'deny'"
drop = "type = 'traffic'"
[siem]
url = "file:{tmp_path}/siem.log"
[transform]
mask = ["user"]
[archive]
dir = "{arch}"
[stats]
file = "{tmp_path}/stats.json"
{extra}''')
    return cfg, lines


def test_files_in_range(tmp_path):
    cfg, _ = _setup(tmp_path)
    fs = files_in_range(str(tmp_path / "archive"), H + 60, H + 3600 + 1)
    assert [os.path.basename(f) for f in fs] == ["archive-20261207-10.log.gz", "archive-20261207-11.log.gz"]
    assert files_in_range(str(tmp_path / "archive"), H, H + 3600) == [str(tmp_path / "archive" / "archive-20261207-10.log.gz")]


@linux_only
def test_search_and_resend(tmp_path):
    cfg, lines = _setup(tmp_path, extra=f'[[outputs]]\nurl = "file:{tmp_path}/lake.log"\nwhat = "everything"\n')
    a = Archive(str(cfg), str(tmp_path / "data"))
    j = a.search("ana", H, H + 2 * 3600, "action = 'deny' AND n < 100", wait=True)
    assert j.state == "done", j.error
    want = [l for h in (10, 11) for l in lines[h] if "action=deny" in l and int(l.split(" n=")[1]) < 100]
    with gzip.open(j.export, "rb") as fh:
        got = fh.read().decode().splitlines()
    assert got == want and j.progress["matches"] == len(want) == 40
    assert j.progress["files"] == j.progress["files_done"] == 2
    assert j.examples[0] == want[0]
    everything = a.search("ana", H, H + 3600, "", wait=True)
    assert everything.progress["matches"] == 200

    r = a.resend("bo", j.id, wait=True)
    assert r.state == "done", r.error
    sent = (tmp_path / "siem.log").read_text().splitlines()
    assert len(sent) == 40 and all("user=[masked]" in l for l in sent)        # transform applied
    assert not (tmp_path / "lake.log").exists() or (tmp_path / "lake.log").read_text() == ""
    assert r.result["destinations"][0]["msgs"] == 40
    assert len(os.listdir(tmp_path / "archive")) == 4                     # archive untouched

    with pytest.raises(FilterError):
        a.resend("bo", 999)
    with pytest.raises(FilterError):
        a.search("ana", H, H - 1, "")
    with pytest.raises(FilterError):
        a.search("ana", H, H + 3600, "action = = 'x'")


def test_resend_config_only_filtered_destinations(tmp_path):
    cfg = {"input": {"format": "kv", "udp": 514, "allow": ["10.0.0.0/8"]}, "archive": {"dir": "/a"},
           "stats": {"file": "/s"}, "siem": {"url": "tls://siem:6514"},
           "outputs": [{"url": "https://lake", "what": "everything"}, {"url": "tls://siem2:6514"}]}
    r = resend_config(cfg)
    assert "archive" not in r and "stats" not in r and r["input"] == {"format": "kv"}
    assert [o["url"] for o in r["outputs"]] == ["tls://siem2:6514"]


@linux_only
def test_console_archive_endpoints(tmp_path):
    import threading
    import time
    from http.server import ThreadingHTTPServer
    from seqfilter.console.server import Console, make_handler
    from test_console import Client, PW
    cfg, lines = _setup(tmp_path, extra=f'[console]\ndata = "{tmp_path}/cdata"\n')
    console = Console(str(cfg))
    console.store.add_user("vera", "viewer", PW)
    console.store.add_user("ann", "approver", PW)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(console, False))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        port = httpd.server_address[1]
        vera, ann = Client(port), Client(port)
        assert vera.login("vera")[0] == 200 and ann.login("ann")[0] == 200
        q = {"start": H, "end": H + 3600, "condition": "action = 'deny'", "reason": "INC-1"}
        assert vera.req("POST", "/api/archive/search", q)[0] == 403
        assert vera.req("GET", "/api/archive/jobs")[0] == 403
        assert ann.req("POST", "/api/archive/search", dict(q, reason=""))[0] == 400
        st, j = ann.req("POST", "/api/archive/search", q)
        assert st == 200, j
        for _ in range(100):
            j = next(x for x in ann.req("GET", "/api/archive/jobs")[1] if x["id"] == j["id"])
            if j["state"] != "running":
                break
            time.sleep(0.05)
        assert j["state"] == "done" and j["progress"]["matches"] == 40
        st, body = ann.req("GET", f"/api/archive/jobs/{j['id']}/download")
        assert st == 200 and gzip.decompress(body).decode().count("\n") == 40
        st, r = ann.req("POST", "/api/archive/resend", {"search": j["id"], "reason": "INC-1 SIEM outage"})
        assert st == 200, r
        for _ in range(200):
            r = next(x for x in ann.req("GET", "/api/archive/jobs")[1] if x["id"] == r["id"])
            if r["state"] != "running":
                break
            time.sleep(0.05)
        assert r["state"] == "done", r
        assert len((tmp_path / "siem.log").read_text().splitlines()) == 40
        actions = [e["action"] for e in console.store.audit_entries()]
        for a in ("archive.search", "archive.download", "archive.resend"):
            assert a in actions
    finally:
        httpd.shutdown()
        httpd.server_close()
