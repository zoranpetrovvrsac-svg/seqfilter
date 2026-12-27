"""Tests for `seqfilter-gate doctor` (the self-check)."""
import json
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from seqfilter import doctor
from seqfilter.doctor import FAIL, OK, WARN, Doctor

BASE = """\
[input]
format = "kv"
tcp = {port}

[rules]
keep_always = "action = 'deny'"
drop = "type = 'traffic'"
"""


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(tmp_path, extra="", base=None, offline=False):
    cfg = tmp_path / "gate.toml"
    cfg.write_text((base if base is not None else BASE.format(port=free_port())) + extra)
    return Doctor(str(cfg), offline=offline).run()


def codes(results, level=None):
    return {r.code for r in results if r.code and (level is None or r.level == level)}


def test_missing_and_broken_config(tmp_path):
    r = Doctor(str(tmp_path / "nope.toml")).run()
    assert codes(r, FAIL) == {"C01"}
    assert codes(run(tmp_path, base="[input\nformat = kv"), FAIL) == {"C01"}
    assert codes(run(tmp_path, base='[input]\nformat = "xml"\n[rules]\ndrop = "a = 1"\n'), FAIL) == {"C02"}


def test_unknown_settings_and_rules(tmp_path):
    r = run(tmp_path, '\n[siem]\nurll = "tcp://x:1"\n[archve]\ndir = "/tmp"\n', offline=True)
    msgs = " ".join(x.message for x in r if x.code == "C03")
    assert "siem.urll" in msgs and "[archve]" in msgs
    r = run(tmp_path, base='[input]\nformat = "kv"\ntcp = 9\n[rules]\ndrop = "type = = 1"\n', offline=True)
    assert "R01" in codes(r, FAIL) and "R02" in codes(r, WARN)


def test_input_ports(tmp_path):
    assert "I01" in codes(run(tmp_path, base='[input]\nformat = "kv"\n[rules]\ndrop = "a = 1"\n'), FAIL)
    s = socket.socket()
    s.bind(("0.0.0.0", 0))
    s.listen()
    try:
        r = run(tmp_path, base=BASE.format(port=s.getsockname()[1]))
        assert "I03" in codes(r, FAIL)
    finally:
        s.close()


def test_siem_address_problems(tmp_path):
    assert "S01" in codes(run(tmp_path, '\n[siem]\ntype = "splunk_hec"\nurl = "tcp://x:1"\n'), FAIL)
    assert "S03" in codes(run(tmp_path, '\n[siem]\nurl = "tcp://no-such-host.invalid:514"\n'), FAIL)
    r = run(tmp_path, f'\n[siem]\nurl = "tcp://127.0.0.1:{free_port()}"\n')
    assert "S04" in codes(r, FAIL)
    assert "S09" in codes(run(tmp_path, '\n[siem]\nurl = "udp://127.0.0.1:514"\n'), WARN)
    assert "S01" in codes(run(tmp_path), WARN)          # no SIEM at all


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/services/collector/event":
            return self.reply(404, "not found")
        if self.headers.get("Authorization") == "Splunk good-token":
            return self.reply(400, '{"text":"No data","code":5}')
        return self.reply(403, '{"text":"Invalid token","code":4}')

    def do_GET(self):
        if self.headers.get("Authorization") == "ApiKey good":
            return self.reply(200, '{"version":{"number":"9.0.0"}}')
        return self.reply(401, '{"error":"unauthorized"}')


@pytest.fixture
def mock_http():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def test_splunk_hec_token(tmp_path, mock_http):
    tok = tmp_path / "hec.token"
    tok.write_text("good-token\n")
    os.chmod(tok, 0o600)
    siem = f'\n[siem]\ntype = "splunk_hec"\nurl = "http://127.0.0.1:{mock_http}"\nauth_file = "{tok}"\n'
    r = run(tmp_path, siem)
    assert not codes(r, FAIL) and any("accepts the token" in x.message for x in r)
    tok.write_text("bad\n")
    assert "S07" in codes(run(tmp_path, siem), FAIL)
    os.chmod(tok, 0o644)
    assert "S06" in codes(run(tmp_path, siem), WARN)
    assert "S06" in codes(run(tmp_path, siem.replace(str(tok), str(tmp_path / "missing"))), FAIL)


def test_elastic_credentials(tmp_path, mock_http):
    key = tmp_path / "es.key"
    key.write_text("ApiKey good\n")
    os.chmod(key, 0o600)
    siem = (f'\n[siem]\ntype = "elastic"\nurl = "http://127.0.0.1:{mock_http}"\n'
            f'auth_file = "{key}"\nindex = "logs-fw"\n')
    r = run(tmp_path, siem)
    assert not codes(r, FAIL) and any("Elastic accepts" in x.message for x in r)
    key.write_text("ApiKey wrong\n")
    assert "S08" in codes(run(tmp_path, siem), FAIL)


def make_cert(tmp_path, days=365, name="cert"):
    if not shutil.which("openssl"):
        pytest.skip("openssl command not available")
    crt, key = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-days", str(days), "-keyout", str(key), "-out", str(crt)],
                   check=True, capture_output=True)
    os.chmod(key, 0o600)
    return crt, key


def tls_server(crt, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen()

    def serve():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(10)
            except (ssl.SSLError, OSError):
                pass
    threading.Thread(target=serve, daemon=True).start()
    return ls


def test_tls_to_siem(tmp_path):
    crt, key = make_cert(tmp_path)
    ls = tls_server(crt, key)
    port = ls.getsockname()[1]
    try:
        r = run(tmp_path, f'\n[siem]\nurl = "tls://localhost:{port}"\n')
        assert "S05" in codes(r, FAIL)                  # self-signed, no ca_file
        r = run(tmp_path, f'\n[siem]\nurl = "tls://localhost:{port}"\nca_file = "{crt}"\n')
        assert not codes(r, FAIL) and any("TLS to localhost" in x.message for x in r)
        r = run(tmp_path, f'\n[siem]\nurl = "tls://localhost:{port}"\nverify = false\n')
        assert "T04" in codes(r, WARN) and not codes(r, FAIL)
    finally:
        ls.close()


def test_input_certificates(tmp_path):
    crt, key = make_cert(tmp_path, days=10)
    other_crt, other_key = make_cert(tmp_path, name="other")
    base = BASE.format(port=free_port()).replace("tcp =", f'tls_cert = "{crt}"\ntls_key = "{key}"\ntls_port =')
    assert "T02" in codes(run(tmp_path, base=base), WARN)            # expires in 10 days
    r = run(tmp_path, base=base.replace(str(key), str(other_key)))
    assert "T01" in codes(r, FAIL)                                    # key of another certificate


def test_archive(tmp_path):
    assert "A01" in codes(run(tmp_path), WARN)
    assert "A01" in codes(run(tmp_path, f'\n[archive]\ndir = "{tmp_path / "none"}"\n'), FAIL)
    (tmp_path / "arch").mkdir()
    r = run(tmp_path, f'\n[archive]\ndir = "{tmp_path / "arch"}"\n')
    assert any(x.area == "archive" and x.level in (OK, WARN, FAIL) and "free" in x.message for x in r)


def write_stats(path, **kw):
    now = int(time.time())
    s = {"started": now - 3600, "updated": now, "in_msgs": 1000, "in_bytes": 10 ** 6, "siem_msgs": 200,
         "siem_bytes": 2 * 10 ** 5, "dropped_msgs": 800, "dropped_bytes": 8 * 10 ** 5, "archive_msgs": 1000,
         "siem_delivered_msgs": 200, "siem_lost_msgs": 0, "siem_rejected_msgs": 0, "siem_queue_bytes": 0,
         "siem_connected": True, "siem_connects": 1, "tls_handshake_failures": 0, "truncated_msgs": 0}
    s.update(kw)
    path.write_text(json.dumps(s))


def test_gateway_stats(tmp_path):
    sp = tmp_path / "stats.json"
    extra = f'\n[stats]\nfile = "{sp}"\ninterval = 2\n'
    assert "G02" in codes(run(tmp_path, extra), FAIL)
    write_stats(sp, updated=int(time.time()) - 600)
    assert "G03" in codes(run(tmp_path, extra), FAIL)
    write_stats(sp, siem_lost_msgs=5, siem_rejected_msgs=3, siem_queue_bytes=20 << 20,
                tls_handshake_failures=2, truncated_msgs=1)
    r = run(tmp_path, extra)
    assert {"G05", "G06"} <= codes(r, FAIL) and {"G07", "G08", "G09"} <= codes(r, WARN)


def test_console_checks(tmp_path):
    from seqfilter.console.store import Store
    data = tmp_path / "cdata"
    data.mkdir()
    st = Store(str(data / "console.db"))
    st.add_user("ana", "editor", "a-long-password-1")
    extra = f'\n[console]\ndata = "{data}"\nbind = "0.0.0.0"\nreload_command = "no-such-tool restart"\n'
    r = run(tmp_path, extra)
    assert {"K03", "K05"} <= codes(r, WARN) and "K06" in codes(r, FAIL)
    st.add_user("marko", "approver", "a-long-password-2")
    db = sqlite3.connect(str(data / "console.db"))
    db.execute("UPDATE audit SET action = 'x' WHERE id = (SELECT MIN(id) FROM audit)")
    db.commit()
    db.close()
    r = run(tmp_path, extra)
    assert "K02" in codes(r, FAIL) and "K03" not in codes(r)


def test_bundle_has_no_secrets(tmp_path):
    tok = tmp_path / "hec.token"
    tok.write_text("super-secret-token\n")
    cfg = tmp_path / "gate.toml"
    cfg.write_text(BASE.format(port=free_port()) +
                   f'\n[siem]\ntype = "splunk_hec"\nurl = "http://127.0.0.1:1"\nauth_file = "{tok}"\n'
                   'password = "hunter2hunter2"\n')
    results = Doctor(str(cfg), offline=True).run()
    out, names = doctor.bundle(str(cfg), results, str(tmp_path / "diag.tar.gz"))
    with tarfile.open(out) as t:
        content = b"".join(t.extractfile(m).read() for m in t.getmembers() if m.isfile())
    assert b"super-secret-token" not in content and b"hunter2hunter2" not in content
    assert {"self-check.txt", "self-check.json", "config-redacted.toml", "system.txt"} <= set(names)


def test_cli_exit_codes(tmp_path, capsys):
    from seqfilter.gate import main
    cfg = tmp_path / "gate.toml"
    cfg.write_text(BASE.format(port=free_port()))
    assert main(["doctor", str(cfg), "--offline"]) == 1           # warnings only (no SIEM, archive, stats)
    assert "A01" in capsys.readouterr().out
    assert main(["doctor", str(tmp_path / "none.toml")]) == 2
    capsys.readouterr()
    assert main(["doctor", str(cfg), "--offline", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["level"] in (OK, FAIL)


def test_audit_protection_and_senders(tmp_path):
    from seqfilter.console.store import new_key
    data = tmp_path / "cdata"
    r = run(tmp_path, f'\n[console]\ndata = "{data}"\n')
    assert "K07" in codes(r, WARN) and "I05" in codes(r, WARN)
    kf = tmp_path / "audit.key"
    new_key(str(kf))
    r = run(tmp_path, f'\n[console]\ndata = "{data}"\naudit_key_file = "{kf}"\naudit_forward = "tls://siem:6514"\n')
    assert "K07" not in codes(r)
    base = BASE.format(port=free_port()).replace("[rules]", 'allow = ["10.0.0.0/8", "not-an-ip"]\n\n[rules]')
    assert "I06" in codes(run(tmp_path, base=base), FAIL)
    base = BASE.format(port=free_port()).replace("[rules]", 'allow = ["10.0.0.0/8"]\nmax_rate = 500\n\n[rules]')
    r = run(tmp_path, base=base)
    assert not {"I05", "I06"} & codes(r)
    sp = tmp_path / "stats.json"
    write_stats(sp, rejected_senders=3, rate_limited_msgs=9)
    assert {"G13", "G14"} <= codes(run(tmp_path, f'\n[stats]\nfile = "{sp}"\ninterval = 2\n'), WARN)


def test_sources(tmp_path):
    good = '\n[[sources]]\nname = "Branch 12"\naddress = "10.1.1.1"\nsilent_after = 900\n'
    assert not {"I07", "C03"} & codes(run(tmp_path, good))
    assert "I07" in codes(run(tmp_path, good.replace("900", "1")), FAIL)
    sp = tmp_path / "stats.json"
    write_stats(sp, floods=1, sources=[{"name": "Branch 12", "state": "silent", "quiet_seconds": 1000}])
    r = run(tmp_path, good + f'\n[stats]\nfile = "{sp}"\ninterval = 2\n')
    assert "G15" in codes(r, FAIL) and "G16" in codes(r, WARN)


def test_standby_gateway(tmp_path):
    sp = tmp_path / "stats.json"
    more = f'\n[stats]\nfile = "{sp}"\n[ha]\naddress = "%s"\n'
    write_stats(sp, ha="standby", in_msgs=0, started=1)
    assert not {"I08", "G04", "C03"} & codes(run(tmp_path, more % "10.0.0.100"))
    write_stats(sp, ha="active", in_msgs=0, started=1)
    assert "G04" in codes(run(tmp_path, more % "10.0.0.100"), WARN)
    assert "I08" in codes(run(tmp_path, more % "gateway"), FAIL)
