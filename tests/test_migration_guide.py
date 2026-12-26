"""The configs in docs/migration.md, step by step, with the real gateway and test SIEMs."""
import gzip
import json
import re
import signal
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from seqfilter.archive import resend_config
from seqfilter.gate import build, load_config, run_args

GUIDE = Path(__file__).parent.parent / "docs" / "migration.md"
KEPT, DROPPED = 300, 900


class OldSiem:
    """Takes syslog over TCP from any number of connections, one after the other or at once."""

    def __init__(self):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen()
        self.port, self.got = self.s.getsockname()[1], bytearray()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._read, args=(c,), daemon=True).start()

    def _read(self, c):
        while b := c.recv(65536):
            self.got.extend(b)

    def lines(self):
        return bytes(self.got).splitlines()


class NewSiem(BaseHTTPRequestHandler):
    """The part of Elasticsearch's _bulk API that the gateway uses."""
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.server.conns.append(self.connection)

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).splitlines()
        docs = [json.loads(x) for x in body[1::2]]
        self.server.docs.extend(docs)
        out = json.dumps({"errors": False, "items": [{"create": {"status": 201}} for _ in docs]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def new_siem(port=0):
    s = ThreadingHTTPServer(("127.0.0.1", port), NewSiem)
    s.docs, s.conns = [], []
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def stop(s):
    """Down, also for connections that are open."""
    s.shutdown()
    s.server_close()
    for c in s.conns:
        try:
            c.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(cond, t=15):
    end = time.time() + t
    while time.time() < end and not cond():
        time.sleep(0.05)
    return cond()


def step(tmp_path, n, old, new, extra=""):
    block = next(b for b in re.findall(r"```toml\n(.*?)```", GUIDE.read_text(), re.S) if b.startswith(f"# step {n}:"))
    port = free_port()
    auth = tmp_path / "auth"
    auth.write_text("ApiKey dGVzdA==\n")
    auth.chmod(0o600)
    for a, b in (("tcp://old-siem.bank.local:514", f"tcp://127.0.0.1:{old}"),
                 ("https://new-siem.bank.local:9200", f"http://127.0.0.1:{new}"),
                 ("tcp = 514", f'tcp = {port}\nbind = "127.0.0.1"'), ("udp = 514", f"udp = {port}"),
                 ("/etc/seqfilter/elastic.auth", str(auth)), ("/var/lib/seqfilter", str(tmp_path))):
        block = block.replace(a, b)
    cfg = tmp_path / f"step{n}.toml"
    cfg.write_text(block + extra)
    return cfg, port


class Gateway:
    def __init__(self, tmp_path, cfg):
        try:
            exe, _ = build(str(cfg), str(tmp_path / cfg.stem))
        except Exception as e:
            pytest.skip(f"cannot build the gateway: {e}")
        self.p = subprocess.Popen([exe, *run_args(load_config(str(cfg))[0])], stderr=subprocess.PIPE)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.p.send_signal(signal.SIGTERM)
        self.p.communicate(timeout=20)


def messages(tag):
    drop = [f'<189>devname="fw1" type="traffic" action="accept" tag={tag} n={i}' for i in range(DROPPED)]
    keep = [f'<185>devname="fw1" type="traffic" action="deny" tag={tag} n={i}' for i in range(KEPT)]
    return drop + keep


def send(port, lines):
    for _ in range(100):
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            break
        except OSError:
            time.sleep(0.05)
    with c:
        c.sendall("".join(x + "\n" for x in lines).encode())


@pytest.mark.parametrize("extra", ["", '\n[normalize]\nschema = "ecs"\nmapping = "fortigate"\n'])
def test_the_steps(tmp_path, extra):
    old, new = OldSiem(), new_siem()
    try:
        a, b, c = messages("a"), messages("b"), messages("c")
        # step 3: only the old SIEM, everything
        cfg, port = step(tmp_path, 3, old.port, new.server_port)
        with Gateway(tmp_path, cfg):
            send(port, a)
            assert wait(lambda: len(old.lines()) == len(a))
        assert sorted(old.lines()) == sorted(x.encode() for x in a) and not new.docs

        # step 4: both; the new one goes down in between
        cfg, port = step(tmp_path, 4, old.port, new.server_port, extra)
        with Gateway(tmp_path, cfg):
            send(port, b)
            assert wait(lambda: len(new.docs) == KEPT and len(old.lines()) == len(a + b))
            nport, first = new.server_port, new.docs
            stop(new)
            send(port, c)
            assert wait(lambda: len(old.lines()) == len(a + b + c)), "the old SIEM waited for the new one"
            assert len(first) == KEPT          # really down
            new = new_siem(nport)
            assert wait(lambda: len(new.docs) >= KEPT, 30)
        assert len(first) == len(new.docs) == KEPT
        assert "accept" not in json.dumps(first + new.docs)
        assert sorted(old.lines()) == sorted(x.encode() for x in a + b + c)

        # sending again from the archive reaches the new SIEM only
        again = resend_config(load_config(str(cfg))[0])
        assert again["siem"]["type"] == "elastic" and "outputs" not in again

        # step 6: without the old one
        text = re.sub(r"\[\[outputs\]\].*?(?=\[archive\])", "", cfg.read_text(), flags=re.S)
        cfg = tmp_path / "step6.toml"
        cfg.write_text(text)
        before = len(old.lines())
        with Gateway(tmp_path, cfg):
            send(port, messages("d"))
            assert wait(lambda: len(new.docs) == 2 * KEPT)
        assert len(old.lines()) == before
        kept = b"".join(gzip.decompress(f.read_bytes()) for f in (tmp_path / "archive").glob("*.gz"))
        assert len(kept.splitlines()) == 4 * len(a)
    finally:
        old.s.close()
        stop(new)
