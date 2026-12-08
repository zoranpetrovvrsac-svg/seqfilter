"""The acknowledged link (output type "sfe"): a receiver that dies and comes back loses nothing
and gets nothing twice, because the gateway keeps every message until it is confirmed."""
import os
import random
import socket
import subprocess
import sys
import threading
import time

import pytest

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="seqfilter-gate targets Linux")


class Receiver:
    """Speaks the receiver side; 'disk' survives restarts like sfe-connect's ledger."""

    def __init__(self, port):
        self.port, self.disk, self.streams, self.lock = port, [], {}, threading.Lock()
        self.srv = None

    def start(self, die_after=None):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", self.port))
        self.srv.listen(4)
        self.die_after = die_after
        threading.Thread(target=self.accept, daemon=True).start()

    def stop(self):
        try:
            self.srv.close()
        except OSError:
            pass
        self.srv = None

    def accept(self):
        srv = self.srv
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        f = c.makefile("rb")
        hello = f.readline().decode()
        _, stream, first = hello.split()
        first = int(first)
        with self.lock:
            have = self.streams.get(stream, 0)
        c.sendall(f"ACK {have}\n".encode())
        seq = max(first, have + 1)                 # after "ACK n" the gateway continues with n+1
        got = 0
        try:
            for line in f:
                with self.lock:
                    if seq > self.streams.get(stream, 0):        # new: keep it
                        self.disk.append(line.rstrip(b"\n"))
                        self.streams[stream] = seq
                    pos = self.streams[stream]
                seq += 1
                got += 1
                if got % 50 == 0:
                    c.sendall(f"ACK {pos}\n".encode())
                if self.die_after and got >= self.die_after:   # crash without confirming the rest
                    self.die_after = None
                    c.close()
                    self.stop()
                    return
                if got % 7 == 0:
                    c.sendall(f"ACK {pos}\n".encode())
        except OSError:
            return


@linux_only
def test_receiver_crash_loses_nothing(tmp_path):
    port = random.randint(20000, 40000)
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'''[input]
format = "kv"
tcp = {port + 1}
[rules]
keep_always = "action = 'deny'"
drop = "type = 'traffic'"
[siem]
type = "sfe"
url = "tcp://127.0.0.1:{port}"
[stats]
file = "{tmp_path}/stats.json"
interval = 1
''')
    rx = Receiver(port)
    rx.start(die_after=700)
    env = dict(os.environ)
    gw = subprocess.Popen([sys.executable, "-m", "seqfilter.gate", "run", str(cfg)], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port + 1)).close()
                break
            except OSError:
                time.sleep(0.1)
        s = socket.create_connection(("127.0.0.1", port + 1))
        n = 5000
        s.sendall("".join(f"type=utm action=deny n={i}\n" for i in range(n)).encode())
        s.close()
        time.sleep(1.5)                      # the receiver died after 700; the gateway retries
        rx.start()                           # back, with its disk
        deadline = time.time() + 30
        while time.time() < deadline and len(rx.disk) < n:
            time.sleep(0.1)
        time.sleep(1.5)
        got = [l.decode() for l in rx.disk]
        assert got == [f"type=utm action=deny n={i}" for i in range(n)], (len(got), len(set(got)))
        import json
        st = json.load(open(tmp_path / "stats.json"))
        assert st["siem_delivered_msgs"] == n and st["siem_lost_msgs"] == 0, st
    finally:
        gw.terminate()
        out = gw.communicate(timeout=20)[0].decode()
        rx.stop()
    assert gw.returncode is not None, out
