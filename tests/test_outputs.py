"""Several destinations: filtered and everything, transformed and raw, independent queues."""
import json
import signal
import socket
import subprocess
import threading
import time

import pytest

from seqfilter.gate import build, load_config, run_args


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    got = bytearray()

    def rx():
        try:
            c, _ = s.accept()
        except OSError:
            return
        while True:
            b = c.recv(65536)
            if not b:
                break
            got.extend(b)
    threading.Thread(target=rx, daemon=True).start()
    return s, got


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_two_destinations_and_one_down(tmp_path):
    siem, siem_got = listener()
    lake, lake_got = listener()
    dead = free_port()
    cfg = tmp_path / "g.toml"
    cfg.write_text(f'''[input]
format = "kv"
[rules]
keep_always = "action = 'deny'"
drop = "type = 'traffic'"
[siem]
url = "tcp://127.0.0.1:{siem.getsockname()[1]}"
[[outputs]]
url = "tcp://127.0.0.1:{lake.getsockname()[1]}"
what = "everything"
raw = true
[[outputs]]
url = "tcp://127.0.0.1:{dead}"
[transform]
remove = ["msg"]
[stats]
file = "{tmp_path / 's.json'}"
interval = 1
''')
    try:
        exe, _ = build(str(cfg), str(tmp_path / "gate"))
    except Exception as e:
        pytest.skip(f"cannot build the gateway: {e}")
    args = run_args(load_config(str(cfg))[0])
    assert args.count("--siem") == 3 and "--siem-what" in args and "--siem-raw" in args
    port = free_port()
    p = subprocess.Popen([exe, *args, "--tcp", str(port), "--bind", "127.0.0.1"])
    time.sleep(0.5)
    data = b"".join(b"type=traffic action=accept msg=x n=%d\n" % i for i in range(100))
    data += b"".join(b"type=utm action=deny msg=y n=%d\n" % i for i in range(50))
    c = socket.create_connection(("127.0.0.1", port))
    c.sendall(data)
    c.close()
    for _ in range(40):
        time.sleep(0.25)
        if siem_got.count(b"\n") >= 50 and lake_got.count(b"\n") >= 150:
            break
    time.sleep(1.5)
    st = json.load(open(tmp_path / "s.json"))
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=30)
    siem_lines = bytes(siem_got).splitlines()
    lake_lines = bytes(lake_got).splitlines()
    assert len(siem_lines) == 50 and all(b"msg=" not in l and b"action=deny" in l for l in siem_lines)
    assert len(lake_lines) == 150 and all(b"msg=" in l for l in lake_lines)     # everything, unchanged
    outs = st["outputs"]
    assert [o["what"] for o in outs] == ["filtered", "everything", "filtered"]
    assert outs[0]["delivered"] == 50 and outs[1]["delivered"] == 150
    assert outs[2]["connected"] is False and outs[2]["delivered"] == 0      # the dead one did not block the others
    assert st["siem_connected"] is False
    final = json.load(open(tmp_path / "s.json"))
    assert final["siem_lost_msgs"] >= 50                                      # counted when giving up at shutdown
    siem.close()
    lake.close()


def test_siem_options_need_a_siem(tmp_path):
    cfg = tmp_path / "g.toml"
    cfg.write_text('[input]\nformat = "kv"\n[rules]\ndrop = "a = 1"\n')
    try:
        exe, _ = build(str(cfg), str(tmp_path / "gate"))
    except Exception as e:
        pytest.skip(f"cannot build the gateway: {e}")
    r = subprocess.run([exe, "--siem-type", "elastic", "--in", "/dev/null"], capture_output=True, text=True)
    assert r.returncode == 2 and "before any --siem" in r.stderr
    r = subprocess.run([exe, *sum((["--siem", f"file:{tmp_path}/o{i}"] for i in range(5)), []), "--in", "/dev/null"],
                       capture_output=True, text=True)
    assert r.returncode == 2 and "at most 4" in r.stderr
