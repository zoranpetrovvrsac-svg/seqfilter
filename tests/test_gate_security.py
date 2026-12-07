"""The gateway's sender allowlist (--allow) and per-sender rate limit (--max-rate)."""
import gzip
import json
import signal
import socket
import subprocess
import time
from pathlib import Path

import pytest

from seqfilter.gate import build, load_config, run_args


@pytest.fixture(scope="module")
def gate(tmp_path_factory):
    d = tmp_path_factory.mktemp("gate")
    cfg = d / "gate.toml"
    cfg.write_text('[input]\nformat = "kv"\n[rules]\nkeep_always = "action = \'deny\'"\n'
                   'drop = "type = \'traffic\'"\n')
    try:
        exe, _ = build(str(cfg), str(d / "gate"))
    except Exception as e:                                  # no compiler or OpenSSL headers
        pytest.skip(f"cannot build the gateway: {e}")
    return exe


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start(exe, tmp_path, *extra):
    tcp, udp = free_port(), free_port()
    stats = tmp_path / "s.json"
    p = subprocess.Popen([exe, "--tcp", str(tcp), "--udp", str(udp), "--bind", "127.0.0.1",
                          "--siem", f"file:{tmp_path / 'siem.log'}", "--archive", str(tmp_path / "arch"),
                          "--stats", str(stats), "--stats-interval", "1", *extra],
                         stderr=subprocess.PIPE)
    time.sleep(0.4)
    return p, tcp, udp, stats


def stop(p, stats, want_in):
    for _ in range(40):
        time.sleep(0.2)
        try:
            s = json.load(open(stats))
            if s["in_msgs"] + s["rejected_senders"] >= want_in:
                break
        except (OSError, ValueError):
            pass
    p.send_signal(signal.SIGTERM)
    _, err = p.communicate(timeout=20)
    return json.load(open(stats)), err.decode()


def test_allowlist_refuses_other_senders(gate, tmp_path):
    try:
        probe = socket.socket()
        probe.bind(("127.0.0.2", 0))
        probe.close()
    except OSError:
        pytest.skip("127.0.0.2 is not a local address here (macOS)")
    p, tcp, udp, stats = start(gate, tmp_path, "--allow", "127.0.0.1", "--allow", "10.0.0.0/8")
    ok = socket.create_connection(("127.0.0.1", tcp))
    ok.sendall(b"type=utm action=pass n=1\ntype=traffic action=accept n=2\n")
    ok.close()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.2", 0))                                # also loopback, but not allowed
    for _ in range(3):
        u.sendto(b"type=utm action=deny forged=1", ("127.0.0.1", udp))
    t = socket.socket()
    t.bind(("127.0.0.2", 0))
    t.connect(("127.0.0.1", tcp))
    try:
        t.sendall(b"type=utm action=deny forged=2\n")
    except OSError:
        pass
    t.close()
    s, _ = stop(p, stats, 2 + 4)
    assert s["in_msgs"] == 2 and s["rejected_senders"] == 4
    assert b"forged" not in Path(tmp_path / "siem.log").read_bytes()


def test_bad_allow_entry_is_refused(gate, tmp_path):
    r = subprocess.run([gate, "--tcp", str(free_port()), "--allow", "10.0.0.0/33"], capture_output=True, text=True)
    assert r.returncode == 2 and "--allow" in r.stderr


def test_rate_limit_keeps_flood_out_of_siem_but_archives_it(gate, tmp_path):
    p, tcp, udp, stats = start(gate, tmp_path, "--max-rate", "100")
    c = socket.create_connection(("127.0.0.1", tcp))
    c.sendall(b"".join(b"type=utm action=pass n=%d\n" % i for i in range(2000)))
    c.close()
    s, err = stop(p, stats, 2000)
    assert s["in_msgs"] == 2000
    assert 100 <= s["siem_msgs"] <= 400 and s["rate_limited_msgs"] == 2000 - s["siem_msgs"]
    archived = sum(len(gzip.open(f).read().splitlines()) for f in (tmp_path / "arch").glob("*.gz"))
    assert archived == 2000                                  # nothing is lost
    assert "over 100 messages/s" in err


def test_config_keys_become_options(tmp_path):
    cfg = tmp_path / "g.toml"
    cfg.write_text('[input]\nformat = "kv"\ntcp = 601\nallow = ["10.1.0.0/16", "192.0.2.7"]\nmax_rate = 5000\n'
                   '[rules]\ndrop = "a = 1"\n')
    args = run_args(load_config(str(cfg))[0])
    assert args[args.index("--max-rate") + 1] == "5000"
    assert [args[i + 1] for i, a in enumerate(args) if a == "--allow"] == ["10.1.0.0/16", "192.0.2.7"]


def test_rule_text_cannot_inject_code(tmp_path):
    """A rule string that looks like C code is matched as text, never compiled as code."""
    evil = 'x"); system("touch PWNED"); /* */'
    cfg = tmp_path / "g.toml"
    cfg.write_text('[input]\nformat = "kv"\n[rules]\ndrop = """msg = \'' + evil.replace("\\", "\\\\") + '\'"""\n')
    try:
        exe, _ = build(str(cfg), str(tmp_path / "gate"))
    except Exception as e:
        pytest.skip(f"cannot build the gateway: {e}")
    data = tmp_path / "in.log"
    data.write_bytes(b'msg="' + evil.replace('"', '\\"').encode() + b'"\nmsg=other\n')
    out = tmp_path / "siem.log"
    subprocess.run([exe, "--in", str(data), "--siem", f"file:{out}"], cwd=tmp_path, check=True, timeout=30)
    assert not (tmp_path / "PWNED").exists()
    assert out.read_bytes() == b"msg=other\n"           # the evil line matched drop as plain text
