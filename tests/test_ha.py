"""Two gateways behind one address: the one on standby does not report its senders."""
import json
import socket
import subprocess
import os
import sys
import time
from pathlib import Path

import pytest

from seqfilter.archive import resend_config
from seqfilter.core import FilterError
from seqfilter.gate import _strip_listeners, ha_address, run_args
from test_gate_security import free_port, stop
from test_gate_sources import alerts, gates, start, wait_for  # noqa: F401

CHECK = Path(__file__).parent.parent / "packaging" / "ha" / "seqfilter-ha-check"
SILENT = ("--source", "10.9.9.9|5|0|Branch 12")


def test_config():
    cfg = {"input": {"tcp": 514}, "ha": {"address": "10.0.0.100/24"}, "siem": {"url": "tcp://a:1"}}
    args = run_args(cfg)
    assert args[args.index("--ha-address") + 1] == "10.0.0.100" and "--ha-address" not in _strip_listeners(args)
    assert "ha" not in resend_config(cfg) and ha_address({}) is None
    for bad in ({}, {"address": "x"}, {"address": 5}, {"address": "10.0.0.1", "adress": "1"}, []):
        with pytest.raises(FilterError):
            ha_address({"ha": bad})


def test_standby_is_quiet(gates, tmp_path):  # noqa: F811
    p, c, stats = start(gates("kv"), tmp_path, *SILENT, "--ha-address", "192.0.2.77")
    time.sleep(8)
    s, _ = stop(p, stats, 0)
    assert s["ha"] == "standby" and not alerts(tmp_path) and s["sources"][0]["state"] == "waiting"


def test_active_watches(gates, tmp_path):  # noqa: F811
    p, c, stats = start(gates("kv"), tmp_path, *SILENT, "--ha-address", "127.0.0.1")
    wait_for(tmp_path, 'subtype="source-silent"')
    s, _ = stop(p, stats, 0)
    assert s["ha"] == "active" and len(alerts(tmp_path)) == 1


@pytest.mark.parametrize("fmt", ["kv", "json", "cef"])
def test_the_address_moves(gates, tmp_path, fmt):  # noqa: F811
    """In a network namespace of its own, so the machine's addresses stay as they are."""
    def ns(cmd):
        return subprocess.run(["unshare", "-rn", "sh", "-c", cmd], capture_output=True, text=True, timeout=60)
    try:
        if ns("ip link set lo up && ip addr add 192.0.2.77/32 dev lo").returncode:
            pytest.skip("no network namespaces here")
    except FileNotFoundError:
        pytest.skip("no unshare or ip here")
    exe = gates(fmt)
    r = ns(f"""ip link set lo up
{exe} --tcp 5140 --bind 127.0.0.1 --siem file:{tmp_path}/siem.log --stats {tmp_path}/s.json --stats-interval 1 \\
    --format {fmt} --source '10.9.9.9|5|0|Branch 12' --ha-address 192.0.2.77 & g=$!
sleep 7; ip addr add 192.0.2.77/32 dev lo; sleep 8; ip addr del 192.0.2.77/32 dev lo; sleep 7; kill $g; wait $g""")
    a = alerts(tmp_path)
    kinds = [next(k for k in ("ha-active", "ha-standby", "source-silent", "source-back") if k in x) for x in a]
    assert kinds == ["ha-active", "source-silent", "ha-standby"], (a, r.stderr)
    if fmt == "json":
        assert [json.loads(x)["source"] for x in a] == ["", "Branch 12", ""]
    assert json.loads((tmp_path / "s.json").read_text())["ha"] == "standby"


def test_health_check(tmp_path):
    if not Path("/proc/net/tcp").exists():
        pytest.skip("Linux only")
    stats = tmp_path / "s.json"

    def ok(port, *more):
        return subprocess.run([str(CHECK), str(port), str(stats), *more]).returncode == 0
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        port = free_port()
        stats.write_text("{}")
        with socket.socket(socket.AF_INET, kind) as s:
            s.bind(("127.0.0.1", port))
            if kind == socket.SOCK_STREAM:
                assert not ok(port)                          # bound, but not listening
                s.listen()
            assert ok(port)
            time.sleep(2.1)
            assert not ok(port, "1") and ok(port, "30")      # the gateway hangs: its stats are old
            stats.unlink()
            assert not ok(port)
        stats.write_text("{}")
        assert not ok(port)                                  # nothing listens


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_check_handover(tmp_path):
    stats, asked = tmp_path / "stats.json", tmp_path / "handover"
    stats.write_text("{}")
    with socket.create_server(("127.0.0.1", 0)) as s:
        def healthy():
            return subprocess.run(["sh", str(CHECK), str(s.getsockname()[1]), str(stats)]).returncode == 0
        assert healthy()
        asked.write_text("gw-b")
        assert not healthy()
        old = time.time() - 400
        os.utime(asked, (old, old))                 # forgotten: it does not count for ever
        assert healthy()
