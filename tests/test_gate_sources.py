"""Expected senders ([[sources]]): silence alerts, floods, limits of their own."""
import gzip
import json
import socket
import subprocess
import time

import pytest

from seqfilter.core import FilterError
from seqfilter.gate import build, load_config, run_args, sources
from test_gate_security import free_port, stop

CFG = ('[input]\nformat = "%s"\nmax_rate = 100\n[rules]\nkeep_always = "%s"\ndrop = "%s"\n')
RULES = {"kv": ("action = 'deny'", "type = 'traffic'"), "json": ("action = 'deny'", "type = 'traffic'"),
         "cef": ("act = 'deny'", "act = 'ok'")}


@pytest.fixture(scope="module")
def gates(tmp_path_factory):
    made = {}

    def get(fmt):
        if fmt not in made:
            d = tmp_path_factory.mktemp(fmt)
            (d / "g.toml").write_text(CFG % ((fmt,) + RULES[fmt]))
            try:
                made[fmt], _ = build(str(d / "g.toml"), str(d / "gate"))
            except Exception as e:                          # no compiler or OpenSSL headers
                pytest.skip(f"cannot build the gateway: {e}")
        return made[fmt]
    return get


def start(exe, tmp_path, *extra, fmt="kv"):
    port, stats = free_port(), tmp_path / "s.json"
    p = subprocess.Popen([exe, "--tcp", str(port), "--bind", "127.0.0.1", "--siem", f"file:{tmp_path / 'siem.log'}",
                          "--archive", str(tmp_path / "arch"), "--stats", str(stats), "--stats-interval", "1",
                          "--format", fmt, *extra], stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            return p, socket.create_connection(("127.0.0.1", port)), stats
        except OSError:
            time.sleep(0.1)
    raise AssertionError("the gateway did not start")


def alerts(tmp_path):
    f = tmp_path / "siem.log"
    return [l for l in f.read_text().splitlines() if "seqfilter" in l] if f.exists() else []


def wait_for(tmp_path, text, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        if any(text in l for l in alerts(tmp_path)):
            return
        time.sleep(0.1)
    raise AssertionError(f"no {text}: {alerts(tmp_path)}")


def test_silent_from_the_start_and_back_again(gates, tmp_path):
    p, c, stats = start(gates("kv"), tmp_path, "--source", "127.0.0.1|5|0|Branch 12", "--source", "10.9.9.9|0|0|Not watched")
    wait_for(tmp_path, 'subtype="source-silent"')
    time.sleep(2.5)                                          # said once, not every second
    assert len(alerts(tmp_path)) == 1 and 'source="Branch 12"' in alerts(tmp_path)[0]
    c.sendall(b"type=utm n=1\n")
    wait_for(tmp_path, 'subtype="source-back"')
    s, _ = stop(p, stats, 1)
    assert [x["state"] for x in s["sources"]] == ["ok", "waiting"]
    assert s["alerts"] == 2 and s["in_msgs"] == 1 and s["siem_msgs"] == 1      # alerts are counted apart
    archived = b"".join(gzip.open(f).read() for f in (tmp_path / "arch").glob("*.gz"))
    assert archived.count(b'type="seqfilter"') == 2


def test_no_alert_while_the_source_sends(gates, tmp_path):
    p, c, stats = start(gates("kv"), tmp_path, "--source", "127.0.0.0/8|5|0|Busy")
    for _ in range(8):                                       # dropped messages are a sign of life too
        c.sendall(b"type=traffic n=1\n")
        time.sleep(1)
    s, _ = stop(p, stats, 8)
    assert not alerts(tmp_path) and s["sources"][0]["msgs"] == 8


def test_many_silent_sources_make_one_alert(gates, tmp_path):
    more = [x for i in range(300) for x in ("--source", f"10.0.{i // 250}.{i % 250}|5|0|Device {i}")]
    p, c, stats = start(gates("kv"), tmp_path, *more)
    wait_for(tmp_path, "300 sources")
    time.sleep(1.5)
    s, _ = stop(p, stats, 0)
    assert len(alerts(tmp_path)) == 1 and "not named here" in alerts(tmp_path)[0]
    assert sum(x["state"] == "silent" for x in s["sources"]) == 300


def test_flood_is_reported_and_keep_always_gets_through(gates, tmp_path):
    p, c, stats = start(gates("kv"), tmp_path, "--max-rate", "5000", "--source", "127.0.0.1|0|50|Noisy")
    denies = 0
    for _ in range(120):
        c.sendall(b"type=utm action=pass\n" * 30 + b"type=utm action=deny\n")
        denies += 1
        time.sleep(0.1)
    s, _ = stop(p, stats, 120 * 31)
    a = alerts(tmp_path)
    assert len(a) == 1 and 'subtype="flood-start"' in a[0] and 'source="Noisy"' in a[0] and "More than 50 " in a[0]
    assert (tmp_path / "siem.log").read_text().count("action=deny") == denies
    assert s["floods"] == 1 and s["sources"][0]["state"] == "flood"
    assert s["sources"][0]["over_limit"] == s["rate_limited_msgs"] > 2000


def test_keep_always_is_limited_too(gates, tmp_path):
    p, c, stats = start(gates("kv"), tmp_path, "--max-rate", "50")
    c.sendall(b"type=utm action=deny\n" * 5000)
    s, _ = stop(p, stats, 5000)
    assert 100 <= s["siem_msgs"] <= 400 and s["siem_msgs"] + s["rate_limited_msgs"] == 5000


def test_short_peak_is_no_flood(gates, tmp_path):
    p, c, stats = start(gates("kv"), tmp_path, "--max-rate", "50")
    c.sendall(b"type=utm action=pass\n" * 5000)
    time.sleep(3)
    s, _ = stop(p, stats, 5000)
    assert not alerts(tmp_path) and s["floods"] == 0


@pytest.mark.parametrize("fmt", ["json", "cef"])
def test_alert_is_in_the_input_format(gates, tmp_path, fmt):
    p, c, stats = start(gates(fmt), tmp_path, "--source", '10.1.1.1|5|0|Zürich "A" | x=1\\', fmt=fmt)
    wait_for(tmp_path, "source-silent")
    stop(p, stats, 0)
    line = alerts(tmp_path)[0]
    if fmt == "json":
        d = json.loads(line)
        assert d["type"] == "seqfilter" and d["source"] == "Zürich _A_ _ x_1_" and d["seconds"] >= 5
    else:
        assert line.startswith("CEF:0|seqfilter|gateway|1|source-silent|") and line.count("|") == 7


@pytest.mark.parametrize("bad", ["10.0.0.1", "10.0.0.1|5|0|", "10.0.0.1|x", "nonsense|5|0|A", "|5|0|A", "10.0.0.1|-5|0|A"])
def test_bad_source_option_is_refused(gates, tmp_path, bad):
    r = subprocess.run([gates("kv"), "--tcp", str(free_port()), "--source", bad], capture_output=True, text=True, timeout=10)
    assert r.returncode == 2 and "--source" in r.stderr


def test_config(tmp_path):
    f = tmp_path / "g.toml"
    f.write_text(CFG % (("kv",) + RULES["kv"]) + '[[sources]]\nname = "A"\naddress = ["10.1.0.7/16", "2001:db8::1"]\nsilent_after = 900\n')
    args = run_args(load_config(str(f))[0])
    assert args[args.index("--source") + 1] == "10.1.0.0/16,2001:db8::1/128|900|0|A"


@pytest.mark.parametrize("entry, why", [
    ({"address": "10.0.0.1"}, "no name"), ({"name": "A"}, "address"), ({"name": "A", "address": "x"}, "'A'"),
    ({"name": "A", "address": "10.0.0.1", "silent_after": 2}, "silent_after"),
    ({"name": "A", "address": "10.0.0.1", "silent_after": "15m"}, "silent_after"),
    ({"name": "A", "address": "10.0.0.1", "max_rate": -1}, "max_rate"),
    ({"name": "A", "address": "10.0.0.1", "silent": 9}, "unknown setting")])
def test_config_mistakes_are_named(entry, why):
    with pytest.raises(FilterError, match=why):
        sources({"sources": [entry]})
