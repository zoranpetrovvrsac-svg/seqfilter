"""Trial mode: measures the saving on a copy of the logs and sends nothing anywhere."""
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

from seqfilter import packs, trial
from seqfilter.gate import main

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="seqfilter-gate targets Linux")


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def config(tmp_path, pack="fortigate", extra="", siem_port=None):
    p = packs.load(pack)
    siem = (f'[siem]\ntype = "syslog"\nurl = "tcp://127.0.0.1:{siem_port}"\n' if siem_port
            else f'[siem]\ntype = "syslog"\nurl = "file:{tmp_path}/siem-must-stay-empty.log"\n')
    text = (f'[input]\nformat = "{p["format"]}"\n\n[rules]\nkeep_always = """\n{p["keep_always"]}\n"""\n'
            f'drop = """\n{p["drop"]}\n"""\n\n{siem}\n'
            f'[[outputs]]\ntype = "file"\npath = "{tmp_path}/output-must-stay-empty.log"\n\n'
            f'[archive]\ndir = "{tmp_path}/archive-must-not-exist"\nwhat = "all"\n\n'
            f'[trial]\nsample_every = 1\n{extra}')
    cfg = tmp_path / "gate.toml"
    cfg.write_text(text)
    return cfg


def nothing_left_the_server(tmp_path):
    assert not (tmp_path / "siem-must-stay-empty.log").exists()
    assert not (tmp_path / "output-must-stay-empty.log").exists()
    assert not (tmp_path / "archive-must-not-exist").exists()


@pytest.mark.parametrize("name", packs.names())
@linux_only
def test_sample_marks_follow_the_rules(name, tmp_path):
    """With one-in-one sampling, every line is marked K (to the SIEM) or D (kept out) exactly as the pack says."""
    samples = packs.load(name)["samples"]
    log = tmp_path / "in.log"
    log.write_text("".join(l + "\n" for l, _ in samples))
    trial.run(str(config(tmp_path, name)), [str(log)], str(tmp_path / "t"))
    got = [(line[2:].rstrip("\n"), line[0] == "K") for line in open(tmp_path / "t" / "sample.log")]
    assert got == [(l, siem) for l, siem in samples]
    nothing_left_the_server(tmp_path)


@linux_only
def test_offline_trial_totals_estimate_and_examples(tmp_path):
    samples = packs.load("fortigate")["samples"]
    lines = [(l + "\n").encode() for l, _ in samples] * 500
    log = tmp_path / "in.log"
    log.write_bytes(b"".join(lines))
    cfg = config(tmp_path, extra='price_per_gb = 6\ncurrency = "EUR"\n')
    assert main(["trial", str(cfg), "--in", str(log), "--dir", str(tmp_path / "t"), "--days", "2"]) == 0
    d = json.load(open(tmp_path / "t" / "report.json"))
    t = d["totals"]
    n_in = len(lines)
    n_siem = sum(siem for _, siem in samples) * 500
    b_in = sum(len(l) for l in lines)
    b_siem = sum(len(l) + 1 for l, siem in samples if siem) * 500
    assert (t["in_msgs"], t["in_bytes"], t["siem_msgs"], t["siem_bytes"]) == (n_in, b_in, n_siem, b_siem)
    assert t["drop_msgs"] > 0
    assert d["period"]["basis"] == "stated" and d["period"]["days"] == 2
    assert d["reduction_bytes"] == round(1 - b_siem / b_in, 4)
    assert d["estimate"]["avoided_per_year"] == round((b_in - b_siem) / 1e9 / 2 * 365 * 6)
    # Every example of a message kept out really is one the rules keep out.
    kept_out = {l for l, siem in samples if not siem}
    examples = [e for k in d["kinds"] for e in k["examples_kept_out"]]
    assert examples and all(any(k.startswith(e) for k in kept_out) for e in examples)
    assert sum(k["to_siem_msgs"] + k["kept_out_msgs"] for k in d["kinds"]) == n_in   # 1 in 1: exact
    # The fingerprint is the SHA-256 of the report without it.
    fp = d.pop("fingerprint")
    assert fp == hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    md = (tmp_path / "t" / "report.md").read_text()
    assert "Nothing was sent anywhere" in md and "What this report does not show" in md
    assert "EUR a year" in md and "b'" not in md
    # every dropped message is counted for one rule, exactly
    assert sum(r["msgs"] for r in t["drop_rules"]) == t["drop_msgs"] and "What each drop rule keeps out" in md
    nothing_left_the_server(tmp_path)


@linux_only
def test_no_period_no_per_year_figure(tmp_path):
    log = tmp_path / "in.log"
    log.write_text("".join(l + "\n" for l, _ in packs.load("fortigate")["samples"]))
    md = trial.run(str(config(tmp_path, extra="price_per_gb = 6\n")), [str(log)], str(tmp_path / "t"))
    d = json.load(open(tmp_path / "t" / "report.json"))
    assert d["avg_gb_per_day"] is None and "estimate" not in d
    assert "say how many days the files cover" in md


@linux_only
def test_sample_respects_its_size_limit(tmp_path):
    line = packs.load("fortigate")["samples"][0][0] + "\n"
    log = tmp_path / "in.log"
    log.write_text(line * 20000)
    trial.run(str(config(tmp_path, extra="sample_max_mb = 1\n")), [str(log)], str(tmp_path / "t"))
    size = os.path.getsize(tmp_path / "t" / "sample.log")
    assert size <= (1 << 20) and size > (1 << 20) - 2 * len(line)
    d = json.load(open(tmp_path / "t" / "report.json"))
    assert d["totals"]["in_msgs"] == 20000      # totals stay exact when the sample is full


@linux_only
def test_live_trial_over_tcp_stops_cleanly_and_sends_nothing(tmp_path):
    siem_port = free_port()
    connections = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", siem_port))
    srv.listen(4)
    srv.settimeout(0.2)
    stop = threading.Event()

    def watch():
        while not stop.is_set():
            try:
                connections.append(srv.accept())
            except OSError:
                pass
    threading.Thread(target=watch, daemon=True).start()

    port = free_port()
    cfg = config(tmp_path, extra=f"tcp = {port}\n", siem_port=siem_port)
    proc = subprocess.Popen([sys.executable, "-m", "seqfilter.gate", "trial", str(cfg), "--dir", str(tmp_path / "t")],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        samples = packs.load("fortigate")["samples"]
        payload = "".join(l + "\n" for l, _ in samples) * 200
        for _ in range(200):
            try:
                c = socket.create_connection(("127.0.0.1", port), timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("trial never listened: " + proc.stderr.read1().decode(errors="replace"))
        c.sendall(payload.encode())
        c.close()
        deadline = time.time() + 15
        while time.time() < deadline:
            p = tmp_path / "t" / "sample.log"
            if p.exists() and sum(1 for _ in open(p)) >= len(samples) * 200:
                break
            time.sleep(0.2)
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
        stop.set()
    assert proc.returncode == 0, err.decode()
    assert b"# seqfilter trial report" in out
    d = json.load(open(tmp_path / "t" / "report.json"))
    assert d["totals"]["in_msgs"] == len(samples) * 200
    assert d["totals"]["siem_msgs"] == sum(s for _, s in samples) * 200
    assert d["avg_gb_per_day"] is None              # under an hour: no extrapolation
    assert connections == []                        # the SIEM was never contacted
    nothing_left_the_server(tmp_path)


def test_doctor_knows_the_trial_section():
    from seqfilter import doctor
    assert "trial" in doctor.KNOWN and "sample_every" in doctor.KNOWN["trial"]
