"""Roll-ups: repeated messages become the first one and a summary, and none disappears."""
import gzip
import json
import random
import re
import signal
import socket
import subprocess
import time

import pytest

from seqfilter import ref
from seqfilter.core import FilterError
from seqfilter.gate import build, check, load_config, report, run_args
from seqfilter.normalize import field_values
from seqfilter.rollup import load
from test_gate_security import free_port

BASE = '''[input]
format = "%s"
[rules]
keep_always = "%s"
drop = "%s"
[archive]
dir = "%s"
[siem]
url = "file:%s"
[stats]
file = "%s"
interval = 1
'''
RULES = {"kv": ("action = 'deny'", "type = 'traffic'"), "json": ("action = 'deny'", "type = 'traffic'"),
         "cef": ("act = 'deny'", "act = 'ok'")}
ROLL = '''[[rollups]]
name = "denies"
when = "action = 'deny'"
by = ["srcip", "dstip"]
window = %d
distinct = ["dstport"]
'''


class Gate:
    def __init__(self, tmp_path, rollups, fmt="kv", more="", args=()):
        self.d = tmp_path
        self.cfg = tmp_path / "g.toml"
        self.cfg.write_text(BASE % ((fmt,) + RULES[fmt] + (tmp_path / "arch", tmp_path / "siem.log", tmp_path / "s.json"))
                            + rollups + more)
        cfg = load_config(str(self.cfg))[0]
        try:
            self.exe, _ = build(str(self.cfg), str(tmp_path / "gate"))
        except FilterError as e:
            if "compiling" in str(e) and "error:" in str(e) and "ssl.h" not in str(e):
                raise
            pytest.skip(f"cannot build the gateway: {e}")
        self.args = [self.exe, *run_args(cfg), *args]

    def start(self):
        self.port = free_port()
        self.p = subprocess.Popen([*self.args, "--tcp", str(self.port), "--bind", "127.0.0.1"], stderr=subprocess.PIPE)
        for _ in range(50):
            try:
                self.s = socket.create_connection(("127.0.0.1", self.port))
                return self
            except OSError:
                time.sleep(0.1)
        raise AssertionError("the gateway did not start")

    def send(self, lines, pause=0.4):
        self.s.sendall("".join(l + "\n" for l in lines).encode())
        time.sleep(pause)

    def files(self, lines):
        """Batch mode, all of it one window (for tests only)."""
        (self.d / "in.log").write_bytes(b"".join((l if isinstance(l, bytes) else l.encode()) + b"\n" for l in lines))
        subprocess.run([*self.args, "--rollup-files", "--in", str(self.d / "in.log")], check=True, timeout=60)
        return self.siem()

    def stop(self):
        self.s.close()
        self.p.send_signal(signal.SIGTERM)
        assert self.p.wait(10) == 0
        return self.siem()

    def siem(self):
        f = self.d / "siem.log"
        return f.read_text(errors="surrogateescape").splitlines() if f.exists() else []

    def archive(self):
        return [l for f in sorted((self.d / "arch").glob("*.gz")) for l in gzip.open(f, "rt", errors="surrogateescape").read().splitlines()]

    def stats(self):
        return json.loads((self.d / "s.json").read_text())


def deny(port, src="10.9.9.9", dst="10.0.0.5"):
    return f'type=traffic action=deny srcip={src} dstip={dst} dstport={port} msg="a b"'


def fields(line, pairs=ref.kv_pairs):
    text = lambda x: x.decode() if isinstance(x, bytes) else x
    return {text(k): text(v) for k, v in reversed(pairs(line.encode()))}


def balance(s):
    assert s["in_msgs"] == s["siem_msgs"] - s["summary_msgs"] + s["dropped_msgs"] + s["rate_limited_msgs"] + s["rolled_up_msgs"]


def test_first_at_once_then_one_summary(tmp_path):
    g = Gate(tmp_path, ROLL % 5).start()
    sent = [deny(p) for p in range(1000, 1500)]
    g.send(sent)
    g.send(["type=traffic action=accept", "type=event a=1", "type=event a=1"])
    assert g.siem() == [sent[0], "type=event a=1", "type=event a=1"]      # the first one does not wait
    time.sleep(5.5)
    out = g.siem()                                                         # still running: the window is over
    assert len(out) == 4 and out[3].startswith(sent[-1] + " seqfilter_rollup=")
    f = fields(out[3])
    assert f["seqfilter_rollup"] == "denies" and f["seqfilter_count"] == "499" and f["dstport"] == "1499"
    assert 485 <= int(f["seqfilter_distinct_dstport"]) <= 515
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", f["seqfilter_first"])
    g.send([deny(1)])                                                      # a new window begins
    out = g.stop()
    assert out[4:] == [deny(1)]
    assert sorted(g.archive()) == sorted(sent + ["type=traffic action=accept"] + ["type=event a=1"] * 2 + [deny(1)])
    s = g.stats()
    assert (s["rolled_up_msgs"], s["summary_msgs"], s["dropped_msgs"]) == (499, 1, 1)
    assert s["rolled_up_bytes"] == sum(len(l) + 1 for l in sent[1:])
    assert s["siem_bytes"] == sum(len(l) + 1 for l in out)
    assert s["rollups"] == [{"name": "denies", "msgs": 499, "bytes": s["rolled_up_bytes"], "summaries": 1}]
    balance(s)
    assert "rolled up" in report(str(g.cfg))


def test_stop_sends_open_summaries_and_single_ones_unchanged(tmp_path):
    g = Gate(tmp_path, ROLL % 3600).start()
    g.send([deny(1), deny(2), deny(3), deny(1, src="10.1.1.1"), deny(2, src="10.1.1.1"), deny(9, dst="10.7.7.7")])
    out = g.stop()
    assert out[:3] == [deny(1), deny(1, src="10.1.1.1"), deny(9, dst="10.7.7.7")]
    assert out[3].startswith(deny(3) + " seqfilter_rollup=") and "seqfilter_count=2 " in out[3]
    assert out[4:] == [deny(2, src="10.1.1.1")]                            # only one held back: sent as it is
    s = g.stats()
    assert (s["rolled_up_msgs"], s["summary_msgs"]) == (2, 1)
    balance(s)


def test_first_and_missing_field_and_order_of_rollups(tmp_path):
    two = ('[[rollups]]\nname = "a"\nwhen = "action = \'deny\' AND level = \'low\'"\nby = "srcip"\nfirst = 3\n'
           '[[rollups]]\nname = "b"\nwhen = "action = \'deny\'"\nby = ["srcip"]\n')
    g = Gate(tmp_path, two)
    low = [f"action=deny level=low srcip=1.1.1.1 n={i}" for i in range(10)]
    high = [f"action=deny level=high srcip=1.1.1.1 n={i}" for i in range(4)]
    none = ["action=deny n=1", "action=deny srcip= n=2", 'action=deny srcip="" n=3'] * 2
    out = g.files(low + high + none)
    assert out[:3] == low[:3] and out[3] == high[0] and out[4:10] == none
    assert [(fields(l)["seqfilter_rollup"], fields(l)["seqfilter_count"]) for l in out[10:]] == [("a", "7"), ("b", "3")]
    balance(g.stats())


def test_values_are_not_run_together(tmp_path):
    g = Gate(tmp_path, ROLL % 60)
    lines = [f"action=deny srcip={a} dstip={b}" for a, b in [("1", "23"), ("12", "3"), ("123", "4"), ("1", "234")]]
    assert g.files(lines) == lines


def test_json_and_cef_stay_readable(tmp_path):
    (tmp_path / "j").mkdir()
    (tmp_path / "c").mkdir()
    g = Gate(tmp_path / "j", ROLL.replace("srcip", "src.ip").replace("dstport", "dst.port") % 60, "json")
    lines = ['{"action": "deny", "src": {"ip": "1.1.1.1"}, "dstip": "2.2.2.2", "dst": {"port": %d}} ' % i for i in range(20)]
    broken = '{"action": "deny", "src": {"ip": "1.1.1.1"}, "dstip": "2.2.2.2"'       # no end: nowhere to add the number
    out = g.files(lines + [broken, broken])
    assert out[:3] == [lines[0], broken, broken] and len(out) == 4
    d = json.loads(out[3])
    assert d["dst"]["port"] == 19 and d["seqfilter"]["count"] == 19 and d["seqfilter"]["distinct"] == {"dst.port": 20}

    g = Gate(tmp_path / "c", '[[rollups]]\nname = "x y"\nwhen = "act = \'deny\'"\nby = ["src"]\ndistinct = ["dpt"]\n', "cef")
    lines = [f"<13>CEF:0|V|P|1|1|Denied|5|act=deny src=1.1.1.1 dpt={i} msg=a b" for i in range(3)]
    out = g.files(lines)
    p = fields(out[1], ref.cef_pairs)
    assert len(out) == 2 and p["seqfilterCount"] == "2" and p["seqfilterRollup"] == "x y"
    assert p["seqfilterDistinctDpt"] == "3" and p["msg"] == "a b" and p["dpt"] == "2"


def test_open_quote_does_not_swallow_the_number(tmp_path):
    g = Gate(tmp_path, ROLL % 60)
    out = g.files(['action=deny srcip=1 dstip=2 msg="cut of', 'action=deny srcip=1 dstip=2 msg="cut off'] * 2)
    assert fields(out[1])["seqfilter_count"] == "3" and fields(out[1])["msg"].startswith("cut off")


def test_masked_values_do_not_come_back_and_normalized_is_json(tmp_path):
    more = ('[transform]\nmask = ["srcip"]\n[normalize]\nschema = "ocsf"\nmapping = "fortigate"\n'
            '[[outputs]]\nurl = "file:%s"\nwhat = "everything"\n[[outputs]]\nurl = "file:%s"\nraw = true\n'
            % (tmp_path / "all.log", tmp_path / "raw.log"))
    g = Gate(tmp_path, ROLL % 60, more=more)
    out = g.files([deny(p) for p in range(5)])
    assert len(out) == 2 and "10.9.9.9" not in "".join(out)
    d = json.loads(out[1])
    assert d["class_uid"] == 4001 and d["seqfilter"]["count"] == 4 and d["dst_endpoint"]["port"] == 4
    every = (tmp_path / "all.log").read_text().splitlines()
    assert len(every) == 5 and "seqfilter" not in "".join(every)           # it had them all: no summary
    raw = (tmp_path / "raw.log").read_text().splitlines()
    assert raw[0] == deny(0) and raw[1].startswith(deny(4) + " seqfilter_rollup=")


def test_groups_beyond_the_memory_are_sent_one_by_one(tmp_path):
    g = Gate(tmp_path, ROLL.replace('distinct = ["dstport"]', 'distinct = ["dstport", "a", "b", "c"]') % 60)
    n = 40000                                                              # about 2.2 KB each: over 64 MB
    lines = [deny(1, src=f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}") for i in range(n)]
    out = g.files([l for l in lines for _ in range(2)])
    s = g.stats()
    assert s["rollup_full_msgs"] > 0 and len(out) == 2 * n                 # pairs: nothing to save, nothing lost
    assert sorted(out) == sorted(l for l in lines for _ in range(2))
    balance(s)


def test_rate_limited_first_message_does_not_hide_the_group(tmp_path):
    g = Gate(tmp_path, ROLL % 3600, args=("--max-rate", "1")).start()
    g.send([f"type=event n={i}" for i in range(50)] + [deny(p) for p in range(100)], 1.3)
    g.send([deny(p) for p in range(100, 200)], 1.3)
    g.send([deny(p) for p in range(200, 300)])
    out = [l for l in g.stop() if "deny" in l]
    assert "seqfilter" not in out[0] and "seqfilter_count=" in out[-1]
    balance(g.stats())


def test_not_for_files_or_resending(tmp_path):
    g = Gate(tmp_path, ROLL % 60)
    lines = [deny(p) for p in range(5)]
    (tmp_path / "in.log").write_text("\n".join(lines) + "\n")
    subprocess.run([*g.args, "--in", str(tmp_path / "in.log")], check=True)
    assert g.siem() == lines
    (tmp_path / "siem.log").unlink()
    subprocess.run([*g.args, "--rollup-files", "--all-to-siem", "--in", str(tmp_path / "in.log")], check=True)
    assert g.siem() == lines


def test_check_says_what_a_sample_would_give(tmp_path):
    g = Gate(tmp_path, ROLL % 60)
    (tmp_path / "in.log").write_text("\n".join([deny(p) for p in range(5)] + [deny(1, src="1.1.1.1"), "type=event",
                                                "type=traffic action=accept"]) + "\n")
    assert "roll-up 'denies': 6 of the messages to the SIEM match, in 2 groups" in check(str(g.cfg), str(tmp_path / "in.log"))


@pytest.mark.parametrize("text,why", [
    ('when = "a = 1"\nby = ["b"]', "name must be"),
    ('name = "a\\"b"\nwhen = "a = 1"\nby = ["b"]', "name must be"),
    ('name = "x"\nby = ["b"]', "when is missing"),
    ('name = "x"\nwhen = "a ="\nby = ["b"]', "roll-up 'x'"),
    ('name = "x"\nwhen = "a = 1"', "by is missing"),
    ('name = "x"\nwhen = "a = 1"\nby = ["line"]', "needs fields"),
    ('name = "x"\nwhen = "a = 1"\nby = ["b"]\nwindow = 2', "window must be"),
    ('name = "x"\nwhen = "a = 1"\nby = ["b"]\nfirst = 0', "first must be"),
    ('name = "x"\nwhen = "a = 1"\nby = ["b"]\nwindows = 60', "unknown setting windows"),
    ('name = "x"\nwhen = "a = 1"\nby = ["b"]\ndistinct = ["a","b","c","d","e"]', "at most 4"),
])
def test_wrong_settings_are_named(tmp_path, text, why):
    f = tmp_path / "g.toml"
    f.write_text('[rules]\ndrop = "a = 2"\n[archive]\ndir = "x"\n[[rollups]]\n' + text + "\n")
    cfg, fmt, _, _ = load_config(str(f))
    with pytest.raises(FilterError, match=why):
        load(cfg, fmt)


def test_needs_the_archive_and_fields():
    r = [{"name": "x", "when": "a = 1", "by": ["b"]}]
    with pytest.raises(FilterError, match="archive"):
        load({"rollups": r}, "kv")
    with pytest.raises(FilterError, match="not csv"):
        load({"rollups": r, "archive": {"dir": "x"}}, "csv")


@pytest.mark.parametrize("fmt", ["kv", "cef", "json"])
def test_matches_a_model_on_random_messages(tmp_path, fmt):
    """Every message goes out itself or is counted in exactly one summary, in the right group."""
    rng = random.Random(fmt)
    act = "act" if fmt == "cef" else "action"
    g = Gate(tmp_path, f'[[rollups]]\nname = "m"\nwhen = "{act} = \'deny\'"\nby = ["src", "user"]\nfirst = 2\n', fmt)
    vals = ["a", "b", "a b", "", "é", "x=y", "ab", '"q"', "c\\d", None]
    lines, want, groups = [], [], {}
    for i in range(4000):
        d = {act: rng.choice(["deny", "deny", "deny", "ok"]), "src": rng.choice(vals), "user": rng.choice(vals), "n": str(i)}
        if fmt != "json" and rng.random() < 0.1:
            d["pad"] = "z" * rng.randint(1, 9000)
        d = {k: v for k, v in d.items() if v is not None}
        if fmt == "json":
            l = json.dumps(d, ensure_ascii=rng.random() < 0.5)
        elif fmt == "kv":
            l = " ".join('%s="%s"' % (k, v.replace("\\", "\\\\").replace('"', '\\"')) for k, v in d.items())
        else:
            l = "CEF:0|V|P|1|1|N|5|" + " ".join("%s=%s" % (k, v.replace("\\", "\\\\").replace("=", "\\=")) for k, v in d.items())
        lines.append(l)
        got = field_values(l.encode(), [act, "src", "user"], fmt)
        text = {k: (v.decode() if isinstance(v, bytes) else v) for k, v in got.items()}
        assert text.get("src", "") == (d.get("src") or "") and text.get("user", "") == (d.get("user") or "")
        if d[act] == "deny" and d.get("src") and d.get("user"):
            x = groups.setdefault((d["src"], d["user"]), [0, None])
            x[0] += 1
            if x[0] > 2:
                x[1] = l
                continue
        elif d[act] == "ok" and fmt == "cef":
            continue                                    # dropped by the rules
        want.append(l)
    out = g.files(lines)
    assert out[:len(want)] == want
    sums = out[len(want):]
    held = {k: v for k, v in groups.items() if v[0] > 2}
    assert len(sums) == len(held) and len(held) > 20
    for s, (n, last) in zip(sums, held.values()):
        if n == 3:
            assert s == last
        elif fmt == "json":
            d = json.loads(s)
            assert d.pop("seqfilter")["count"] == n - 2 and d == json.loads(last)
        else:
            assert s.startswith(last + " ") and re.search(r"seqfilter(_c|C)ount=(\d+) ", s).group(2) == str(n - 2)
    balance(g.stats())
