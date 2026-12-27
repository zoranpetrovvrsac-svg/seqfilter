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
from seqfilter.normalize import _toml, field_values
from seqfilter.rollup import load, patterns, text_host, text_values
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
    assert 465 <= int(f["seqfilter_distinct_dstport"]) <= 535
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
    assert d["dst"]["port"] == 19 and d["seqfilter"]["count"] == 19
    assert list(d["seqfilter"]["distinct"]) == ["dst.port"]
    assert 16 <= d["seqfilter"]["distinct"]["dst.port"] <= 20            # an estimate; its random seed differs each start

    g = Gate(tmp_path / "c", '[[rollups]]\nname = "x y"\nwhen = "act = \'deny\'"\nby = ["src"]\ndistinct = ["dpt"]\n', "cef")
    lines = [f"<13>CEF:0|V|P|1|1|Denied|5|act=deny src=1.1.1.1 dpt={i} msg=a b" for i in range(3)]
    out = g.files(lines)
    p = fields(out[1], ref.cef_pairs)
    assert len(out) == 2 and p["seqfilterCount"] == "2" and p["seqfilterRollup"] == "x y"
    assert p["seqfilterDistinctDpt"] in ("2", "3") and p["msg"] == "a b" and p["dpt"] == "2"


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


def asa(i, src="203.0.113.5", host="asa01", port=None):
    return (f"<164>Dec 07 2026 10:00:04 {host} : %ASA-4-106023: Deny tcp src outside:{src}/{40000 + i} "
            f'dst inside:10.0.0.10/{port or i} by access-group "outside_in" [0x0, 0x0]')


TEXT = '''[[rollups]]
name = "asa"
when = "line LIKE '%%ASA-%%'"
text = "cisco-asa"
by = ["src"]
distinct = ["dport"]
[[rollups]]
name = "ssh"
when = "line LIKE '%%Failed password%%' OR line LIKE '%%Invalid user%%'"
text = "linux"
by = ["src"]
distinct = ["user"]
'''.replace("%%", "%")


def ssh(user, src, host="web01", end="ssh2"):
    return f"<86>Dec  7 10:00:03 {host} sshd[31]: Failed password for {user} from {src} port 40000 {end}"


def test_cisco_and_linux_text(tmp_path):
    g = Gate(tmp_path, TEXT)
    lines = [asa(i) for i in range(1, 101)]
    other = [asa(1, host="asa02"), asa(1, src="203.0.113.6"),
             "<166>Dec 07 2026 10:00:07 asa01 : %ASA-4-733100: something else"] + ["<166>Dec 07 2026 10:00:07 asa01 : %ASA-4-733100: same"] * 3
    tries = [ssh(f"invalid user u{i}", "198.51.100.9") for i in range(30)]
    out = g.files(lines + other + tries)
    assert out[:8] == [lines[0], *other, tries[0]]
    assert len(out) == 10
    assert out[8].startswith(lines[-1] + ' seqfilter_rollup="asa" seqfilter_count=99 ')
    assert 90 <= int(fields(out[8])["seqfilter_distinct_dport"]) <= 103
    assert out[9].startswith(tries[-1] + ' seqfilter_rollup="ssh" seqfilter_count=29 ')
    balance(g.stats())


def test_a_user_name_cannot_pose_as_the_address(tmp_path):
    g = Gate(tmp_path, TEXT)
    lines = [ssh("invalid user x from 8.8.8.8 port 1 ssh2", f"198.51.100.{i}") for i in range(5)]
    lines += [ssh("invalid user x", "198.51.100.9", end="ssh2]")] * 3
    assert g.files(lines) == lines                     # does not fit the pattern: every one is sent


@pytest.mark.parametrize("pack,line,want", [
    ("cisco-asa", asa(5), {"proto": "tcp", "src": "outside:203.0.113.5", "sport": "40005", "dst": "inside:10.0.0.10", "dport": "5"}),
    ("cisco-asa", "%ASA-4-106023: Deny icmp src outside:1.1.1.1 dst inside:2.2.2.2 (type 8, code 0) by access-group \"x\"",
     {"proto": "icmp", "src": "outside:1.1.1.1", "dst": "inside:2.2.2.2"}),
    ("cisco-asa", "%FTD-2-106006: Deny inbound UDP from 1.1.1.1/53 to 2.2.2.2/99 on interface outside", {"src": "1.1.1.1", "dport": "99"}),
    ("cisco-asa", "%ASA-3-106014: Deny inbound icmp src outside:1.1.1.1 dst inside:2.2.2.2 (type 8, code 0)", {"src": "outside:1.1.1.1"}),
    ("cisco-asa", "%ASA-6-106015: Deny TCP (no connection) from 1.1.1.1/4 to 2.2.2.2/443 flags RST  on interface outside",
     {"src": "1.1.1.1", "dst": "2.2.2.2", "dport": "443"}),
    ("cisco-asa", "%ASA-2-106001: Inbound TCP connection denied from 1.1.1.1/4 to 2.2.2.2/22 flags SYN  on interface outside", {"dport": "22"}),
    ("cisco-asa", "%ASA-6-106100: access-list out denied tcp outside/1.1.1.1(4000) -> inside/2.2.2.2(23) hit-cnt 1 first hit [0x1, 0x0]",
     {"src": "outside/1.1.1.1", "sport": "4000", "dst": "inside/2.2.2.2", "dport": "23"}),
    ("cisco-asa", "%ASA-3-710003: TCP access denied by ACL from 1.1.1.1/4 to outside:2.2.2.2/22", {"src": "1.1.1.1", "dport": "22"}),
    ("cisco-asa", '%ASA-6-605004: Login denied from 1.1.1.1/4 to outside:2.2.2.2/ssh for user "admin"', {"user": '"admin"', "src": "1.1.1.1"}),
    ("cisco-asa", "%ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = ana", {"user": "ana"}),
    ("cisco-asa", "%ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = ana : user IP = 1.1.1.1",
     {"user": "ana", "src": "1.1.1.1"}),
    ("cisco-asa", "%ASA-6-302013: Built outbound TCP connection 1 for outside:1.2.3.4/443", None),
    ("linux", ssh("root", "2001:db8::1"), {"user": "root", "src": "2001:db8::1", "sport": "40000"}),
    ("linux", ssh("invalid user a", "1.1.1.1"), {"user": "a"}),
    ("linux", "Dec  7 10:00:03 h sshd[1]: Invalid user bob from 1.1.1.1 port 7", {"user": "bob", "sport": "7"}),
    ("linux", "Dec  7 10:00:03 h sshd[1]: Accepted publickey for ana from 1.1.1.1 port 7 ssh2", None),
])
def test_pack_patterns(pack, line, want):
    from seqfilter import packs
    n, v = text_values(line.encode(), patterns({"text": pack}, "x", "kv"))
    assert (n < 0) == (want is None)
    for k, x in (want or {}).items():
        assert v[k].decode() == x
    assert packs.load(pack)["text"]


def test_text_matches_the_model(tmp_path):
    """The C program and the Python reference agree on random and broken plain-text messages."""
    rng = random.Random(4)
    pats = ["Deny {a} src {b}/{c} to {b2}/", "Deny {a}: {b}{end}", "x{*}: {b} y", "é {a}-{b}", "q{b}"]
    roll = {"name": "t", "when": "line LIKE '%'", "text": pats, "by": ["b"], "first": 1}
    g = Gate(tmp_path, '[[rollups]]\nname = "t"\nwhen = "line LIKE \'%\'"\ntext = ' + json.dumps(pats, ensure_ascii=False)
             + '\nby = ["b"]\nfirst = 1\n')
    ops = patterns(roll, "t", "kv")
    parts = ["Deny ", "tcp", " src ", "1.1", "/", "80", " to ", ": ", "x", " y", "é ", "-", "q", " ", "2.2", "Dec 1 10:00:01 h1 ", "10:00:02 h2 "]
    lines, want, groups = [], [], {}
    for i in range(6000):
        l = f"{i} " + "".join(rng.choice(parts) for _ in range(rng.randint(1, 12)))
        if i % 3 == 0:
            l = f"10:00:01 h{i % 2} " + rng.choice(["Deny tcp src {}/80 to 2.2/", "Deny tcp: {}", "x a: {} y", "é a-{}"]).format(rng.choice("ABC"))
        l = l.strip()
        lines.append(l)
        k, v = text_values(l.encode(), ops)
        if k < 0 or not v.get("b"):
            want.append(l)
            continue
        x = groups.setdefault((k, text_host(l.encode()), v["b"]), [0, None])
        x[0] += 1
        if x[0] == 1:
            want.append(l)
        else:
            x[1] = l
    out = g.files(lines)
    assert out[:len(want)] == want and len(want) < 5000
    held = [x for x in groups.values() if x[0] > 1]
    assert len(out) - len(want) == len(held)
    for s, (n, last) in zip(out[len(want):], held):
        assert s == last if n == 2 else s.startswith(last + " ") and f" seqfilter_count={n - 1} " in s


@pytest.mark.parametrize("text,why", [
    ('"nope"', "no rule pack"), ('"fortigate"', "have fields"), ('["{src} x"]', "begin with text"), ('["a {src}{b}"]', "text between"),
    ('["a {src"]', "written as"), ('["a {end} b {src}"]', "follow"), ('["a {src} {src}"]', "twice"), ('["a {other}"]', "in none of"),
    ('["a {src}", "b {dst}"]', "no text pattern has all"), ("[]", "text must be"),
])
def test_wrong_patterns_are_named(text, why):
    tomllib = _toml()
    r = tomllib.loads(f"text = {text}")
    by = ["src", "dst"] if "{dst}" in text else ["src"]
    with pytest.raises(FilterError, match=why):
        load({"rollups": [{"name": "x", "when": "a = 1", "by": by, **r}], "archive": {"dir": "x"}}, "kv")
