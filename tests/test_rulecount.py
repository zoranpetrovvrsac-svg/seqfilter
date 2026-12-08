"""How much each drop rule keeps out: splitting the rules, and the gateway's counters."""
import json
import subprocess
import sys

import pytest

from seqfilter import packs, rulecount
from seqfilter.gate import build, make_filter

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="seqfilter-gate targets Linux")


def labels(drop):
    return [(p["rule"], p["label"]) for p in rulecount.parts(drop)]


def test_split_or_nesting_between_and_strings():
    d = "(a = 1 OR (b BETWEEN 1 AND 5 AND c IN ('x', 'y'))) OR d LIKE '%OR%' OR NOT (e = 2 OR f = 3)"
    assert labels(d) == [(1, "a = 1"), (2, "c = 'x'"), (2, "c = 'y'"), (3, "d LIKE '%OR%'"),
                         (4, "NOT (e = 2 OR f = 3)")]
    p = rulecount.parts(d)[1]
    assert p["expr"] == "(b BETWEEN 1 AND 5) AND (c = 'x')"
    assert p["rule_text"] == "b BETWEEN 1 AND 5 AND c IN ('x', 'y')"


def test_in_lists_expand_only_when_unambiguous():
    assert labels("a NOT IN (1, 2)") == [(1, "a NOT IN (1, 2)")]                 # NOT IN: one rule
    assert len(labels("a IN (1, 2) AND b IN (3, 4)")) == 1                       # two lists: no split
    assert labels("a IN (1)") == [(1, "a IN (1)")]                               # one value: as written
    big = "a IN (" + ", ".join(str(i) for i in range(41)) + ")"
    assert len(labels(big)) == 1                                                 # long list: as written
    many = " OR ".join(f"x = {i} AND y IN (1, 2, 3)" for i in range(30))         # 90 parts > 64
    assert len(labels(many)) == 30
    assert rulecount.parts("") == []


@pytest.mark.parametrize("name", packs.names())
def test_parts_together_are_the_drop_rule(name):
    """A message is dropped exactly when one of the parts matches it."""
    p = packs.load(name)
    lines = [l.encode() + b"\n" for l, _ in p["samples"]]
    data = b"".join(lines)
    whole = set(make_filter({}, p["format"], p["drop"]).filter_bytes(data).splitlines())
    union = set()
    for part in rulecount.parts(p["drop"]):
        union |= set(make_filter({}, p["format"], part["expr"]).filter_bytes(data).splitlines())
    assert union == whole


def first_part(fmt, ps, line):
    for i, p in enumerate(ps):
        if make_filter({}, fmt, p["expr"]).filter_bytes(line):
            return i
    return None


def gateway(tmp_path, name, extra_drop=None):
    p = packs.load(name)
    drop = extra_drop or p["drop"]
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'[input]\nformat = "{p["format"]}"\n\n[rules]\nkeep_always = """\n{p["keep_always"]}\n"""\n'
                   f'drop = """\n{drop}\n"""\n')
    exe, _ = build(str(cfg), str(tmp_path / "gw"))
    return str(tmp_path / "gw"), p, drop


@linux_only
@pytest.mark.parametrize("name", ["fortigate", "linux", "cisco-asa", "windows-winlogbeat"])
def test_exact_counts_match_first_matching_part(name, tmp_path):
    exe, p, drop = gateway(tmp_path, name)
    lines = [l.encode() + b"\n" for l, _ in p["samples"]] * 7
    (tmp_path / "in.log").write_bytes(b"".join(lines))
    subprocess.run([exe, "--in", str(tmp_path / "in.log"), "--siem", f"file:{tmp_path}/out", "--format", p["format"],
                    "--stats", str(tmp_path / "s.json"), "--rule-count-every", "1"], check=True)
    s = json.load(open(tmp_path / "s.json"))
    ps = rulecount.parts(drop)
    want = [[0, 0] for _ in ps]
    for (l, siem), raw in zip(p["samples"] * 7, lines):
        if not siem:
            i = first_part(p["format"], ps, raw)
            want[i][0] += 1
            want[i][1] += len(raw)
    got = [[r["msgs"], r["bytes"]] for r in s["drop_rules"]]
    assert got == want
    assert sum(r["msgs"] for r in s["drop_rules"]) == s["dropped_msgs"]
    assert s["drop_rules_checked_one_in"] == 1


@linux_only
def test_sampled_counts_add_up_and_are_close(tmp_path):
    exe, p, drop = gateway(tmp_path, "fortigate")
    lines = [l.encode() + b"\n" for l, _ in p["samples"]]
    (tmp_path / "in.log").write_bytes(b"".join(lines) * 20000)
    run = lambda every: (subprocess.run([exe, "--in", str(tmp_path / "in.log"), "--siem", "file:/dev/null",
                                         "--format", "kv", "--stats", str(tmp_path / "s.json"),
                                         "--rule-count-every", every], check=True),
                         json.load(open(tmp_path / "s.json")))[1]
    exact, est = run("1"), run("32")
    assert est["drop_rules_checked_one_in"] == 32
    assert sum(r["bytes"] for r in est["drop_rules"]) == est["dropped_bytes"]     # totals exact
    assert sum(r["msgs"] for r in est["drop_rules"]) in range(est["dropped_msgs"] - len(est["drop_rules"]),
                                                              est["dropped_msgs"] + len(est["drop_rules"]) + 1)
    for a, b in zip(exact["drop_rules"], est["drop_rules"]):
        assert a["label"] == b["label"]
        if a["bytes"] > exact["dropped_bytes"] / 10:                              # big rules: within 5 %
            assert abs(b["bytes"] - a["bytes"]) / a["bytes"] < 0.05


@linux_only
def test_awkward_labels_stay_valid_json_and_counts_can_be_off(tmp_path):
    drop = "msg = 'a\"b\\\\c' OR msg = 'ćevapi ''x''' OR type = 'traffic'"
    exe, p, _ = gateway(tmp_path, "fortigate", drop)
    (tmp_path / "in.log").write_text('type=traffic msg="x"\nmsg="ćevapi \'x\'" type=y\n')
    subprocess.run([exe, "--in", str(tmp_path / "in.log"), "--siem", "file:/dev/null", "--format", "kv",
                    "--stats", str(tmp_path / "s.json"), "--rule-count-every", "1"], check=True)
    s = json.load(open(tmp_path / "s.json"))                                     # parses
    # TOML turned the doubled backslash into one
    assert [r["label"] for r in s["drop_rules"]] == ["msg = 'a\"b\\c'", "msg = 'ćevapi ''x'''", "type = 'traffic'"]
    assert [r["msgs"] for r in s["drop_rules"]] == [0, 1, 1]
    subprocess.run([exe, "--in", str(tmp_path / "in.log"), "--siem", "file:/dev/null", "--format", "kv",
                    "--stats", str(tmp_path / "s.json"), "--no-rule-counts"], check=True)
    assert "drop_rules" not in json.load(open(tmp_path / "s.json"))


def test_console_periods_handle_restarts(tmp_path, monkeypatch):
    from seqfilter.console.server import Console
    cfg = tmp_path / "gate.toml"
    stats = tmp_path / "stats.json"
    cfg.write_text(f'[input]\nformat = "kv"\n[rules]\ndrop = "type = \'traffic\' OR action = \'close\'"\n'
                   f'[stats]\nfile = "{stats}"\nprice_per_gb = 10\ncurrency = "EUR"\n'
                   f'[console]\ndata = "{tmp_path}/data"\n')
    c = Console(str(cfg))
    import time
    now = time.time()
    snap = lambda ts, started, a, b: {"updated": ts, "started": started, "in_msgs": 0, "in_bytes": 0, "siem_msgs": 0,
                                      "siem_bytes": 0, "dropped_msgs": 0, "dropped_bytes": 0,
                                      "drop_rules": [{"rule": 1, "label": "type = 'traffic'", "msgs": a, "bytes": a * 1000},
                                                     {"rule": 2, "label": "action = 'close'", "msgs": b, "bytes": b * 1000}]}
    for s in (snap(now - 40 * 86400, 1, 1, 1),                  # too old for 30 days
              snap(now - 3 * 86400, 1, 100, 10), snap(now - 3 * 86400 + 60, 1, 150, 12),
              snap(now - 300, 1, 400, 30),
              snap(now - 200, 2, 5, 1),                          # restarted: from zero again
              snap(now - 100, 2, 25, 6)):
        c.store.add_history(s)
    stats.write_text(json.dumps(snap(now - 100, 2, 25, 6)))
    r = c.rule_counts("7d")
    got = {x["label"]: x["msgs"] for x in r["rules"]}
    assert got == {"type = 'traffic'": 50 + 250 + 5 + 20, "action = 'close'": 2 + 18 + 1 + 5}
    assert r["rules"][0]["value"] == pytest.approx(325 * 1000 / 1e9 * 10)
    run = {x["label"]: x["msgs"] for x in c.rule_counts("running")["rules"]}
    assert run == {"type = 'traffic'": 25, "action = 'close'": 6}
    assert c.rule_counts("today")["period"] == "today"
