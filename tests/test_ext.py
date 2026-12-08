"""Extensions: C hooks, doctor sections and the trial report, with a small fake extension."""
import json
import subprocess
import types

import pytest

from seqfilter import ext, packs
from seqfilter.gate import build, load_config, run_args

C = r'''
#include <stdio.h>
static unsigned long long fake_kept;
static int fake_opt;
#define SF_EXT_KEPT_OUT(m, n) (fake_kept++)
#define SF_EXT_STATS(f) fprintf((f), ", \"fake_kept\": %llu, \"fake_opt\": %d", fake_kept, fake_opt)
#define SF_EXT_OPTION(a, v) (!strcmp((a), "--fake") ? (fake_opt = atoi(v), 1) : 0)
'''


@pytest.fixture
def fake(monkeypatch):
    m = types.ModuleType("fake")
    m.SECTIONS = {"fake": {"on"}}
    m.STATS_KEYS = ["fake_kept"]
    m.c_source = lambda cfg, fmt, path, comp: C if cfg.get("fake") else ""
    m.trial_args = lambda cfg, tdir: ["--fake", "7"]
    m.trial_meta = lambda cfg, fmt, path: {"seen": True}
    m.trial_report = lambda tdir, meta, runs: ({"kept": sum(r.get("fake_kept") or 0 for r in runs), "meta": meta},
                                               ["", "## Fake section", ""])
    checks = []
    m.doctor_check = lambda d: checks.append(d)
    m.checks = checks
    monkeypatch.setattr(ext, "_loaded", [("fake", m)])
    return m


def _cfg(tmp_path):
    text = packs.config_text("fortigate")
    text = text[:text.index("\n[siem]\n") + 1] + f'[siem]\nurl = "file:{tmp_path / "siem.log"}"\n'
    cfg = tmp_path / "gate.toml"
    cfg.write_text(text + f'[stats]\nfile = "{tmp_path / "stats.json"}"\n[fake]\non = true\n')
    (tmp_path / "in.log").write_text("\n".join(l for l, _ in packs.load("fortigate")["samples"]) + "\n")
    return cfg


def test_hooks_reach_the_gateway(fake, tmp_path):
    cfg = _cfg(tmp_path)
    try:
        exe, _ = build(str(cfg), str(tmp_path / "gate"))
    except Exception as e:
        pytest.skip(f"cannot build the gateway: {e}")
    subprocess.run([exe, *run_args(load_config(str(cfg))[0]), "--fake", "3", "--in", str(tmp_path / "in.log")],
                   check=True, timeout=60)
    st = json.load(open(tmp_path / "stats.json"))
    assert st["fake_kept"] == st["dropped_msgs"] + st["rate_limited_msgs"] > 0 and st["fake_opt"] == 3


def test_doctor_accepts_extension_sections(fake, tmp_path):
    from seqfilter.doctor import Doctor
    d = Doctor(str(_cfg(tmp_path)))
    d.check_config()
    assert not any("unknown section [fake]" in r.message for r in d.results)
    d.check_siem()
    assert fake.checks


def test_trial_report_has_the_extension_section(fake, tmp_path):
    from seqfilter import trial
    cfg = _cfg(tmp_path)
    md = trial.run(str(cfg), [str(tmp_path / "in.log")], str(tmp_path / "t"), days=1)
    rep = json.load(open(tmp_path / "t" / "report.json"))
    assert "## Fake section" in md and rep["ext"]["fake"]["kept"] > 0 and rep["ext"]["fake"]["meta"] == {"seen": True}


def test_no_extensions_changes_nothing(monkeypatch):
    monkeypatch.setattr(ext, "_loaded", [])
    assert ext.sections() == {} and ext.stats_keys() == [] and ext.call("c_source", 1, 2, 3, 4) == []
