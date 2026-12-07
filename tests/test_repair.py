"""Tests for the self-repair (`seqfilter-gate doctor --fix` and the console's Repair button)."""
import os
import socket
import time

import pytest

from seqfilter import repair
from seqfilter.doctor import Doctor
from seqfilter.gate import load_config


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def write(tmp_path, extra):
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'[input]\nformat = "kv"\ntcp = {free_port()}\n\n[rules]\n'
                   'keep_always = "action = \'deny\'"\ndrop = "type = \'traffic\'"\n' + extra)
    return cfg


def repairs(cfg):
    return {r.code: r.repair for r in Doctor(str(cfg), offline=True).run() if r.repair}


def test_rename_misspelled_setting_and_section(tmp_path):
    cfg = write(tmp_path, '\n[siem]\ntype = "syslog"\nurl = "stdout"\nsourctype = "fw"\n\n[archve]\nlevel = 1\n')
    found = [r.repair for r in Doctor(str(cfg), offline=True).run() if r.code == "C03"]
    assert {f["action"] for f in found} == {"rename_setting", "rename_section"}
    for f in found:
        repair.apply(str(cfg), f)
    c = load_config(str(cfg))[0]
    assert c["siem"]["sourcetype"] == "fw" and "archive" in c and "archve" not in c
    backups = [p for p in os.listdir(tmp_path) if ".bak-" in p]
    assert len(backups) == 2                      # each repair keeps its own backup
    assert any("sourctype" in (tmp_path / b).read_text() and "[archve]" in (tmp_path / b).read_text()
               for b in backups)                  # the original is among them


def test_no_guess_no_repair(tmp_path):
    cfg = write(tmp_path, '\n[siem]\ntype = "syslog"\nurl = "stdout"\nzzzz = 1\n')
    assert "C03" not in repairs(cfg)


def test_mkdir_and_chmod(tmp_path):
    tok = tmp_path / "hec.token"
    tok.write_text("t\n")
    os.chmod(tok, 0o644)
    arch = tmp_path / "arch"
    cfg = write(tmp_path, f'\n[siem]\ntype = "splunk_hec"\nurl = "http://127.0.0.1:1"\nauth_file = "{tok}"\n'
                          f'\n[archive]\ndir = "{arch}"\n')
    r = repairs(cfg)
    repair.apply(str(cfg), r["A01"])
    repair.apply(str(cfg), r["S06"])
    assert arch.is_dir() and (os.stat(tok).st_mode & 0o777) == 0o600
    assert "A01" not in repairs(cfg) and "S06" not in repairs(cfg)


def test_move_old_archive_never_deletes(tmp_path):
    arch, cold = tmp_path / "arch", tmp_path / "cold"
    arch.mkdir()
    old, new = arch / "archive-20260101-00.log.gz", arch / "archive-20261207-10.log.gz"
    old.write_bytes(b"x" * 100)
    new.write_bytes(b"y" * 100)
    t = time.time() - 40 * 86400
    os.utime(old, (t, t))
    msg = repair.move_old_archive("unused", str(arch), str(cold), 30)
    assert "moved 1 files" in msg
    assert (cold / old.name).read_bytes() == b"x" * 100 and new.exists() and not old.exists()
    with pytest.raises(repair.RepairError):
        repair.move_old_archive("unused", str(arch), str(arch / "sub"), 30)


def test_move_offered_only_when_configured(tmp_path):
    arch = tmp_path / "arch"
    arch.mkdir()
    cfg = write(tmp_path, f'\n[archive]\ndir = "{arch}"\nmove_after_days = 90\nmove_to = "{tmp_path / "cold"}"\n')
    a02 = [r for r in Doctor(str(cfg), offline=True).run() if r.code == "A02"]
    for r in a02:                                   # only reported when the disk is short
        assert r.repair and r.repair["action"] == "move_old_archive"


def test_restart_and_rebuild(tmp_path):
    marker = tmp_path / "restarted"
    binary = tmp_path / "gate"
    cfg = write(tmp_path, f'\n[stats]\nfile = "{tmp_path / "stats.json"}"\n'
                          f'\n[console]\nbinary = "{binary}"\nreload_command = "touch {marker}"\n')
    r = repairs(cfg)
    assert r["G02"]["action"] == "restart" and r["G10"]["action"] == "rebuild"
    repair.apply(str(cfg), r["G02"])
    assert marker.exists()
    marker.unlink()
    try:
        repair.apply(str(cfg), r["G10"])
    except repair.RepairError as e:                 # no C compiler / OpenSSL headers here
        pytest.skip(f"cannot build the gateway here: {e}")
    assert os.access(binary, os.X_OK) and marker.exists()


def test_failing_restart_is_reported(tmp_path):
    cfg = write(tmp_path, f'\n[stats]\nfile = "{tmp_path / "s.json"}"\n\n[console]\nreload_command = "false"\n')
    with pytest.raises(repair.RepairError, match="failed"):
        repair.apply(str(cfg), repairs(cfg)["G02"])


def test_fix_asks_and_respects_no(tmp_path):
    cfg = write(tmp_path, '\n[siem]\ntype = "syslog"\nurl = "stdout"\nsourctype = "fw"\n')
    out = []
    repair.fix(str(cfg), offline=True, ask=lambda q: "n", out=out.append)
    assert "sourctype" in cfg.read_text() and any("skipped" in o for o in out)
    repair.fix(str(cfg), offline=True, ask=lambda q: "y", out=out.append)
    assert "sourcetype" in cfg.read_text() and "sourctype" not in cfg.read_text()


def test_repairs_are_audited(tmp_path):
    from seqfilter.console.store import Store
    data = tmp_path / "cdata"
    data.mkdir()
    Store(str(data / "console.db"))
    cfg = write(tmp_path, f'\n[siem]\ntype = "syslog"\nurl = "stdout"\nsourctype = "x"\n'
                          f'\n[console]\ndata = "{data}"\n')
    repair.fix(str(cfg), assume_yes=True, offline=True, out=lambda *_: None)
    entries = Store(str(data / "console.db")).audit_entries()
    assert any(e["action"] == "repair.done" and e["details"]["action"] == "rename_setting" for e in entries)
