"""The archive of the other gateway: copying it over SSH, searching both, damaged files."""
import gzip
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time

import pytest

from seqfilter import archive_copy, doctor, gate
from seqfilter.archive import Archive, read_archive
from seqfilter.core import FilterError

from test_archive import H, _setup, linux_only

SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
needs_ssh = pytest.mark.skipif(not (sys.platform.startswith("linux") and SSHD and shutil.which("sftp")),
                               reason="needs sshd and sftp")


def member(text):
    """One block as the gateway writes it: no time, no name."""
    import zlib
    c = zlib.compressobj(1, zlib.DEFLATED, 31)
    b = c.compress(text.encode()) + c.flush()
    assert b[:8] == b"\x1f\x8b\x08\0\0\0\0\0"
    return b


def lines(a, b):
    return "".join(f"type=traffic action=deny n={i} x={i * 7919 % 10007}\n" for i in range(a, b))


@pytest.fixture
def ssh(tmp_path):
    """A real SSH server on a free port that offers read-only sftp only, as the guide sets it up."""
    d = tmp_path / "ssh"
    d.mkdir(mode=0o700)
    for k in ("host", "id"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / k)], check=True)
    (d / "auth").write_text('restrict,command="internal-sftp -R" ' + (d / "id.pub").read_text())
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    (d / "conf").write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nAuthorizedKeysFile {d}/auth\n"
                            f"StrictModes no\nUsePAM no\nPidFile none\nPasswordAuthentication no\n"
                            "PermitRootLogin prohibit-password\nSubsystem sftp internal-sftp\n")
    if os.geteuid() == 0:
        os.makedirs("/run/sshd", exist_ok=True)
    p = subprocess.Popen([SSHD, "-D", "-e", "-f", str(d / "conf")], stderr=open(d / "log", "w"))
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield {"key": str(d / "id"), "more": ["-P", str(port)], "log": d / "log"}
    p.terminate()
    p.wait()


def two(tmp_path, ssh):
    other = tmp_path / "remote archive"
    other.mkdir()
    cfg, _ = _setup(tmp_path)
    text = cfg.read_text().replace("[stats]", f'copy_from = "{pwd.getpwuid(os.geteuid()).pw_name}@127.0.0.1"\n'
                                   f'copy_dir = "{tmp_path}/other"\ncopy_remote_dir = "{other}"\n'
                                   f'copy_key = "{ssh["key"]}"\n[stats]')
    cfg.write_text(text)
    return cfg, other


@needs_ssh
def test_copy_and_search_both(tmp_path, ssh):
    cfg, other = two(tmp_path, ssh)
    conf = gate.load_config(str(cfg))[0]
    first, more = member(lines(1000, 1400)), member(lines(1400, 1500))
    f = other / "archive-20261207-10.log.gz"
    f.write_bytes(first)
    (other / "archive-20261207-11.log.gz").write_bytes(b"")
    (other / "notes.txt").write_text("not an archive file")
    copied = tmp_path / "other"

    try:
        assert archive_copy.copy(conf, more=ssh["more"]) == (1, len(first))
    except FilterError as e:
        pytest.fail(f"{e}\n{ssh['log'].read_text()}")
    assert archive_copy.copy(conf, more=ssh["more"]) == (0, 0)
    f.write_bytes(first + more)                                      # the file grew: only the new end is fetched
    assert archive_copy.copy(conf, more=ssh["more"]) == (1, len(more))
    assert (copied / f.name).read_bytes() == first + more
    assert sorted(p.name for p in copied.iterdir()) == [archive_copy.MARK, f.name]
    assert (copied / f.name).stat().st_mode & 0o007 == 0

    f.unlink()                                                       # deleted or cut there: kept here
    archive_copy.copy(conf, more=ssh["more"])
    f.write_bytes(first)
    archive_copy.copy(conf, more=ssh["more"])
    assert (copied / f.name).read_bytes() == first + more
    assert time.time() - archive_copy.last(str(copied)) < 60

    j = Archive(str(cfg), str(tmp_path / "data")).search("ana", H, H + 3600, "action = 'deny'", wait=True)
    assert j.state == "done", j.error
    assert j.progress["matches"] == 40 + 500 and j.progress["files"] == 2 and j.params["other"] == "127.0.0.1"


@needs_ssh
def test_other_side_cannot_be_changed(tmp_path, ssh):
    cfg, other = two(tmp_path, ssh)
    s = archive_copy.settings(gate.load_config(str(cfg))[0])
    s["more"] = ssh["more"]
    f = other / "archive-20261207-10.log.gz"
    f.write_bytes(member("a=1\n"))
    archive_copy._sftp(s, [f'ls "{other}"'], 30)                      # reading works
    for command in (f'rm "{f}"', f'put "{cfg}" "{other}/x"'):
        with pytest.raises(FilterError, match="(?i)permission denied"):
            archive_copy._sftp(s, [command], 30)
    assert [p.name for p in other.iterdir()] == [f.name]


@needs_ssh
def test_copy_fails_clearly(tmp_path, ssh):
    cfg, other = two(tmp_path, ssh)
    conf = gate.load_config(str(cfg))[0]
    with pytest.raises(FilterError, match="copying from 127.0.0.1"):
        archive_copy.copy(conf, more=["-P", "1"])
    assert archive_copy.last(str(tmp_path / "other")) is None
    other.rmdir()
    with pytest.raises(FilterError, match="remote archive"):
        archive_copy.copy(conf, more=ssh["more"])


def test_settings():
    ok = {"dir": "/a", "copy_from": "10.0.0.2", "copy_dir": "/b"}
    s = archive_copy.settings({"archive": ok})
    assert (s["user"], s["host"], s["remote"], s["dir"]) == ("seqfilter", "10.0.0.2", "/a", "/b")
    assert archive_copy.settings({"archive": {**ok, "copy_from": "me@fd00::2"}})["host"] == "fd00::2"
    assert archive_copy.settings({"archive": {"dir": "/a"}}) is None and archive_copy.settings({}) is None
    for bad in ({"copy_dir": None}, {"copy_from": None}, {"copy_dir": "/a"}, {"copy_dir": "b"}, {"copy_dir": 5},
                {"copy_from": "-oProxyCommand=x"}, {"copy_from": "a b"}, {"copy_remote_dir": '/x"\nrm y'},
                {"copy_remote_dir": "/x*"}):
        with pytest.raises(FilterError):
            archive_copy.settings({"archive": {**ok, **bad}})


def test_doctor(tmp_path):
    def found():
        d = doctor.Doctor(str(cfg), True)
        d.cfg = gate.load_config(str(cfg))[0]
        d.check_archive_copy()
        return [(r["level"], r.get("code")) for r in map(as_dict, d.results)]

    def as_dict(r):
        return r if isinstance(r, dict) else vars(r)
    cfg, _ = _setup(tmp_path)
    assert found() == []
    text = cfg.read_text()
    cfg.write_text(text.replace("[stats]", f'copy_from = "h"\ncopy_dir = "{tmp_path}/o"\n[stats]'))
    assert found() == [(doctor.WARN, "A05")]
    (tmp_path / "o").mkdir()
    (tmp_path / "o" / archive_copy.MARK).write_text(str(int(time.time()) - 60))
    assert found()[0][0] == doctor.OK
    (tmp_path / "o" / archive_copy.MARK).write_text(str(int(time.time()) - 7200))
    assert found() == [(doctor.WARN, "A05")]
    cfg.write_text(text.replace("[stats]", 'copy_from = "h"\n[stats]'))
    assert found() == [(doctor.FAIL, "A04")]


def test_read_damaged(tmp_path):
    f = tmp_path / "archive-20261207-10.log.gz"
    a, b, c = lines(0, 3000), lines(3000, 6000), lines(6000, 9000)

    def read():
        where = []
        return b"".join(read_archive(str(f), where.append)).decode(), where
    f.write_bytes(member(a) + member(b))
    assert read() == (a + b, [])
    f.write_bytes(member(a) + member(b) + b"\0" * 5000)
    assert read() == (a + b, [])
    half = member(b)[:len(member(b)) // 2]
    f.write_bytes(member(a) + half)                                  # power lost, nothing written after it
    text, where = read()
    assert where == ["end"] and len(a) < len(text) and (a + b).startswith(text) and text.endswith("\n")
    f.write_bytes(member(a) + half + member(c))                      # restarted and went on in the same file
    text, where = read()
    assert where == ["middle"] and text.startswith(a) and text.endswith(c) and text.count("\n") > 6000
    assert set(text.splitlines()) <= set((a + b + c).splitlines())
    f.write_bytes(b"")
    assert read() == ("", [])
    with gzip.open(f, "wb") as fh:                                   # one large block, by another program
        big = lines(0, 600000)
        fh.write(big.encode())
    assert read() == (big, [])


@linux_only
@pytest.mark.parametrize("condition", ["", "action = 'deny'"])
def test_search_goes_on_after_damage(tmp_path, condition):
    cfg, _ = _setup(tmp_path)
    f = tmp_path / "archive" / "archive-20261207-10.log.gz"
    f.write_bytes(member(lines(0, 3000))[:-4000] + member(lines(6000, 9000)))
    j = Archive(str(cfg), str(tmp_path / "data")).search("ana", H, H + 3600, condition, wait=True)
    assert j.state == "done" and j.result["cut_off"] == [f.name] and 3000 < j.progress["matches"] < 6000
