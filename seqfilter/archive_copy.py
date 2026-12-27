"""Copying the other gateway's archive, for two gateways behind one address.

    [archive]
    dir = "/var/lib/seqfilter/archive"
    copy_from = "10.0.0.2"                              # the other gateway: host or user@host
    copy_dir = "/var/lib/seqfilter/archive-other"       # its files go here
    # copy_remote_dir = "/var/lib/seqfilter/archive"    # where they are there (default: same as dir)
    # copy_key = "/var/lib/seqfilter/.ssh/id_ed25519"   # SSH key (default)

`seqfilter-gate archive-copy gate.toml` fetches what is new, over SSH with sftp; a systemd timer runs
it every five minutes. Archive files only grow, so only the new end of a file is sent. The other side needs
no program and no write access. Nothing is ever deleted here, also when it is deleted there.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time

from .core import FilterError

MARK = ".last-copy"
KEY = "/var/lib/seqfilter/.ssh/id_ed25519"
_LINE = re.compile(r"^-\S+\s.*?\s(\d+)\s+\w{3}\s+\d+\s+[\d:]+\s+(?:.*/)?(archive-\d{8}-\d{2}\.log\.gz)$")


def settings(cfg):
    """The checked settings, or None when no copy is configured."""
    a = cfg.get("archive")
    a = a if isinstance(a, dict) else {}
    if not a.get("copy_from") and not a.get("copy_dir"):
        return None
    src, dst = a.get("copy_from"), a.get("copy_dir")
    if not src or not dst:
        raise FilterError("archive.copy_from and archive.copy_dir belong together: the other gateway, and the "
                          "directory for its files")
    if not isinstance(src, str) or not re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_.-]*@)?[A-Za-z0-9:][A-Za-z0-9.:-]*", src):
        raise FilterError(f"archive.copy_from {src!r} is not a host or user@host")
    remote, key = a.get("copy_remote_dir", a.get("dir")), a.get("copy_key", KEY)
    for name, v in (("dir", a.get("dir")), ("copy_dir", dst), ("copy_remote_dir", remote), ("copy_key", key)):
        if not isinstance(v, str) or not os.path.isabs(v) or re.search(r'["\\\n*?\[]', v):
            raise FilterError(f"archive.{name} must be a full path, such as /var/lib/seqfilter/archive-other")
    if os.path.realpath(dst) == os.path.realpath(a["dir"]):
        raise FilterError("archive.copy_dir must not be archive.dir: the files of both gateways have the same names")
    user, _, host = src.rpartition("@")
    return {"user": user or "seqfilter", "host": host, "dir": dst, "remote": remote.rstrip("/"), "key": key}


def _sftp(s, commands, timeout):
    exe = shutil.which("sftp")
    if not exe:
        raise FilterError("the program sftp is missing: install openssh-client (Debian, Ubuntu) or openssh-clients")
    opts = {"BatchMode": "yes", "ConnectTimeout": "10", "ServerAliveInterval": "15", "IdentitiesOnly": "yes",
            "StrictHostKeyChecking": "accept-new", "LogLevel": "ERROR",
            "UserKnownHostsFile": os.path.join(os.path.dirname(s["key"]), "known_hosts")}
    host = f"[{s['host']}]" if ":" in s["host"] else s["host"]
    cmd = [exe, "-i", s["key"], *(x for k, v in opts.items() for x in ("-o", f"{k}={v}")),
           *s.get("more", []), "-b", "-", f"{s['user']}@{host}"]
    try:
        p = subprocess.run(cmd, input="\n".join(commands) + "\n", capture_output=True, text=True, errors="replace",
                           timeout=timeout, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise FilterError(f"copying from {s['host']} took longer than {timeout // 60} minutes; the next run goes on")
    if p.returncode:
        raise FilterError(f"copying from {s['host']}: " + (p.stderr.strip()[-400:] or f"sftp ended with {p.returncode}"))
    return p.stdout


def copy(cfg, timeout=3000, more=()):
    """Fetch what is new. Returns (files, bytes)."""
    s = settings(cfg)
    if not s:
        raise FilterError("archive.copy_from and archive.copy_dir are not set")
    s["more"] = list(more)
    os.makedirs(s["dir"], mode=0o750, exist_ok=True)
    began = time.time()
    get, had = [], {}
    for line in _sftp(s, [f'ls -ln "{s["remote"]}"'], 120).splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        size, name = int(m.group(1)), m.group(2)
        path = os.path.join(s["dir"], name)
        had[path] = os.path.getsize(path) if os.path.exists(path) else 0
        if size > had[path]:
            get.append((name, path))
        elif size == 0 or size == had[path]:
            had.pop(path)
        else:
            print(f"seqfilter-gate: {name} is shorter on {s['host']} than its copy; the copy is kept")
            had.pop(path)
    get.sort()
    if get:
        old = os.umask(0o027)
        try:
            _sftp(s, [f'get -a "{s["remote"]}/{n}" "{p}"' for n, p in get], timeout)
        finally:
            os.umask(old)
    with open(os.path.join(s["dir"], MARK), "w") as fh:
        fh.write(f"{int(began)}\n")
    return len(get), sum(os.path.getsize(p) - had[p] for _, p in get)


def last(directory):
    """When the last complete copy began (epoch seconds), or None."""
    try:
        with open(os.path.join(directory, MARK)) as fh:
            return int(fh.read())
    except (OSError, ValueError):
        return None
