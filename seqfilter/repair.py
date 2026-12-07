"""Self-repair for problems found by `seqfilter-gate doctor`.

Only safe, reversible repairs are offered: restart or rebuild the gateway, create the
archive directory, restrict a secret file, move (never delete) old archive files, correct a
misspelled setting, make the service restart the gateway by itself. Each repair is shown
before it runs, needs a yes, keeps a backup of anything it changes, and is written to the
console's audit log when the console is configured.

Never repaired automatically: certificates, tokens and passwords, network and firewall,
filter rules (they need four-eyes approval) and the audit log.
"""
from __future__ import annotations

import getpass
import os
import re
import shlex
import shutil
import subprocess
import time

from .core import FilterError


class RepairError(Exception):
    pass


def apply(cfg_path, repair):
    """Run one repair; returns a short description of what was done. Raises RepairError."""
    action, args = repair["action"], repair["args"]
    fn = ACTIONS.get(action)
    if not fn:
        raise RepairError(f"unknown repair {action}")
    try:
        return fn(cfg_path, **args)
    except RepairError:
        raise
    except (OSError, subprocess.SubprocessError, FilterError) as e:
        raise RepairError(str(e)) from e


def record(cfg_path, actor, repair, ok, message):
    """Write the repair to the console's audit log (if there is a console)."""
    try:
        from .gate import load_config
        cfg = load_config(cfg_path)[0]
    except Exception:
        return
    c = cfg.get("console")
    if not isinstance(c, dict):
        return
    data = c.get("data", os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "console-data"))
    db = os.path.join(data, "console.db")
    if not os.path.exists(db):
        return
    from .console.store import open_store
    store = open_store(cfg, cfg_path)
    store.audit(actor, "repair." + ("done" if ok else "failed"),
                    {"action": repair["action"], "plan": repair["plan"], "result": message[:300]})
    if store.forward:
        store.forward.flush()


def actor_name():
    try:
        return f"{getpass.getuser()} (command line)"
    except Exception:
        return "command line"


# ------------------------------------------------------------------ actions
def _backup(path):
    base, n = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}", 1
    dst = base
    while os.path.exists(dst):                 # two repairs in the same second keep both backups
        n += 1
        dst = f"{base}-{n}"
    shutil.copy2(path, dst)
    return dst


def _write_atomic(path, text):
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    shutil.copymode(path, tmp)
    os.replace(tmp, path)


def _run(command, timeout=120):
    r = subprocess.run(shlex.split(command), capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RepairError(f"`{command}` failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[:300]}")
    return r


def restart(cfg_path, command):
    _run(command)
    return f"ran `{command}`"


def rebuild(cfg_path, binary, restart=None):
    from .gate import build
    build(cfg_path, binary)
    done = f"rebuilt {binary}"
    if restart:
        _run(restart)
        done += f" and ran `{restart}`"
    return done


def mkdir(cfg_path, path):
    os.makedirs(path, mode=0o750, exist_ok=True)
    return f"created {path}"


def chmod_600(cfg_path, path):
    os.chmod(path, 0o600)
    return f"{path} is now readable only by its owner"


def move_old_archive(cfg_path, dir, to, days):
    if days < 1:
        raise RepairError("archive.move_after_days must be at least 1")
    if os.path.realpath(to).startswith(os.path.realpath(dir) + os.sep) or \
            os.path.realpath(to) == os.path.realpath(dir):
        raise RepairError("archive.move_to must not be the archive directory or inside it")
    os.makedirs(to, mode=0o750, exist_ok=True)
    cutoff, moved, size = time.time() - days * 86400, 0, 0
    for name in sorted(os.listdir(dir)):
        src = os.path.join(dir, name)
        if not os.path.isfile(src) or not name.endswith(".gz"):
            continue
        st = os.stat(src)
        if st.st_mtime >= cutoff:
            continue
        dst = os.path.join(to, name)
        if os.path.exists(dst):
            raise RepairError(f"{dst} already exists; nothing more was moved")
        shutil.move(src, dst)
        moved += 1
        size += st.st_size
    return f"moved {moved} files ({size / 1e9:.2f} GB) older than {days} days to {to}"


def _section_bounds(lines, section):
    start = next((i for i, l in enumerate(lines) if l.strip() == f"[{section}]"), None)
    if start is None:
        raise RepairError(f"section [{section}] not found in the config")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
    return start, end


def rename_setting(cfg_path, section, old, new):
    lines = open(cfg_path, encoding="utf-8").read().splitlines(keepends=True)
    start, end = _section_bounds(lines, section)
    pat = re.compile(rf"^(\s*){re.escape(old)}(\s*=)")
    hits = [i for i in range(start + 1, end) if pat.match(lines[i])]
    if len(hits) != 1:
        raise RepairError(f"could not find exactly one line `{old} = ...` in [{section}]")
    i = hits[0]
    lines[i] = pat.sub(rf"\g<1>{new}\g<2>", lines[i], count=1)
    bak = _backup(cfg_path)
    _write_atomic(cfg_path, "".join(lines))
    _check_config(cfg_path, bak)
    return f"renamed {section}.{old} to {section}.{new} (backup: {bak})"


def rename_section(cfg_path, old, new):
    lines = open(cfg_path, encoding="utf-8").read().splitlines(keepends=True)
    start, _ = _section_bounds(lines, old)
    lines[start] = lines[start].replace(f"[{old}]", f"[{new}]", 1)
    bak = _backup(cfg_path)
    _write_atomic(cfg_path, "".join(lines))
    _check_config(cfg_path, bak)
    return f"renamed [{old}] to [{new}] (backup: {bak})"


def _check_config(cfg_path, backup):
    """Put the backup back if the edited config no longer loads."""
    from .gate import load_config
    try:
        load_config(cfg_path)
    except Exception as e:
        shutil.copy2(backup, cfg_path)
        raise RepairError(f"the corrected config did not load ({e}); the original was restored")


SERVICE_DROPIN = "[Service]\nRestart=always\nRestartSec=2\n"


def service_restart_always(cfg_path, dropin):
    os.makedirs(os.path.dirname(dropin), exist_ok=True)
    with open(dropin, "w") as fh:
        fh.write("# written by seqfilter-gate doctor --fix: restart the gateway if it ever stops\n" + SERVICE_DROPIN)
    _run("systemctl daemon-reload")
    return f"wrote {dropin} and reloaded systemd"


ACTIONS = {
    "restart": restart, "rebuild": rebuild, "mkdir": mkdir, "chmod_600": chmod_600,
    "move_old_archive": move_old_archive, "rename_setting": rename_setting,
    "rename_section": rename_section, "service_restart_always": service_restart_always,
}


# ------------------------------------------------------------------ command line
def fix(cfg_path, assume_yes=False, offline=False, ask=input, out=print):
    """`doctor --fix`: offer each repair, apply the accepted ones, check again. Exit code like doctor."""
    from .doctor import Doctor, render, summary
    results = Doctor(cfg_path, offline).run()
    repairs = [r for r in results if r.repair]
    out(render(results, cfg_path))
    if not repairs:
        out("\nNothing here can be repaired automatically; follow the advice above.")
        fails, warns = summary(results)
        return 2 if fails else 1 if warns else 0
    out(f"\n{len(repairs)} problem{'s' * (len(repairs) != 1)} can be repaired:")
    actor, applied = actor_name(), 0
    for r in repairs:
        out(f"\n  [{r.code}] {r.message}\n  repair: {r.repair['plan']}")
        if assume_yes:
            yes = True
        else:
            try:
                yes = ask("  apply this repair? [y/N] ").strip().lower() in ("y", "yes", "d", "da", "j", "ja")
            except EOFError:
                yes = False
        if not yes:
            out("  skipped")
            continue
        try:
            msg = apply(cfg_path, r.repair)
            record(cfg_path, actor, r.repair, True, msg)
            out(f"  done: {msg}")
            applied += 1
        except RepairError as e:
            record(cfg_path, actor, r.repair, False, str(e))
            out(f"  FAILED: {e}")
    if applied:
        if any(r.repair["action"] in ("restart", "rebuild") for r in repairs):
            time.sleep(3)                     # let a restarted gateway write its first stats
        out("\nChecking again after the repairs:\n")
        results = Doctor(cfg_path, offline).run()
        out(render(results, cfg_path))
    fails, warns = summary(results)
    return 2 if fails else 1 if warns else 0
