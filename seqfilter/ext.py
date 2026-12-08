"""Extensions: separately installed packages that add to the gateway (such as seqfilter Enterprise).

An extension is a Python module registered under the entry-point group "seqfilter.gate". It may
define any of these; the gateway calls what is there:

    SECTIONS = {"name": {"setting", ...}}        config sections it reads (doctor accepts them)
    STATS_KEYS = ["key", ...]                    stats-file keys kept in a trial's timeline
    c_source(cfg, fmt, cfg_path, compile_expr)   C added to the gateway; it may define
        SF_EXT_KEPT_OUT(m, n)   called for each message kept out of the SIEM (m ends with '\\n')
        SF_EXT_STATS(f)         writes more ", \\"key\\": value" members into the stats object
        SF_EXT_OPTION(a, v)     a command-line option with a value; true when it was taken
    doctor_check(doctor)                         more self-checks
    trial_args(cfg, tdir) -> [str]               more gateway options during a trial
    trial_meta(cfg, fmt, cfg_path) -> dict       stored in the trial's trial.json
    trial_report(tdir, meta, runs) -> (data, [markdown lines])   a report section;
        runs is the last timeline record of each run, meta the stored trial_meta
"""
from __future__ import annotations

from .core import FilterError

_loaded = None


def all_extensions():
    """[(name, module)] of the installed extensions, in name order."""
    global _loaded
    if _loaded is None:
        from importlib.metadata import entry_points
        out = []
        for ep in sorted(entry_points(group="seqfilter.gate"), key=lambda e: e.name):
            try:
                out.append((ep.name, ep.load()))
            except Exception as e:                # a broken extension must say so, not vanish
                raise FilterError(f"extension {ep.name} cannot be loaded: {e}")
        _loaded = out
    return _loaded


def call(fn, *args, default=None):
    """[(name, result)] of fn on every extension that has it."""
    return [(n, getattr(m, fn)(*args)) for n, m in all_extensions() if hasattr(m, fn)] or (default or [])


def sections():
    out = {}
    for _, m in all_extensions():
        out.update(getattr(m, "SECTIONS", {}) or {})
    return out


def stats_keys():
    return [k for _, m in all_extensions() for k in (getattr(m, "STATS_KEYS", []) or [])]
