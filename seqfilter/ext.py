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
    console_pages(cfg) -> [{"id", "label", "script"}]   pages in the web console: script is
        JavaScript text that sets pages[id] = async () => {...}; it can use the helpers of the
        console's app.js (h, api, fmt, main, me, RANK)
    CONSOLE_API = {"GET name": (role, fn), "POST name": (role, fn)}   what these pages call, as
        /api/ext/<extension>/<name>; fn(console, user, data) returns the JSON answer, and a
        FilterError is shown to the user. The console checks the sign-in and the role first.
"""
from __future__ import annotations

import re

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


def console_pages(cfg):
    out = []
    for _, pages in call("console_pages", cfg):
        for p in pages or []:
            if not re.fullmatch(r"[a-z][a-z0-9-]*", p["id"]):
                raise FilterError(f"console page id {p['id']!r}: use a-z, 0-9 and -")
            out.append(p)
    return out


def console_api(path, method):
    """(role, function) for /api/ext/<extension>/<name>, or None."""
    parts = path.split("/")
    if len(parts) != 5:
        return None
    for n, m in all_extensions():
        if n == parts[3]:
            return (getattr(m, "CONSOLE_API", {}) or {}).get(f"{method} {parts[4]}")
    return None


def stats_keys():
    return [k for _, m in all_extensions() for k in (getattr(m, "STATS_KEYS", []) or [])]


def sso_provider(cfg):
    """A single sign-on provider from an extension (e.g. seqfilter Enterprise's SAML), or None.

    cfg is the whole gateway config, so the extension can find its own section and check its licence.
    An extension defines sso_provider(cfg) and returns either None or an object with:
        label                       text for the sign-in button
        start() -> (url, state)     where to send the browser, and an opaque state to store
        finish(response, state)     verify the provider's answer; returns a claims dict or raises
        username(claims) -> str
        role(claims) -> str or None the console role, from the user's groups
    The console stays protocol-neutral; the extension carries the protocol (SAML, ...). At most one
    extension may provide sign-on."""
    got = [(n, p) for n, p in call("sso_provider", cfg) if p is not None]
    if len(got) > 1:
        raise FilterError("more than one extension provides company single sign-on: "
                          + ", ".join(n for n, _ in got))
    return got[0][1] if got else None
