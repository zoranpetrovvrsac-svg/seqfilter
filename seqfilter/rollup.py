"""Roll-ups: many similar messages become the first one and a summary with their number.

    [[rollups]]
    name = "denied connections"
    when = "type = 'traffic' AND action = 'deny'"   # which messages
    by = ["srcip", "dstip"]       # messages with the same values here belong together
    window = 60                   # seconds until the summary is sent (default 60)
    first = 1                     # messages of a group that go through at once (default 1)
    distinct = ["dstport"]        # count the different values of these fields (optional)

Only messages on their way to the SIEM are rolled up, keep_always included. The archive keeps
every message. The summary is the last message of the group with a few fields added; when only
one message was held back, that message is sent as it is. A message without one of the `by`
fields, or beyond the memory limit, is sent as usual: a roll-up never makes a message disappear.
Messages of different senders (devices or relays) are never put together.

This module checks the settings and generates the C that rollup code in gate.c.in uses.
"""
from __future__ import annotations

import json
import re

from .core import Filter, FilterError

MAX_ROLLUPS, MAX_BY, MAX_DISTINCT = 16, 8, 4
SETTINGS = {"name", "when", "by", "window", "first", "distinct"}


def _whole(r, name, key, default, lo, hi):
    v = r.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise FilterError(f"roll-up {name!r}: {key} must be a whole number from {lo} to {hi}")
    return v


def _fields(r, name, key, most):
    v = r.get(key) or []
    v = [v] if isinstance(v, str) else v
    if not isinstance(v, list) or not all(isinstance(f, str) and f.strip() for f in v):
        raise FilterError(f"roll-up {name!r}: {key} must be a list of field names")
    if len(v) > most:
        raise FilterError(f"roll-up {name!r}: at most {most} fields in {key}")
    if len(set(v)) != len(v):
        raise FilterError(f"roll-up {name!r}: a field is twice in {key}")
    if "line" in v or any("`" in f or "\n" in f for f in v):
        raise FilterError(f"roll-up {name!r}: {key} needs fields of the message, such as srcip")
    return v


def load(cfg, fmt):
    """The [[rollups]] tables, checked: [{name, when, by, window, first, distinct}]."""
    raw = cfg.get("rollups") or []
    raw = [raw] if isinstance(raw, dict) else raw
    if not isinstance(raw, list) or not all(isinstance(r, dict) for r in raw):
        raise FilterError("[[rollups]] must be tables, each with name, when and by")
    if not raw:
        return []
    if fmt not in ("kv", "cef", "json"):
        raise FilterError(f"[[rollups]] works with kv, cef and json input, not {fmt}")
    if not (cfg.get("archive") or {}).get("dir"):
        raise FilterError("[[rollups]] needs [archive] dir: the archive keeps the single messages")
    if len(raw) > MAX_ROLLUPS:
        raise FilterError(f"at most {MAX_ROLLUPS} [[rollups]]")
    out, names = [], set()
    for i, r in enumerate(raw, 1):
        name = r.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,59}", name):
            raise FilterError(f"[[rollups]] number {i}: name must be 1 to 60 letters, digits, spaces, _ . or -")
        unknown = set(r) - SETTINGS
        if unknown:
            raise FilterError(f"roll-up {name!r}: unknown setting {', '.join(sorted(unknown))}")
        if name in names:
            raise FilterError(f"two [[rollups]] have the name {name!r}")
        names.add(name)
        when = r.get("when")
        if not isinstance(when, str) or not when.strip():
            raise FilterError(f"roll-up {name!r}: when is missing (which messages to roll up)")
        try:
            Filter(when, fmt=fmt, types=cfg.get("types", {}))
        except FilterError as e:
            raise FilterError(f"roll-up {name!r}: {e}")
        by = _fields(r, name, "by", MAX_BY)
        if not by:
            raise FilterError(f"roll-up {name!r}: by is missing (the fields that messages of a group share)")
        out.append({"name": name, "when": when.strip(), "by": by, "window": _whole(r, name, "window", 60, 5, 3600),
                    "first": _whole(r, name, "first", 1, 1, 1000), "distinct": _fields(r, name, "distinct", MAX_DISTINCT)})
    return out


def c_source(cfg, fmt):
    """C for the gateway: a matcher per roll-up, the field extractor and the settings."""
    rolls = load(cfg, fmt)
    if not rolls:
        return ""
    from .codegen import c_string
    from .normalize import extractor_c
    fields, src = [], []
    for r in rolls:
        fields += [f for f in r["by"] + r["distinct"] if f not in fields]
    src.append(extractor_c(fields, fmt, "ro"))
    for i, r in enumerate(rolls):
        c = Filter(r["when"], fmt=fmt, types=cfg.get("types", {})).filter_c
        src.append(re.sub(r"\bSF_", f"SFRO{i}_", re.sub(r"\bsf_", f"sfro{i}_", c)))
    src.append(f"#define SF_NROLL {len(rolls)}\n#define RO_NF {len(fields)}")
    src.append("typedef struct { const char *name; int window, first, nby, by[%d], ndis, dis[%d]; "
               "const char *kv[%d], *cef[%d], *js[%d]; "
               "int (*match)(const char *, const char *, const char **); } rollup;"
               % (MAX_BY, MAX_DISTINCT, MAX_DISTINCT, MAX_DISTINCT, MAX_DISTINCT))
    rows, nums = [], lambda v: "{" + (", ".join(str(fields.index(f)) for f in v) or "0") + "}"
    strs = lambda v: "{" + (", ".join(c_string(x) for x in v) or "0") + "}"
    for i, r in enumerate(rolls):
        d = r["distinct"]
        rows.append("{%s, %d, %d, %d, %s, %d, %s, %s, %s, %s, sfro%d_match}" % (
            c_string(r["name"]), r["window"], r["first"], len(r["by"]), nums(r["by"]), len(d), nums(d),
            strs("seqfilter_distinct_" + re.sub(r"[^A-Za-z0-9]", "_", f) for f in d),
            strs("seqfilterDistinct" + re.sub(r"[^A-Za-z0-9]", "", f[:1].upper() + f[1:]) for f in d),
            strs(json.dumps(f) for f in d), i))
    src.append("static const rollup rollups[] = {\n    " + ",\n    ".join(rows) + "};")
    return "\n".join(src) + "\n"


def sample_groups(cfg, fmt, lines):
    """For a sample of messages bound for the SIEM: [(roll-up, messages, groups)]."""
    from .normalize import field_values
    left, out = list(lines), []
    for r in load(cfg, fmt):
        f = Filter(r["when"], fmt=fmt, types=cfg.get("types", {}))
        hit = set(f.filter_bytes(b"\n".join(left) + b"\n").split(b"\n")) if left else set()
        groups, n, rest = set(), 0, []
        for l in left:
            v = field_values(l, r["by"], fmt) if l in hit else {}
            key = tuple(bytes(v.get(k) or b"") for k in r["by"])
            if all(key):
                n += 1
                groups.add(key)
            else:
                rest.append(l)
        left = rest
        out.append((r, n, len(groups)))
    return out
