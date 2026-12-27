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

Plain-text messages (Cisco ASA, Linux) have no fields. `text` says where their values are, as
the name of a rule pack or as patterns:

    text = "cisco-asa"
    text = ["Deny {proto} src {src}/{sport} dst {dst}/{dport} by "]

{name} is a value without spaces, {*} is anything, {end} the end of the message. The first
pattern that fits counts, and messages of different patterns or hosts are never put together.

This module checks the settings and generates the C that rollup code in gate.c.in uses.
"""
from __future__ import annotations

import json
import re

from .core import Filter, FilterError

MAX_ROLLUPS, MAX_BY, MAX_DISTINCT = 16, 8, 4
SETTINGS = {"name", "when", "by", "window", "first", "distinct", "text"}
MAX_PATTERNS, TRIES = 32, 8      # TRIES: places in a message where a pattern may begin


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


def patterns(r, name, fmt):
    """The `text` setting as [[(op, value)]]: L literal, F field, * anything, E end."""
    t = r.get("text")
    if t is None:
        return []
    if fmt != "kv":
        raise FilterError(f"roll-up {name!r}: text is for plain-text messages (format = \"kv\"), not {fmt}")
    if isinstance(t, str) and "{" not in t:
        from . import packs
        t = packs.load(t)["text"]
        if not t:
            raise FilterError(f"roll-up {name!r}: the rule pack {r['text']!r} has no text patterns; its messages have fields")
    t = [t] if isinstance(t, str) else t
    if not isinstance(t, list) or not t or not all(isinstance(p, str) for p in t):
        raise FilterError(f"roll-up {name!r}: text must be the name of a rule pack or a list of patterns")
    if len(t) > MAX_PATTERNS:
        raise FilterError(f"roll-up {name!r}: at most {MAX_PATTERNS} patterns in text")
    out = []
    for p in t:
        bad = lambda why: FilterError(f"roll-up {name!r}: pattern {p!r}: {why}")
        ops = []
        for part in re.split(r"(\{[^{}]*\})", p):
            if not part:
                continue
            if part == "{*}":
                op = ("*", "")
            elif part == "{end}":
                op = ("E", "")
            elif re.fullmatch(r"\{[A-Za-z][A-Za-z0-9_]*\}", part):
                op = ("F", part[1:-1])
            elif "{" in part or "}" in part or "\n" in part or "\0" in part:
                raise bad("a value is written as {name}: letters, digits and _")
            else:
                op = ("L", part)
            if ops and ops[-1][0] == "E":
                raise bad("nothing can follow {end}")
            if op[0] in "F*" and ops and ops[-1][0] in "F*":
                raise bad("there must be text between two values")
            ops.append(op)
        if not ops or ops[0][0] != "L" or not ops[0][1].strip():
            raise bad("it must begin with text of the message")
        fields = [v for o, v in ops if o == "F"]
        if len(set(fields)) != len(fields):
            raise bad("a value is there twice")
        if len(fields) > MAX_BY + MAX_DISTINCT:
            raise bad(f"at most {MAX_BY + MAX_DISTINCT} values")
        out.append(ops)
    return out


def text_values(line, pats):
    """(pattern number, {name: value}) of a message or (-1, {}); the reference for ro_text in C."""
    line = line.rstrip(b" \t\r\n\0")
    for i, ops in enumerate(pats):
        at = -1
        for _ in range(TRIES):
            at = line.find(ops[0][1].encode(), at + 1)
            if at < 0:
                break
            v = _fits(line, at, ops)
            if v is not None:
                return i, v
    return -1, {}


def _fits(line, p, ops):
    out, i = {}, 0
    while i < len(ops):
        op, val = ops[i]
        if op == "L":
            if not line.startswith(val.encode(), p):
                return None
            p += len(val.encode())
        elif op == "E":
            if p != len(line):
                return None
        else:
            nxt = ops[i + 1] if i + 1 < len(ops) else None
            if op == "*":
                stop = line.find(nxt[1].encode(), p) if nxt and nxt[0] == "L" else len(line)
            else:
                space = re.compile(rb"[ \t\r]|$").search(line, p).start()
                stop = line.find(nxt[1].encode(), p) if nxt and nxt[0] == "L" else space
                if stop <= p or stop > space:
                    return None
                out[val] = line[p:stop]
            if stop < 0:
                return None
            p = stop
        i += 1
    return out


def text_host(line):
    """The host in the syslog header (the word after the time), or b""."""
    words = line[:256].split(b" ")
    words = [w for w in words if w]
    for i, w in enumerate(words[:5]):
        if re.search(rb"[0-9]:[0-9][0-9]:[0-9]", w):
            return words[i + 1] if i + 1 < len(words) else b""
    return b""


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
        dis = _fields(r, name, "distinct", MAX_DISTINCT)
        pats = patterns(r, name, fmt)
        if pats:
            named = [{v for o, v in p if o == "F"} for p in pats]
            for f in by + dis:
                if not any(f in n for n in named):
                    raise FilterError(f"roll-up {name!r}: {f} is in none of its text patterns; they have "
                                      + ", ".join(sorted(set().union(*named))))
            if not any(set(by) <= n for n in named):
                raise FilterError(f"roll-up {name!r}: no text pattern has all of {', '.join(by)}")
        out.append({"name": name, "text": pats, "when": when.strip(), "by": by, "window": _whole(r, name, "window", 60, 5, 3600),
                    "first": _whole(r, name, "first", 1, 1, 1000), "distinct": dis})
    return out


def c_source(cfg, fmt):
    """C for the gateway: a matcher per roll-up, the field extractor and the settings."""
    rolls = load(cfg, fmt)
    if not rolls:
        return ""
    from .codegen import c_string
    from .normalize import extractor_c
    fields, src = [], []                           # of the messages first, then of the text patterns
    for r in rolls:
        if not r["text"]:
            fields += [f for f in r["by"] + r["distinct"] if f not in fields]
    if fields:
        src.append(extractor_c(fields, fmt, "ro") + f"\n#define RO_NX {len(fields)}")
    names = []
    for r in rolls:
        if r["text"]:
            names += [f for f in r["by"] + r["distinct"] if f not in names]
    src.append("typedef struct { char op; const char *s; int n; } ro_op;      /* n: length, or the field */")
    for i, r in enumerate(rolls):
        for j, ops in enumerate(r["text"]):
            rows = [("{'L', %s, %d}" % (c_string(v), len(v.encode()))) if o == "L" else
                    "{'%s', 0, %d}" % (o, len(fields) + names.index(v) if v in names else -1) for o, v in ops]
            src.append(f"static const ro_op ro_t{i}_{j}[] = {{{', '.join(rows)}, {{0, 0, 0}}}};")
        if r["text"]:
            src.append(f"static const ro_op *const ro_t{i}[] = {{{', '.join(f'ro_t{i}_{j}' for j in range(len(r['text'])))}, 0}};")
    known = {id(r): (len(fields), names) if r["text"] else (0, fields) for r in rolls}
    for i, r in enumerate(rolls):
        c = Filter(r["when"], fmt=fmt, types=cfg.get("types", {})).filter_c
        src.append(re.sub(r"\bSF_", f"SFRO{i}_", re.sub(r"\bsf_", f"sfro{i}_", c)))
    src.append(f"#define SF_NROLL {len(rolls)}\n#define RO_NF {len(fields) + len(names)}\n#define RO_TRIES {TRIES}")
    src.append("typedef struct { const char *name; int window, first, nby, by[%d], ndis, dis[%d]; "
               "const char *kv[%d], *cef[%d], *js[%d]; "
               "const ro_op *const *text; int (*match)(const char *, const char *, const char **); } rollup;"
               % (MAX_BY, MAX_DISTINCT, MAX_DISTINCT, MAX_DISTINCT, MAX_DISTINCT))
    rows = []
    nums = lambda r, v: "{" + (", ".join(str(known[id(r)][0] + known[id(r)][1].index(f)) for f in v) or "0") + "}"
    strs = lambda v: "{" + (", ".join(c_string(x) for x in v) or "0") + "}"
    for i, r in enumerate(rolls):
        d = r["distinct"]
        rows.append("{%s, %d, %d, %d, %s, %d, %s, %s, %s, %s, %s, sfro%d_match}" % (
            c_string(r["name"]), r["window"], r["first"], len(r["by"]), nums(r, r["by"]), len(d), nums(r, d),
            strs("seqfilter_distinct_" + re.sub(r"[^A-Za-z0-9]", "_", f) for f in d),
            strs("seqfilterDistinct" + re.sub(r"[^A-Za-z0-9]", "", f[:1].upper() + f[1:]) for f in d),
            strs(json.dumps(f) for f in d), f"ro_t{i}" if r["text"] else "0", i))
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
            if l not in hit:
                rest.append(l)
                continue
            kind, v = text_values(l, r["text"]) if r["text"] else (0, field_values(l, r["by"], fmt))
            key = (kind, text_host(l) if r["text"] else b"") + tuple(bytes(v.get(k) or b"") for k in r["by"])
            if all(key[2:]):
                n += 1
                groups.add(key)
            else:
                rest.append(l)
        left = rest
        out.append((r, n, len(groups)))
    return out
