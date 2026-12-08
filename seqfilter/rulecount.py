"""Which drop rule kept each message out of the SIEM.

The gateway decides with one compiled expression. To say how much each rule drops, the
drop expression is split into its parts, each compiled as its own small matcher:

* every top-level OR part is a rule (#1, #2, ...), in the order written;
* inside a rule, one top-level ``field IN (a, b, c)`` is counted per value, so
  ``type = 'traffic' AND action IN ('accept', 'close')`` shows accept and close apart.

A dropped message is counted for the first part that matches it. Only dropped messages
are checked, so messages to the SIEM cost nothing extra.
"""
from __future__ import annotations

import json
import re

from .core import FilterError
from .expr import _TOKEN, KEYWORDS

MAX_PARTS = 64          # above this, IN lists are not expanded; above it again, no counts
MAX_IN_VALUES = 40


def _tokens(s):
    out, i = [], 0
    while i < len(s):
        m = _TOKEN.match(s, i)
        if not m:
            raise FilterError(f"unexpected character at position {i}: {s[i:i+10]!r}")
        if m.lastgroup:
            text = m.group(m.lastgroup)
            kind = m.lastgroup
            if kind == "id" and text.upper() in KEYWORDS:
                kind, text = "kw", text.upper()
            out.append((kind, text, m.start(), m.end()))
        i = m.end()
    return out


def _split(s, toks, word):
    """Split s at top-level keyword `word` (OR or AND); AND inside BETWEEN is not a split."""
    parts, depth, start, between = [], 0, 0, False
    for kind, text, a, b in toks:
        if kind == "punct" and text == "(":
            depth += 1
        elif kind == "punct" and text == ")":
            depth -= 1
        elif kind == "kw" and depth == 0:
            if text == "BETWEEN":
                between = True
            elif text == "AND" and between:
                between = False
            elif text == word:
                parts.append(s[start:a])
                start = b
    parts.append(s[start:])
    return [p.strip() for p in parts if p.strip()]


def _unwrap(s):
    """Remove parentheses around the whole text."""
    while True:
        toks = _tokens(s)
        if len(toks) < 2 or toks[0][1] != "(" or toks[-1][1] != ")":
            return s
        depth = 0
        for i, (kind, text, _, _) in enumerate(toks):
            if kind == "punct" and text == "(":
                depth += 1
            elif kind == "punct" and text == ")":
                depth -= 1
                if depth == 0 and i != len(toks) - 1:
                    return s
        s = s[toks[0][3]:toks[-1][2]].strip()


def _or_parts(s):
    out = []
    for p in _split(s, _tokens(s), "OR"):
        q = _unwrap(p)
        sub = _split(q, _tokens(q), "OR")
        out.extend(_or_parts(q) if len(sub) > 1 else [q])
    return out


def _in_values(conj):
    """For `field IN (v1, v2, ...)` return (field source, [value sources]); else None."""
    t = _tokens(conj)
    if len(t) < 5 or t[0][0] not in ("id", "qid", "pos") or t[1] != ("kw", "IN", t[1][2], t[1][3]):
        return None
    if t[2][1] != "(" or t[-1][1] != ")":
        return None
    vals, expect_val = [], True
    for kind, text, a, b in t[3:-1]:
        if expect_val and kind in ("num", "str"):
            vals.append(conj[a:b])
            expect_val = False
        elif not expect_val and kind == "punct" and text == ",":
            expect_val = True
        else:
            return None
    if expect_val or not vals:
        return None
    return conj[t[0][2]:t[0][3]], vals


def parts(drop, expand=True):
    """[{rule, label, expr}] for the drop expression, or [] when it cannot be split."""
    drop = (drop or "").strip()
    if not drop:
        return []
    rules = _or_parts(_unwrap(drop))
    out = []
    for n, r in enumerate(rules, 1):
        conjs = _split(r, _tokens(r), "AND")
        ins = [(i, _in_values(c)) for i, c in enumerate(conjs)]
        ins = [(i, v) for i, v in ins if v and 2 <= len(v[1]) <= MAX_IN_VALUES]
        label = " ".join(r.split())
        if expand and len(ins) == 1:
            i, (field, vals) = ins[0]
            for v in vals:
                cs = list(conjs)
                cs[i] = f"{field} = {v}"
                out.append({"rule": n, "rule_text": label, "label": f"{field} = {v}",
                            "expr": " AND ".join(f"({c})" for c in cs)})
        else:
            out.append({"rule": n, "rule_text": label, "label": label, "expr": r})
    if len(out) > MAX_PARTS:
        return parts(drop, expand=False) if expand else []
    return out


def c_source(drop, compile_part):
    """C for the counters: one renamed matcher per part, then the tables the gateway uses.
    compile_part(expr) returns the generated C of a filter for that expression."""
    ps = parts(drop)
    if not ps:
        return "#define SF_NRULES 0\n", []
    src = []
    for i, p in enumerate(ps):
        c = compile_part(p["expr"])
        c = re.sub(r"\bsf_", f"sfr{i}_", c)
        c = re.sub(r"\bSF_", f"SFR{i}_", c)
        src.append(c)
    labels = [json.dumps({"rule": p["rule"], "label": p["label"]})[1:-1] for p in ps]
    from .codegen import c_string
    src.append(f"#define SF_NRULES {len(ps)}")
    src.append("static int (*const sf_rule_match[])(const char *, const char *, const char **) = {"
               + ", ".join(f"sfr{i}_match" for i in range(len(ps))) + "};")
    # each entry is JSON object members, ready to print: "rule": 1, "label": "..."
    src.append("static const char *const sf_rule_json[] = {" + ", ".join(c_string(l) for l in labels) + "};")
    return "\n".join(src) + "\n", ps
