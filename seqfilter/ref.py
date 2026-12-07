"""Pure-Python reference implementation with the same semantics as the generated C.
Used by tests (differential checking) and by the layout advisor. Slow."""
from __future__ import annotations

import math
import re

from .expr import Atom, Num, Str

_SIMPLE = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")


def parse_num(b: bytes) -> float:
    s = b.strip(b" ")
    if not s:
        return math.nan
    if _SIMPLE.fullmatch(s):
        return float(s)
    try:
        if b"_" in s:
            return math.nan
        return float(s)
    except ValueError:
        return math.nan


def like(s: bytes, pat: bytes) -> bool:
    si = pi = 0
    star_p, star_s = -1, 0
    n, pn = len(s), len(pat)
    while si < n:
        if pi < pn and (pat[pi] == ord("_") or pat[pi] == s[si]):
            si += 1; pi += 1
        elif pi < pn and pat[pi] == ord("%"):
            star_p = pi; pi += 1; star_s = si
        elif star_p >= 0:
            pi = star_p + 1; star_s += 1; si = star_s
        else:
            return False
    while pi < pn and pat[pi] == ord("%"):
        pi += 1
    return pi == pn


def split_rows(data: bytes, delim: bytes, quote: bool, lines: bool = False):
    """Yield (row_bytes, fields) with the C scanner's field semantics."""
    if data and not data.endswith(b"\n"):
        data += b"\n"
    d = delim[0]
    i, n = 0, len(data)
    while i < n:
        start = i
        fields = []
        while True:
            if quote and data[i] == ord('"'):
                i += 1
                fs = i
                nl = data.find(b"\n", i) if lines else n
                while True:
                    j = data.find(b'"', i)
                    if j < 0 or j > nl:
                        j = nl
                        break
                    if j + 1 < n and data[j + 1] == ord('"'):
                        i = j + 2
                        continue
                    break
                val = data[fs:j]
                i = j + 1 if j < n and data[j] == ord('"') else j
                while i < n and data[i] != d and data[i] != ord("\n"):
                    i += 1
            else:
                fs = i
                while data[i] != d and data[i] != ord("\n"):
                    i += 1
                val = data[fs:i]
            if i >= n or data[i] == ord("\n"):
                if val.endswith(b"\r"):
                    val = val[:-1]
                fields.append(val)
                i += 1
                break
            fields.append(val)
            i += 1
        yield data[start:i], fields


def back_fields(row: bytes, delim: bytes, quote: bool, depth: int):
    """Fields counted from the end of a one-line row, same algorithm as SF_BFIELD."""
    line = row[:-1] if row.endswith(b"\n") else row
    d = delim[0]
    q = len(line)
    if q > 0 and line[q - 1] == 13:
        q -= 1
    rowp, bdone, out = 0, False, []
    for _ in range(depth):
        if bdone:
            out.append(b"")
            continue
        s = None
        if quote and q > rowp and line[q - 1] == 34:
            j = q - 2
            while j >= rowp:
                if line[j] == 34:
                    if j > rowp and line[j - 1] == 34:
                        j -= 2
                        continue
                    break
                j -= 1
            if j >= rowp and (j == rowp or line[j - 1] == d):
                val = line[j + 1:q - 1]
                s = j
        if s is None:
            s = q
            while s > rowp and line[s - 1] != d:
                s -= 1
            val = line[s:q]
        out.append(val)
        if s == rowp:
            bdone = True
        else:
            q = s - 1
    return out


class Row:
    """Field access for the reference evaluator: non-negative index from the start,
    negative index from the end of the line."""
    def __init__(self, raw, fields, delim, quote, depth):
        self.fields = fields
        self.back = back_fields(raw, delim, quote, depth) if depth else []

    def __getitem__(self, c):
        if c >= 0:
            return self.fields[c] if c < len(self.fields) else b""
        return self.back[-c - 1]


def atom_value(a: Atom, fields) -> bool:
    def f(c):
        if isinstance(fields, (Row, JsonRow)):
            return fields[c]
        return fields[c] if c < len(fields) else b""

    if a.kind == "empty":
        r = len(f(a.cols[0])) == 0
    elif a.kind == "like":
        r = like(f(a.cols[0]), a.value.encode())
    elif a.ctype == "num":
        v = parse_num(f(a.cols[0]))
        if a.kind == "cmp":
            r = cmp_num(v, a.op, a.value.value)
        elif a.kind == "in":
            r = any(v == x.value for x in a.value)
        else:
            r = cmp_num(v, a.op, parse_num(f(a.cols[1])))
    else:
        x = f(a.cols[0])
        if a.kind == "cmp":
            lit = (a.value.value if isinstance(a.value, Str) else a.value.text).encode()
            r = cmp_bytes(x, a.op, lit)
        elif a.kind == "in":
            r = any(x == (v.value if isinstance(v, Str) else v.text).encode() for v in a.value)
        else:
            r = cmp_bytes(x, a.op, f(a.cols[1]))
    return (not r) if a.neg else r


def cmp_num(v, op, w):
    if v != v or w != w:
        return False
    return {"=": v == w, "!=": v != w, "<": v < w, "<=": v <= w, ">": v > w, ">=": v >= w}[op]


def cmp_bytes(x, op, y):
    return {"=": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


def matches(terms, fields) -> bool:
    return any(all(atom_value(a, fields) for a in t) for t in terms)


def filter_rows(terms, data: bytes, delim: bytes, quote: bool, lines: bool, skip_header=False):
    """Matching rows (raw bytes) exactly as the C runtime would output them."""
    depth = max([-c for t in terms for a in t for c in a.cols if c < 0], default=0)
    out = []
    rows = split_rows(data, delim, quote, lines)
    if skip_header:
        next(rows, None)
    for raw, fields in rows:
        row = Row(raw, fields, delim, quote, depth)
        if matches(terms, row):
            out.append(raw)
    return b"".join(out)


# ----------------------------------------------------------------------------- JSON lines
class _Pairs(list):
    pass


def _json_load(line: bytes):
    import json
    return json.loads(line, object_pairs_hook=_Pairs, parse_int=str, parse_float=str,
                      parse_constant=str)


def _json_bytes(v):
    if v is None:
        return b""
    if v is True:
        return b"true"
    if v is False:
        return b"false"
    if isinstance(v, str):
        return v.encode("utf-8")
    raise ValueError("objects and arrays as values are not modelled by the reference")


def json_values(line: bytes, paths):
    """Values of `paths` in one JSON line, with the C scanner's semantics: keys in order,
    first occurrence wins, dotted paths descend into objects, missing = empty."""
    vals = {}
    try:
        obj = _json_load(line)
    except ValueError:
        return {}
    if not isinstance(obj, _Pairs):
        return {}

    def walk(pairs, prefix):
        for k, v in pairs:
            full = prefix + k
            if full in paths:
                if full not in vals:
                    vals[full] = _json_bytes(v)
            elif isinstance(v, _Pairs) and any(p.startswith(full + ".") for p in paths):
                walk(v, full + ".")
    walk(obj, "")
    return vals


class JsonRow:
    def __init__(self, line, paths):
        self.paths = paths
        self.vals = json_values(line, set(paths))

    def __getitem__(self, c):
        return self.vals.get(self.paths[c], b"")


def filter_json(terms, paths, data: bytes):
    out = []
    if data and not data.endswith(b"\n"):
        data += b"\n"
    for line in data.split(b"\n")[:-1]:
        if matches(terms, JsonRow(line, paths)):
            out.append(line + b"\n")
    return b"".join(out)
