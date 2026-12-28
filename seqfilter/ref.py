"""Pure-Python reference implementation with the same semantics as the generated C.
Used by tests (differential checking) and by the layout advisor. Slow."""
from __future__ import annotations

import math
import re

from .expr import Atom, Num, Str

_NUM = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")


def parse_num(b: bytes) -> float:
    s = b.rstrip(b" ").lstrip(b" \t\n\v\f\r")
    return float(s) if _NUM.fullmatch(s) else math.nan     # not "inf", "nan", hex or 1_000


def like(s: bytes, pat: bytes) -> bool:
    si = pi = 0
    star_p, star_s = -1, 0
    n, pn = len(s), len(pat)
    while si < n:
        if pi < pn and pat[pi] == ord("%"):          # first: the text may hold a % too
            star_p = pi; pi += 1; star_s = si
        elif pi < pn and (pat[pi] == ord("_") or pat[pi] == s[si]):
            si += 1; pi += 1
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
        if isinstance(fields, (Row, JsonRow, KeyedRow)):
            return fields[c]
        return fields[c] if c < len(fields) else b""

    if a.kind == "empty":
        r = len(f(a.cols[0])) == 0
    elif a.kind == "like":
        r = like(f(a.cols[0]), a.value.encode())
    elif a.kind == "ilike":
        r = like(f(a.cols[0]).lower(), a.value.encode().lower())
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


# ----------------------------------------------------------------------------- key=value / CEF
_KEYCH = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-:/@")


def _pri(line: bytes):
    """(rest of line, {pseudo key: value}) for a leading <PRI>."""
    if line[:1] == b"<":
        i, v = 1, 0
        while i < len(line) and 48 <= line[i] <= 57:
            v = v * 10 + line[i] - 48
            i += 1
        if i > 1 and i < len(line) and line[i] == ord(">"):
            if i > 4 or v > 191:                  # no priority: passed over
                return line[i + 1:], []
            return line[i + 1:], [("syslog.severity", str(v & 7).encode()),
                                  ("syslog.facility", str(v >> 3).encode())]
    return line, []


def _with_line(f):
    """After the real keys, the whole message as pseudo key "line" (as the C parsers do)."""
    def g(line: bytes):
        whole = line.rstrip(b"\r\n")
        return f(line) + [("line", whole)]
    g.__name__ = f.__name__
    return g


def kv_pairs(line: bytes):
    line, out = _pri(line)
    p, n = 0, len(line)
    while True:
        while p < n and line[p] in b" \t\r":
            p += 1
        if p >= n:
            return out
        ks = p
        while p < n and line[p] in _KEYCH:
            p += 1
        if p >= n or line[p] != ord("=") or p == ks:
            while p < n and line[p] not in b" \t":
                if line[p] == ord('"'):
                    p += 1
                    while p < n and line[p] != ord('"'):
                        if line[p] == ord("\\"):
                            p += 1
                        p += 1
                if p < n:
                    p += 1
            continue
        key = line[ks:p].decode("latin-1")
        p += 1
        if p < n and line[p] == ord('"'):
            p += 1
            v = p
            esc = False
            while p < n and line[p] != ord('"'):
                if line[p] == ord("\\"):
                    esc = True
                    p += 1
                p += 1
            raw = line[v:min(p, n)]
            if p < n:
                p += 1
            if esc:
                b, i = bytearray(), 0
                while i < len(raw):
                    if raw[i] == ord("\\") and i + 1 < len(raw):
                        i += 1
                    b.append(raw[i])
                    i += 1
                raw = bytes(b)
        else:
            v = p
            while p < n and line[p] not in b" \t\r":
                p += 1
            raw = line[v:p]
        out.append((key, raw))


def _cef_unesc(raw: bytes):
    b, i = bytearray(), 0
    while i < len(raw):
        c = raw[i]
        if c == ord("\\") and i + 1 < len(raw):
            i += 1
            c = raw[i]
            c = {ord("n"): 10, ord("r"): 13}.get(c, c)
        b.append(c)
        i += 1
    return bytes(b)


CEF_NAMES = ["cef.version", "cef.vendor", "cef.product", "cef.device_version",
             "cef.signature_id", "cef.name", "cef.severity"]


_CEF_HEAD = re.compile(rb"CEF: *[0-9.]+\|")


def cef_start(m: bytes) -> int:
    """Where the header's "CEF:" is: with a version after it, else the first one, else -1."""
    h = _CEF_HEAD.search(m)
    return h.start() if h else m.find(b"CEF:")


def cef_pairs(line: bytes):
    line, out = _pri(line)
    at = cef_start(line)
    if at < 0:
        return out
    p, n = at + 4, len(line)
    for name in CEF_NAMES:
        if p >= n:
            break
        v, esc = p, False
        while p < n and line[p] != ord("|"):
            if line[p] == ord("\\") and p + 1 < n:
                esc = True
                p += 1
            p += 1
        raw = line[v:p]
        if p < n:
            p += 1
        out.append((name, _cef_unesc(raw) if esc else raw))
    while True:
        while p < n and line[p] in b" \t":
            p += 1
        if p >= n:
            return out
        ks = p
        while p < n and line[p] in _KEYCH and line[p] != ord("="):
            p += 1
        if p >= n or line[p] != ord("=") or p == ks:
            while p < n and line[p] != ord(" "):
                p += 1
            continue
        key = line[ks:p].decode("latin-1")
        p += 1
        v, ve, esc = p, n, False
        while p < n:
            if line[p] == ord("\\") and p + 1 < n:
                esc = True
                p += 2
                continue
            if line[p] == ord(" "):
                q = p + 1
                while q < n and line[q] == ord(" "):
                    q += 1
                k2 = q
                while q < n and line[q] in _KEYCH and line[q] != ord("="):
                    q += 1
                if q < n and line[q] == ord("=") and q > k2:
                    ve = p
                    break
            p += 1
        if p >= n:
            ve = n
        while ve > v and line[ve - 1] in b" \r":
            ve -= 1
        raw = line[v:ve]
        out.append((key, _cef_unesc(raw) if esc else raw))


kv_pairs = _with_line(kv_pairs)
cef_pairs = _with_line(cef_pairs)


class KeyedRow:
    def __init__(self, pairs, paths):
        self.paths = paths
        self.vals = {}
        want = set(paths)
        for k, v in pairs:
            if k in want and k not in self.vals:
                self.vals[k] = v

    def __getitem__(self, c):
        return self.vals.get(self.paths[c], b"")


def filter_keyed(terms, paths, data: bytes, fmt: str):
    pairs_of = {"kv": kv_pairs, "cef": cef_pairs}[fmt]
    out = []
    if data and not data.endswith(b"\n"):
        data += b"\n"
    for line in data.split(b"\n")[:-1]:
        body = line[:-1] if line.endswith(b"\r") else line
        if matches(terms, KeyedRow(pairs_of(body), paths)):
            out.append(line + b"\n")
    return b"".join(out)
