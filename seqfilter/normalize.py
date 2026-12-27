"""Rewrite each message for the SIEM in a common schema: OCSF or ECS.

    [normalize]
    schema = "ocsf"            # or "ecs"
    mapping = "fortigate"      # a rule pack's mapping, or the path of your own TOML file
    original = false           # true: also keep the whole original line (raw_data / event.original)

A mapping lists event classes. The first class whose `when` matches the message decides how
it is written; a message no class matches goes to the SIEM unchanged.

    [[normalize.ocsf]]
    name = "traffic"
    when = "type = 'traffic'"                      # a filter expression; empty = always
    [normalize.ocsf.set]                           # constants
    class_uid = 4001
    "metadata.product.vendor_name" = "Fortinet"
    [normalize.ocsf.map]                           # schema path = source field
    "src_endpoint.ip" = "srcip"
    "src_endpoint.port" = "srcport:int"            # :int writes a number, or nothing
    "time" = "@time_ms"                            # when the gateway received it (also @time_iso)
    "action_id" = { field = "action", values = { accept = 1, deny = 2 }, default = 99 }

Only messages for the SIEM are rewritten, after [transform] removes and masks fields; the
archive keeps the originals. Fields that are missing or empty are left out, and so are
objects that end up empty. The gateway does this in C from tables generated here; apply()
is the reference the tests compare it with.
"""
from __future__ import annotations

import json
import os
import re
import time

from .core import Filter, FilterError
from . import ref

SCHEMAS = ("ocsf", "ecs")
ORIGINAL_PATH = {"ocsf": ("raw_data",), "ecs": ("event", "original")}
_INT = re.compile(rb"[+-]?\d{1,18}")
_PATH = re.compile(r"[A-Za-z_@][\w@-]*(\.[A-Za-z_@][\w@-]*)*")
SPECIAL = {"@time_ms": "T", "@time_iso": "Z"}


def _toml():
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    return tomllib


def mapping_names():
    """Rule packs that carry a normalisation mapping, with the schemas they map to."""
    from . import packs
    out = {}
    for n in packs.names():
        d = _pack_toml(n)
        s = [k for k in SCHEMAS if d.get("normalize", {}).get(k)]
        if s:
            out[n] = s
    return out


def _pack_toml(name):
    from importlib import resources
    from . import packs
    return _toml().loads(resources.files(packs.__name__).joinpath(name + ".toml").read_text())


def _load_mapping(name_or_path, base_dir=None):
    from . import packs
    if name_or_path in packs.names():
        return _pack_toml(name_or_path), f"rule pack {name_or_path}"
    p = name_or_path
    if base_dir and not os.path.isabs(p):
        p = os.path.join(base_dir, p)
    if not os.path.exists(p):
        raise FilterError(f"normalize.mapping {name_or_path!r} is neither a rule pack "
                          f"({', '.join(mapping_names()) or 'none'}) nor a file")
    with open(p, "rb") as fh:
        return _toml().load(fh), p


def field_values(line, fields, fmt):
    """{field: value} of a message, the first value of each; the reference for extractor_c."""
    if fmt == "json":
        return ref.json_values(line, set(fields))
    pairs = (ref.kv_pairs if fmt == "kv" else ref.cef_pairs)(line)
    vals, want = {}, set(fields)
    for k, v in pairs:
        if k in want and k not in vals:
            vals[k] = v
    return vals


def extractor_c(fields, fmt, name):
    """C function NAME_extract(p, le, vp, vn, buf, cap): the values of the fields, in order."""
    fx = Filter(" OR ".join(f"`{f}` = ''" for f in fields), fmt=fmt)
    slots = [fx.columns.index(f) for f in fields]
    c = re.sub(r"\bSF_", f"SF{name.upper()}X_", re.sub(r"\bsf_", f"sf{name}x_", fx.filter_c))
    table = ", ".join(str(slots.index(s)) if s in slots else "-1" for s in range(len(fx.columns)))
    return c + f"""
static const int {name}_slot_field[] = {{{table}}};
static int {name}_extract(const char *p, const char *le, const char **vp, int *vn,
                      char *buf, size_t cap) {{
    sf{name}x_js st; sf{name}x_js_init(&st, p, le);
    size_t used = 0; const char *v; int n, slot;
    int seen[{len(fields)}] = {{0}};
    for (int i = 0; i < {len(fields)}; i++) {{ vp[i] = buf; vn[i] = 0; }}
    while ((slot = sf{name}x_js_next(&st, &v, &n)) >= 0) {{
        if (slot >= (int)(sizeof {name}_slot_field / sizeof {name}_slot_field[0])) continue;
        int f = {name}_slot_field[slot];
        if (f < 0 || seen[f]) continue;
        seen[f] = 1;
        if (n < 0) n = 0;
        if (used + (size_t)n > cap) n = (int)(cap - used);
        memcpy(buf + used, v, (size_t)n); vp[f] = buf + used; vn[f] = n; used += (size_t)n;
    }}
    sf{name}x_js_free(&st);
    return 0;
}}"""


class Spec:
    """One schema's classes, ready to apply or to turn into C."""

    def __init__(self, schema, fmt, classes, original=False):
        self.schema, self.fmt, self.original = schema, fmt, original
        self.fields = []            # source fields, in order of first use: C slot numbers
        self.enums = []             # [(keys, json literal values, default literal or None)]
        self.classes = []           # [(name, when, ops)]
        for i, c in enumerate(classes):
            self.classes.append(self._class(c, i))

    def _field(self, f):
        if not f or f.startswith("@"):
            raise FilterError(f"normalize: {f!r} is not a field name")
        if f not in self.fields:
            self.fields.append(f)
        return self.fields.index(f)

    def _class(self, c, i):
        name = str(c.get("name") or f"class {i + 1}")
        when = (c.get("when") or "").strip()
        if when:
            Filter(when, fmt=self.fmt)              # errors now, with the class named below
        leaves = []                                  # (path tuple, op)
        for k, v in (c.get("set") or {}).items():
            leaves.append((self._path(k, name), ("L", _literal(v, k, name))))
        for k, v in (c.get("map") or {}).items():
            leaves.append((self._path(k, name), self._source(v, k, name)))
        if self.original:
            leaves.append((ORIGINAL_PATH[self.schema], ("R",)))
        if not leaves:
            raise FilterError(f"normalize class {name!r}: nothing to write (add set or map)")
        return name, when, _ops(_tree(leaves, name))

    def _path(self, k, cname):
        if not _PATH.fullmatch(k):
            raise FilterError(f"normalize class {cname!r}: {k!r} is not a schema path like a.b.c")
        return tuple(k.split("."))

    def _source(self, v, k, cname):
        if isinstance(v, dict):
            f = v.get("field")
            vals = v.get("values") or {}
            if not isinstance(f, str) or not isinstance(vals, dict) or not vals:
                raise FilterError(f"normalize class {cname!r}, {k}: a table needs field = \"...\" and values = {{...}}")
            keys = [str(x) for x in vals]
            lits = [_literal(x, k, cname) for x in vals.values()]
            dflt = _literal(v["default"], k, cname) if "default" in v else None
            self.enums.append((keys, lits, dflt))
            return ("E", self._field(f), len(self.enums) - 1)
        if not isinstance(v, str):                   # a number or list here is a constant, as in set
            return ("L", _literal(v, k, cname))
        if v in SPECIAL:
            return (SPECIAL[v],)
        f, _, typ = v.partition(":")
        if typ not in ("", "str", "int"):
            raise FilterError(f"normalize class {cname!r}, {k}: type {typ!r} (use :int or nothing)")
        return ("I" if typ == "int" else "S", self._field(f))

    # ------------------------------------------------------------------ reference
    def values(self, line: bytes):
        return field_values(line, self.fields, self.fmt)

    def which(self, line: bytes):
        for i, (_, when, _) in enumerate(self.classes):
            if not when:
                return i
            f = Filter(when, fmt=self.fmt)
            if self.fmt == "json":
                row = ref.JsonRow(line, f.columns)
            else:
                row = ref.KeyedRow((ref.kv_pairs if self.fmt == "kv" else ref.cef_pairs)(line), f.columns)
            if ref.matches(f.terms, row):
                return i
        return -1

    def apply(self, line: bytes, now_ms=None) -> bytes:
        """The message as the SIEM receives it (without the newline)."""
        line = line.rstrip(b"\n")
        body = line[:-1] if line.endswith(b"\r") else line
        k = self.which(body)
        if k < 0:
            return line
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        vals = self.values(body)
        get = lambda i: vals.get(self.fields[i], b"")
        out = bytearray(b"{")
        stack = [[0, True, True]]           # per object: [mark, still empty, parent was empty]

        def head(key):
            out.extend((b"" if stack[-1][1] else b",") + _jstr(key.encode()) + b":")
        for op in self.classes[k][2]:
            kind, key = op[0], op[1]
            if kind == "O":
                mark, was = len(out), stack[-1][1]
                head(key)
                out.extend(b"{")
                stack[-1][1] = False
                stack.append([mark, True, was])
                continue
            if kind == "C":
                mark, empty, was = stack.pop()
                if empty:                    # nothing inside: as if the key was never written
                    del out[mark:]
                    stack[-1][1] = was
                else:
                    out.extend(b"}")
                continue
            v = None
            if kind == "L":
                v = op[2]
            elif kind == "S":
                s = get(op[2])
                v = _jstr(s) if s else None
            elif kind == "I":
                s = get(op[2]).strip(b" ")
                v = str(int(s)).encode() if _INT.fullmatch(s) else None
            elif kind == "E":
                keys, lits, dflt = self.enums[op[3]]
                kb = [x.encode() for x in keys]
                s = get(op[2])
                v = lits[kb.index(s)] if s in kb else dflt
            elif kind == "T":
                v = str(now_ms).encode()
            elif kind == "Z":
                v = _jstr(_iso(now_ms).encode())
            elif kind == "R":
                v = _jstr(body)
            if v is not None:
                head(key)
                out.extend(v)
                stack[-1][1] = False
        out.extend(b"}")
        return bytes(out)

    # ------------------------------------------------------------------ C
    def c_source(self):
        """C for the gateway: the field extractor, the class matchers and the op tables."""
        src = []
        src.append(f"#define SF_NORMALIZE 1\n#define NZ_NF {len(self.fields)}")
        src.append(extractor_c(self.fields, self.fmt, "nz"))
        whens = []
        for i, (_, when, _) in enumerate(self.classes):
            if when:
                f = Filter(when, fmt=self.fmt)
                c = re.sub(r"\bsf_", f"sfnc{i}_", f.filter_c)
                src.append(re.sub(r"\bSF_", f"SFNC{i}_", c))
                whens.append(i)
        body = ["static int nz_class(const char *p, const char *end) {", "    const char *s;"]
        for i, (_, when, _) in enumerate(self.classes):
            body.append(f"    if (sfnc{i}_match(p, end, &s) & 1) return {i};" if when else f"    return {i};")
        body += ["    return -1;", "}"]
        src.append("\n".join(body))
        from .codegen import c_string
        lit = lambda b: c_string(b.decode("utf-8", "surrogateescape")) if b is not None else "NULL"
        for e, (keys, lits, dflt) in enumerate(self.enums):
            src.append(f"static const char *const nz_ek{e}[] = {{{', '.join(c_string(k) for k in keys)}}};")
            src.append(f"static const char *const nz_ev{e}[] = {{{', '.join(lit(x) for x in lits)}}};")
        src.append("typedef struct { const char *const *k, *const *v; int n; const char *dflt; } nz_enum;")
        src.append("static const nz_enum nz_enums[] = {" + (", ".join(
            f"{{nz_ek{e}, nz_ev{e}, {len(k)}, {lit(d)}}}" for e, (k, _, d) in enumerate(self.enums)) or "{0}") + "};")
        src.append("typedef struct { char op; const char *key; int a, b; const char *lit; } nz_op;")
        for i, (_, _, ops) in enumerate(self.classes):
            rows = []
            for op in ops:
                kind, key = op[0], c_string(op[1])
                if kind == "L":
                    rows.append(f"{{'L', {key}, 0, 0, {lit(op[2])}}}")
                elif kind in ("S", "I"):
                    rows.append(f"{{'{kind}', {key}, {op[2]}, 0, NULL}}")
                elif kind == "E":
                    rows.append(f"{{'E', {key}, {op[2]}, {op[3]}, NULL}}")
                else:
                    rows.append(f"{{'{kind}', {key}, 0, 0, NULL}}")
            src.append(f"static const nz_op nz_ops{i}[] = {{{', '.join(rows)}}};")
        src.append("static const nz_op *const nz_ops[] = {" + ", ".join(f"nz_ops{i}" for i in range(len(self.classes))) + "};")
        src.append("static const int nz_nops[] = {" + ", ".join(str(len(c[2])) for c in self.classes) + "};")
        return "\n".join(src) + "\n"


def _literal(v, k, cname):
    if isinstance(v, bool):
        return b"true" if v else b"false"
    if isinstance(v, (int, float)):
        return json.dumps(v).encode()
    if isinstance(v, str):
        return _jstr(v.encode())
    if isinstance(v, list) and all(isinstance(x, (str, int, float, bool)) for x in v):
        return b"[" + b",".join(_literal(x, k, cname) for x in v) + b"]"
    raise FilterError(f"normalize class {cname!r}, {k}: constants are numbers, text, true/false or lists of them")


def _tree(leaves, cname):
    root = {}
    for path, op in leaves:
        node = root
        for part in path[:-1]:
            nxt = node.setdefault(part, {})
            if not isinstance(nxt, dict):
                raise FilterError(f"normalize class {cname!r}: {'.'.join(path)} is inside a value")
            node = nxt
        if path[-1] in node:
            raise FilterError(f"normalize class {cname!r}: {'.'.join(path)} is set twice")
        node[path[-1]] = op
    return root


def _ops(node):
    out = []
    for k, v in node.items():
        if isinstance(v, dict):
            out.append(("O", k))
            out.extend(_ops(v))
            out.append(("C", k))
        else:
            out.append((v[0], k, *v[1:]))
    return out


def _jstr(b: bytes) -> bytes:
    o = bytearray(b'"')
    for c in b:
        if c == 0x22:
            o += b'\\"'
        elif c == 0x5C:
            o += b"\\\\"
        elif c == 0x0A:
            o += b"\\n"
        elif c == 0x0D:
            o += b"\\r"
        elif c == 0x09:
            o += b"\\t"
        elif c < 0x20:
            o += b"\\u%04x" % c
        else:
            o.append(c)
    o += b'"'
    return bytes(o)


def _iso(ms):
    s, m = divmod(ms, 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(s)) + f".{m:03d}Z"


def load(cfg, fmt, base_dir=None):
    """The Spec for a config's [normalize], or None."""
    nz = cfg.get("normalize")
    if not nz:
        return None
    schema = nz.get("schema")
    if schema not in SCHEMAS:
        raise FilterError(f"normalize.schema must be {' or '.join(repr(s) for s in SCHEMAS)}")
    if fmt not in ("kv", "cef", "json"):
        raise FilterError("normalize works with input.format kv, cef or json")
    if not nz.get("mapping"):
        raise FilterError("normalize.mapping: name a rule pack (" + ", ".join(mapping_names()) + ") or a TOML file")
    d, where = _load_mapping(str(nz["mapping"]), base_dir)
    classes = (d.get("normalize") or {}).get(schema)
    if not classes:
        raise FilterError(f"{where} has no [[normalize.{schema}]] classes")
    if isinstance(classes, dict):
        classes = [classes]
    return Spec(schema, fmt, classes, bool(nz.get("original", False)))
