"""Filter expression parsing and normalization to sum-of-products (DNF).

Grammar (case-insensitive keywords):

    expr      := or
    or        := and ( OR and )*
    and       := unary ( AND unary )*
    unary     := NOT unary | '(' expr ')' | predicate
    predicate := operand op operand                     op: = == != <> < <= > >=
               | column [NOT] BETWEEN literal AND literal
               | column [NOT] IN ( literal, ... )
               | column [NOT] LIKE 'pattern'            % = any run, _ = any one char
               | column [NOT] ILIKE 'pattern'           the same, ignoring ASCII letter case
               | column IS [NOT] EMPTY
    operand   := column | literal
    column    := name | "quoted name" | `quoted name` | $N | $-N
                 ($1 = first column, $-1 = last column, $-2 = second to last, ...)
    literal   := number | 'string' | DATE 'YYYY-MM-DD'

Types: a column compared with a number is numeric; otherwise it is compared as text.
DATE literals are compared as text, so dates must be ISO formatted (YYYY-MM-DD).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import product

MAX_TERMS = 1024


class FilterError(ValueError):
    pass


# ---------------------------------------------------------------- AST
@dataclass(frozen=True)
class Col:
    name: str            # as written (or "$N")

@dataclass(frozen=True)
class Num:
    value: float
    text: str

@dataclass(frozen=True)
class Str:
    value: str

@dataclass(frozen=True)
class Pred:
    kind: str            # cmp | colcmp | in | like | empty
    col: str
    op: str = ""
    value: object = None # literal, tuple of literals, pattern, or other column name


@dataclass(frozen=True)
class Node:
    op: str              # and | or | not | pred
    args: tuple = ()
    pred: Pred | None = None


# ---------------------------------------------------------------- tokenizer
_TOKEN = re.compile(r"""
    \s+                                   |
    (?P<num>-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?) |
    (?P<str>'(?:[^']|'')*')               |
    (?P<qid>"(?:[^"]|"")*"|`[^`]*`)       |
    (?P<pos>\$-?\d+)                        |
    (?P<id>[A-Za-z_][\w.\#]*)             |
    (?P<op><=|>=|<>|!=|==|=|<|>)          |
    (?P<punct>[(),])
""", re.X)

KEYWORDS = {"AND", "OR", "NOT", "BETWEEN", "IN", "LIKE", "ILIKE", "DATE", "IS", "EMPTY"}


def tokenize(s: str):
    toks, i = [], 0
    while i < len(s):
        m = _TOKEN.match(s, i)
        if not m:
            raise FilterError(f"unexpected character at position {i}: {s[i:i+10]!r}")
        i = m.end()
        kind = m.lastgroup
        if kind is None:
            continue
        text = m.group(kind)
        if kind == "id" and text.upper() in KEYWORDS:
            up = text.upper()
            # DATE and EMPTY are keywords only in context, so columns may be named date/empty
            if up == "DATE" and not s[i:].lstrip().startswith("'"):
                toks.append(("id", text))
            elif up == "EMPTY" and not (toks and toks[-1][0] == "kw" and toks[-1][1] in ("IS", "NOT")):
                toks.append(("id", text))
            else:
                toks.append(("kw", up))
        elif kind == "str":
            toks.append(("str", text[1:-1].replace("''", "'")))
        elif kind == "qid":
            toks.append(("id", text[1:-1].replace('""', '"')))
        elif kind == "op":
            toks.append(("op", {"==": "=", "<>": "!="}.get(text, text)))
        else:
            toks.append((kind, text))
    toks.append(("end", ""))
    return toks


# ---------------------------------------------------------------- parser
class Parser:
    def __init__(self, text):
        self.t = tokenize(text)
        self.i = 0

    def peek(self, k=0):
        return self.t[self.i + k]

    def take(self, kind=None, value=None):
        tok = self.t[self.i]
        if (kind and tok[0] != kind) or (value and tok[1] != value):
            want = value or kind
            raise FilterError(f"expected {want}, found {tok[1] or 'end of expression'!r}")
        self.i += 1
        return tok

    def accept(self, kind, value=None):
        tok = self.t[self.i]
        if tok[0] == kind and (value is None or tok[1] == value):
            self.i += 1
            return True
        return False

    def parse(self):
        n = self.or_()
        self.take("end")
        return n

    def or_(self):
        args = [self.and_()]
        while self.accept("kw", "OR"):
            args.append(self.and_())
        return args[0] if len(args) == 1 else Node("or", tuple(args))

    def and_(self):
        args = [self.unary()]
        while self.accept("kw", "AND"):
            args.append(self.unary())
        return args[0] if len(args) == 1 else Node("and", tuple(args))

    def unary(self):
        if self.accept("kw", "NOT"):
            return Node("not", (self.unary(),))
        if self.accept("punct", "("):
            n = self.or_()
            self.take("punct", ")")
            return n
        return self.predicate()

    def literal(self):
        tok = self.peek()
        if tok[0] == "num":
            self.i += 1
            return Num(float(tok[1]), tok[1])
        if tok[0] == "str":
            self.i += 1
            return Str(tok[1])
        if tok == ("kw", "DATE"):
            self.i += 1
            s = self.take("str")[1]
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
                raise FilterError(f"DATE literal must be YYYY-MM-DD, got {s!r}")
            return Str(s)
        raise FilterError(f"expected a literal, found {tok[1] or 'end of expression'!r}")

    def operand(self):
        tok = self.peek()
        if tok[0] in ("id", "pos"):
            self.i += 1
            return Col(tok[1])
        return self.literal()

    def predicate(self):
        left = self.operand()
        tok = self.peek()
        if isinstance(left, Col):
            neg = False
            if tok == ("kw", "NOT") and self.peek(1)[0] == "kw" and self.peek(1)[1] in ("BETWEEN", "IN", "LIKE", "ILIKE"):
                self.i += 1
                neg = True
                tok = self.peek()
            if tok == ("kw", "BETWEEN"):
                self.i += 1
                lo = self.literal(); self.take("kw", "AND"); hi = self.literal()
                n = Node("and", (pred(Pred("cmp", left.name, ">=", lo)), pred(Pred("cmp", left.name, "<=", hi))))
                return Node("not", (n,)) if neg else n
            if tok == ("kw", "IN"):
                self.i += 1
                self.take("punct", "(")
                vals = [self.literal()]
                while self.accept("punct", ","):
                    vals.append(self.literal())
                self.take("punct", ")")
                n = pred(Pred("in", left.name, "in", tuple(vals)))
                return Node("not", (n,)) if neg else n
            if tok in (("kw", "LIKE"), ("kw", "ILIKE")):
                self.i += 1
                pat = self.take("str")[1]
                k = tok[1].lower()
                n = pred(Pred(k, left.name, k, pat))
                return Node("not", (n,)) if neg else n
            if tok == ("kw", "IS"):
                self.i += 1
                isneg = self.accept("kw", "NOT")
                self.take("kw", "EMPTY")
                n = pred(Pred("empty", left.name, "empty"))
                return Node("not", (n,)) if isneg else n
        op = self.take("op")[1]
        right = self.operand()
        if isinstance(left, Col) and isinstance(right, Col):
            return pred(Pred("colcmp", left.name, op, right.name))
        if isinstance(left, Col):
            return pred(Pred("cmp", left.name, op, right))
        if isinstance(right, Col):
            flip = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "=": "=", "!=": "!="}[op]
            return pred(Pred("cmp", right.name, flip, left))
        raise FilterError("a comparison needs at least one column")


def pred(p):
    return Node("pred", pred=p)


def parse(text: str) -> Node:
    if not text or not text.strip():
        raise FilterError("empty filter expression")
    return Parser(text).parse()


# ---------------------------------------------------------------- atoms and DNF
@dataclass(frozen=True)
class Atom:
    kind: str           # cmp | colcmp | in | like | empty
    cols: tuple         # column indices (0-based)
    op: str
    value: object
    ctype: str          # num | str
    neg: bool = False

    def negate(self):
        return Atom(self.kind, self.cols, self.op, self.value, self.ctype, not self.neg)

    def describe(self, names):
        c = colname(names, self.cols[0])
        v = self.value
        if self.kind == "cmp":
            s = f"{c} {self.op} {lit_text(v)}"
        elif self.kind == "colcmp":
            s = f"{c} {self.op} {colname(names, self.cols[1])}"
        elif self.kind == "in":
            s = f"{c} IN ({', '.join(lit_text(x) for x in v)})"
        elif self.kind in ("like", "ilike"):
            s = f"{c} {self.kind.upper()} '{v}'"
        else:
            s = f"{c} IS EMPTY"
        return f"NOT ({s})" if self.neg else s


def colname(names, c):
    return names[c] if c >= 0 else f"${c}"


def lit_text(v):
    return v.text if isinstance(v, Num) else "'" + v.value.replace("'", "''") + "'"


def resolve_column(name, columns):
    if name.startswith("$-"):
        k = int(name[2:])
        if k < 1:
            raise FilterError(f"column {name}: use $-1 for the last column")
        return -k
    if name.startswith("$"):
        k = int(name[1:])
        if not 1 <= k <= len(columns):
            raise FilterError(f"column {name} out of range (input has {len(columns)} columns)")
        return k - 1
    if name in columns:
        return columns.index(name)
    low = [c.lower() for c in columns]
    if name.lower() in low and low.count(name.lower()) == 1:
        return low.index(name.lower())
    raise FilterError(f"unknown column {name!r}; columns are: {', '.join(columns)}")


def infer_types(node, columns, overrides):
    """Column index -> 'num' | 'str'."""
    types = {}
    for k, v in (overrides or {}).items():
        if v not in ("num", "str"):
            raise FilterError(f"--type {k}={v}: type must be num or str")
        types[resolve_column(k, columns)] = v
    fixed = set(types)

    def note(ci, t, what):
        if ci in fixed:
            return
        old = types.get(ci)
        if old and old != t:
            raise FilterError(f"column {colname(columns, ci)!r} is compared both as a number and as text "
                              f"({what}); use --type {colname(columns, ci)}=num or =str")
        types[ci] = t

    colcmps = []

    def walk(n):
        if n.op != "pred":
            for a in n.args:
                walk(a)
            return
        p = n.pred
        ci = resolve_column(p.col, columns)
        if p.kind == "cmp":
            note(ci, "num" if isinstance(p.value, Num) else "str", f"{p.col} {p.op} ...")
        elif p.kind == "in":
            kinds = {"num" if isinstance(v, Num) else "str" for v in p.value}
            if len(kinds) > 1:
                raise FilterError(f"IN list for {p.col!r} mixes numbers and text")
            note(ci, kinds.pop(), f"{p.col} IN (...)")
        elif p.kind in ("like", "ilike", "empty"):
            if p.kind != "empty":
                note(ci, "str", f"{p.col} {p.kind.upper()} ...")
        elif p.kind == "colcmp":
            colcmps.append((ci, resolve_column(p.value, columns)))

    walk(node)
    for a, b in colcmps:
        ta, tb = types.get(a), types.get(b)
        if ta and tb and ta != tb:
            raise FilterError(f"cannot compare {colname(columns, a)!r} ({ta}) with {colname(columns, b)!r} ({tb})")
        t = ta or tb or "str"
        types[a] = types[b] = t
    return types


def to_atoms(node, columns, types):
    def mk(p):
        ci = resolve_column(p.col, columns)
        t = types.get(ci, "str")
        if p.kind == "colcmp":
            cj = resolve_column(p.value, columns)
            return Atom("colcmp", (ci, cj), p.op, None, t)
        if p.kind == "cmp":
            return Atom("cmp", (ci,), p.op, p.value, t)
        if p.kind == "in":
            return Atom("in", (ci,), "in", p.value, t)
        if p.kind in ("like", "ilike"):
            return Atom(p.kind, (ci,), p.kind, p.value, "str")
        return Atom("empty", (ci,), "empty", None, "str")

    def dnf(n, neg):
        if n.op == "pred":
            a = mk(n.pred)
            return [frozenset([a.negate() if neg else a])]
        if n.op == "not":
            return dnf(n.args[0], not neg)
        is_or = (n.op == "or") != neg      # De Morgan
        parts = [dnf(a, neg) for a in n.args]
        if is_or:
            out = [t for p in parts for t in p]
        else:
            out = []
            for combo in product(*parts):
                out.append(frozenset().union(*combo))
                if len(out) > MAX_TERMS:
                    raise FilterError(f"expression expands to more than {MAX_TERMS} AND-terms; simplify it")
        return out

    terms = dnf(node, False)
    # drop contradictory terms (x AND NOT x), duplicates, and absorbed terms
    terms = [t for t in terms if not any(a.negate() in t for a in t)]
    uniq = []
    for t in sorted(set(terms), key=len):
        if not any(u <= t for u in uniq):
            uniq.append(t)
    return uniq
