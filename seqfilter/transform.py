"""Reference implementation of the gateway's field removal and masking ([transform]).

The gateway does this in C (gate.c.in, "transform"); this module mirrors it byte for byte,
so tests can compare the two and the console can preview what the SIEM will receive.

    [transform]
    remove = ["msg", "devname"]           # fields dropped before the SIEM
    mask = ["srcuser", "user.name"]       # values replaced
    mask_card_numbers = true              # mask anything that looks like a card number, in any field
    mask_key_file = "/etc/seqfilter/mask.key"   # pseudonyms p:<16 hex>; without it "[masked]"

The archive always keeps the original messages.

mask_card_numbers scans the whole message (any format, plain text too) for runs that look like a
payment card number -- 13 to 19 digits, single space or hyphen separators allowed between digits,
passing the Luhn check -- and replaces each with the mask. The digits alone decide the pseudonym,
so "4111 1111 1111 1111" and "4111111111111111" mask to the same value.
"""
from __future__ import annotations

import hashlib
import hmac

from .ref import cef_start

FORMATS = ("kv", "cef", "json")


def _keych(c):
    return c.isascii() and (c.isalnum() or c in "_.-:/@")


class Transform:
    def __init__(self, fmt, remove=(), mask=(), key: bytes | None = None, mask_cards: bool = False):
        self.fmt = fmt
        self.remove = [str(x) for x in remove]
        self.mask = [str(x) for x in mask]
        self.key = key
        self.mask_cards = bool(mask_cards)

    @classmethod
    def from_config(cls, cfg):
        tf = cfg.get("transform", {}) or {}
        key = None
        if tf.get("mask_key_file"):
            with open(tf["mask_key_file"], encoding="utf-8") as fh:
                key = fh.readline().rstrip("\r\n ").encode()[:256]
        as_list = lambda v: [v] if isinstance(v, str) else list(v or [])
        return cls(cfg.get("input", {}).get("format", "kv"), as_list(tf.get("remove")), as_list(tf.get("mask")),
                   key, bool(tf.get("mask_card_numbers")))

    @property
    def active(self):
        return bool(self.remove or self.mask or self.mask_cards)

    def masked(self, value: bytes) -> bytes:
        if not self.key:
            return b"[masked]"
        return b"p:" + hmac.new(self.key, value, hashlib.sha256).hexdigest()[:16].encode()

    def apply(self, line: bytes) -> bytes:
        """One message without its newline."""
        if not self.active:
            return line
        out = line
        if (self.remove or self.mask) and self.fmt in FORMATS:
            out = {"kv": self._kv, "cef": self._cef, "json": self._json}[self.fmt](out)
        if self.mask_cards:
            out = self._cards(out)
        return out

    # ------------------------------------------------------------------ card numbers
    @staticmethod
    def _luhn(digits: bytes) -> bool:
        s, alt = 0, False
        for i in range(len(digits) - 1, -1, -1):
            x = digits[i] - 48
            if alt:
                x *= 2
                if x > 9:
                    x -= 9
            s += x
            alt = not alt
        return s % 10 == 0

    def _cards(self, m: bytes) -> bytes:
        le, out, p = len(m), bytearray(), 0
        while p < le:
            if not (48 <= m[p] <= 57):
                out.append(m[p])
                p += 1
                continue
            q = p
            digits = bytearray()
            while q < le:
                ch = m[q]
                if 48 <= ch <= 57:
                    digits.append(ch)
                    q += 1
                elif (ch == 0x20 or ch == 0x2d) and q + 1 < le and 48 <= m[q + 1] <= 57:
                    q += 1                          # one separator between two digits
                else:
                    break
            if 13 <= len(digits) <= 19 and self._luhn(digits):
                out += self.masked(bytes(digits))
            else:
                out += m[p:q]
            p = q
        return bytes(out)

    # ------------------------------------------------------------------ key=value
    @staticmethod
    def _pri_end(m):
        if m[:1] == b"<":
            q, d = 1, 0
            while q < len(m) and 48 <= m[q] <= 57:
                q += 1
                d += 1
            if d and q < len(m) and m[q] == 62:
                return q + 1
        return 0

    def _kv(self, m: bytes) -> bytes:
        le, out = len(m), bytearray()
        start = self._pri_end(m)
        p, copied = start, 0
        rem, msk = set(x.encode() for x in self.remove), set(x.encode() for x in self.mask)
        while p < le:
            ws = p
            while p < le and m[p] in b" \t\r":
                p += 1
            if p >= le:
                break
            ks = p
            while p < le and _keych(chr(m[p])):
                p += 1
            if p >= le or m[p] != 61 or p == ks:
                while p < le and m[p] not in b" \t":
                    if m[p] == 34:
                        p += 1
                        while p < le and m[p] != 34:
                            if m[p] == 92:
                                p += 1
                            p += 1
                    if p < le:
                        p += 1
                continue
            key = m[ks:p]
            p += 1
            vs = v = p
            if p < le and m[p] == 34:
                p += 1
                v = p
                while p < le and m[p] != 34:
                    if m[p] == 92:
                        p += 1
                    p += 1
                ve = min(p, le)
                if p < le:
                    p += 1
            else:
                while p < le and m[p] not in b" \t\r":
                    p += 1
                ve = p
            if key in rem:
                cut = max(ws, copied)
                out += m[copied:cut]
                if cut == 0 or cut == start:
                    while p < le and m[p] in b" \t":
                        p += 1
                copied = p
            elif key in msk:
                out += m[copied:vs]
                out += self.masked(m[v:ve])
                copied = p
        out += m[copied:]
        return bytes(out)

    # ------------------------------------------------------------------ CEF
    def _cef(self, m: bytes) -> bytes:
        i = cef_start(m)
        if i < 0:
            return m
        le, p = len(m), i + 4
        for _ in range(7):
            if p >= le:
                break
            while p < le and m[p] != 124:
                if m[p] == 92 and p + 1 < le:
                    p += 1
                p += 1
            if p < le:
                p += 1
        rem, msk = set(x.encode() for x in self.remove), set(x.encode() for x in self.mask)
        out, copied = bytearray(), 0
        while p < le:
            ws = p
            while p < le and m[p] in b" \t":
                p += 1
            if p >= le:
                break
            ks = p
            while p < le and _keych(chr(m[p])) and m[p] != 61:
                p += 1
            if p >= le or m[p] != 61 or p == ks:
                while p < le and m[p] != 32:
                    p += 1
                continue
            key = m[ks:p]
            p += 1
            v, ve = p, le
            while p < le:
                if m[p] == 92 and p + 1 < le:
                    p += 2
                    continue
                if m[p] == 32:
                    q = p + 1
                    while q < le and m[q] == 32:
                        q += 1
                    k2 = q
                    while q < le and _keych(chr(m[q])) and m[q] != 61:
                        q += 1
                    if q < le and m[q] == 61 and q > k2:
                        ve = p
                        break
                p += 1
            if p >= le:
                ve = le
            while ve > v and m[ve - 1] in b" \r":
                ve -= 1
            if key in rem:
                out += m[copied:ws]
                copied = ve
                if ws == ks:
                    while copied < le and m[copied] == 32:
                        copied += 1
            elif key in msk:
                out += m[copied:v]
                out += self.masked(m[v:ve])
                copied = ve
        out += m[copied:]
        return bytes(out)

    # ------------------------------------------------------------------ JSON
    @staticmethod
    def _ws(m, p):
        while p < len(m) and m[p] in b" \t\r\n":
            p += 1
        return p

    @staticmethod
    def _str_end(m, p):                    # p after the opening quote: past the closing one
        while p < len(m) and m[p] != 34:
            if m[p] == 92:
                p += 1
            p += 1
        return p + 1 if p < len(m) else len(m)

    def _skip(self, m, p, depth):
        p = self._ws(m, p)
        le = len(m)
        if p >= le:
            return le
        if m[p] == 34:
            return self._str_end(m, p + 1)
        if m[p] in b"{[":
            close = 125 if m[p] == 123 else 93
            p += 1
            if depth > 64:
                return le
            while True:
                p = self._ws(m, p)
                if p >= le:
                    return le
                if m[p] == close:
                    return p + 1
                if m[p] in b",:":
                    p += 1
                    continue
                q = self._skip(m, p, depth + 1)
                p = q if q > p else p + 1
        while p < le and m[p] not in b",}] \t\r\n":
            p += 1
        return p

    def _below(self, path):
        pre = path + "."
        return any(x.startswith(pre) for x in self.remove + self.mask)

    def _obj(self, m, p, prefix, depth, out):
        out += b"{"
        first, le = True, len(m)
        while True:
            p = self._ws(m, p)
            if p >= le:
                return le
            if m[p] == 125:
                out += b"}"
                return p + 1
            if m[p] == 44:
                p += 1
                continue
            if m[p] != 34:
                e = self._skip(m, p, depth)
                if e <= p:
                    e = p + 1
                out += m[p:e]
                p = e
                continue
            ks = p + 1
            ke = self._str_end(m, ks)
            colon = self._ws(m, ke)
            if colon >= le or m[colon] != 58:
                return le
            vs = self._ws(m, colon + 1)
            ve = self._skip(m, vs, depth)
            key = m[ks:ke - 1].decode("utf-8", "surrogateescape")
            path = f"{prefix}.{key}" if prefix else key
            if path in self.remove:
                p = ve
                continue
            if not first:
                out += b","
            first = False
            out += m[ks - 1:ke] + b":"
            if path in self.mask:
                v, vend = (vs + 1, ve - 1) if vs < le and m[vs] == 34 else (vs, ve)
                out += b'"' + self.masked(m[v:max(vend, v)]) + b'"'
            elif vs < le and m[vs] == 123 and self._below(path) and depth < 32:
                ve = self._obj(m, vs + 1, path, depth + 1, out)
            else:
                out += m[vs:ve]
            p = ve

    def _json(self, m: bytes) -> bytes:
        b = m.find(b"{")
        if b < 0:
            return m
        out = bytearray(m[:b])
        e = self._obj(m, b + 1, "", 0, out)
        out += m[e:]
        return bytes(out)
