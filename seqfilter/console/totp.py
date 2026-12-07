"""Time-based one-time passwords (RFC 6238), as used by Microsoft Authenticator, Google
Authenticator, FreeOTP and similar apps: SHA-1, 6 digits, 30-second steps."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote

STEP, DIGITS, WINDOW = 30, 6, 1          # accept the previous and next step for clock drift


def new_secret():
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _key(secret):
    s = secret.replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret, counter):
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return f"{n:0{DIGITS}d}"


def now_counter(t=None):
    return int((time.time() if t is None else t) // STEP)


def verify(secret, code, last_counter=0, t=None):
    """The counter the code belongs to, or None. A counter at or below last_counter is
    refused, so an observed code cannot be used a second time."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != DIGITS or not secret:
        return None
    c0 = now_counter(t)
    for c in range(c0 - WINDOW, c0 + WINDOW + 1):
        if c > (last_counter or 0) and hmac.compare_digest(code_at(secret, c), code):
            return c
    return None


def uri(name, secret, issuer="seqfilter-console"):
    label = quote(f"{issuer}:{name}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def grouped(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
