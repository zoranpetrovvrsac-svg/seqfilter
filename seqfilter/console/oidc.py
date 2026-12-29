"""Company sign-in with OpenID Connect: Microsoft Entra ID (Azure AD), AD FS, Okta, Keycloak,
Google Workspace and others.

Authorization code flow with PKCE and a client secret. The ID token comes straight from the
token endpoint over verified TLS and its RS256 signature is still checked against the
provider's published keys, together with issuer, audience, expiry and nonce. The console role
comes from the user's groups (or app roles) through console.oidc.role_groups.

    [console.oidc]
    issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
    client_id = "<application id>"
    client_secret_file = "/etc/seqfilter/oidc.secret"
    redirect_uri = "https://seqfilter.bank.local:8443/oidc/callback"
    groups_claim = "groups"            # or "roles" for Entra app roles
    require_mfa = true                 # the provider must report multi-factor sign-in
    button_label = "Sign in with Microsoft"

    [console.oidc.role_groups]
    admin = ["<group id or name>"]
    approver = ["SOC-Approvers"]
    editor = ["SOC-Engineers"]
    viewer = ["SOC-Analysts"]
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import ssl
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from .store import RANK, ROLES

# DER prefix of the SHA-256 DigestInfo in an RSASSA-PKCS1-v1_5 signature
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
PENDING_SECONDS = 600


class OIDCError(Exception):
    pass


def b64url(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def rs256_verify(n: int, e: int, message: bytes, signature: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(signature) != k or k < 256:                  # 2048-bit keys or larger
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_PREFIX + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


class OIDC:
    def __init__(self, conf: dict):
        missing = [k for k in ("issuer", "client_id", "redirect_uri") if not conf.get(k)]
        if missing:
            raise OIDCError(f"console.oidc needs {', '.join(missing)}")
        self.issuer = conf["issuer"].rstrip("/")
        host = (urlsplit(self.issuer).hostname or "")
        if not self.issuer.startswith("https://") and host not in ("127.0.0.1", "localhost", "::1"):
            raise OIDCError("console.oidc.issuer must be an https:// address")
        self.client_id = conf["client_id"]
        self.redirect_uri = conf["redirect_uri"]
        self.secret = None
        if conf.get("client_secret_file"):
            with open(conf["client_secret_file"], encoding="utf-8") as fh:
                self.secret = fh.readline().strip()
        self.scopes = conf.get("scopes", "openid profile email")
        self.username_claim = conf.get("username_claim", "preferred_username")
        self.groups_claim = conf.get("groups_claim", "groups")
        self.require_mfa = bool(conf.get("require_mfa", False))
        self.label = conf.get("button_label", "Sign in with your company account")
        self.role_groups = {r: [str(g) for g in (conf.get("role_groups", {}) or {}).get(r, [])] for r in ROLES}
        if not any(self.role_groups.values()):
            raise OIDCError("console.oidc.role_groups is empty: nobody would get a role")
        self.ctx = ssl.create_default_context(cafile=conf.get("ca_file") or None)
        self.timeout = float(conf.get("timeout", 10))
        self._disc = self._jwks = None
        self._disc_at = self._jwks_at = 0.0
        self.pending = {}                               # state -> (nonce, verifier, binding hash, expires)
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ provider documents
    def _get_json(self, url, data=None, headers=None):
        req = Request(url, data=data, headers={"Accept": "application/json", **(headers or {})})
        try:
            with urlopen(req, timeout=self.timeout, context=self.ctx) as r:  # nosec B310 - issuer URL is operator-configured; TLS verified via self.ctx
                return json.loads(r.read(1 << 20))
        except HTTPError as e:
            body = e.read(2000).decode("utf-8", "replace")
            raise OIDCError(f"{url} answered HTTP {e.code}: {body[:300]}") from e
        except (URLError, OSError, ValueError) as e:
            raise OIDCError(f"cannot reach {url}: {getattr(e, 'reason', e)}") from e

    def discovery(self):
        if not self._disc or time.time() - self._disc_at > 3600:
            d = self._get_json(self.issuer + "/.well-known/openid-configuration")
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
                if k not in d:
                    raise OIDCError(f"the provider's configuration has no {k}")
            self._disc, self._disc_at = d, time.time()
        return self._disc

    def key(self, kid, refresh=False):
        if refresh or not self._jwks or time.time() - self._jwks_at > 3600:
            self._jwks, self._jwks_at = self._get_json(self.discovery()["jwks_uri"]), time.time()
        for k in self._jwks.get("keys", []):
            if k.get("kty") == "RSA" and (kid is None or k.get("kid") == kid):
                return int.from_bytes(b64url(k["n"]), "big"), int.from_bytes(b64url(k["e"]), "big")
        if not refresh:
            return self.key(kid, refresh=True)          # the provider may have rotated its keys
        raise OIDCError(f"the provider has no signing key {kid}")

    # ------------------------------------------------------------------ flow
    def start(self):
        """(URL to send the browser to, value for the binding cookie)."""
        d = self.discovery()
        state, nonce, verifier, binding = (secrets.token_urlsafe(32) for _ in range(4))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        with self.lock:
            now = time.time()
            self.pending = {k: v for k, v in self.pending.items() if v[3] > now}
            if len(self.pending) > 10000:
                raise OIDCError("too many sign-ins in progress")
            self.pending[state] = (nonce, verifier, hashlib.sha256(binding.encode()).hexdigest(), now + PENDING_SECONDS)
        q = {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
             "scope": self.scopes, "state": state, "nonce": nonce,
             "code_challenge": challenge, "code_challenge_method": "S256"}
        return d["authorization_endpoint"] + ("&" if "?" in d["authorization_endpoint"] else "?") + urlencode(q), binding

    def finish(self, params, binding):
        """Claims of the signed-in user, after every check."""
        if params.get("error"):
            raise OIDCError(f"the provider refused the sign-in: {params.get('error_description') or params['error']}")
        state, code = params.get("state"), params.get("code")
        with self.lock:
            p = self.pending.pop(state, None) if state else None
        if not p or p[3] < time.time():
            raise OIDCError("this sign-in link has expired or was already used; start again")
        nonce, verifier, binding_hash, _ = p
        if not binding or not hmac.compare_digest(hashlib.sha256(binding.encode()).hexdigest(), binding_hash):
            raise OIDCError("this sign-in was started in another browser; start again")
        if not code:
            raise OIDCError("the provider sent no authorization code")
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": self.client_id, "code_verifier": verifier}
        if self.secret:
            form["client_secret"] = self.secret
        tok = self._get_json(self.discovery()["token_endpoint"], data=urlencode(form).encode(),
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        if "id_token" not in tok:
            raise OIDCError("the provider sent no ID token")
        return self.check_id_token(tok["id_token"], nonce)

    def check_id_token(self, token, nonce):
        try:
            h64, p64, s64 = token.split(".")
            header, claims = json.loads(b64url(h64)), json.loads(b64url(p64))
            sig = b64url(s64)
        except (ValueError, TypeError) as e:
            raise OIDCError("the ID token is malformed") from e
        if header.get("alg") != "RS256":
            raise OIDCError(f"ID token signed with {header.get('alg')}; only RS256 is accepted")
        n, e = self.key(header.get("kid"))
        if not rs256_verify(n, e, f"{h64}.{p64}".encode(), sig):
            raise OIDCError("the ID token's signature is not valid")
        if claims.get("iss") != self.discovery()["issuer"]:
            raise OIDCError("the ID token comes from another issuer")
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if self.client_id not in auds or (len(auds) > 1 and claims.get("azp") != self.client_id):
            raise OIDCError("the ID token is meant for another application")
        now = time.time()
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 60:
            raise OIDCError("the ID token has expired")
        if isinstance(claims.get("iat"), (int, float)) and claims["iat"] > now + 300:
            raise OIDCError("the ID token is dated in the future (check the server clock)")
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OIDCError("the ID token does not belong to this sign-in")
        if self.require_mfa and "mfa" not in (claims.get("amr") or []):
            raise OIDCError("the provider did not confirm a multi-factor sign-in (amr claim without 'mfa')")
        return claims

    def username(self, claims):
        name = claims.get(self.username_claim) or claims.get("email") or claims.get("sub")
        name = str(name or "").strip()
        if not name or len(name) > 200:
            raise OIDCError(f"the ID token has no usable {self.username_claim}")
        return name

    def role(self, claims):
        """Highest role whose groups the user is in, or None."""
        groups = claims.get(self.groups_claim) or []
        groups = {str(g) for g in (groups if isinstance(groups, list) else [groups])}
        best = None
        for r in ROLES:
            if groups & set(self.role_groups[r]) and (best is None or RANK[r] > RANK[best]):
                best = r
        return best
