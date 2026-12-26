"""Two-factor sign-in (TOTP) and company sign-in (OpenID Connect) for the console."""
import base64
import hashlib
import http.client
import json
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from seqfilter.console import totp
from seqfilter.console.oidc import OIDC, OIDCError, rs256_verify
from seqfilter.console.server import ConsoleServer, Console, make_handler

PW = "a-long-test-password"
SAMPLE = "type=traffic action=accept\ntype=utm action=deny\n"


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class Client:
    def __init__(self, port):
        self.port, self.cookies = port, {}

    def req(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = {"Content-Type": "application/json", "X-Seqfilter": "1"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                val = rest.split(";")[0]
                if "Max-Age=0" in v:
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = val
        c.close()
        try:
            return r.status, json.loads(data), r
        except ValueError:
            return r.status, data, r


def start_console(tmp_path, console_extra=""):
    (tmp_path / "sample.log").write_text(SAMPLE)
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'[input]\nformat = "kv"\n[rules]\nkeep_always = "action = \'deny\'"\ndrop = "type = \'traffic\'"\n'
                   f'[console]\ndata = "{tmp_path / "data"}"\nsample = "{tmp_path / "sample.log"}"\n{console_extra}')
    console = Console(str(cfg))
    srv = ConsoleServer(("127.0.0.1", 0), make_handler(console, False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return console, srv


@pytest.fixture
def plain(tmp_path):
    console, srv = start_console(tmp_path)
    console.store.add_user("ana", "editor", PW)
    console.store.add_user("root", "admin", PW)
    yield console, srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def test_totp_rfc6238_vector():
    s = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(s, 59 // 30) == "287082"            # RFC 6238 appendix B, 6 digits
    assert totp.verify(s, "287082", 0, t=59) == 1
    assert totp.verify(s, "287082", 1, t=59) is None         # a used code is refused
    assert totp.verify(s, "000000", 0, t=59) is None


def enable_2fa(c):
    st, k, _ = c.req("POST", "/api/2fa/begin", {})
    secret = k["key"].replace(" ", "")
    assert k["uri"].startswith("otpauth://totp/")
    assert c.req("POST", "/api/2fa/confirm", {"code": "000000"})[0] == 400
    st, r, _ = c.req("POST", "/api/2fa/confirm", {"code": totp.code_at(secret, totp.now_counter())})
    assert st == 200 and r["user"]["two_factor"]
    return secret


def test_two_factor_sign_in(plain):
    console, port = plain
    c = Client(port)
    assert c.req("POST", "/api/login", {"user": "ana", "password": PW})[0] == 200
    secret = enable_2fa(c)
    c2 = Client(port)
    st, r, _ = c2.req("POST", "/api/login", {"user": "ana", "password": PW})
    assert st == 200 and r == {"need": "code"}
    assert c2.req("GET", "/api/overview")[0] == 401           # password alone is not enough
    assert c2.req("POST", "/api/login/code", {"code": "123456"})[0] == 400
    good = totp.code_at(secret, totp.now_counter() + 1)       # next step, within the window
    st, r, _ = c2.req("POST", "/api/login/code", {"code": good})
    assert st == 200 and r["user"]["stage"] == "full"
    assert c2.req("GET", "/api/overview")[0] == 200
    c3 = Client(port)                                         # the same code cannot be used again
    c3.req("POST", "/api/login", {"user": "ana", "password": PW})
    assert c3.req("POST", "/api/login/code", {"code": good})[0] == 400
    actions = [e["action"] for e in console.store.audit_entries()]
    assert "user.2fa_enabled" in actions and "login.failed" in actions


def test_wrong_codes_close_the_attempt(plain):
    console, port = plain
    c = Client(port)
    c.req("POST", "/api/login", {"user": "root", "password": PW})
    enable_2fa(c)
    c2 = Client(port)
    c2.req("POST", "/api/login", {"user": "root", "password": PW})
    codes = [c2.req("POST", "/api/login/code", {"code": f"{i:06d}"})[0] for i in range(5)]
    assert codes[-1] in (401, 429)
    console.store.totp_reset("root", "test")
    assert not console.store.user("root")["two_factor"]


def test_required_2fa_forces_setup(tmp_path):
    console, srv = start_console(tmp_path, "require_2fa = true\n")
    console.store.add_user("ana", "editor", PW)
    port = srv.server_address[1]
    try:
        c = Client(port)
        st, r, _ = c.req("POST", "/api/login", {"user": "ana", "password": PW})
        assert r == {"need": "setup"}
        assert c.req("GET", "/api/overview")[0] == 401
        enable_2fa(c)
        assert c.req("GET", "/api/overview")[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()


def test_local_login_policy(tmp_path):
    console, srv = start_console(tmp_path, 'local_login = "admins"\n')
    console.store.add_user("ana", "editor", PW)
    console.store.add_user("root", "admin", PW)
    port = srv.server_address[1]
    try:
        assert Client(port).req("POST", "/api/login", {"user": "ana", "password": PW})[0] == 403
        assert Client(port).req("POST", "/api/login", {"user": "root", "password": PW})[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()


# ------------------------------------------------------------------ OpenID Connect
@pytest.fixture(scope="module")
def rsa_key(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl command not available")
    d = tmp_path_factory.mktemp("idp")
    key = d / "k.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    mod = subprocess.run(["openssl", "rsa", "-in", str(key), "-noout", "-modulus"], check=True,
                         capture_output=True, text=True).stdout.strip().split("=", 1)[1]
    return key, int(mod, 16)


def sign(key, data: bytes) -> bytes:
    return subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key)], input=data, check=True,
                          capture_output=True).stdout


def make_token(key, claims, kid="k1", alg="RS256"):
    h = b64u(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    p = b64u(json.dumps(claims).encode())
    return f"{h}.{p}.{b64u(sign(key, f'{h}.{p}'.encode()))}"


class IdP:
    """A minimal identity provider: discovery, keys, token endpoint."""

    def __init__(self, key, n):
        self.key, self.n = key, n
        self.claims = {}
        self.nonce = None
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, obj, code=200):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                base = f"http://127.0.0.1:{outer.port}"
                if self.path == "/.well-known/openid-configuration":
                    return self.reply({"issuer": base, "authorization_endpoint": base + "/authorize",
                                       "token_endpoint": base + "/token", "jwks_uri": base + "/keys"})
                if self.path == "/keys":
                    return self.reply({"keys": [{"kty": "RSA", "kid": "k1", "alg": "RS256",
                                                 "n": b64u(outer.n.to_bytes(256, "big")), "e": "AQAB"}]})
                self.reply({}, 404)

            def do_POST(self):
                form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                outer.form = {k: v[0] for k, v in form.items()}
                now = int(time.time())
                claims = {"iss": f"http://127.0.0.1:{outer.port}", "aud": "console-app", "exp": now + 300,
                          "iat": now, "nonce": outer.nonce, "sub": "u-1"}
                claims.update(outer.claims)
                self.reply({"id_token": make_token(outer.key, claims), "token_type": "Bearer"})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def idp(rsa_key):
    p = IdP(*rsa_key)
    yield p
    p.srv.shutdown()
    p.srv.server_close()


def oidc_console(tmp_path, idp, extra=""):
    secret = tmp_path / "oidc.secret"
    secret.write_text("s3cret\n")
    return start_console(tmp_path, f'''
[console.oidc]
issuer = "http://127.0.0.1:{idp.port}"
client_id = "console-app"
client_secret_file = "{secret}"
redirect_uri = "http://127.0.0.1:1/oidc/callback"
groups_claim = "groups"
button_label = "Sign in with Bank ID"
{extra}
[console.oidc.role_groups]
approver = ["SOC-Approvers"]
viewer = ["SOC-Analysts"]
''')


def company_login(c, idp, claims):
    st, _, r = c.req("GET", "/api/oidc/start")
    assert st == 302 and "sfo" in c.cookies
    q = parse_qs(urlparse(r.getheader("Location")).query)
    assert q["code_challenge_method"] == ["S256"] and q["client_id"] == ["console-app"]
    idp.nonce, idp.claims = q["nonce"][0], claims
    return c.req("GET", f"/oidc/callback?code=abc&state={q['state'][0]}")


def test_company_sign_in(tmp_path, idp):
    console, srv = oidc_console(tmp_path, idp)
    port = srv.server_address[1]
    try:
        c = Client(port)
        assert c.req("GET", "/api/me")[1]["sign_in"]["company"] == "Sign in with Bank ID"
        st, _, r = company_login(c, idp, {"preferred_username": "marko@bank.rs",
                                          "groups": ["SOC-Analysts", "SOC-Approvers"]})
        assert st == 302 and r.getheader("Location") == "/"
        assert idp.form["client_secret"] == "s3cret" and idp.form["code_verifier"]
        me = c.req("GET", "/api/me")[1]["user"]
        assert me["name"] == "marko@bank.rs" and me["role"] == "approver" and me["source"] == "oidc"
        assert c.req("GET", "/api/overview")[0] == 200
        # no console password for company accounts
        assert Client(port).req("POST", "/api/login", {"user": "marko@bank.rs", "password": ""})[0] == 401
        # role follows the groups at the next sign-in
        c2 = Client(port)
        company_login(c2, idp, {"preferred_username": "marko@bank.rs", "groups": ["SOC-Analysts"]})
        assert console.store.user("marko@bank.rs")["role"] == "viewer"
        # not in any group: refused
        st, body, _ = company_login(Client(port), idp, {"preferred_username": "eve@bank.rs", "groups": ["HR"]})
        assert st == 403 and b"not in any group" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_company_sign_in_checks(tmp_path, idp):
    console, srv = oidc_console(tmp_path, idp, "require_mfa = true")
    port = srv.server_address[1]
    try:
        st, body, _ = company_login(Client(port), idp, {"preferred_username": "a", "groups": ["SOC-Analysts"]})
        assert st == 403 and b"multi-factor" in body
        st, _, _ = company_login(Client(port), idp, {"preferred_username": "a", "groups": ["SOC-Analysts"],
                                                     "amr": ["pwd", "mfa"]})
        assert st == 302
        for bad, msg in (({"aud": "other-app"}, b"another application"), ({"exp": 1}, b"expired"),
                         ({"iss": "https://evil"}, b"another issuer")):
            claims = {"preferred_username": "a", "groups": ["SOC-Analysts"], "amr": ["mfa"], **bad}
            st, body, _ = company_login(Client(port), idp, claims)
            assert st == 403 and msg in body, bad
        # a callback without the binding cookie (started in another browser) is refused
        c = Client(port)
        st, _, r = c.req("GET", "/api/oidc/start")
        state = parse_qs(urlparse(r.getheader("Location")).query)["state"][0]
        c.cookies.pop("sfo")
        st, body, _ = c.req("GET", f"/oidc/callback?code=x&state={state}")
        assert st == 403 and b"another browser" in body
        # a state is used once
        st, body, _ = c.req("GET", f"/oidc/callback?code=x&state={state}")
        assert st == 403 and b"expired" in body
        # a local account cannot be taken over by a company account of the same name
        console.store.add_user("root", "admin", PW)
        st, body, _ = company_login(Client(port), idp, {"preferred_username": "root", "groups": ["SOC-Approvers"],
                                                        "amr": ["mfa"]})
        assert st == 403 and b"local console account" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_rs256_rejects_forgeries(rsa_key, idp):
    key, n = rsa_key
    msg = b"header.payload"
    sig = sign(key, msg)
    assert rs256_verify(n, 65537, msg, sig)
    assert not rs256_verify(n, 65537, msg + b"x", sig)
    assert not rs256_verify(n, 65537, msg, sig[:-1] + bytes([sig[-1] ^ 1]))
    o = OIDC({"issuer": f"http://127.0.0.1:{idp.port}", "client_id": "console-app", "redirect_uri": "x",
              "role_groups": {"viewer": ["g"]}})
    tok = make_token(key, {"iss": f"http://127.0.0.1:{idp.port}", "aud": "console-app",
                           "exp": time.time() + 60, "nonce": "n"}, alg="none")
    with pytest.raises(OIDCError, match="only RS256"):
        o.check_id_token(tok, "n")
    with pytest.raises(OIDCError, match="role_groups"):
        OIDC({"issuer": "https://idp.example", "client_id": "y", "redirect_uri": "z"})
    with pytest.raises(OIDCError, match="https"):
        OIDC({"issuer": "http://idp.example", "client_id": "y", "redirect_uri": "z", "role_groups": {"viewer": ["g"]}})
