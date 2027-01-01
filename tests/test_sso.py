"""Neutral single sign-on wiring in the console: the protocol (SAML, ...) is carried by an
extension, so these tests drive the console's /api/sso/start and /sso/acs with a stand-in provider."""
import http.client
import json
import threading
from urllib.parse import parse_qs, urlencode, urlparse

import pytest

from seqfilter.console.server import Console, ConsoleServer, make_handler
from seqfilter.console.store import RANK, ROLES
from seqfilter.core import FilterError

SAMPLE = "type=traffic action=accept\ntype=utm action=deny\n"


class FakeSSO:
    """Stands in for seqfilter Enterprise's SAML provider: same interface, no crypto. The test
    passes the claims it wants as the JSON 'response' body."""
    label = "Sign in with company SSO"
    role_groups = {"viewer": ["V"], "editor": ["E"], "approver": ["A"], "admin": ["AD"]}

    def __init__(self):
        self.state = None

    def start(self):
        self.state = "_fakestate123"
        return "https://idp.example/sso?a=1", self.state

    def finish(self, response, state):
        if state != self.state:
            raise FilterError("the answer is for a different sign-in request")
        return json.loads(response)

    def username(self, claims):
        if not claims.get("name"):
            raise FilterError("the answer carries no username")
        return claims["name"]

    def role(self, claims):
        groups = set(claims.get("groups") or [])
        best = None
        for r in ROLES:
            if groups & set(self.role_groups[r]) and (best is None or RANK[r] > RANK[best]):
                best = r
        return best


@pytest.fixture
def sso(tmp_path):
    (tmp_path / "sample.log").write_text(SAMPLE)
    cfg = tmp_path / "gate.toml"
    cfg.write_text('[input]\nformat = "kv"\n[rules]\nkeep_always = "action = \'deny\'"\n'
                   f'drop = "type = \'traffic\'"\n[console]\ndata = "{tmp_path / "data"}"\n'
                   f'sample = "{tmp_path / "sample.log"}"\n')
    console = Console(str(cfg))
    console.sso = FakeSSO()  # as if an extension had provided it
    srv = ConsoleServer(("127.0.0.1", 0), make_handler(console, False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield console, srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _get(port, path, cookies=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    h = {"X-Seqfilter": "1"}
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    c.request("GET", path, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    try:
        return r.status, json.loads(data), r
    except ValueError:
        return r.status, data, r


def _acs(port, response, state_cookie, with_header=False):
    """POST to the ACS as the identity provider would: cross-site, form-encoded, no X-Seqfilter."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    body = urlencode({"SAMLResponse": response, "RelayState": state_cookie or ""})
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if state_cookie is not None:
        h["Cookie"] = f"sfs={state_cookie}"
    if with_header:
        h["X-Seqfilter"] = "1"
    c.request("POST", "/sso/acs", body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    loc = r.getheader("Location")
    setc = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
    c.close()
    return r.status, data, loc, setc


def test_me_advertises_sso(sso):
    _, port = sso
    assert _get(port, "/api/me")[1]["sign_in"]["sso"] == "Sign in with company SSO"


def test_start_redirects_and_sets_state(sso):
    _, port = sso
    st, _, r = _get(port, "/api/sso/start")
    assert st == 302
    assert r.getheader("Location") == "https://idp.example/sso?a=1"
    setc = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
    assert any(v.startswith("sfs=_fakestate123") and "HttpOnly" in v for v in setc)


def test_acs_signs_in_and_maps_role(sso):
    console, port = sso
    console.sso.start()  # arm the expected state
    claims = json.dumps({"name": "marko@bank.rs", "groups": ["E", "A"]})
    st, _, loc, setc = _acs(port, claims, "_fakestate123")
    assert st == 302 and loc == "/"
    token = next((v.split("=", 1)[1].split(";")[0] for v in setc if v.startswith("sfc=")), None)
    assert token
    me = _get(port, "/api/me", {"sfc": token})[1]["user"]
    assert me["name"] == "marko@bank.rs" and me["role"] == "approver"  # highest of E/A


def test_acs_works_without_same_site_header(sso):
    # the IdP's POST is cross-site and cannot carry X-Seqfilter; the route must still work
    console, port = sso
    console.sso.start()
    claims = json.dumps({"name": "x", "groups": ["V"]})
    st, _, loc, _ = _acs(port, claims, "_fakestate123", with_header=False)
    assert st == 302 and loc == "/"


def test_acs_without_state_cookie_refused(sso):
    console, port = sso
    console.sso.start()
    claims = json.dumps({"name": "x", "groups": ["V"]})
    st, body, _, _ = _acs(port, claims, None)
    assert st == 403 and b"another browser" in body


def test_acs_wrong_state_refused(sso):
    console, port = sso
    console.sso.start()
    claims = json.dumps({"name": "x", "groups": ["V"]})
    st, body, _, _ = _acs(port, claims, "_not_the_state")
    assert st == 403 and b"different sign-in request" in body


def test_acs_empty_response_refused(sso):
    console, port = sso
    console.sso.start()
    st, body, _, _ = _acs(port, "", "_fakestate123")
    assert st == 403 and b"no response" in body


def test_acs_unmapped_group_refused(sso):
    console, port = sso
    console.sso.start()
    claims = json.dumps({"name": "eve@bank.rs", "groups": ["HR"]})
    st, body, _, _ = _acs(port, claims, "_fakestate123")
    assert st == 403 and b"not in any group" in body
