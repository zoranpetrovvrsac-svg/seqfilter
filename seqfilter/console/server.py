"""seqfilter-console: web console for seqfilter-gate.

    seqfilter-console user add alice --role approver --config gate.toml
    seqfilter-console serve --config gate.toml

Screens: Overview (volumes, savings, SIEM status), Rules (edit and test on a sample),
Changes (propose, approve by a second person, reject), Audit (hash-chained log).
Roles: viewer < editor (propose) < approver (approve others' changes) < admin (users).
"""
from __future__ import annotations

import argparse
import getpass
import glob
import gzip
import ipaddress
import json
import mimetypes
import os
import shlex
import ssl
import subprocess
import sys
import threading
import time
import sqlite3
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from html import escape as html_escape
from urllib.parse import parse_qs, urlparse

from ..core import FilterError
from .. import ext, gate
from .store import RANK, ROLES, DatabaseBusy, new_key, open_store

SAMPLE_MAX = 32 << 20            # bytes of log text used for rule tests


class ConsoleServer(ThreadingHTTPServer):
    request_queue_size = 128        # the default of 5 cuts connections when many arrive at once


class Throttle:
    """After 5 failures in a row a key (an address, or a user's second step) waits a minute
    before each further attempt. An attempt counts as failed from its start until it succeeds,
    so attempts made at the same moment cannot slip through together."""
    LIMIT, WAIT, MAX_KEYS = 5, 60, 10_000

    def __init__(self):
        self.lock, self.fails = threading.Lock(), {}        # key: (failures, blocked until, last)

    def start(self, *keys):
        """False: one of the keys has to wait. True: go on, then call done() if it succeeds."""
        now = time.time()
        with self.lock:
            if any(now < self.fails.get(k, (0, 0, 0))[1] for k in keys):
                return False
            if len(self.fails) > self.MAX_KEYS:
                self.fails = {k: v for k, v in self.fails.items() if now - v[2] < 3600}
            for k in keys:
                n = self.fails.get(k, (0, 0, 0))[0] + 1
                self.fails[k] = (n, now + self.WAIT if n >= self.LIMIT else 0, now)
            return True

    def done(self, *keys, complete=True):
        """The attempt succeeded. complete=False (right password, two-factor code still to
        come): only this attempt is taken back; earlier failures stay."""
        with self.lock:
            for k in keys:
                n = self.fails.get(k, (0, 0, 0))[0] - 1
                if complete or n <= 0:
                    self.fails.pop(k, None)
                else:
                    self.fails[k] = (n, 0, time.time())


class Console:
    def __init__(self, config_path):
        self.config_path = os.path.abspath(config_path)
        self.cfg, self.fmt, self.keep, self.drop = gate.load_config(self.config_path)
        c = self.cfg.get("console", {})
        self.data_dir = c.get("data", os.path.join(os.path.dirname(self.config_path), "console-data"))
        self.store = open_store(self.cfg, self.config_path)
        self.binary = c.get("binary")
        self.reload_command = c.get("reload_command")
        self.sample_path = c.get("sample")
        self.apply_lock = threading.Lock()
        self.decide_lock = threading.Lock()
        self.throttle = Throttle()
        nets = c.get("trusted_proxies", [])
        try:
            self.trusted_proxies = [ipaddress.ip_network(x) for x in ([nets] if isinstance(nets, str) else nets)]
        except (TypeError, ValueError) as e:
            raise FilterError(f"console.trusted_proxies must list addresses or networks: {e}")
        self.require_2fa = bool(c.get("require_2fa", False))
        self.local_login = c.get("local_login", "all")            # all | admins | none
        if self.local_login not in ("all", "admins", "none"):
            raise FilterError("console.local_login must be all, admins or none")
        self._archive = None
        self.oidc = None
        if isinstance(c.get("oidc"), dict):
            from .oidc import OIDC, OIDCError
            try:
                self.oidc = OIDC(c["oidc"])
            except (OIDCError, OSError) as e:
                raise FilterError(f"company sign-in (console.oidc): {e}")
        # single sign-on carried by an extension (e.g. seqfilter Enterprise's SAML); neutral here
        self.sso = ext.sso_provider(self.cfg)

    @property
    def archive(self):
        if self._archive is None:
            from ..archive import Archive
            self._archive = Archive(self.config_path, self.data_dir)
        return self._archive

    def reload_config(self):
        self.cfg, self.fmt, self.keep, self.drop = gate.load_config(self.config_path)

    # ------------------------------------------------------------------ stats
    def stats(self):
        path = self.cfg.get("stats", {}).get("file")
        if not path or not os.path.exists(path):
            return None
        try:
            with open(path) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def collector(self, interval):
        """Samples the gateway's counters for the charts. A database error (another program
        holding the database too long) skips one sample; it never stops the collector."""
        last, warned = None, 0.0
        while True:
            try:
                s = self.stats()
                if s and s.get("updated") != last:
                    self.store.add_history(s)
                    last = s.get("updated")
            except Exception as e:          # noqa: BLE001 - keep sampling
                if time.time() - warned > 300:
                    print(f"seqfilter-console: statistics history: {e}", file=sys.stderr, flush=True)
                    warned = time.time()
            time.sleep(interval)

    def overview(self):
        s = self.stats()
        price = self.cfg.get("stats", {}).get("price_per_gb")
        out = {"stats": s, "price_per_gb": price, "currency": self.cfg.get("stats", {}).get("currency", ""),
               "siem": {k: v for k, v in self.cfg.get("siem", {}).items() if k in ("type", "url", "index")},
               "format": self.fmt, "warnings": []}
        if not s:
            out["warnings"].append("No statistics yet: is the gateway running and is stats.file set?")
            return out
        age = time.time() - s["updated"]
        interval = self.cfg.get("stats", {}).get("interval", 10)
        out["stale"] = age > 3 * interval + 5
        if out["stale"]:
            out["warnings"].append(f"Statistics are {int(age)} s old: the gateway may have stopped.")
        if s.get("siem_connected") is False:
            out["warnings"].append("The SIEM is not reachable; messages are queued.")
        if s.get("siem_lost_msgs"):
            out["warnings"].append(f"{s['siem_lost_msgs']:,} messages could not be delivered to the SIEM.")
        if s.get("siem_rejected_msgs"):
            out["warnings"].append(f"The SIEM rejected {s['siem_rejected_msgs']:,} messages.")
        hours = max((s["updated"] - s["started"]) / 3600, 1e-9)
        # what the SIEM did not receive: dropped messages and removed fields
        avoided_gb = max(s["in_bytes"] - s["siem_bytes"], 0) / 1e9
        out["rates"] = {"hours": hours,
                        "share_kept_out": 1 - s["siem_bytes"] / s["in_bytes"] if s["in_bytes"] else 0.0}
        if hours >= 1:          # per day and per year only from at least an hour of running
            out["rates"]["avoided_gb_per_day"] = avoided_gb / hours * 24
        for i, d in enumerate(s.get("outputs") or []):
            if d.get("connected") is False and i > 0:
                out["warnings"].append(f"Destination {d.get('url')} is not reachable; its messages are queued.")
        if price and hours >= 1:
            out["rates"]["saving_per_year"] = avoided_gb / hours * 24 * 365 * price
        return out

    def history(self, minutes):
        rows = self.store.history(time.time() - minutes * 60)
        out = []
        for a, b in zip(rows, rows[1:]):            # rates between snapshots
            dt = b["ts"] - a["ts"]
            if dt <= 0 or b["in_bytes"] < a["in_bytes"]:
                continue                             # gateway restarted: counters reset
            out.append({"ts": b["ts"],
                        "in_mb_s": (b["in_bytes"] - a["in_bytes"]) / dt / 1e6,
                        "siem_mb_s": (b["siem_bytes"] - a["siem_bytes"]) / dt / 1e6})
        return out

    def rule_counts(self, period):
        """What each drop rule kept out: since the gateway started, today (server time) or
        over the last 7 or 30 days. Restarts are handled like the throughput chart: after
        one, the counters count from zero again."""
        st = self.stats() or {}
        now = time.time()
        if period == "today":
            lt = time.localtime(now)
            since = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        elif period in ("7d", "30d"):
            since = now - int(period[:-1]) * 86400
        else:
            period, since = "running", None
        key = lambda r: (r.get("rule"), r.get("label"))
        if since is None:
            totals = {key(r): [r["msgs"], r["bytes"]] for r in st.get("drop_rules") or []}
        else:
            totals = {}
            rows = self.store.rule_history(since)
            for a, b in zip(rows, rows[1:]):
                prev = {key(r): r for r in a["rules"]}
                restarted = a["started"] != b["started"]
                for r in b["rules"]:
                    p = prev.get(key(r))
                    if restarted or not p or r["msgs"] < p["msgs"]:
                        dm, db = (r["msgs"], r["bytes"]) if restarted else (0, 0)
                    else:
                        dm, db = r["msgs"] - p["msgs"], r["bytes"] - p["bytes"]
                    t = totals.setdefault(key(r), [0, 0])
                    t[0] += dm
                    t[1] += db
        price = self.cfg.get("stats", {}).get("price_per_gb")
        all_bytes = sum(v[1] for v in totals.values())
        rules = [{"rule": k[0], "label": k[1], "msgs": v[0], "bytes": v[1],
                  "share": v[1] / all_bytes if all_bytes else 0.0,
                  "value": v[1] / 1e9 * price if price else None} for k, v in totals.items()]
        rules.sort(key=lambda r: (-r["bytes"], r["rule"] or 0))
        texts = {}
        try:
            from .. import rulecount
            texts = {p["rule"]: p["rule_text"] for p in rulecount.parts(self.drop)}
        except FilterError:
            pass
        return {"period": period, "since": since, "rules": rules, "rule_texts": texts,
                "checked_one_in": st.get("drop_rules_checked_one_in"),
                "currency": self.cfg.get("stats", {}).get("currency", ""), "available": "drop_rules" in st}

    # ------------------------------------------------------------------ rules
    def sample(self):
        if self.sample_path and os.path.exists(self.sample_path):
            with open(self.sample_path, "rb") as fh:
                return fh.read(SAMPLE_MAX), os.path.basename(self.sample_path)
        arch = self.cfg.get("archive", {}).get("dir")
        files = sorted(glob.glob(os.path.join(arch, "archive-*.log.gz"))) if arch else []
        for f in reversed(files):
            try:
                with gzip.open(f, "rb") as fh:
                    data = fh.read(SAMPLE_MAX)
            except (OSError, EOFError):
                continue
            if data:
                return data[: data.rfind(b"\n") + 1], os.path.basename(f)
        return None, None

    def test_rules(self, keep, drop):
        data, name = self.sample()
        if data is None:
            raise FilterError("no sample: set console.sample, or let the gateway archive some traffic first")
        r = gate.route_sample(self.cfg, self.fmt, keep, drop, data)
        r["sample"] = name
        return r

    def apply_change(self, change, decider):
        """Write the rules, build the gateway, run the reload command. Returns (ok, result text)."""
        with self.apply_lock:
            self.reload_config()
            if (change["old_keep"].strip(), change["old_drop"].strip()) != (self.keep.strip(), self.drop.strip()):
                return False, "the rules changed after this proposal was made; propose it again"
            with open(self.config_path) as fh:
                before = fh.read()
            after = gate.rewrite_rules(before, change["new_keep"], change["new_drop"])
            tmp = self.config_path + ".new"
            with open(tmp, "w") as fh:
                fh.write(after)
            os.replace(tmp, self.config_path)
            steps = ["rules written to " + os.path.basename(self.config_path)]
            try:
                if self.binary:
                    gate.build(self.config_path, self.binary)
                    steps.append(f"gateway built: {self.binary}")
                else:
                    gate.build(self.config_path)
                    steps.append("rules compiled (no console.binary set, so no program was written)")
            except (FilterError, OSError) as e:
                with open(self.config_path, "w") as fh:
                    fh.write(before)
                self.reload_config()
                return False, f"build failed, previous rules restored: {e}"
            if self.reload_command:
                try:
                    r = subprocess.run(shlex.split(self.reload_command), capture_output=True, text=True, timeout=120)
                    msg = (r.stdout + r.stderr).strip()[-500:]
                    if r.returncode != 0:
                        steps.append(f"reload command failed ({r.returncode}): {msg}")
                        self.reload_config()
                        return False, "; ".join(steps)
                    steps.append("reload command ran" + (f": {msg}" if msg else ""))
                except (OSError, subprocess.TimeoutExpired) as e:
                    steps.append(f"reload command failed: {e}")
                    self.reload_config()
                    return False, "; ".join(steps)
            self.reload_config()
            return True, "; ".join(steps)


def make_handler(console: Console, secure_cookie: bool):
    static = resources.files(__package__).joinpath("static")

    class H(BaseHTTPRequestHandler):
        server_version = "seqfilter-console"
        sys_version = ""

        def log_message(self, fmt, *args):
            sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

        # -------------------------------------------------------------- helpers
        def send(self, status, obj=None, ctype="application/json", body=None, extra=()):
            data = body if body is not None else json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
                             "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            if secure_cookie:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def send_file(self, path, ctype, name):
            size = os.path.getsize(path)
            self.send_response(200)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(size)), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
                         ("Content-Disposition", f'attachment; filename="{name}"')):
                self.send_header(k, v)
            if secure_cookie:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            with open(path, "rb") as fh:
                while True:
                    b = fh.read(1 << 20)
                    if not b:
                        break
                    self.wfile.write(b)

        def err(self, status, message):
            self.send(status, {"error": message})

        def token(self):
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return c["sfc"].value if "sfc" in c else None

        def user(self):
            return console.store.session_user(self.token())

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > (1 << 20):
                raise ValueError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def client_ip(self):
            """The address that sign-in limits and the audit log use. X-Forwarded-For counts only
            when it comes from a configured reverse proxy, read from the right: what the client
            itself put there stands further left and is never reached."""
            peer = self.client_address[0]

            def trusted(ip):
                a = ipaddress.ip_address(ip)
                a = getattr(a, "ipv4_mapped", None) or a
                return any(a in n for n in console.trusted_proxies)
            try:
                if not console.trusted_proxies or not trusted(peer):
                    return peer
                hops = ",".join(self.headers.get_all("X-Forwarded-For") or []).split(",")
                for hop in reversed([h.strip() for h in hops if h.strip()]):
                    if not trusted(hop):
                        return str(ipaddress.ip_address(hop))
            except ValueError:
                pass
            return peer

        def need(self, role):
            u = self.user()
            if not u or u["stage"] != "full":
                self.err(401, "please sign in")
                return None
            if RANK[u["role"]] < RANK[role]:
                self.err(403, f"this needs the {role} role")
                return None
            return u

        def extension(self, path, method, data):
            """A request of an extension's own page (see seqfilter/ext.py)."""
            role, fn = ext.console_api(path, method) or ("viewer", None)
            u = self.need(role)
            if not u:
                return None
            if fn is None:
                return self.err(404, "not found")
            try:
                answer = fn(console, u, data)
            except (FilterError, OSError) as e:
                return self.err(400, str(e))
            return self.send(200, answer)

        def _guarded(self, fn):
            """A busy database answers 503 for this request; the console keeps running."""
            try:
                return fn()
            except (DatabaseBusy, sqlite3.OperationalError) as e:
                print(f"seqfilter-console: {self.command} {urlparse(self.path).path}: {e}", file=sys.stderr, flush=True)
                try:
                    msg = str(e) if isinstance(e, DatabaseBusy) else "the console database is busy; try again"
                    return self.err(503, msg)
                except OSError:
                    return None

        def do_GET(self):
            return self._guarded(self._do_get)

        def do_POST(self):
            return self._guarded(self._do_post)

        # -------------------------------------------------------------- GET
        def _do_get(self):
            url = urlparse(self.path)
            p = url.path
            if p == "/oidc/callback":
                return self.oidc_callback(url)
            if p.startswith("/ext/"):
                if not self.need("viewer"):
                    return
                for x in ext.console_pages(console.cfg):
                    if p == f"/ext/{x['id']}.js":
                        return self.send(200, ctype="text/javascript; charset=utf-8", body=x["script"].encode())
                return self.err(404, "not found")
            if p == "/" or not p.startswith("/api/"):
                name = "index.html" if p in ("/", "") else p.lstrip("/")
                if "/" in name or name.startswith("."):
                    return self.err(404, "not found")
                f = static.joinpath(name)
                if not f.is_file():
                    return self.err(404, "not found")
                ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
                return self.send(200, ctype=ctype + ("; charset=utf-8" if ctype.startswith("text") or ctype.endswith("javascript") else ""),
                                 body=f.read_bytes())
            if p == "/api/me":
                u = self.user()
                return self.send(200, {"user": u, "roles": ROLES,
                                       "sign_in": {"company": console.oidc.label if console.oidc else None,
                                                   "sso": console.sso.label if console.sso else None,
                                                   "local": console.local_login != "none",
                                                   "require_2fa": console.require_2fa}})
            if p == "/api/oidc/start":
                if not console.oidc:
                    return self.err(404, "company sign-in is not configured")
                from .oidc import OIDCError
                try:
                    url_, binding = console.oidc.start()
                except OIDCError as e:
                    return self.err(502, str(e))
                flags = "Path=/; HttpOnly; SameSite=Lax; Max-Age=600" + ("; Secure" if secure_cookie else "")
                return self.send(302, {}, extra=[("Location", url_), ("Set-Cookie", f"sfo={binding}; {flags}")])
            if p == "/api/sso/start":
                if not console.sso:
                    return self.err(404, "company single sign-on is not configured")
                try:
                    url_, state = console.sso.start()
                except FilterError as e:
                    return self.err(502, str(e))
                # the provider's answer is a cross-site POST to /sso/acs, so the state cookie must be
                # sent on it: SameSite=None; Secure (the console runs over TLS for single sign-on).
                same = "SameSite=None; Secure" if secure_cookie else "SameSite=Lax"
                flags = f"Path=/; HttpOnly; {same}; Max-Age=600"
                return self.send(302, {}, extra=[("Location", url_), ("Set-Cookie", f"sfs={state}; {flags}")])
            if p.startswith("/api/ext/"):
                return self.extension(p, "GET", {k: v[0] for k, v in parse_qs(url.query).items()})
            u = self.need("viewer")
            if not u:
                return
            if p == "/api/pages":
                try:
                    pages = ext.console_pages(console.cfg)
                except FilterError as e:
                    return self.err(500, str(e))
                return self.send(200, [{"id": x["id"], "label": x["label"]} for x in pages])
            if p == "/api/overview":
                return self.send(200, console.overview())
            if p == "/api/history":
                minutes = int(parse_qs(url.query).get("minutes", ["60"])[0])
                return self.send(200, console.history(max(1, min(minutes, 43200))))
            if p == "/api/rules/counts":
                period = parse_qs(url.query).get("period", ["today"])[0]
                return self.send(200, console.rule_counts(period))
            if p == "/api/rules":
                console.reload_config()
                return self.send(200, {"keep_always": console.keep, "drop": console.drop, "format": console.fmt})
            if p == "/api/packs":
                from .. import packs
                return self.send(200, [{k: v for k, v in x.items() if k != "samples"} for x in packs.all_packs()])
            if p == "/api/changes":
                return self.send(200, console.store.changes())
            if p == "/api/health":
                from ..doctor import Doctor, summary
                results = Doctor(console.config_path).run()
                fails, warns = summary(results)
                console.store.audit(u["name"], "health.check", {"problems": fails, "warnings": warns})
                return self.send(200, {"results": [r.__dict__ for r in results],
                                       "problems": fails, "warnings": warns, "ts": time.time()})
            if p == "/api/health/bundle":
                if RANK[u["role"]] < RANK["admin"]:
                    return self.err(403, "this needs the admin role")
                import tempfile
                from ..doctor import Doctor, bundle
                results = Doctor(console.config_path).run()
                with tempfile.TemporaryDirectory() as d:
                    path, _ = bundle(console.config_path, results, os.path.join(d, "diag.tar.gz"))
                    data = open(path, "rb").read()
                console.store.audit(u["name"], "health.bundle", {"bytes": len(data)})
                name = time.strftime("seqfilter-diagnostics-%Y%m%d-%H%M.tar.gz")
                return self.send(200, ctype="application/gzip", body=data,
                                 extra=[("Content-Disposition", f'attachment; filename="{name}"')])
            if p == "/api/archive/jobs":
                if RANK[u["role"]] < RANK["approver"]:
                    return self.err(403, "this needs the approver role")
                return self.send(200, console.archive.list())
            if p.startswith("/api/archive/jobs/") and p.endswith("/download"):
                if RANK[u["role"]] < RANK["approver"]:
                    return self.err(403, "this needs the approver role")
                try:
                    j = console.archive.job(int(p.split("/")[4]))
                except ValueError:
                    j = None
                if not j or j.kind != "search" or j.state != "done" or not j.export or not os.path.exists(j.export):
                    return self.err(404, "no finished search with this number")
                console.store.audit(u["name"], "archive.download", {"search": j.id, "matches": j.progress["matches"]})
                return self.send_file(j.export, "application/gzip", f"seqfilter-search-{j.id}.log.gz")
            if p == "/api/audit":
                ok, n, broken = console.store.verify_audit()
                return self.send(200, {"entries": console.store.audit_entries(),
                                       "chain": {"ok": ok, "checked": n, "broken_at": broken}})
            if p == "/api/users":
                if not self.need("admin"):
                    return
                return self.send(200, console.store.users())
            return self.err(404, "not found")

        # -------------------------------------------------------------- POST
        def _do_post(self):
            p = urlparse(self.path).path
            # The single-sign-on provider posts its answer here from the identity provider: a
            # cross-site, form-encoded POST, so it comes before the same-site header check below and
            # is not read as JSON. It carries no session; trust rests on the signed answer.
            if p == "/sso/acs":
                return self.sso_acs()
            # requests from our own page carry this header; a cross-site form cannot set it
            if self.headers.get("X-Seqfilter") != "1":
                return self.err(403, "missing request header")
            try:
                data = self.body()
            except ValueError as e:
                return self.err(400, str(e))
            if p == "/api/login":
                return self.login(data)
            if p == "/api/login/code":
                return self.login_code(data)
            if p == "/api/2fa/begin":
                u = self.user()
                if not u or u["stage"] not in ("full", "setup") or u["source"] != "local":
                    return self.err(401, "please sign in")
                from . import totp
                secret = console.store.totp_begin(u["name"])
                return self.send(200, {"key": totp.grouped(secret), "uri": totp.uri(u["name"], secret)})
            if p == "/api/2fa/confirm":
                u = self.user()
                if not u or u["stage"] not in ("full", "setup") or u["source"] != "local":
                    return self.err(401, "please sign in")
                if not console.store.totp_confirm(u["name"], str(data.get("code", ""))):
                    return self.err(400, "that code is not right; check the phone's clock and try the next code")
                console.store.end_session(self.token())       # a new session after the stronger sign-in
                return self.full_session(u["name"], {"ip": self.client_ip(), "method": "2fa set up"})
            if p == "/api/logout":
                t = self.token()
                if t:
                    console.store.end_session(t)
                return self.send(200, {"ok": True}, extra=[("Set-Cookie", "sfc=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict")])
            if p.startswith("/api/ext/"):
                if not isinstance(data, dict):
                    return self.err(400, "bad request")
                return self.extension(p, "POST", data)
            if p == "/api/rules/test":
                if not self.need("viewer"):
                    return
                try:
                    return self.send(200, console.test_rules(data.get("keep_always", ""), data.get("drop", "")))
                except FilterError as e:
                    return self.err(400, str(e))
            if p == "/api/changes":
                u = self.need("editor")
                if not u:
                    return
                keep, drop = data.get("keep_always", "").strip(), data.get("drop", "").strip()
                comment = (data.get("comment") or "").strip()
                if not comment:
                    return self.err(400, "describe the reason for the change")
                if not drop:
                    return self.err(400, "the drop rule cannot be empty")
                console.reload_config()
                if (keep, drop) == (console.keep.strip(), console.drop.strip()):
                    return self.err(400, "these are the current rules")
                try:
                    summary = console.test_rules(keep, drop)
                except FilterError as e:
                    return self.err(400, str(e))
                summary = {k: v for k, v in summary.items() if not k.startswith("examples")}
                cid = console.store.propose(u["name"], comment, console.keep, console.drop, keep, drop, summary)
                return self.send(200, {"id": cid})
            if p in ("/api/archive/search", "/api/archive/resend"):
                u = self.need("approver")
                if not u:
                    return
                reason = str(data.get("reason") or "").strip()
                if not reason:
                    return self.err(400, "give the reason (for example the incident or ticket number)")
                try:
                    if p.endswith("/search"):
                        start, end = float(data.get("start")), float(data.get("end"))
                        cond = str(data.get("condition") or "")
                        j = console.archive.search(u["name"], start, end, cond)
                        console.store.audit(u["name"], "archive.search", {"job": j.id, "start": start, "end": end,
                                                                          "condition": cond, "reason": reason})
                    else:
                        sid = int(data.get("search"))
                        j = console.archive.resend(u["name"], sid)
                        console.store.audit(u["name"], "archive.resend", {"job": j.id, "search": sid,
                                                                          "matches": j.params["matches"],
                                                                          "destinations": j.params["destinations"],
                                                                          "reason": reason})
                except (TypeError, ValueError):
                    return self.err(400, "bad request")
                except FilterError as e:
                    return self.err(400, str(e))
                return self.send(200, j.public())
            if p == "/api/health/repair":
                u = self.need("admin")
                if not u:
                    return
                from ..doctor import Doctor
                from .. import repair
                key = str(data.get("key", ""))
                # the repair is looked up again on the server: the browser only names it
                match = next((r for r in Doctor(console.config_path).run() if r.repair and r.repair["key"] == key), None)
                if not match:
                    return self.err(409, "this problem is no longer there, or cannot be repaired; run the check again")
                try:
                    msg = repair.apply(console.config_path, match.repair)
                except repair.RepairError as e:
                    repair.record(console.config_path, u["name"], match.repair, False, str(e))
                    return self.err(500, f"repair failed: {e}")
                repair.record(console.config_path, u["name"], match.repair, True, msg)
                console.reload_config()
                return self.send(200, {"ok": True, "message": msg})
            if p.startswith("/api/changes/") and p.endswith(("/approve", "/reject")):
                u = self.need("approver")
                if not u:
                    return
                try:
                    cid = int(p.split("/")[3])
                except ValueError:
                    return self.err(404, "not found")
                with console.decide_lock:     # one decision at a time, so what is recorded is what happened
                    return self.decide(cid, u, (data.get("note") or "").strip(), p.endswith("/reject"))
            return self.err(404, "not found")

        def decide(self, cid, u, note, reject):
            ch = console.store.change(cid)
            if not ch or ch["status"] != "pending":
                return self.err(409, "this change is not waiting for a decision")
            if reject:
                console.store.decide(cid, u["name"], "rejected", note)
                return self.send(200, {"status": "rejected"})
            if ch["author"] == u["name"]:
                return self.err(403, "a change must be approved by someone other than its author")
            ok, result = console.apply_change(ch, u["name"])
            console.store.decide(cid, u["name"], "applied" if ok else "failed", note, result)
            return self.send(200 if ok else 500, {"status": "applied" if ok else "failed", "result": result})

        def cookie(self, token, seconds=None):
            flags = "Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if secure_cookie else "")
            return ("Set-Cookie", f"sfc={token}; {flags}")

        def full_session(self, name, details, status=200, location=None):
            token = console.store.new_session(name)
            console.store.audit(name, "login", details)
            u = console.store.session_user(token)
            extra = [self.cookie(token)]
            if location:
                extra.append(("Location", location))
            return self.send(status, {"user": u}, extra=extra)

        def login(self, data):
            ip = self.client_ip()
            if not console.throttle.start(ip):
                return self.err(429, "too many failed sign-ins; wait a minute")
            name, pw = str(data.get("user", "")), str(data.get("password", ""))
            role = console.store.check_password(name, pw)
            if not role:
                console.store.audit(name or "-", "login.failed", {"ip": ip})
                return self.err(401, "wrong user name or password")
            if console.local_login == "none" or (console.local_login == "admins" and role != "admin"):
                console.throttle.done(ip, complete=False)
                console.store.audit(name, "login.failed", {"ip": ip, "reason": "local sign-in not allowed"})
                return self.err(403, "sign in with your company account")
            info = console.store.user(name)
            console.throttle.done(ip, complete=not info["two_factor"])
            if info["two_factor"]:
                token = console.store.new_session(name, stage="totp", seconds=300)
                return self.send(200, {"need": "code"}, extra=[self.cookie(token)])
            if console.require_2fa:
                token = console.store.new_session(name, stage="setup", seconds=900)
                console.store.audit(name, "login.setup_2fa", {"ip": ip})
                return self.send(200, {"need": "setup"}, extra=[self.cookie(token)])
            return self.full_session(name, {"ip": ip})

        def login_code(self, data):
            ip = self.client_ip()
            u, token = self.user(), self.token()
            if not u or u["stage"] != "totp":
                return self.err(401, "please sign in again")
            keys = (ip, "code for " + u["name"])     # also per user: codes are short, addresses many
            if not console.throttle.start(*keys):
                return self.err(429, "too many failed sign-ins; wait a minute")
            if not console.store.totp_check(u["name"], str(data.get("code", ""))):
                closed = console.store.session_failed(token)
                console.store.audit(u["name"], "login.failed", {"ip": ip, "reason": "wrong two-factor code"})
                return self.err(401 if closed else 400,
                                "too many wrong codes; sign in again" if closed else "that code is not right")
            console.throttle.done(*keys)
            console.store.end_session(token)
            return self.full_session(u["name"], {"ip": ip, "method": "password + 2fa"})

        def oidc_callback(self, url):
            from .oidc import OIDCError
            ip = self.client_ip()
            if not console.oidc:
                return self.err(404, "company sign-in is not configured")
            params = {k: v[0] for k, v in parse_qs(url.query).items()}
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            binding = c["sfo"].value if "sfo" in c else None
            clear = ("Set-Cookie", "sfo=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax")
            try:
                claims = console.oidc.finish(params, binding)
                name = console.oidc.username(claims)
                role = console.oidc.role(claims)
                if not role:
                    console.store.audit(name, "login.failed", {"ip": ip, "reason": "no console role in company groups"})
                    raise OIDCError(f"{name} is not in any group that has access to the console; "
                                    "ask an administrator to add you to one")
                console.store.upsert_company_user(name, role)
            except (OIDCError, ValueError) as e:
                console.store.audit("-", "login.failed", {"ip": ip, "reason": f"company sign-in: {e}"[:300]})
                body = ("<!DOCTYPE html><meta charset=utf-8><title>Sign-in failed</title>"
                        "<link rel=stylesheet href=/style.css><main class=login><div class=panel>"
                        "<h1>Sign-in failed</h1><p class=error></p><p><a href=/>Back to sign-in</a></p></div></main>")
                body = body.replace("<p class=error></p>", "<p class=error>" + html_escape(str(e)) + "</p>")
                return self.send(403, ctype="text/html; charset=utf-8", body=body.encode(), extra=[clear])
            token = console.store.new_session(name)
            console.store.audit(name, "login", {"ip": ip, "method": "company sign-in",
                                                "mfa": "mfa" in (claims.get("amr") or [])})
            return self.send(302, {}, extra=[("Location", "/"), self.cookie(token), clear])

        def sso_acs(self):
            """The single-sign-on provider's answer, posted from the identity provider."""
            ip = self.client_ip()
            if not console.sso:
                return self.err(404, "company single sign-on is not configured")
            n = int(self.headers.get("Content-Length") or 0)
            if n > (1 << 20):
                return self.err(400, "request too large")
            form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
            response = (form.get("SAMLResponse") or [""])[0]
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            state = c["sfs"].value if "sfs" in c else None
            clear = ("Set-Cookie", "sfs=; Max-Age=0; Path=/; HttpOnly; SameSite=None; Secure")
            try:
                if not response:
                    raise FilterError("the identity provider sent no response")
                if not state:
                    raise FilterError("this sign-in has expired or was started in another browser; start again")
                claims = console.sso.finish(response, state)
                name = console.sso.username(claims)
                role = console.sso.role(claims)
                if not role:
                    console.store.audit(name, "login.failed", {"ip": ip, "reason": "no console role in company groups"})
                    raise FilterError(f"{name} is not in any group that has access to the console; "
                                      "ask an administrator to add you to one")
                console.store.upsert_company_user(name, role)
            except (FilterError, ValueError) as e:
                console.store.audit("-", "login.failed", {"ip": ip, "reason": f"single sign-on: {e}"[:300]})
                body = ("<!DOCTYPE html><meta charset=utf-8><title>Sign-in failed</title>"
                        "<link rel=stylesheet href=/style.css><main class=login><div class=panel>"
                        "<h1>Sign-in failed</h1><p class=error></p><p><a href=/>Back to sign-in</a></p></div></main>")
                body = body.replace("<p class=error></p>", "<p class=error>" + html_escape(str(e)) + "</p>")
                return self.send(403, ctype="text/html; charset=utf-8", body=body.encode(), extra=[clear])
            token = console.store.new_session(name)
            console.store.audit(name, "login", {"ip": ip, "method": "single sign-on",
                                                "mfa": "mfa" in (claims.get("amr") or [])})
            return self.send(302, {}, extra=[("Location", "/"), self.cookie(token), clear])

    return H


def serve(config_path, port=None, bind=None, tls_cert=None, tls_key=None):
    console = Console(config_path)
    c = console.cfg.get("console", {})
    port = port or c.get("port", 8443)
    bind = bind or c.get("bind", "127.0.0.1")
    tls_cert, tls_key = tls_cert or c.get("tls_cert"), tls_key or c.get("tls_key")
    interval = max(1, int(console.cfg.get("stats", {}).get("interval", 10)))
    threading.Thread(target=console.collector, args=(interval,), daemon=True).start()
    httpd = ConsoleServer((bind, port), make_handler(console, bool(tls_cert)))
    if tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls_cert, tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    elif bind not in ("127.0.0.1", "::1", "localhost"):
        print("seqfilter-console: WARNING: serving without TLS on a network address; "
              "set console.tls_cert and console.tls_key", file=sys.stderr)
    console.store.audit("system", "console.start", {"bind": bind, "port": port, "tls": bool(tls_cert)})
    print(f"seqfilter-console on {'https' if tls_cert else 'http'}://{bind}:{port}/", file=sys.stderr)
    httpd.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="seqfilter-console", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the web console")
    s.add_argument("--config", required=True)
    s.add_argument("--port", type=int)
    s.add_argument("--bind")
    u = sub.add_parser("user", help="manage console users")
    u.add_argument("action", choices=["add", "list", "password", "disable", "enable", "reset-2fa"])
    u.add_argument("name", nargs="?")
    u.add_argument("--role", choices=ROLES, default="viewer")
    u.add_argument("--config", required=True)
    u.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    k = sub.add_parser("audit-key", help="create a key for signing the audit log (console.audit_key_file)")
    k.add_argument("path")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "serve":
            serve(a.config, a.port, a.bind)
            return 0
        if a.cmd == "audit-key":
            new_key(a.path)
            print(f"created {a.path} (readable only by you). Set console.audit_key_file = \"{a.path}\" "
                  "and keep a copy somewhere safe: without it the signatures cannot be checked.")
            return 0
        console = Console(a.config)
        st = console.store
        if a.action == "list":
            for x in st.users():
                flags = [x["source"] if x["source"] != "local" else "", "2fa" if x["two_factor"] else "",
                         "disabled" if x["disabled"] else ""]
                print(f"{x['name']:30s} {x['role']:9s} {' '.join(f for f in flags if f)}")
            return 0
        if not a.name:
            ap.error("give a user name")
        if a.action in ("add", "password"):
            if a.password_stdin:
                pw = sys.stdin.readline().rstrip("\n")
            else:
                pw = getpass.getpass(f"password for {a.name}: ")
                if pw != getpass.getpass("again: "):
                    print("passwords differ", file=sys.stderr)
                    return 2
            if a.action == "add":
                st.add_user(a.name, a.role, pw, actor=f"cli:{getpass.getuser()}")
            else:
                st.set_password(a.name, pw, actor=f"cli:{getpass.getuser()}")
        elif a.action == "reset-2fa":
            st.totp_reset(a.name, actor=f"cli:{getpass.getuser()}")
        else:
            st.set_disabled(a.name, a.action == "disable", actor=f"cli:{getpass.getuser()}")
        if st.forward and not st.forward.flush():
            print("seqfilter-console: warning: the audit entry could not be forwarded yet "
                  f"({st.forward.last_error})", file=sys.stderr)
        print("ok")
    except (FilterError, ValueError, OSError) as e:
        print(f"seqfilter-console: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
