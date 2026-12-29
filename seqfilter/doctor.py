"""seqfilter-gate doctor: a self-check of a gateway installation.

    seqfilter-gate doctor gate.toml              # all checks, including network
    seqfilter-gate doctor gate.toml --offline    # skip connections to the SIEM
    seqfilter-gate doctor gate.toml --bundle diag.tar.gz   # also write a diagnostics bundle

Every problem is reported with a code (S04, A02, ...), the reason in plain words and what
to do. The code is the section to read in the troubleshooting manual
(docs/troubleshooting.md). Exit code: 0 all fine, 1 warnings only, 2 at least one problem.
"""
from __future__ import annotations

import difflib
import hashlib
import io
import json
import os
import platform
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import time
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

from . import __version__
from .core import FilterError

OK, WARN, FAIL, INFO = "OK", "WARN", "FAIL", "INFO"
SERVICE_UNITS = ["/etc/systemd/system/seqfilter-gate.service", "/lib/systemd/system/seqfilter-gate.service",
                 "/usr/lib/systemd/system/seqfilter-gate.service"]
MANUAL = "docs/troubleshooting.md"
TIMEOUT = 5.0

KNOWN = {
    "trial": {"dir", "udp", "tcp", "sample_every", "sample_max_mb", "group_by", "price_per_gb", "currency", "archive"},
    "input": {"format", "udp", "tcp", "bind", "tls_port", "tls_cert", "tls_key", "tls_client_ca",
              "columns", "delimiter", "allow", "max_rate"},
    "rules": {"keep_always", "drop"},
    "types": None,                       # free-form: field = type
    "siem": {"type", "url", "auth_file", "ca_file", "cert_file", "key_file", "index", "sourcetype",
             "batch_bytes", "flush_ms", "verify", "what", "raw"},
    "archive": {"dir", "what", "level", "move_after_days", "move_to",
                "copy_from", "copy_dir", "copy_remote_dir", "copy_key"},
    "outputs": None,                     # [[outputs]]: further destinations, same settings as [siem]
    "sources": None,                     # [[sources]]: expected senders (see gate.sources)
    "rollups": None,                     # [[rollups]]: repeated messages as one (see rollup.py)
    "ha": {"address"},                   # the address two gateways share
    "transform": {"remove", "mask", "mask_card_numbers", "mask_key_file"},
    "normalize": {"schema", "mapping", "original"},
    "stats": {"file", "interval", "price_per_gb", "currency"},
    "console": {"port", "bind", "tls_cert", "tls_key", "data", "sample", "binary", "reload_command",
                "audit_key_file", "audit_forward", "audit_forward_ca", "trusted_proxies", "require_2fa", "local_login", "oidc"},
}


@dataclass
class Result:
    level: str
    area: str
    message: str
    code: str = ""
    fix: str = ""
    detail: dict = field(default_factory=dict)
    repair: dict | None = None        # {"action", "args", "plan", "key"} when --fix can repair it


class Doctor:
    def __init__(self, cfg_path, offline=False):
        self.cfg_path = cfg_path
        self.offline = offline
        self.results: list[Result] = []
        self.cfg = {}
        self.stats = None

    # ------------------------------------------------------------------ helpers
    def add(self, level, area, message, code="", fix="", repair=None, **detail):
        if repair:
            repair = dict(repair)
            raw = json.dumps([code, repair["action"], repair["args"]], sort_keys=True)
            repair["key"] = hashlib.sha256(raw.encode()).hexdigest()[:16]
        self.results.append(Result(level, area, message, code, fix, detail, repair))

    def restart_command(self):
        return self.sec("console").get("reload_command")

    def ok(self, area, message):
        self.add(OK, area, message)

    def sec(self, name):
        v = self.cfg.get(name, {})
        return v if isinstance(v, dict) else {}

    def file_check(self, area, path, what, code, secret=False):
        """True if the file is there and readable."""
        if not path:
            return False
        if not os.path.exists(path):
            self.add(FAIL, area, f"{what} {path} does not exist", code,
                     "Check the path in the config; paths are relative to the directory the gateway is started in, "
                     "so absolute paths are safer.")
            return False
        if not os.access(path, os.R_OK):
            self.add(FAIL, area, f"{what} {path} cannot be read by user {_user()}", code,
                     "Give the gateway's user read access (chown/chmod), or run the check as that user.")
            return False
        if secret:
            mode = os.stat(path).st_mode
            if mode & (stat.S_IRGRP | stat.S_IROTH):
                self.add(WARN, area, f"{what} {path} can be read by other users (mode {mode & 0o777:o})",
                         code, f"chmod 600 {path}",
                         repair={"action": "chmod_600", "args": {"path": path},
                                 "plan": f"make {path} readable only by its owner (chmod 600)"})
        return True

    def cert_check(self, area, cert, key=None, code="T01", ca=False):
        if not self.file_check(area, cert, "certificate" if not ca else "CA file", code):
            return
        if key and not self.file_check(area, key, "private key", code, secret=True):
            return
        try:
            if key:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
            else:
                ctx = ssl.create_default_context(cafile=cert)
        except ssl.SSLError as e:
            msg = str(e)
            if "KEY_VALUES_MISMATCH" in msg or "key values mismatch" in msg:
                self.add(FAIL, area, f"private key {key} does not belong to certificate {cert}", code,
                         "Use the key that was generated together with this certificate.")
            else:
                self.add(FAIL, area, f"{cert} is not a valid PEM certificate{' / key' if key else ''}: {msg}", code,
                         "Certificates and keys must be PEM files (text starting with -----BEGIN). "
                         "Convert DER/PFX files with openssl.")
            return
        except OSError as e:
            self.add(FAIL, area, f"cannot load {cert}: {e}", code)
            return
        days = _days_left(cert)
        if days is None:
            self.ok(area, f"{cert} loads correctly")
        elif days < 0:
            self.add(FAIL, area, f"certificate {cert} expired {-days} days ago", "T02",
                     "Renew the certificate and restart the gateway.")
        elif days < 30:
            self.add(WARN, area, f"certificate {cert} expires in {days} days", "T02",
                     "Renew it before it expires; connections will fail on that day.")
        else:
            self.ok(area, f"{cert} is valid for {days} more days")

    # ------------------------------------------------------------------ checks
    def run(self):
        if not self.check_config():
            return self.results
        self.check_rules()
        self.check_input()
        self.check_siem()
        self.check_archive()
        self.check_stats()
        self.check_binary()
        self.check_service()
        self.check_console()
        return self.results

    def check_config(self):
        from .gate import load_config
        path = self.cfg_path
        if not os.path.exists(path):
            self.add(FAIL, "config", f"config file {path} does not exist", "C01")
            return False
        try:
            self.cfg, self.fmt, self.keep, self.drop = load_config(path)
        except FilterError as e:
            self.add(FAIL, "config", str(e), "C02",
                     "Fix the setting named in the message; see docs/gate.md for every setting.")
            return False
        except Exception as e:           # TOML syntax errors and unreadable files
            self.add(FAIL, "config", f"{path} cannot be read: {e}", "C01",
                     "The message gives the line and column. Common causes: a missing quote, "
                     "a rule with ''' inside, or Windows line endings in a multi-line string.")
            return False
        self.ok("config", f"{path} reads correctly (format {self.fmt})")
        from . import ext
        ext_sections = ext.sections()            # an extension checks its own sections
        for name, value in self.cfg.items():
            if name in ext_sections:
                continue
            if name not in KNOWN:
                close = difflib.get_close_matches(name, [k for k in KNOWN if k not in self.cfg], 1, 0.75)
                self.add(WARN, "config", f"unknown section [{name}] is ignored", "C03",
                         (f"Did you mean [{close[0]}]? " if close else "") +
                         f"Known sections: {', '.join(sorted(KNOWN))}.",
                         repair={"action": "rename_section", "args": {"old": name, "new": close[0]},
                                 "plan": f"rename section [{name}] to [{close[0]}] in the config "
                                         "(a backup copy is kept)"} if close else None)
            elif KNOWN[name] and isinstance(value, dict):
                for k in value:
                    if k not in KNOWN[name]:
                        close = difflib.get_close_matches(k, [x for x in KNOWN[name] if x not in value], 1, 0.75)
                        self.add(WARN, "config", f"unknown setting {name}.{k} is ignored", "C03",
                                 (f"Did you mean {name}.{close[0]}? " if close else "") +
                                 f"Settings in [{name}]: {', '.join(sorted(KNOWN[name]))}.",
                                 repair={"action": "rename_setting",
                                         "args": {"section": name, "old": k, "new": close[0]},
                                         "plan": f"rename {name}.{k} to {name}.{close[0]} in the config "
                                                 "(a backup copy is kept)"} if close else None)
        return True

    def check_rules(self):
        from .gate import make_filter, routing_expression
        good = True
        for name, rule in (("keep_always", self.keep), ("drop", self.drop)):
            if not rule:
                continue
            try:
                make_filter(self.cfg, self.fmt, rule)
            except FilterError as e:
                good = False
                self.add(FAIL, "rules", f"rule {name} cannot be used: {e}", "R01",
                         "Test the rule with `seqfilter-gate check` or in the console's Rules screen; "
                         "strings need single quotes, e.g. action = 'deny'.")
        if good:
            try:
                make_filter(self.cfg, self.fmt, routing_expression(self.keep, self.drop))
                self.ok("rules", "keep_always and drop rules are valid")
            except FilterError as e:
                self.add(FAIL, "rules", f"the combined routing rule cannot be used: {e}", "R01")
        if not self.keep:
            self.add(WARN, "rules", "no keep_always rule: anything matching drop is kept out of the SIEM, "
                     "even critical events", "R02",
                     "Add a keep_always rule for events that must always reach the SIEM "
                     "(denied connections, IPS, malware, severity <= 3).")

    def check_input(self):
        inp = self.sec("input")
        ports = [(p, inp.get(k)) for p, k in (("udp", "udp"), ("tcp", "tcp"), ("tls", "tls_port")) if inp.get(k)]
        if not ports:
            self.add(FAIL, "input", "no listening port: set input.udp, input.tcp or input.tls_port", "I01",
                     "Without a port the gateway refuses to start. Syslog is usually udp = 514 or tcp = 514/601, "
                     "TLS syslog tls_port = 6514.")
            return
        bind = inp.get("bind", "0.0.0.0")  # nosec B104 - reads the configured bind address for a diagnostic check; binds no socket
        running = self.gateway_running()
        for proto, port in ports:
            try:
                port = int(port)
            except (TypeError, ValueError):
                self.add(FAIL, "input", f"input port {port!r} is not a number", "I01")
                continue
            if port < 1024 and os.geteuid() != 0 and not running and not _service_can_bind_low_ports():
                self.add(WARN, "input", f"{proto} port {port} is below 1024: the gateway needs root or "
                         "CAP_NET_BIND_SERVICE to listen on it", "I02",
                         "Run it as a systemd service with AmbientCapabilities=CAP_NET_BIND_SERVICE, "
                         "or use a port >= 1024.")
            err = _try_bind(bind, port, udp=(proto == "udp"))
            if err is None:
                if running:
                    self.add(WARN, "input", f"{proto} port {port} is free although the gateway's stats are fresh",
                             "I03", "Another program may be writing the stats file, or the gateway listens on a "
                             "different address than input.bind.")
                else:
                    self.ok("input", f"{proto} port {port} on {bind} is free")
            elif err == "in use":
                if running:
                    self.ok("input", f"{proto} port {port} is in use by the running gateway")
                else:
                    self.add(FAIL, "input", f"{proto} port {port} on {bind} is used by another program", "I03",
                             f"Find it with `ss -lnp | grep :{port}` (often rsyslog or syslog-ng listens on 514); "
                             "stop it or choose another port.")
            elif err != "denied":
                self.add(FAIL, "input", f"cannot listen on {bind}:{port} ({proto}): {err}", "I04",
                         "input.bind must be an address of this server, or 0.0.0.0 for all.")
        self.check_senders(inp)
        if inp.get("tls_port"):
            if not inp.get("tls_cert") or not inp.get("tls_key"):
                self.add(FAIL, "input", "input.tls_port needs input.tls_cert and input.tls_key", "T01")
            else:
                self.cert_check("input", inp.get("tls_cert"), inp.get("tls_key"))
            if inp.get("tls_client_ca"):
                self.cert_check("input", inp["tls_client_ca"], ca=True)

    def check_senders(self, inp):
        import ipaddress
        allow = inp.get("allow") or []
        allow = [allow] if isinstance(allow, str) else allow
        bad = []
        for a in allow:
            try:
                ipaddress.ip_network(str(a), strict=False)
            except ValueError:
                bad.append(str(a))
        if bad:
            self.add(FAIL, "input", f"input.allow has entries that are not addresses or networks: {', '.join(bad)}",
                     "I06", "Use addresses or address/prefix, e.g. allow = [\"10.20.0.0/16\", \"192.168.5.10\"].")
        elif allow:
            self.ok("input", f"only {len(allow)} allowed sender network{'s' * (len(allow) != 1)} can send logs")
        elif inp.get("udp") or inp.get("tcp") or (inp.get("tls_port") and not inp.get("tls_client_ca")):
            self.add(WARN, "input", "any computer that can reach this server can send logs to it", "I05",
                     "Set input.allow to the firewalls' and servers' addresses (e.g. allow = [\"10.20.0.0/16\"]), "
                     "or use TLS with client certificates (input.tls_client_ca). Otherwise fake events can be "
                     "injected and a flood can push out real ones.")
        rate = inp.get("max_rate")
        if rate is not None and (not isinstance(rate, (int, float)) or rate <= 0):
            self.add(FAIL, "input", f"input.max_rate {rate!r} must be a positive number of messages per second", "I06")
        if self.cfg.get("sources"):
            from .gate import sources
            try:
                src = sources(self.cfg)
            except FilterError as e:
                self.add(FAIL, "input", str(e), "I07",
                         "Each [[sources]] needs a name and an address, e.g. name = \"Branch 12\", "
                         "address = \"10.20.12.1\", silent_after = 900.")
            else:
                self.ok("input", f"{sum(1 for s in src if s['silent_after'])} of {len(src)} listed sources are "
                                 "watched for silence")

        if self.cfg.get("ha") is not None:
            from .gate import ha_address
            try:
                self.ok("input", f"one of two gateways behind {ha_address(self.cfg)}")
            except FilterError as e:
                self.add(FAIL, "input", str(e), "I08",
                         'Set [ha] address to the shared address that keepalived moves, e.g. address = "10.0.0.100".')

    def check_siem(self):
        extra = self.cfg.get("outputs") or []
        extra = [extra] if isinstance(extra, dict) else extra
        if not isinstance(extra, list) or not all(isinstance(o, dict) for o in extra):
            self.add(FAIL, "siem", "[[outputs]] must be tables, each with url and type", "S01")
            extra = []
        if len(extra) > 3:
            self.add(FAIL, "siem", f"{1 + len(extra)} destinations: at most 4 ([siem] and three [[outputs]])", "S01")
        self.check_one_siem(self.sec("siem"), "siem")
        for i, o in enumerate(extra, 1):
            unknown = set(o) - KNOWN["siem"]
            if unknown:
                self.add(WARN, "config", f"unknown setting in output {i}: {', '.join(sorted(unknown))}", "C03")
            if not o.get("url"):
                self.add(FAIL, "siem", f"output {i} has no url", "S01")
                continue
            self.check_one_siem(o, f"output {i}")
        self.check_transform()
        self.check_normalize()
        self.check_rollups()
        from . import ext
        for _, m in ext.all_extensions():
            if hasattr(m, "doctor_check"):
                m.doctor_check(self)

    def check_rollups(self):
        if not self.cfg.get("rollups"):
            return
        from . import rollup
        try:
            rolls = rollup.load(self.cfg, self.sec("input").get("format", "kv"))
        except FilterError as e:
            self.add(FAIL, "rollups", str(e), "X03",
                     'Each [[rollups]] needs name, when and by, e.g. name = "denied connections", '
                     "when = \"action = 'deny'\", by = [\"srcip\"], and the archive must be on.")
            return
        self.ok("rollups", "repeated messages are sent as one: " + ", ".join(
            f"{r['name']} (by {', '.join(r['by'])}, {r['window']} s)" for r in rolls))

    def check_normalize(self):
        nz = self.cfg.get("normalize")
        if not nz:
            return
        from . import normalize
        fmt = self.sec("input").get("format", "kv")
        try:
            spec = normalize.load(self.cfg, fmt, os.path.dirname(os.path.abspath(self.cfg_path)))
        except FilterError as e:
            self.add(FAIL, "normalize", str(e), "X02",
                     f"Mappings in the rule packs: {', '.join(f'{k} ({chr(47).join(v)})' for k, v in normalize.mapping_names().items())}.")
            return
        names = ", ".join(c[0] for c in spec.classes)
        self.ok("normalize", f"messages to the SIEM are written as {spec.schema.upper()} ({names}); "
                             "others go unchanged; the archive keeps originals")

    def check_transform(self):
        tf = self.cfg.get("transform")
        if not isinstance(tf, dict) or not (tf.get("remove") or tf.get("mask") or tf.get("mask_card_numbers")):
            return
        has_fields = bool(tf.get("remove") or tf.get("mask"))
        fmt = self.sec("input").get("format", "kv")
        if has_fields and fmt not in ("kv", "cef", "json"):
            self.add(FAIL, "transform", f"removing and masking fields works with kv, cef and json input, not {fmt}", "X01")
            return
        if tf.get("mask_key_file"):
            if self.file_check("transform", tf["mask_key_file"], "mask key file", "X01", secret=True):
                key = open(tf["mask_key_file"], encoding="utf-8", errors="replace").readline().strip()
                if len(key) < 16:
                    self.add(FAIL, "transform", "the mask key is shorter than 16 characters", "X01",
                             "Create one: head -c 32 /dev/urandom | base64 > mask.key; chmod 600 mask.key")
                    return
        n_rm, n_mk = len(tf.get("remove") or []), len(tf.get("mask") or [])
        how = "pseudonyms" if tf.get("mask_key_file") else "[masked]"
        cards = "; card numbers masked anywhere in the message" if tf.get("mask_card_numbers") else ""
        self.ok("transform", f"{n_rm} field(s) removed and {n_mk} masked ({how}){cards} before the SIEM; the archive keeps originals")

    def check_one_siem(self, siem, label):
        url, kind = siem.get("url"), siem.get("type", "syslog")
        if siem.get("what", "filtered") not in ("filtered", "everything"):
            self.add(FAIL, "siem", f"{label}: what must be \"filtered\" or \"everything\"", "S01")
        if not url and label != "siem":
            return
        if not url:
            self.add(WARN, "siem", "no siem.url: nothing is forwarded, messages only go to the archive", "S01",
                     "Set siem.url, e.g. tls://siem.bank.local:6514 or https://splunk.bank.local:8088.")
            return
        if kind not in ("syslog", "splunk_hec", "elastic", "sfe"):
            self.add(FAIL, "siem", f"siem.type {kind!r} is unknown (syslog, splunk_hec, elastic or sfe)", "S01")
            return
        if url == "stdout":
            self.ok("siem", "SIEM output goes to standard output")
            return
        if url.startswith("file:"):
            d = os.path.dirname(os.path.abspath(url[5:])) or "."
            if os.access(d, os.W_OK):
                self.ok("siem", f"SIEM output file {url[5:]} can be written")
            else:
                self.add(FAIL, "siem", f"cannot write {url[5:]}: directory {d} is not writable", "S01")
            return
        u = urlsplit(url)
        schemes = {"syslog": ("tcp", "tls", "udp"), "splunk_hec": ("http", "https"), "elastic": ("http", "https"),
                   "sfe": ("tcp", "tls")}
        if u.scheme not in schemes[kind]:
            self.add(FAIL, "siem", f"siem.type = {kind} needs an address starting with "
                     f"{' or '.join(s + '://' for s in schemes[kind])} (got {url})", "S01")
            return
        host = u.hostname
        try:
            port = u.port or {"https": 443, "http": 80}.get(u.scheme)
        except ValueError:
            port = None
        if not host or not port:
            self.add(FAIL, "siem", f"siem.url {url} needs host:port", "S01")
            return
        if siem.get("verify") is False:
            self.add(WARN, "siem", "siem.verify = false: the SIEM's certificate is not checked", "T04",
                     "Anyone on the network path could receive the logs. Set siem.ca_file to the CA "
                     "that signed the SIEM's certificate and remove verify = false.")
        if siem.get("ca_file"):
            self.cert_check("siem", siem["ca_file"], ca=True)
        if siem.get("cert_file") or siem.get("key_file"):
            self.cert_check("siem", siem.get("cert_file"), siem.get("key_file"))
        token = None
        if kind in ("splunk_hec", "elastic"):
            af = siem.get("auth_file")
            if not af:
                self.add(FAIL if kind == "splunk_hec" else WARN, "siem",
                         f"no siem.auth_file: {'Splunk HEC needs a token' if kind == 'splunk_hec' else 'Elastic usually needs an API key'}",
                         "S06", "Put the token (Splunk) or 'ApiKey ...' / 'Basic ...' (Elastic) on the first "
                         "line of a file readable only by the gateway's user, and set siem.auth_file.")
            elif self.file_check("siem", af, "auth file", "S06", secret=True):
                token = open(af, encoding="utf-8", errors="replace").readline().strip()
                if not token:
                    self.add(FAIL, "siem", f"auth file {af} is empty", "S06")
                    token = None
        if u.scheme == "udp":
            try:
                socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
                self.add(WARN, "siem", f"SIEM over UDP ({host}:{port}): delivery cannot be checked and "
                         "messages can be lost without notice", "S09",
                         "Prefer tcp:// or tls:// if the SIEM supports it.")
            except socket.gaierror as e:
                self.add(FAIL, "siem", f"cannot resolve {host}: {e.strerror}", "S03",
                         "Check the host name and this server's DNS settings (/etc/resolv.conf).")
            return
        if self.offline:
            self.add(INFO, "siem", "network checks skipped (--offline)")
            return
        self.connect_siem(kind, u.scheme, host, port, siem, token, u.path)

    def connect_siem(self, kind, scheme, host, port, siem, token, path):
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            self.add(FAIL, "siem", f"cannot resolve {host}: {e.strerror}", "S03",
                     "Check the host name and this server's DNS settings (/etc/resolv.conf).")
            return
        try:
            sock = socket.create_connection((host, port), timeout=TIMEOUT)
        except socket.timeout:
            self.add(FAIL, "siem", f"no answer from {host}:{port} within {TIMEOUT:.0f} s", "S04",
                     "A firewall between this server and the SIEM is probably dropping the connection. "
                     f"Ask the network team to allow TCP {port} from this server to {host}.")
            return
        except ConnectionRefusedError:
            self.add(FAIL, "siem", f"{host}:{port} refused the connection", "S04",
                     "The SIEM host is reachable but nothing listens on this port: check the port number "
                     "and that the SIEM's input (syslog listener, HEC, Elastic) is enabled.")
            return
        except OSError as e:
            self.add(FAIL, "siem", f"cannot connect to {host}:{port}: {e.strerror or e}", "S04")
            return
        self.ok("siem", f"TCP connection to {host}:{port} works")
        if scheme in ("tls", "https"):
            ctx = ssl.create_default_context(cafile=siem.get("ca_file") or None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if siem.get("verify") is False:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            if siem.get("cert_file") and siem.get("key_file"):
                try:
                    ctx.load_cert_chain(siem["cert_file"], siem["key_file"])
                except (ssl.SSLError, OSError):
                    pass                                     # reported by cert_check
            try:
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError as e:
                reason = e.verify_message or str(e)
                fix = ("Set siem.ca_file to the CA certificate (PEM) that signed the SIEM's certificate."
                       if "unable to get" in reason or "self" in reason
                       else "The SIEM's certificate does not match the host name in siem.url: use the name "
                            "written in the certificate." if "mismatch" in reason or "match" in reason
                       else "Ask the SIEM team to renew the certificate." if "expired" in reason else "")
                self.add(FAIL, "siem", f"the SIEM's TLS certificate is not accepted: {reason}", "S05", fix)
                return
            except (ssl.SSLError, OSError) as e:
                self.add(FAIL, "siem", f"TLS handshake with {host}:{port} failed: {e}", "S05",
                         "The port may not speak TLS (use tcp:// or http:// then), or the SIEM requires "
                         "a client certificate (siem.cert_file, siem.key_file).")
                return
            self.ok("siem", f"TLS to {host}:{port} works ({sock.version()})")
        try:
            if kind == "splunk_hec":
                self.check_hec(sock, host, token)
            elif kind == "elastic":
                self.check_elastic(sock, host, token, siem.get("index"))
        finally:
            sock.close()

    def check_hec(self, sock, host, token):
        if not token:
            return
        auth = token if " " in token else f"Splunk {token}"
        # an empty event batch: Splunk answers "No data" (code 5) when the token is good,
        # without indexing anything
        status, body = _http(sock, "POST", "/services/collector/event", host, auth, b"")
        if status is None:
            self.add(FAIL, "siem", f"no HTTP answer from Splunk HEC: {body}", "S07",
                     "Check that the URL is the HEC port (usually 8088) and http/https matches its setting.")
        elif status in (401, 403):
            self.add(FAIL, "siem", f"Splunk refused the HEC token (HTTP {status} {body[:120]})", "S07",
                     "Check the token in siem.auth_file and that it is enabled in Splunk "
                     "(Settings > Data inputs > HTTP Event Collector); HEC itself must be enabled in Global Settings.")
        elif status == 400 and '"code":5' in body.replace(" ", ""):
            self.ok("siem", "Splunk HEC accepts the token")
        elif status == 404:
            self.add(FAIL, "siem", "Splunk answered 404: this is not the HEC endpoint", "S07",
                     "Use the HEC port (usually 8088), not the web (8000) or management (8089) port.")
        else:
            self.add(WARN, "siem", f"unexpected Splunk HEC answer: HTTP {status} {body[:120]}", "S07")

    def check_elastic(self, sock, host, token, index):
        status, body = _http(sock, "GET", "/", host, token, None)
        if status is None:
            self.add(FAIL, "siem", f"no HTTP answer from Elastic: {body}", "S08")
        elif status in (401, 403):
            self.add(FAIL, "siem", f"Elastic refused the credentials (HTTP {status})", "S08",
                     "Check siem.auth_file: first line 'ApiKey <base64 id:key>' or 'Basic <base64 user:pass>'. "
                     "The key needs the create_doc privilege on the index.")
        elif status == 200:
            self.ok("siem", "Elastic accepts the credentials")
        else:
            self.add(WARN, "siem", f"unexpected Elastic answer: HTTP {status} {body[:120]}", "S08")
        if not index:
            self.add(FAIL, "siem", "siem.index is not set (Elastic needs an index or data stream name)", "S08")

    def check_archive(self):
        arch = self.sec("archive")
        d = arch.get("dir")
        if not d:
            self.add(WARN, "archive", "no archive: messages kept out of the SIEM are thrown away", "A01",
                     "Set archive.dir so every message is kept (compressed) for investigations and retention rules.")
            return
        if not os.path.isdir(d):
            self.add(FAIL, "archive", f"archive directory {d} does not exist", "A01",
                     f"Create it: mkdir -p {d} and give the gateway's user write access.",
                     repair={"action": "mkdir", "args": {"path": d},
                             "plan": f"create {d} (owned by {_user()}, mode 750)"})
            return
        if not os.access(d, os.W_OK | os.X_OK):
            self.add(FAIL, "archive", f"archive directory {d} is not writable by user {_user()}", "A01",
                     "chown it to the gateway's user, or run the check as that user.")
            return
        du = shutil.disk_usage(d)
        free_pct = 100 * du.free / du.total
        per_day = _bytes_last_day(d)
        days = du.free / per_day if per_day >= 10 << 20 else None    # too little recent data to estimate
        msg = f"{du.free / 1e9:.1f} GB free on the archive disk ({free_pct:.0f}%)"
        if days is not None:
            msg += f", about {days:.0f} days at the last 24 hours' rate ({per_day / 1e9:.2f} GB/day)"
        move_days, move_to = arch.get("move_after_days"), arch.get("move_to")
        move = ({"action": "move_old_archive", "args": {"dir": d, "to": move_to, "days": int(move_days)},
                 "plan": f"move archive files older than {int(move_days)} days from {d} to {move_to} "
                         "(nothing is deleted)"}
                if move_days and move_to else None)
        if (days is not None and days < 7) or free_pct < 5:
            self.add(FAIL, "archive", msg, "A02",
                     "Move old archive files to other storage or delete them after the retention period; "
                     "when the disk is full, new archive data is lost. Setting archive.move_after_days and "
                     "archive.move_to lets the self-repair move old files.", repair=move)
        elif (days is not None and days < 30) or free_pct < 15:
            self.add(WARN, "archive", msg, "A02",
                     "Plan more space or a job that moves archive files older than N days elsewhere.", repair=move)
        else:
            self.ok("archive", msg)
        level = arch.get("level", 1)
        if not isinstance(level, int) or not 1 <= level <= 9:
            self.add(WARN, "archive", f"archive.level {level!r} should be 1 to 9 (1 is fastest)", "A03")

        self.check_archive_copy()

    def check_archive_copy(self):
        from . import archive_copy
        try:
            s = archive_copy.settings(self.cfg)
        except FilterError as e:
            self.add(FAIL, "archive", str(e), "A04", "See docs/high-availability.md, One archive for both.")
            return
        if not s:
            return
        t = archive_copy.last(s["dir"])
        if t is None or time.time() - t > 3600:
            self.add(WARN, "archive", f"the archive of the other gateway ({s['host']}) was "
                     + ("never copied" if t is None else f"last copied {_ago(time.time() - t)} ago"), "A05",
                     "Is the other server running? Then see the reason: seqfilter-gate archive-copy "
                     f"{self.cfg_path} (as the user seqfilter). The timer: systemctl enable --now seqfilter-archive-copy.timer")
        else:
            self.ok("archive", f"the archive of the other gateway ({s['host']}) is copied; last {_ago(time.time() - t)} ago")

    def gateway_running(self):
        s = self.load_stats()
        if not s:
            return False
        interval = int(self.sec("stats").get("interval", 10))
        return time.time() - s.get("updated", 0) <= 3 * interval + 10

    def load_stats(self):
        if self.stats is None:
            p = self.sec("stats").get("file")
            try:
                self.stats = json.load(open(p)) if p and os.path.exists(p) else {}
            except (OSError, ValueError):
                self.stats = {}
        return self.stats

    def check_stats(self):
        st = self.sec("stats")
        if not st.get("file"):
            self.add(WARN, "gateway", "no stats file: the gateway cannot be monitored and the console has no data",
                     "G01", "Set stats.file, e.g. /run/seqfilter/stats.json.")
            return
        s = self.load_stats()
        if not s:
            self.add(FAIL, "gateway", f"stats file {st['file']} is missing: the gateway is not running "
                     "(or cannot write the file)", "G02",
                     "Start it (systemctl start seqfilter-gate) and look at its error output "
                     "(journalctl -u seqfilter-gate -n 50).", repair=self.restart_repair())
            return
        interval = int(st.get("interval", 10))
        age = time.time() - s.get("updated", 0)
        if age > 3 * interval + 10:
            self.add(FAIL, "gateway", f"the gateway's stats were last updated {_ago(age)} ago: it has stopped",
                     "G03", "Check journalctl -u seqfilter-gate for the reason, then restart it." +
                     ("" if self.restart_command() else
                      " Setting console.reload_command (e.g. /usr/bin/systemctl restart seqfilter-gate) "
                      "lets the self-repair restart it."),
                     repair=self.restart_repair())
            return
        up = s.get("updated", 0) - s.get("started", 0)
        self.ok("gateway", f"gateway running for {_ago(up)}, {s.get('in_msgs', 0):,} messages received")
        if s.get("ha") == "standby":
            self.ok("gateway", "on standby: the other gateway has the shared address and receives the logs")
        elif s.get("in_msgs", 0) == 0 and up > 300:
            self.add(WARN, "gateway", "no messages received yet", "G04",
                     "Check that the devices send syslog to this server's address and port, and that the "
                     "server's firewall allows it (tcpdump -n port <port> shows if anything arrives).")
        if s.get("siem_lost_msgs"):
            self.add(FAIL, "gateway", f"{s['siem_lost_msgs']:,} messages could not be delivered to the SIEM", "G05",
                     "The SIEM was unreachable long enough for the 64 MB queue to fill. The messages are in "
                     "the archive. Fix the SIEM connection (S04/S05), then re-send them from the archive if needed.")
        if s.get("siem_rejected_msgs"):
            self.add(FAIL, "gateway", f"the SIEM rejected {s['siem_rejected_msgs']:,} messages", "G06",
                     "Look at journalctl -u seqfilter-gate for 'SIEM refused a batch': it shows the SIEM's "
                     "answer (bad token, missing index, mapping error).")
        q = s.get("siem_queue_bytes", 0)
        if q > 8 << 20:
            self.add(WARN, "gateway", f"{q / 1e6:.0f} MB waiting for the SIEM (limit 64 MB)", "G07",
                     "The SIEM is down or slower than the incoming traffic. At 64 MB new messages are lost "
                     "(archive keeps them).")
        if s.get("siem_connected") is False:
            self.add(WARN, "gateway", "the gateway is not connected to the SIEM right now", "G07")
        if s.get("tls_handshake_failures"):
            self.add(WARN, "gateway", f"{s['tls_handshake_failures']:,} TLS connections from senders failed",
                     "G08", "A sender does not trust the gateway's certificate, or (with tls_client_ca) "
                     "a sender has no valid client certificate.")
        if s.get("rejected_senders"):
            self.add(WARN, "gateway", f"{s['rejected_senders']:,} connections or messages came from addresses "
                     "not in input.allow and were refused", "G13",
                     "Either a device is missing from input.allow (add it), or something is trying to send "
                     "logs it should not: tell the security team.")
        if s.get("rate_limited_msgs"):
            self.add(WARN, "gateway", f"{s['rate_limited_msgs']:,} messages were over input.max_rate and went to "
                     "the archive only", "G14",
                     "journalctl -u seqfilter-gate shows which sender. A flood (attack or faulty device) is "
                     "contained; if the sender's normal traffic is that high, raise input.max_rate.")
        src = [x for x in s.get("sources") or [] if isinstance(x, dict)]
        silent = [x for x in src if x.get("state") == "silent"]
        if silent:
            names = ", ".join(f"{x.get('name')} ({_ago(x.get('quiet_seconds', 0))})" for x in silent[:10])
            self.add(FAIL, "gateway", f"{len(silent)} of {len(src)} listed sources send no logs: {names}"
                     + (" ..." if len(silent) > 10 else ""), "G15",
                     "Check that the device is on, its syslog settings, and the network in between. If it is "
                     "often quiet for that long, raise its silent_after; if it is gone, remove it from [[sources]].")
        if s.get("floods"):
            self.add(WARN, "gateway", f"{s['floods']:,} senders are over their limit right now", "G16",
                     "journalctl -u seqfilter-gate shows which (flood-start). The extra messages are in the "
                     "archive only; keep_always messages still reach the SIEM. If that traffic is normal, raise max_rate.")
        if s.get("rollup_full_msgs"):
            self.add(WARN, "gateway", f"{s['rollup_full_msgs']:,} messages were sent one by one, because there were "
                     "too many roll-up groups at the same time", "G17",
                     "Nothing was lost. Use fewer or coarser fields in by (such as srcip without srcport), "
                     "or a shorter window.")
        if s.get("truncated_msgs"):
            self.add(WARN, "gateway", f"{s['truncated_msgs']:,} messages were longer than 64 KB and were cut",
                     "G09", "Usually harmless; if a device sends very long messages, check it is not "
                     "sending several events as one.")

    def check_binary(self):
        b = self.sec("console").get("binary")
        if not b:
            return
        if not os.path.exists(b):
            self.add(FAIL, "gateway", f"gateway program {b} (console.binary) does not exist", "G10",
                     f"Build it: seqfilter-gate build {self.cfg_path} -o {b}", repair=self.rebuild_repair(b))
            return
        if not os.access(b, os.X_OK):
            self.add(FAIL, "gateway", f"gateway program {b} is not executable", "G10", f"chmod 755 {b}",
                     repair=self.rebuild_repair(b))
            return
        if os.path.getmtime(b) + 1 < os.path.getmtime(self.cfg_path):
            self.add(WARN, "gateway", f"the config is newer than the gateway program {b}: rule changes made by "
                     "hand are not in the running program", "G11",
                     f"Rebuild and restart: seqfilter-gate build {self.cfg_path} -o {b} && "
                     "systemctl restart seqfilter-gate", repair=self.rebuild_repair(b))
        else:
            self.ok("gateway", f"gateway program {b} is up to date with the config")

    def check_sign_in(self, c):
        o = c.get("oidc")
        if isinstance(o, dict):
            from .console.oidc import OIDC, OIDCError
            if o.get("client_secret_file"):
                self.file_check("console", o["client_secret_file"], "company sign-in secret file", "K09", secret=True)
            try:
                oidc = OIDC(o)
            except (OIDCError, OSError) as e:
                self.add(FAIL, "console", f"company sign-in (console.oidc): {e}", "K09",
                         "See docs/console.md, Company sign-in, for every setting.")
                oidc = None
            if oidc and not self.offline:
                try:
                    oidc.discovery()
                    oidc.key(None)
                    self.ok("console", f"company sign-in provider {oidc.issuer} answers")
                except OIDCError as e:
                    self.add(FAIL, "console", f"company sign-in provider cannot be reached: {e}", "K09",
                             "Check the issuer address, this server's DNS, proxy and firewall, and console.oidc.ca_file "
                             "for a provider with an internal certificate (AD FS).")
            if oidc and not oidc.require_mfa and not o.get("mfa_enforced_by_provider"):
                self.add(WARN, "console", "company sign-in does not check for multi-factor sign-in", "K08",
                         "Set console.oidc.require_mfa = true if the provider reports 'mfa' in the amr claim "
                         "(AD FS, Okta, Keycloak). Microsoft Entra ID v2.0 tokens do not carry it: enforce MFA with "
                         "a Conditional Access policy for this application, then set "
                         "console.oidc.mfa_enforced_by_provider = true.")
        local = c.get("local_login", "all")
        if local not in ("all", "admins", "none"):
            self.add(FAIL, "console", f"console.local_login {local!r} must be all, admins or none", "K09")
        elif local != "none" and not c.get("require_2fa"):
            self.add(WARN, "console", "console passwords are enough to sign in (no two-factor)", "K08",
                     "Set console.require_2fa = true: users then add a code from an authenticator app. "
                     "With company sign-in, local_login = \"admins\" keeps passwords only for emergency admin accounts.")

    def check_audit_protection(self, c):
        key, fwd = c.get("audit_key_file"), c.get("audit_forward")
        if key and self.file_check("console", key, "audit key file", "K07", secret=True):
            self.ok("console", "audit log entries are signed with a key kept outside the database")
        if fwd:
            u = urlsplit(fwd)
            if u.scheme not in ("tcp", "tls", "udp") or not u.hostname or not u.port:
                self.add(FAIL, "console", f"console.audit_forward {fwd} must be tcp://, tls:// or udp://host:port", "K07")
            else:
                self.ok("console", f"audit log entries are also sent to {fwd}")
                if u.scheme != "tls":
                    self.add(WARN, "console", "audit entries are forwarded without encryption", "K07",
                             "Use tls:// if the receiving system supports it.")
        if not key and not fwd:
            self.add(WARN, "console", "the audit log is only protected by its hash chain: someone who can write "
                     "the database could rebuild it", "K07",
                     "Send every entry to the SIEM (console.audit_forward = \"tls://siem:6514\") and/or sign "
                     "entries (seqfilter-console audit-key /etc/seqfilter/audit.key, then console.audit_key_file).")

    def restart_repair(self):
        cmd = self.restart_command()
        if not cmd:
            return None
        return {"action": "restart", "args": {"command": cmd}, "plan": f"restart the gateway: {cmd}"}

    def rebuild_repair(self, binary):
        cmd = self.restart_command()
        return {"action": "rebuild", "args": {"binary": binary, "restart": cmd},
                "plan": f"rebuild {binary} from the config" + (f", then restart: {cmd}" if cmd else "")}

    def check_service(self):
        """The systemd service should restart the gateway by itself if it ever stops."""
        unit = next((u for u in SERVICE_UNITS if os.path.exists(u)), None)
        if not unit:
            return
        text = open(unit, errors="replace").read()
        dropin = os.path.join(os.path.dirname(unit), "seqfilter-gate.service.d", "restart.conf")
        if os.path.exists(dropin):
            text += open(dropin, errors="replace").read()
        if re.search(r"^\s*Restart\s*=\s*(always|on-failure|on-abnormal)", text, re.M):
            self.ok("gateway", "the service restarts the gateway automatically if it stops")
        else:
            self.add(WARN, "gateway", f"the service {unit} does not restart the gateway if it stops", "G12",
                     "Add Restart=always and RestartSec=2 to the [Service] section, then systemctl daemon-reload.",
                     repair={"action": "service_restart_always", "args": {"dropin": dropin},
                             "plan": f"write {dropin} with Restart=always, RestartSec=2, then systemctl daemon-reload"})

    def check_console(self):
        c = self.cfg.get("console")
        if not isinstance(c, dict):
            return
        from .console.store import RANK, open_store
        data = c.get("data", os.path.join(os.path.dirname(os.path.abspath(self.cfg_path)), "console-data"))
        db = os.path.join(data, "console.db")
        if not os.path.exists(db):
            self.add(WARN, "console", f"no console database in {data} yet", "K01",
                     "Create the first users: seqfilter-console user add NAME --role admin --config "
                     f"{self.cfg_path}")
        elif not os.access(data, os.W_OK):
            self.add(FAIL, "console", f"console data directory {data} is not writable by user {_user()}", "K01")
        else:
            try:
                store = open_store(self.cfg, self.cfg_path)
                ok, n, broken = store.verify_audit()
                users = [u for u in store.users() if not u.get("disabled")]
            except Exception as e:
                self.add(FAIL, "console", f"console database cannot be read: {e}", "K01")
            else:
                if ok:
                    self.ok("console", f"audit log intact ({n} entr{'y' if n == 1 else 'ies'})")
                else:
                    self.add(FAIL, "console", f"audit log has been altered: entry {broken} is missing or does not match the chain",
                             "K02", "Someone changed or deleted rows in console.db. Keep a copy of the file for "
                             "investigation and report it to the security team.")
                approvers = [u for u in users if RANK[u["role"]] >= RANK["approver"]]
                editors = [u for u in users if RANK[u["role"]] >= RANK["editor"]]
                if not approvers or len(editors) < 2:
                    self.add(WARN, "console", "rule changes cannot be approved: four-eyes approval needs an "
                             "editor and a different approver (or two approvers)", "K03",
                             "seqfilter-console user add NAME --role approver --config " + self.cfg_path)
        self.check_audit_protection(c)
        self.check_sign_in(c)
        sample = c.get("sample")
        if sample and not os.path.exists(sample):
            self.add(WARN, "console", f"console.sample {sample} does not exist", "K04",
                     "Rule tests fall back to the newest archive file; point console.sample to a log file "
                     "or remove the setting.")
        elif not sample and not self.sec("archive").get("dir"):
            self.add(WARN, "console", "no sample for rule tests (no console.sample and no archive)", "K04")
        bind = c.get("bind", "127.0.0.1")
        if c.get("tls_cert"):
            self.cert_check("console", c["tls_cert"], c.get("tls_key"))
        elif bind not in ("127.0.0.1", "::1", "localhost"):
            self.add(WARN, "console", f"console listens on {bind} without TLS: passwords cross the network "
                     "in clear text", "K05", "Set console.tls_cert and console.tls_key.")
        if c.get("reload_command"):
            exe = _first_word(c["reload_command"])
            if exe and not shutil.which(exe) and not os.access(exe, os.X_OK):
                self.add(FAIL, "console", f"console.reload_command: {exe} not found", "K06",
                         "Approved rule changes would be saved but not loaded. Use a full path, "
                         "e.g. /usr/bin/systemctl restart seqfilter-gate.")


# ------------------------------------------------------------------ output
def summary(results):
    fails = sum(r.level == FAIL for r in results)
    warns = sum(r.level == WARN for r in results)
    return fails, warns


def render(results, cfg_path, color=False):
    c = {FAIL: "\033[31m", WARN: "\033[33m", OK: "\033[32m", INFO: "\033[36m"} if color else {}
    end = "\033[0m" if color else ""
    out = [f"seqfilter-gate self-check   {cfg_path}   {time.strftime('%Y-%m-%d %H:%M')}   version {__version__}", ""]
    for r in results:
        tag = f"{c.get(r.level, '')}{r.level:<4}{end}"
        code = r.code if r.level in (FAIL, WARN) else ""
        out.append(f"  {tag}  {code:<4} {r.area:<8} {r.message}")
        if r.fix and r.level in (FAIL, WARN):
            for i, line in enumerate(_wrap(r.fix, 80)):
                out.append(f"{'':21}{'-> ' if i == 0 else '   '}{line}")
        if r.repair and r.level in (FAIL, WARN):
            out.append(f"{'':21}   can be repaired with --fix: {r.repair['plan']}")
    fails, warns = summary(results)
    out.append("")
    if fails:
        out.append(f"{fails} problem{'s' * (fails != 1)}, {warns} warning{'s' * (warns != 1)}. "
                   f"Read the section with the same code in the troubleshooting manual ({MANUAL}).")
    elif warns:
        out.append(f"No problems, {warns} warning{'s' * (warns != 1)}. Codes are explained in {MANUAL}.")
    n = sum(1 for r in results if r.repair)
    if n:
        out.append(f"{n} of them can be repaired: run again with --fix (each repair is shown and needs a yes).")
    else:
        out.append("Everything looks fine.")
    return "\n".join(out)


def redacted_config(path):
    """The config text with anything that looks like a secret replaced."""
    text = open(path, encoding="utf-8", errors="replace").read()
    pat = re.compile(r'^(\s*[A-Za-z0-9_.]*(password|secret|token|apikey|api_key)[A-Za-z0-9_.]*\s*=\s*).*$',
                     re.I | re.M)
    return pat.sub(r'\1"(removed)"', text)


def bundle(cfg_path, results, out_path):
    """A tar.gz with what support needs, and no secrets or log contents."""
    d = Doctor(cfg_path)
    try:
        from .gate import load_config
        d.cfg = load_config(cfg_path)[0]
    except Exception:
        pass
    files = {
        "self-check.txt": render(results, cfg_path),
        "self-check.json": json.dumps([asdict(r) for r in results], indent=2),
        "config-redacted.toml": redacted_config(cfg_path) if os.path.exists(cfg_path) else "",
        "system.txt": "\n".join([
            f"seqfilter {__version__}", f"python {sys.version.split()[0]}", platform.platform(),
            f"user {_user()}", f"time {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
            f"cpus {os.cpu_count()}", _meminfo()]),
    }
    sp = d.sec("stats").get("file")
    if sp and os.path.exists(sp):
        files["stats.json"] = open(sp).read()
    try:
        r = subprocess.run(["journalctl", "-u", "seqfilter-gate", "-n", "300", "--no-pager", "-o", "short-iso"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            # the gateway logs only its own errors, never message contents
            files["journal.txt"] = r.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    with tarfile.open(out_path, "w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"seqfilter-diagnostics/{name}")
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o644
            tar.addfile(info, io.BytesIO(data))
    return out_path, sorted(files)


# ------------------------------------------------------------------ small helpers
def _user():
    try:
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        return str(os.getuid()) if hasattr(os, "getuid") else "?"


def _service_can_bind_low_ports():
    for unit in SERVICE_UNITS:
        try:
            if re.search(r"^\s*AmbientCapabilities\s*=.*CAP_NET_BIND_SERVICE", open(unit).read(), re.M):
                return True
        except OSError:
            pass
    return False


def _try_bind(host, port, udp):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    try:
        if not udp:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        return None
    except PermissionError:
        return "denied"
    except OSError as e:
        return "in use" if e.errno in (98, 48, 10048) else (e.strerror or str(e))
    finally:
        s.close()


def _days_left(cert):
    try:
        info = ssl._ssl._test_decode_cert(cert)      # stdlib; reads the first certificate in a PEM file
        return int((ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) // 86400)
    except Exception:
        return None


def _bytes_last_day(d):
    cutoff, total = time.time() - 86400, 0
    for root, _, names in os.walk(d):
        for n in names:
            try:
                st = os.stat(os.path.join(root, n))
            except OSError:
                continue
            if st.st_mtime >= cutoff:
                total += st.st_size
    return total


def _http(sock, method, path, host, auth, body):
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: seqfilter-doctor\r\n"
    if auth:
        head += f"Authorization: {auth}\r\n"
    if body is not None:
        head += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
    try:
        sock.settimeout(TIMEOUT)
        sock.sendall(head.encode() + b"\r\n" + (body or b""))
        data = b""
        while len(data) < 65536:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
    except OSError as e:
        return None, str(e)
    m = re.match(rb"HTTP/\d\.\d (\d{3})", data)
    if not m:
        return None, data[:120].decode("latin-1") or "connection closed without an answer"
    return int(m.group(1)), data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")


def _ago(seconds):
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def _wrap(text, width):
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    return lines + ([cur] if cur else [])


def _meminfo():
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal"):
                return line.strip()
    except OSError:
        pass
    return ""


def _first_word(cmd):
    try:
        import shlex
        parts = shlex.split(cmd)
        return parts[0] if parts else ""
    except ValueError:
        return ""


def main(cfg_path, offline=False, as_json=False, bundle_path=None):
    results = Doctor(cfg_path, offline).run()
    if as_json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        print(render(results, cfg_path, color=sys.stdout.isatty()))
    if bundle_path:
        path, names = bundle(cfg_path, results, bundle_path)
        print(f"\ndiagnostics bundle written to {path} ({', '.join(names)}).\n"
              "It contains no passwords, keys or log messages; e-mail it to support if you need help.",
              file=sys.stderr if as_json else sys.stdout)
    fails, warns = summary(results)
    return 2 if fails else 1 if warns else 0
