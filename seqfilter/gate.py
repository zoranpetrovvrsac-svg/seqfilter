"""seqfilter-gate: a log gateway in front of a SIEM.

Security devices send syslog to the gateway. Each message is routed by two rules:

    keep_always   events that must reach the SIEM whatever else is configured
    drop          noise that does not need to be in the SIEM

A message goes to the SIEM if it matches keep_always, or if it does not match drop.
Every message (or only the dropped ones) is also written to a compressed archive, so
nothing is lost: the archive keeps the full record at a fraction of SIEM cost.

    seqfilter-gate check  gate.toml sample.log   # what would go where, per rule
    seqfilter-gate build  gate.toml -o gate      # standalone program for production
    seqfilter-gate run    gate.toml              # build if needed and run
    seqfilter-gate report gate.toml              # volumes and estimated savings
    seqfilter-gate doctor gate.toml              # self-check: what is wrong and how to fix it
    seqfilter-gate doctor gate.toml --fix        # ... and offer safe repairs, one by one
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from importlib import resources

from . import rollup
from .core import Filter, FilterError, cache_dir, find_compiler

FORMATS = ("kv", "cef", "json", "csv")


def load_config(path):
    try:
        import tomllib
    except ImportError:                      # Python < 3.11
        try:
            import tomli as tomllib
        except ImportError:
            raise FilterError("reading the config needs Python 3.11+ or `pip install tomli`")
    with open(path, "rb") as fh:
        cfg = tomllib.load(fh)
    inp = cfg.get("input", {})
    fmt = inp.get("format", "kv")
    if fmt not in FORMATS:
        raise FilterError(f"input.format must be one of {', '.join(FORMATS)}")
    rules = cfg.get("rules", {})
    keep = (rules.get("keep_always") or "").strip()
    drop = (rules.get("drop") or "").strip()
    if not drop:
        raise FilterError("rules.drop is empty: without it everything goes to the SIEM")
    return cfg, fmt, keep, drop


def routing_expression(keep, drop):
    """True = send to the SIEM."""
    return f"({keep}) OR NOT ({drop})" if keep else f"NOT ({drop})"


def make_filter(cfg, fmt, expr):
    inp = cfg.get("input", {})
    types = cfg.get("types", {})
    if fmt == "csv":
        cols = inp.get("columns")
        if not cols:
            raise FilterError("input.format = 'csv' needs input.columns = [...]")
        return Filter(expr, cols, delimiter=inp.get("delimiter", ","), types=types,
                      has_header=False)
    return Filter(expr, fmt=fmt, types=types)


def gate_source(filt, rules_c=""):
    runtime = resources.files(__package__).joinpath("gate.c.in").read_text()
    return filt.filter_c + "\n" + rules_c + "\n" + runtime


def rule_counters(cfg, fmt, drop):
    """C for the per-drop-rule counters (see rulecount.py); empty when they cannot be made."""
    from . import rulecount
    try:
        src, _ = rulecount.c_source(drop, lambda e: make_filter(cfg, fmt, e).filter_c)
        return src
    except FilterError:
        return ""   # a part that does not compile alone: the gateway still works, without counts


def keep_matcher(cfg, fmt, keep):
    """C for keep_always alone (sfk_match): these messages have a rate limit of their own."""
    if not keep or not (cfg.get("input", {}).get("max_rate") or any(s["max_rate"] for s in sources(cfg))):
        return ""
    c = re.sub(r"\bsf_", "sfk_", make_filter(cfg, fmt, keep).filter_c)
    return re.sub(r"\bSF_", "SFK_", c) + "\n#define SF_HAS_KEEP 1\n"


def sources(cfg):
    """The [[sources]] tables, checked: [{name, address: [...], silent_after, max_rate}]."""
    src = cfg.get("sources") or []
    src = [src] if isinstance(src, dict) else src
    if not isinstance(src, list) or not all(isinstance(s, dict) for s in src):
        raise FilterError("[[sources]] must be tables, each with name and address")
    out, names = [], set()
    for i, s in enumerate(src, 1):
        name = s.get("name")
        if not isinstance(name, str) or not name.strip():
            raise FilterError(f"[[sources]] number {i} has no name")
        unknown = set(s) - {"name", "address", "silent_after", "max_rate"}
        if unknown:
            raise FilterError(f"source {name!r}: unknown setting {', '.join(sorted(unknown))}")
        if name in names:
            raise FilterError(f"two [[sources]] have the name {name!r}")
        names.add(name)
        addr = s.get("address") or []
        addr = [addr] if isinstance(addr, str) else addr
        try:
            nets = [str(ipaddress.ip_network(a, strict=False)) for a in addr if isinstance(a, str)]
        except ValueError as e:
            raise FilterError(f"source {name!r}: {e}")
        if not nets or len(nets) != len(addr):
            raise FilterError(f"source {name!r}: address must be an address or network, or a list of them")
        silent, rate = s.get("silent_after", 0), s.get("max_rate", 0)
        if isinstance(silent, bool) or not isinstance(silent, int) or not (silent == 0 or 5 <= silent <= 31 * 86400):
            raise FilterError(f"source {name!r}: silent_after must be whole seconds, from 5 to 31 days (0: not watched)")
        if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 <= rate < 1e9:
            raise FilterError(f"source {name!r}: max_rate must be a positive number of messages per second")
        out.append({"name": name, "address": nets, "silent_after": silent, "max_rate": rate})
    return out


def ha_address(cfg):
    """[ha] address: the address two gateways share, checked; None without [ha]."""
    ha = cfg.get("ha")
    if ha is None:
        return None
    if not isinstance(ha, dict) or not isinstance(ha.get("address"), str):
        raise FilterError('[ha] needs address = "the address both gateways share"')
    if set(ha) - {"address"}:
        raise FilterError(f"[ha]: unknown setting {', '.join(sorted(set(ha) - {'address'}))}")
    try:
        return str(ipaddress.ip_address(ha["address"].partition("/")[0]))
    except ValueError as e:
        raise FilterError(f"[ha] address: {e}")


def extension_c(cfg, fmt, cfg_path=None):
    """C from installed extensions (see ext.py); empty without any."""
    from . import ext
    return "".join(src for _, src in ext.call("c_source", cfg, fmt, cfg_path,
                                               lambda e: make_filter(cfg, fmt, e).filter_c) if src)


def normalizer(cfg, fmt, cfg_path=None):
    """C for [normalize] (see normalize.py); empty without it."""
    from . import normalize
    spec = normalize.load(cfg, fmt, os.path.dirname(os.path.abspath(cfg_path)) if cfg_path else None)
    return spec.c_source() if spec else ""


def normalize_preview(cfg_path, sample, limit=20):
    """Sample lines bound for the SIEM, rewritten by [normalize], with the size change."""
    from . import normalize
    from .transform import Transform
    cfg, fmt, keep, drop = load_config(cfg_path)
    spec = normalize.load(cfg, fmt, os.path.dirname(os.path.abspath(cfg_path)))
    if not spec:
        raise FilterError("the config has no [normalize] section")
    routed = make_filter(cfg, fmt, routing_expression(keep, drop))
    from . import ref
    tf = Transform.from_config(cfg)
    with open(sample, "rb") as fh:
        lines = [l.rstrip(b"\r\n") for l in fh if l.strip()]
    out, before, after, shown, n = [], 0, 0, 0, 0
    for line in lines:
        row = (ref.JsonRow(line, routed.columns) if fmt == "json" else
               ref.KeyedRow((ref.kv_pairs if fmt == "kv" else ref.cef_pairs)(line), routed.columns))
        if not ref.matches(routed.terms, row):
            continue
        t = tf.apply(line) if tf.active else line
        nz = spec.apply(t)
        n += 1; before += len(t) + 1; after += len(nz) + 1
        if shown < limit:
            out += [line.decode("utf-8", "replace"), "  -> " + nz.decode("utf-8", "replace"), ""]
            shown += 1
    if not n:
        return "no line in the sample goes to the SIEM"
    out.append(f"{n} lines to the SIEM: {before:,} bytes as sent, {after:,} bytes as {spec.schema.upper()} "
               f"({(after - before) * 100 / before:+.0f}%)")
    return "\n".join(out)


def build(cfg_path, out=None, cc=None, static=True):
    cfg, fmt, keep, drop = load_config(cfg_path)
    filt = make_filter(cfg, fmt, routing_expression(keep, drop))
    src = gate_source(filt, rule_counters(cfg, fmt, drop) + keep_matcher(cfg, fmt, keep) + normalizer(cfg, fmt, cfg_path)
                      + rollup.c_source(cfg, fmt) + extension_c(cfg, fmt, cfg_path))
    cc = find_compiler(cc)
    key = hashlib.sha256((cc + str(static) + src).encode()).hexdigest()[:20]
    exe = cache_dir() / f"gate_{key}"
    if not exe.exists():
        cfile = cache_dir() / f"gate_{key}.c"
        cfile.write_text(src)
        tmp = cache_dir() / f"gate_{key}.{os.getpid()}.tmp"
        attempts = []
        if static:
            attempts.append(["-O2", "-static", "-pthread", "-o", str(tmp), str(cfile),
                             "-lssl", "-lcrypto", "-lz", "-ldl"])
        extra = []
        if sys.platform == "darwin":       # Homebrew keeps OpenSSL out of the default paths
            for pre in ("/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3",
                        "/opt/homebrew/opt/openssl", "/usr/local/opt/openssl"):
                if os.path.exists(os.path.join(pre, "include", "openssl", "ssl.h")):
                    extra = [f"-I{pre}/include", f"-L{pre}/lib"]
                    break
        attempts.append(["-O2", "-pthread", *extra, "-o", str(tmp), str(cfile), "-lssl", "-lcrypto", "-lz"])
        err = ""
        for flags in attempts:
            r = subprocess.run([cc, *flags], capture_output=True, text=True)
            if r.returncode == 0:
                break
            err = r.stderr
        else:
            raise FilterError(f"compiling the gateway failed (are zlib and OpenSSL development "
                              f"files installed?):\n{err}")
        os.replace(tmp, exe)
    if out:
        # write next to the target and rename: works even while the old program is running
        tmp_out = f"{out}.{os.getpid()}.new"
        shutil.copyfile(exe, tmp_out)
        os.chmod(tmp_out, 0o755)  # nosec B103 - the compiled gate binary must be executable
        os.replace(tmp_out, out)
        return out, filt
    return str(exe), filt


def siem_outputs(cfg):
    """[siem] first, then each [[outputs]] table: every destination the gateway sends to."""
    outs = []
    if (cfg.get("siem") or {}).get("url"):
        outs.append(cfg["siem"])
    extra = cfg.get("outputs") or []
    if isinstance(extra, dict):
        extra = [extra]
    outs += [o for o in extra if isinstance(o, dict) and o.get("url")]
    return outs


def run_args(cfg):
    inp, arch, stats = (cfg.get(k, {}) for k in ("input", "archive", "stats"))
    args = []
    if inp.get("udp"):
        args += ["--udp", str(inp["udp"])]
    if inp.get("tcp"):
        args += ["--tcp", str(inp["tcp"])]
    if inp.get("bind"):
        args += ["--bind", inp["bind"]]
    allow = inp.get("allow") or []
    for net in ([allow] if isinstance(allow, str) else allow):
        args += ["--allow", str(net)]
    if inp.get("max_rate"):
        args += ["--max-rate", str(inp["max_rate"])]
    for s in sources(cfg):
        args += ["--source", f"{','.join(s['address'])}|{s['silent_after']}|{s['max_rate']}|{s['name']}"]
    if ha_address(cfg):
        args += ["--ha-address", ha_address(cfg)]
    if inp.get("tls_port"):
        args += ["--tls-port", str(inp["tls_port"]), "--tls-cert", inp.get("tls_cert", ""),
                 "--tls-key", inp.get("tls_key", "")]
        if inp.get("tls_client_ca"):
            args += ["--tls-client-ca", inp["tls_client_ca"]]
    for out in siem_outputs(cfg):
        args += ["--siem", out["url"], "--siem-type", out.get("type", "syslog")]
        for key, opt in (("auth_file", "--siem-auth-file"), ("ca_file", "--siem-ca"),
                         ("cert_file", "--siem-cert"), ("key_file", "--siem-key"),
                         ("index", "--siem-index"), ("sourcetype", "--siem-sourcetype"),
                         ("batch_bytes", "--siem-batch-bytes"), ("flush_ms", "--siem-flush-ms")):
            if out.get(key) is not None:
                args += [opt, str(out[key])]
        if out.get("verify") is False:
            args.append("--siem-insecure-skip-verify")
        if out.get("what", "filtered") != "filtered":
            args += ["--siem-what", str(out["what"])]
        if out.get("raw"):
            args.append("--siem-raw")
    args += ["--format", cfg.get("input", {}).get("format", "kv")]
    tf = cfg.get("transform", {}) or {}
    for key, opt in (("remove", "--remove"), ("mask", "--mask")):
        vals = tf.get(key) or []
        for v in ([vals] if isinstance(vals, str) else vals):
            args += [opt, str(v)]
    if tf.get("mask_card_numbers"):
        args.append("--mask-card-numbers")
    if tf.get("mask_key_file"):
        args += ["--mask-key-file", tf["mask_key_file"]]
    if arch.get("dir"):
        args += ["--archive", arch["dir"], f"--archive-what={arch.get('what', 'all')}",
                 "--archive-level", str(arch.get("level", 1))]
    if stats.get("file"):
        args += ["--stats", stats["file"], "--stats-interval", str(stats.get("interval", 10))]
    return args


def route_sample(cfg, fmt, keep, drop, data, show=5, lines_too=False):
    """Route sample lines with the compiled rules; per-rule counts and examples."""
    f_keep = make_filter(cfg, fmt, keep) if keep.strip() else None
    f_drop = make_filter(cfg, fmt, drop)
    if not data.endswith(b"\n"):
        data += b"\n"
    lines = [l for l in data.split(b"\n") if l.strip()]
    keep_set = set(f_keep.filter_bytes(data).split(b"\n")) if f_keep else set()
    drop_set = set(f_drop.filter_bytes(data).split(b"\n"))
    to_siem = [l for l in lines if l in keep_set or l not in drop_set]
    saved = [l for l in lines if l in drop_set and l not in keep_set]
    rescued = [l for l in lines if l in drop_set and l in keep_set]
    total_bytes = sum(len(l) + 1 for l in lines)
    siem_bytes = sum(len(l) + 1 for l in to_siem)
    ex = lambda group: [l.decode("utf-8", "replace")[:300] for l in group[:show]]
    return {"messages": len(lines), "bytes": total_bytes,
            "to_siem": len(to_siem), "to_siem_bytes": siem_bytes,
            "kept_out": len(saved), "rescued": len(rescued),
            "share_kept_out": 1 - siem_bytes / total_bytes if total_bytes else 0.0,
            "examples_kept_out": ex(saved), "examples_rescued": ex(rescued),
            "examples_to_siem": ex(to_siem), **({"lines_to_siem": to_siem} if lines_too else {})}


def check(cfg_path, sample, show=3):
    """Route a sample file and report per rule (no network)."""
    cfg, fmt, keep, drop = load_config(cfg_path)
    r = route_sample(cfg, fmt, keep, drop, open(sample, "rb").read(), show, lines_too=True)
    out = [f"sample: {r['messages']} messages, {r['bytes'] / 1e6:.2f} MB",
           f"to the SIEM: {r['to_siem']} messages ({100 * r['to_siem_bytes'] / max(r['bytes'], 1):.1f}% of the bytes)",
           f"kept out of the SIEM (archive only): {r['kept_out']} messages",
           f"matched drop but kept by keep_always: {r['rescued']} messages"]
    for roll, n, groups in rollup.sample_groups(cfg, fmt, r["lines_to_siem"]):
        out.append(f"roll-up {roll['name']!r}: {n} of the messages to the SIEM match, in {groups} "
                   f"group{'s' * (groups != 1)}; each group sends the first {roll['first']} and one summary "
                   f"every {roll['window']} seconds")
    for title, key in (("examples kept out of the SIEM:", "examples_kept_out"),
                       ("examples rescued by keep_always:", "examples_rescued")):
        if r[key]:
            out.append(title)
            out += ["  " + l[:160] for l in r[key]]
    return "\n".join(out)


def rewrite_rules(text, keep, drop):
    """The config text with its [rules] section replaced (other sections untouched)."""
    for rule in (keep, drop):
        if "\'\'\'" in rule:
            raise FilterError("a rule cannot contain three single quotes in a row")
    block = f"[rules]\nkeep_always = \'\'\'\n{keep.strip()}\n\'\'\'\ndrop = \'\'\'\n{drop.strip()}\n\'\'\'\n"
    lines = text.splitlines(keepends=True)
    start = next((i for i, l in enumerate(lines) if l.strip() == "[rules]"), None)
    if start is None:
        return text.rstrip("\n") + "\n\n" + block
    end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
    return "".join(lines[:start]) + block + ("\n" if end < len(lines) else "") + "".join(lines[end:])


def report(cfg_path):
    cfg, *_ = load_config(cfg_path)
    stats = cfg.get("stats", {})
    path = stats.get("file")
    if not path or not os.path.exists(path):
        raise FilterError("no stats file yet (stats.file in the config; is the gateway running?)")
    s = json.load(open(path))
    hours = max((s["updated"] - s["started"]) / 3600, 1e-9)
    gb_in, gb_siem = s["in_bytes"] / 1e9, s["siem_bytes"] / 1e9
    price = stats.get("price_per_gb")
    lines = [f"running for {hours:.2f} h",
             f"received   {s['in_msgs']:>14,} messages  {gb_in:10.3f} GB",
             f"to SIEM    {s['siem_msgs']:>14,} messages  {gb_siem:10.3f} GB",
             f"kept out   {s['dropped_msgs']:>14,} messages  {s['dropped_bytes'] / 1e9:10.3f} GB "
             f"({100 * (1 - gb_siem / gb_in) if gb_in else 0:.1f}% less SIEM volume)"]
    if s.get("rolled_up_msgs"):
        lines.append(f"rolled up  {s['rolled_up_msgs']:>14,} messages  {s['rolled_up_bytes'] / 1e9:10.3f} GB "
                     f"into {s.get('summary_msgs', 0):,} summaries")
    if s.get("siem_lost_msgs"):
        lines.append(f"WARNING: {s['siem_lost_msgs']} messages could not be delivered to the SIEM")
    if s.get("siem_rejected_msgs"):
        lines.append(f"WARNING: the SIEM rejected {s['siem_rejected_msgs']} messages")
    if price and hours < 1:
        lines.append("SIEM volume avoided per day and per year: shown after one hour of running")
    elif price:
        per_day = (gb_in - gb_siem) / hours * 24
        lines.append(f"SIEM volume avoided: {per_day:.2f} GB/day = about {per_day * price * 365:,.0f} "
                     f"per year at {price} per GB")
    dr = s.get("drop_rules") or []
    if dr:
        every = s.get("drop_rules_checked_one_in") or 1
        lines += ["", "kept out, per drop rule" + (f" (split from 1 in {every} dropped messages; totals exact)"
                                                   if every > 1 else "") + ":"]
        for x in sorted(dr, key=lambda x: -x["bytes"]):
            share = 100 * x["bytes"] / s["dropped_bytes"] if s["dropped_bytes"] else 0
            lines.append(f"  {('#' + str(x['rule'])) if x['rule'] else '  ':>4}  {x['bytes'] / 1e9:10.3f} GB "
                         f"{share:5.1f}%  {x['label']}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="seqfilter-gate", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="show how a sample log file would be routed")
    c.add_argument("config"); c.add_argument("sample")
    nz = sub.add_parser("normalize", help="show sample lines as the SIEM receives them with [normalize] (OCSF or ECS)")
    nz.add_argument("config"); nz.add_argument("sample")
    nz.add_argument("--limit", type=int, default=20, help="lines to show (default 20)")
    b = sub.add_parser("build", help="compile a standalone gateway program")
    b.add_argument("config"); b.add_argument("-o", "--output", default="seqfilter-gate-bin")
    b.add_argument("--no-static", action="store_true", help="link dynamically")
    r = sub.add_parser("run", help="build if needed and run the gateway")
    r.add_argument("config")
    r.add_argument("--in", dest="infile", help="route this file (or -) and exit, instead of listening")
    tr = sub.add_parser("trial", help="measure the saving on a copy of the logs, sending nothing anywhere")
    tr.add_argument("config")
    tr.add_argument("--in", dest="infiles", nargs="+", help="exported log files to read, instead of listening")
    tr.add_argument("--dir", help="where to keep the results (default: [trial] dir or ./seqfilter-trial)")
    tr.add_argument("--days", type=float, help="with --in: how many days the files cover (for per-day and per-year figures)")
    trr = sub.add_parser("trial-report", help="the trial report, from its results folder")
    trr.add_argument("dir")
    ac = sub.add_parser("archive-copy", help="fetch what is new in the other gateway's archive (archive.copy_from)")
    ac.add_argument("config")
    p = sub.add_parser("report", help="volumes and savings from the stats file")
    p.add_argument("config")
    d = sub.add_parser("doctor", help="self-check of the installation, with fixes for each problem")
    d.add_argument("config")
    d.add_argument("--offline", action="store_true", help="do not connect to the SIEM")
    d.add_argument("--json", action="store_true", help="results as JSON (for monitoring)")
    d.add_argument("--bundle", metavar="FILE.tar.gz", help="also write a diagnostics bundle for support")
    d.add_argument("--fix", action="store_true", help="offer safe repairs for what it finds, one by one")
    d.add_argument("--yes", action="store_true", help="with --fix: apply every offered repair without asking")
    sub.add_parser("packs", help="list the ready rule packs (FortiGate, Palo Alto, Check Point, Cisco, Windows, Linux)")
    i = sub.add_parser("init", help="write a starting config from a rule pack")
    i.add_argument("config", help="file to write (refuses to overwrite)")
    i.add_argument("--pack", required=True, help="pack name, see `seqfilter-gate packs`")
    for s in (b, r):
        s.add_argument("--cc", help="C compiler")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            print(check(a.config, a.sample))
        elif a.cmd == "normalize":
            print(normalize_preview(a.config, a.sample, a.limit))
        elif a.cmd == "build":
            out, filt = build(a.config, a.output, a.cc, static=not a.no_static)
            cfg = load_config(a.config)[0]
            print(f"built {out}\nrun it with:\n  {shlex.join([os.path.abspath(out)] + run_args(cfg))}")
        elif a.cmd == "run":
            exe, _ = build(a.config, None, a.cc)
            cfg = load_config(a.config)[0]
            args = run_args(cfg)
            if a.infile:
                args = [x for x in args if x not in ()] + ["--in", a.infile]
                args = _strip_listeners(args)
            os.execv(exe, [exe] + args)
        elif a.cmd == "archive-copy":
            from . import archive_copy
            n, size = archive_copy.copy(load_config(a.config)[0])
            print(f"{n} file{'s' * (n != 1)} with something new, {size:,} bytes copied")
        elif a.cmd == "report":
            print(report(a.config))
        elif a.cmd == "trial":
            from . import trial
            print(trial.run(a.config, a.infiles, a.dir, days=a.days))
        elif a.cmd == "trial-report":
            from . import trial
            print(trial.report(a.dir))
        elif a.cmd == "packs":
            from . import packs
            print(packs.listing())
        elif a.cmd == "init":
            from . import packs
            text = packs.config_text(a.pack)
            try:
                with open(a.config, "x") as fh:
                    fh.write(text)
            except FileExistsError:
                raise FilterError(f"{a.config} exists; to use a pack's rules in an existing config, "
                                  "copy its [rules] or use the console's Rules page")
            print(f"wrote {a.config} (pack {a.pack}); next: seqfilter-gate check {a.config} sample.log")
        elif a.cmd == "doctor":
            if a.fix:
                from . import repair
                return repair.fix(a.config, a.yes, a.offline)
            from . import doctor
            return doctor.main(a.config, a.offline, a.json, a.bundle)
    except FilterError as e:
        print(f"seqfilter-gate: {e}", file=sys.stderr)
        return 2
    return 0


def _strip_listeners(args):
    out, skip = [], False
    for i, x in enumerate(args):
        if skip:
            skip = False
            continue
        if x in ("--udp", "--tcp", "--bind", "--tls-port", "--tls-cert", "--tls-key", "--tls-client-ca",
                 "--allow", "--max-rate", "--source", "--ha-address"):
            skip = True
            continue
        out.append(x)
    return out


if __name__ == "__main__":
    sys.exit(main())
