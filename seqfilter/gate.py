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
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from importlib import resources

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


def gate_source(filt):
    runtime = resources.files(__package__).joinpath("gate.c.in").read_text()
    return filt.filter_c + "\n" + runtime


def build(cfg_path, out=None, cc=None, static=True):
    cfg, fmt, keep, drop = load_config(cfg_path)
    filt = make_filter(cfg, fmt, routing_expression(keep, drop))
    src = gate_source(filt)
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
        attempts.append(["-O2", "-pthread", "-o", str(tmp), str(cfile), "-lssl", "-lcrypto", "-lz"])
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
        shutil.copyfile(exe, out)
        os.chmod(out, 0o755)
        return out, filt
    return str(exe), filt


def run_args(cfg):
    inp, siem, arch, stats = (cfg.get(k, {}) for k in ("input", "siem", "archive", "stats"))
    args = []
    if inp.get("udp"):
        args += ["--udp", str(inp["udp"])]
    if inp.get("tcp"):
        args += ["--tcp", str(inp["tcp"])]
    if inp.get("bind"):
        args += ["--bind", inp["bind"]]
    if inp.get("tls_port"):
        args += ["--tls-port", str(inp["tls_port"]), "--tls-cert", inp.get("tls_cert", ""),
                 "--tls-key", inp.get("tls_key", "")]
        if inp.get("tls_client_ca"):
            args += ["--tls-client-ca", inp["tls_client_ca"]]
    if siem.get("url"):
        args += ["--siem", siem["url"], "--siem-type", siem.get("type", "syslog")]
    for key, opt in (("auth_file", "--siem-auth-file"), ("ca_file", "--siem-ca"),
                     ("cert_file", "--siem-cert"), ("key_file", "--siem-key"),
                     ("index", "--siem-index"), ("sourcetype", "--siem-sourcetype"),
                     ("batch_bytes", "--siem-batch-bytes"), ("flush_ms", "--siem-flush-ms")):
        if siem.get(key) is not None:
            args += [opt, str(siem[key])]
    if siem.get("verify") is False:
        args.append("--siem-insecure-skip-verify")
    if arch.get("dir"):
        args += ["--archive", arch["dir"], f"--archive-what={arch.get('what', 'all')}",
                 "--archive-level", str(arch.get("level", 1))]
    if stats.get("file"):
        args += ["--stats", stats["file"], "--stats-interval", str(stats.get("interval", 10))]
    return args


def check(cfg_path, sample, show=3):
    """Route a sample file with the reference evaluator and report per rule (no network)."""
    from . import ref
    cfg, fmt, keep, drop = load_config(cfg_path)
    f_keep = make_filter(cfg, fmt, keep) if keep else None
    f_drop = make_filter(cfg, fmt, drop)
    data = open(sample, "rb").read()

    def matches_of(filt):
        if fmt == "csv":
            got = filt.filter_bytes(data)
        else:
            got = filt.filter_bytes(data if data.endswith(b"\n") else data + b"\n")
        return got

    lines = [l for l in data.split(b"\n") if l.strip()]
    total = len(lines)
    tot_bytes = sum(len(l) + 1 for l in lines)
    keep_set = set(matches_of(f_keep).split(b"\n")) if f_keep else set()
    drop_set = set(matches_of(f_drop).split(b"\n"))
    to_siem = [l for l in lines if l in keep_set or l not in drop_set]
    saved = [l for l in lines if l in drop_set and l not in keep_set]
    rescued = [l for l in lines if l in drop_set and l in keep_set]
    sb = sum(len(l) + 1 for l in to_siem)
    out = [f"sample: {total} messages, {tot_bytes / 1e6:.2f} MB",
           f"to the SIEM: {len(to_siem)} messages ({100 * sb / max(tot_bytes, 1):.1f}% of the bytes)",
           f"kept out of the SIEM (archive only): {len(saved)} messages",
           f"matched drop but kept by keep_always: {len(rescued)} messages"]
    for title, group in (("examples kept out of the SIEM:", saved), ("examples rescued by keep_always:", rescued)):
        if group:
            out.append(title)
            out += ["  " + l.decode("utf-8", "replace")[:160] for l in group[:show]]
    return "\n".join(out)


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
    if s.get("siem_lost_msgs"):
        lines.append(f"WARNING: {s['siem_lost_msgs']} messages could not be delivered to the SIEM")
    if s.get("siem_rejected_msgs"):
        lines.append(f"WARNING: the SIEM rejected {s['siem_rejected_msgs']} messages")
    if price:
        per_day = (gb_in - gb_siem) / hours * 24
        lines.append(f"SIEM volume avoided: {per_day:.2f} GB/day = about {per_day * price * 365:,.0f} "
                     f"per year at {price} per GB")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="seqfilter-gate", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="show how a sample log file would be routed")
    c.add_argument("config"); c.add_argument("sample")
    b = sub.add_parser("build", help="compile a standalone gateway program")
    b.add_argument("config"); b.add_argument("-o", "--output", default="seqfilter-gate-bin")
    b.add_argument("--no-static", action="store_true", help="link dynamically")
    r = sub.add_parser("run", help="build if needed and run the gateway")
    r.add_argument("config")
    r.add_argument("--in", dest="infile", help="route this file (or -) and exit, instead of listening")
    p = sub.add_parser("report", help="volumes and savings from the stats file")
    p.add_argument("config")
    for s in (b, r):
        s.add_argument("--cc", help="C compiler")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            print(check(a.config, a.sample))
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
        elif a.cmd == "report":
            print(report(a.config))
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
        if x in ("--udp", "--tcp", "--bind", "--tls-port", "--tls-cert", "--tls-key", "--tls-client-ca"):
            skip = True
            continue
        out.append(x)
    return out


if __name__ == "__main__":
    sys.exit(main())
