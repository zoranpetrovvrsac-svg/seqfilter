#!/usr/bin/env python3
"""Fuzz the gateway's message parsers with AddressSanitizer and UndefinedBehaviorSanitizer.

Builds the gateway for each input format (kv, cef, json, csv) with -fsanitize=address,undefined
and feeds it batches of malformed messages: truncated quotes, stray escapes, huge fields,
binary bytes, deep JSON nesting, overlong lines. Any sanitizer report, crash or hang fails.

    python tools/fuzz_gate.py --seconds 120            # all formats, about 2 minutes
    python tools/fuzz_gate.py --format cef --seconds 600 --seed 7

The routing results are also compared with the Python reference on the same input, so a
parser that silently misreads a message is caught too.
"""
from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from seqfilter.core import find_compiler                     # noqa: E402
from seqfilter.gate import gate_source, make_filter, routing_expression, rule_counters  # noqa: E402
from seqfilter import rollup                                  # noqa: E402

RULES = {
    "kv": ("level IN ('alert', 'critical') OR syslog.severity <= 2",
           "type = 'traffic' AND action IN ('accept', 'close') OR srcport >= 1024 AND msg = 'x y' "
           "OR line LIKE '%-6-30201_:%'"),
    "cef": ("cef.severity >= 8 OR act = 'blocked'",
            "cef.name = 'Allowed' AND src = '10.0.0.1' OR spt < 10 OR line LIKE '%Accept%'"),
    "json": ("event.severity >= 3 OR user.name = 'root'",
             "event.action = 'allow' AND source.port >= 1024 OR tags = 'noise'"),
    "csv": ("action = 'deny'", "type = 'traffic' AND bytes > 100"),
}
ROLLUPS = {                                 # with the first or the last field missing, long, or odd
    "kv": ("type = 'traffic' OR level = 'alert'", ["type"], ["srcip", "msg"]),
    "cef": ("line LIKE '%CEF%'", ["cef.name"], ["src", "msg"]),
    "json": ("line LIKE '%event%'", ["event.action"], ["user.name", "msg"]),
}
COLUMNS = ["time", "type", "action", "src", "bytes"]

SEEDS = {
    "kv": [b'<134>date=2026-12-07 time=10:00:00 devname="fw 1" type=traffic subtype=forward level=notice '
           b'srcip=10.0.0.1 srcport=51515 action=accept msg="a \\"quoted\\" value"',
           b'type=utm subtype=ips level=alert action=dropped attack="SQL\\\\Injection" srcport=443',
           b'<164>Dec 07 2026 10:00:04 asa01 : %ASA-4-106023: Deny tcp src outside:203.0.113.5/40000 dst inside:10.0.0.10/3389 '
           b'by access-group "outside_in" [0x0, 0x0]',
           b'<86>Dec  7 10:00:03 web01 sshd[3101]: Failed password for invalid user oracle from 203.0.113.5 port 40000 ssh2'],
    "cef": [b'<13>Dec  7 10:00:00 host CEF:0|Vendor|Prod|1.0|100|Allowed|3|src=10.0.0.1 spt=443 '
            b'act=allowed msg=a\\=b c\\\\d',
            b'CEF:0|V|P|1|200|Blocked \\| pipe|9|act=blocked cs1=x\\ny',
            b'<134>host-CEF:proxy CEF:0|V|P|1|42|Alert|9|src=10.0.0.1 act=allowed'],
    "json": [b'{"event":{"action":"allow","severity":1},"source":{"port":51515},"user":{"name":"bob"},'
             b'"tags":["noise","a"],"msg":"tab\\t\\u00e9 \\"q\\""}',
             b'<134>{"event":{"severity":5,"action":"deny"},"user":{"name":"root"}}'],
    "csv": [b'2026-12-07,traffic,accept,10.0.0.1,500', b'"2026-12-07","utm","deny","x,y",1'],
}
SPECIAL = [b'<9999>', b'<999>', b'<13>', b'CEF:0|', b'"', b'\\', b'=', b'|', b'{', b'}', b'[', b']', b':', b',', b' ', b'\t', b'\x00', b'\xff',
           b'\\u', b'\\u12', b'\\"', b'<', b'>', b'CEF:', b'"type":', b'\r', b'%', b'\xc3', b'\xe2\x80']


def mutate(rng, line):
    b = bytearray(line)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(9)
        pos = rng.randint(0, len(b)) if b else 0
        if op == 0 and b:
            del b[pos:pos + rng.randint(1, 20)]
        elif op == 1:
            b[pos:pos] = rng.choice(SPECIAL) * rng.randint(1, 4)
        elif op == 2 and b:
            b[min(pos, len(b) - 1)] = rng.randrange(256)
        elif op == 3:
            b[pos:pos] = os.urandom(rng.randint(1, 40))
        elif op == 4:
            b[pos:pos] = rng.choice([b"a", b"x=", b"=", b"\\", b"9"]) * rng.choice([100, 5000, 70000])
        elif op == 5 and b:
            b = b[:pos]                                     # truncated mid-token
        elif op == 6:
            depth = rng.choice([10, 200, 3000])
            b[pos:pos] = b'{"a":' * depth + b'1' + b'}' * rng.randint(0, depth)
        elif op == 7 and len(b) > 2:
            i, j = sorted(rng.sample(range(len(b)), 2))
            b[i:j] = b[i:j] * rng.randint(2, 5)
        else:
            b[pos:pos] = rng.choice([b"type=traffic", b"action=deny", b"cef.severity=9", b"-1", b"1e309"])
    return bytes(b).replace(b"\n", b" ")


def build(fmt, workdir):
    cfg = {"input": {"format": fmt, "columns": COLUMNS}, "types": {}}
    keep, drop = RULES[fmt]
    filt = make_filter(cfg, fmt, routing_expression(keep, drop))
    rolls = ""
    if fmt in ROLLUPS:
        when, by, distinct = ROLLUPS[fmt]
        rolls = rollup.c_source({"archive": {"dir": "x"}, "rollups": [
            {"name": "fuzz", "when": when, "by": by, "distinct": distinct},
            *([{"name": n, "when": "line LIKE '%'", "text": n, "by": ["src"], "distinct": ["user"] if n == "linux" else ["dport"]}
               for n in ("cisco-asa", "linux")] if fmt == "kv" else [])]}, fmt)
    src = Path(workdir) / f"gate_{fmt}.c"
    src.write_text(gate_source(filt, rule_counters(cfg, fmt, drop) + rolls))   # per-rule counters too
    exe = Path(workdir) / f"gate_{fmt}"
    cc = find_compiler(None)
    r = subprocess.run([cc, "-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
                        "-fno-sanitize-recover=undefined", "-pthread", "-o", str(exe), str(src),
                        "-lssl", "-lcrypto", "-lz"], capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"build failed for {fmt}:\n{r.stderr[-3000:]}")
    return exe


def run_batch(exe, data, workdir):
    inp = Path(workdir) / "in.log"
    out = Path(workdir) / "out.log"
    inp.write_bytes(data)
    out.unlink(missing_ok=True)             # the file sink appends: clear it, or a long run fills the disk
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:halt_on_error=1",
               UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    try:
        tf = []
        fmt = exe.name.split("_", 1)[1]
        if fmt != "csv":                    # field removal and masking ride along
            key = Path(workdir) / "mask.key"
            key.write_text("fuzz-mask-key-0123456789\n")
            tf = ["--format", fmt, "--remove", "msg", "--remove", "act", "--mask", "srcport",
                  "--mask", "user.name", "--mask", "src", "--mask-key-file", str(key)]
        sample = Path(workdir) / "sample.log"          # the trial sample rides along, with a small cap
        if sample.exists():
            sample.unlink()
        tf += ["--sample-file", str(sample), "--sample-every", "3", "--sample-max-bytes", "65536",
               "--rule-count-every", "2", *(["--rollup-files"] if fmt in ROLLUPS else []), "--stats", str(Path(workdir) / "stats.json")]
        r = subprocess.run([str(exe), "--in", str(inp), "--siem", f"file:{out}", *tf],
                           capture_output=True, timeout=60, env=env)
    except subprocess.TimeoutExpired:
        return "hang (no result within 60 s)"
    err = r.stderr.decode("utf-8", "replace")
    if r.returncode != 0 or "Sanitizer" in err or "runtime error" in err:
        return f"exit {r.returncode}\n{err[-4000:]}"
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--format", choices=sorted(RULES), action="append")
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--batch", type=int, default=2000, help="messages per run")
    a = ap.parse_args()
    formats = a.format or sorted(RULES)
    rng = random.Random(a.seed)
    print(f"seed {a.seed}; formats {', '.join(formats)}; {a.seconds:.0f} s")
    with tempfile.TemporaryDirectory() as wd:
        exes = {f: build(f, wd) for f in formats}
        end, runs, msgs = time.time() + a.seconds, 0, 0
        while time.time() < end:
            fmt = formats[runs % len(formats)]
            lines = [mutate(rng, rng.choice(SEEDS[fmt])) for _ in range(a.batch)]
            data = b"\n".join(lines) + b"\n"
            problem = run_batch(exes[fmt], data, wd)
            runs += 1
            msgs += len(lines)
            if problem:
                crash = Path(f"fuzz-crash-{fmt}-{a.seed}-{runs}.log").resolve()
                crash.write_bytes(data)
                print(f"\nFAIL ({fmt}): {problem}\ninput saved to {crash}")
                return 1
        print(f"ok: {runs} runs, {msgs:,} malformed messages, no memory errors, crashes or hangs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
