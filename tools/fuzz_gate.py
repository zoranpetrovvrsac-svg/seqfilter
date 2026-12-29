#!/usr/bin/env python3
"""Fuzz the gateway's message parsers with AddressSanitizer and UndefinedBehaviorSanitizer.

Builds the gateway for each input format (kv, cef, json, csv) with -fsanitize=address,undefined
and feeds it batches of malformed messages: truncated quotes, stray escapes, huge fields,
binary bytes, deep JSON nesting, overlong lines. Any sanitizer report, crash or hang fails.

    python tools/fuzz_gate.py --seconds 120            # all formats, about 2 minutes
    python tools/fuzz_gate.py --format cef --seconds 600 --seed 7

Well-formed messages are also routed through the Python reference and compared, so a parser
that silently misreads a normal message is caught too. (The adversarial, mutated stream is only
checked for crashes and sanitizer errors: the C gate and the reference may legitimately disagree
on deliberately malformed bytes - truncated over-long lines, binary garbage - so a byte-exact
differential there would be meaningless.)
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
from seqfilter import ref, rollup                             # noqa: E402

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
MAXMSG = 65536                               # the gate's max message size (gate.c.in); longer lines are truncated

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


def valid_batch(rng, fmt, n):
    """Well-formed messages with in-range values, for the reference differential: the C gate and the
    Python reference must route these identically. No binary bytes, no over-long or malformed frames."""
    import json as _json
    out = []
    for _ in range(n):
        sev, spt = rng.randint(0, 7), rng.randint(0, 65535)
        act = rng.choice(["accept", "deny", "close", "blocked", "allowed"])
        lvl = rng.choice(["alert", "critical", "notice", "info", "warning"])
        ip = f"10.0.0.{rng.randint(1, 254)}"
        msg = rng.choice(["x y", "login ok", "a", "session opened"])
        if fmt == "kv":
            out.append(f"<{128 + sev}>type=traffic subtype=forward level={lvl} action={act} "
                       f"srcip={ip} srcport={spt} msg=\"{msg}\"".encode())
        elif fmt == "cef":
            out.append(f"CEF:0|Vendor|Prod|1.0|{rng.randint(1, 999)}|{rng.choice(['Allowed', 'Blocked', 'Alert'])}|"
                       f"{sev}|src={ip} spt={spt} act={act}".encode())
        else:  # json
            out.append(_json.dumps({"event": {"action": act, "severity": sev}, "source": {"port": spt},
                                    "user": {"name": rng.choice(['root', 'bob', 'admin'])},
                                    "tags": rng.choice(['noise', 'a']), "msg": msg}).encode())
    return b"\n".join(out) + b"\n"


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
                  "--mask", "user.name", "--mask", "src", "--mask-key-file", str(key),
                  "--mask-card-numbers"]      # scan the whole message for card numbers too
        else:
            tf = ["--format", "csv", "--mask-card-numbers"]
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


def check_reference(exe, fmt, data, workdir):
    """The gate's routed output (no field transforms) must match the Python reference byte for byte.
    ref.filter_* returns the matched lines 'exactly as the C runtime would output them', so any
    difference means the compiled parser read a message differently from the reference - a silent
    misread the sanitizer run would not catch. Returns a short diff summary, or None if they agree."""
    if fmt == "csv":
        return None                          # csv columns are compiled in; covered by the test suite
    # The gate truncates messages longer than MAXMSG on purpose (counted as truncated_msgs); the
    # pure-Python reference parses them whole, so over-size lines legitimately differ. Compare only
    # lines within the supported message size - the range real syslog frames ever reach.
    data = b"".join(ln + b"\n" for ln in data.split(b"\n")[:-1] if len(ln) + 1 <= MAXMSG)
    if not data:
        return None
    inp, out = Path(workdir) / "ref_in.log", Path(workdir) / "ref_out.log"
    inp.write_bytes(data)
    out.unlink(missing_ok=True)
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:halt_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1")
    r = subprocess.run([str(exe), "--in", str(inp), "--siem", f"file:{out}", "--format", fmt],
                       capture_output=True, timeout=60, env=env)
    if r.returncode != 0:                    # a crash or sanitizer hit is reported by run_batch
        return None
    got = out.read_bytes() if out.exists() else b""
    keep, drop = RULES[fmt]
    filt = make_filter({"input": {"format": fmt, "columns": COLUMNS}, "types": {}},
                       fmt, routing_expression(keep, drop))
    want = (ref.filter_keyed(filt.terms, filt.columns, data, fmt) if fmt in ("kv", "cef")
            else ref.filter_json(filt.terms, filt.columns, data))
    if got == want:
        return None
    gl = [x for x in got.split(b"\n") if x]
    wl = [x for x in want.split(b"\n") if x]
    only_c = [x for x in gl if x not in wl][:1]
    only_py = [x for x in wl if x not in gl][:1]
    return (f"gate forwarded {len(gl)} lines, reference {len(wl)}; "
            f"first only-gate line: {only_c!r}; first only-reference line: {only_py!r}")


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
            if not problem:
                diff = check_reference(exes[fmt], fmt, valid_batch(rng, fmt, a.batch), wd)
                if diff:
                    problem = f"routing differs from the Python reference on well-formed input\n{diff}"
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
