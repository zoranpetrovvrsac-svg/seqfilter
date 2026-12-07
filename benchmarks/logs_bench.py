"""Web-log benchmark: seqfilter vs ripgrep (and Vector, if installed) on the NASA Kennedy
Space Center access logs, July + August 1995 (Common Log Format, 3.46 M lines, 373 MB).

    python logs_bench.py                  # downloads the logs if needed
    VECTOR=/path/to/vector python logs_bench.py

Each tool writes the matching lines to a file; counts are checked against a strict
Python parse of the log format.
"""
import gzip
import os
import re
import shutil
import subprocess
import sys
import urllib.request

from common import have, timed

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
LOG = os.path.join(DATA, "nasa.log")
RUNS = int(os.environ.get("RUNS", "5"))
VECTOR = os.environ.get("VECTOR")
SOURCES = [  # original archive; mirror it if it is unreachable
    "https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz",
    "https://ita.ee.lbl.gov/traces/NASA_access_log_Aug95.gz",
]
SEQ = ["seqfilter", "-H", "-q", "-l", "-d", "space"]
CLF = r'^\S+ \S+ \S+ \[[^\]]*\] "[^"]*" '

# name: seqfilter filter, prefilter text you may assert, exact regex, typical quick regex,
#       Vector VRL condition (after parse_common_log), reference predicate on parsed groups
FILTERS = [
    ("status >= 500", "$-2 >= 500", ['" 5'], CLF + r'5\d\d \S+$', r'" 5\d\d ',
     "(int(p.status) ?? 0) >= 500", lambda g: int(g[6]) >= 500),
    ("404 on .gif", "$-2 = 404 AND $6 LIKE '%.gif%'", ['" 404 '],
     r'^\S+ \S+ \S+ \[[^\]]*\] "[^"]*\.gif[^"]*" 404 \S+$', r'\.gif.*" 404 ',
     'p.status == 404 && contains(string(p.message) ?? "", ".gif")',
     lambda g: g[6] == b"404" and b".gif" in g[5]),
    ("size >= 1 MB", "$-1 >= 1000000", [], CLF + r'\d{3} [1-9]\d{6,}$', r' [1-9]\d{6,}$',
     "(int(p.size) ?? 0) >= 1000000", lambda g: g[7].isdigit() and int(g[7]) >= 1000000),
    ("/shuttle/ 200 >= 100 KB", "$-2 = 200 AND $-1 >= 100000 AND $6 LIKE 'GET /shuttle/%'", [],
     r'^\S+ \S+ \S+ \[[^\]]*\] "GET /shuttle/[^"]*" 200 [1-9]\d{5,}$', r'"GET /shuttle/.*" 200 [1-9]\d{5,}$',
     'p.status == 200 && (int(p.size) ?? 0) >= 100000 && starts_with(string(p.message) ?? "", "GET /shuttle/")',
     lambda g: g[6] == b"200" and g[7].isdigit() and int(g[7]) >= 100000 and g[5].startswith(b"GET /shuttle/")),
    ("13 Jul non-200", "$4 LIKE '[13/Jul/1995:%' AND $-2 != 200", [],
     r'^\S+ \S+ \S+ \[13/Jul/1995:[^\]]*\] "[^"]*" (?:[013-9]\d\d|2[1-9]\d|20[1-9]) \S+$',
     r'\[13/Jul/1995:.*" [^2]\d\d |\[13/Jul/1995:.*" 2[1-9]\d |\[13/Jul/1995:.*" 20[1-9] ',
     'contains(msg, "[13/Jul/1995:") && p.status != 200',
     lambda g: g[4].startswith(b"13/Jul/1995:") and g[6] != b"200"),
]
LINE = re.compile(rb'^(\S+) (\S+) (\S+) \[([^\]]*)\] "([^"]*)" (\d{3}) (\S+)$')


def get_logs():
    if os.path.exists(LOG):
        return
    os.makedirs(DATA, exist_ok=True)
    with open(LOG + ".part", "wb") as out:
        for url in SOURCES:
            print("downloading", url, file=sys.stderr)
            with urllib.request.urlopen(url) as r, gzip.GzipFile(fileobj=r) as gz:
                shutil.copyfileobj(gz, out)
    os.replace(LOG + ".part", LOG)


def reference():
    counts = [0] * len(FILTERS)
    with open(LOG, "rb") as fh:
        for line in fh:
            m = LINE.match(line.rstrip(b"\n"))
            if m:
                g = (None,) + m.groups()
                for i, f in enumerate(FILTERS):
                    counts[i] += bool(f[6](g))
    return counts


def vector_config(cond):
    return f"""[sources.in]
type = "stdin"
[transforms.f]
type = "remap"
inputs = ["in"]
drop_on_abort = true
source = '''
msg = string!(.message)
p, err = parse_common_log(msg)
if err != null {{ abort }}
if !({cond}) {{ abort }}
'''
[sinks.out]
type = "console"
inputs = ["f"]
encoding.codec = "text"
"""


def main():
    get_logs()
    size = os.path.getsize(LOG) / 1e6
    ref = reference()
    cols = ["seqfilter", "seqfilter -P", "ripgrep exact", "ripgrep quick"] + (["Vector"] if VECTOR else [])
    print(f"NASA logs, {size:.0f} MB; MB/s, median of {RUNS} runs; "
          "[+n] = lines beyond a strict parse (malformed lines)\n")
    print(f"{'filter':26s}" + "".join(f"{c:>16s}" for c in cols))
    for i, (name, expr, assert_text, rg_exact, rg_quick, vrl, _) in enumerate(FILTERS):
        runs = {"seqfilter": SEQ + [expr, LOG]}
        if assert_text:
            runs["seqfilter -P"] = SEQ + sum((["-P", t] for t in assert_text), []) + [expr, LOG]
        if have("rg"):
            runs["ripgrep exact"] = ["rg", "--no-line-number", rg_exact, LOG]
            runs["ripgrep quick"] = ["rg", "--no-line-number", rg_quick, LOG]
        if VECTOR:
            cfg = os.path.join(DATA, "vector.toml")
            with open(cfg, "w") as fh:
                fh.write(vector_config(vrl))
            runs["Vector"] = ([VECTOR, "--quiet", "--threads", "2", "--config", cfg], LOG)
        cells = []
        for c in cols:
            if c not in runs:
                cells.append(f"{'-':>16s}")
                continue
            spec = runs[c]
            cmd, stdin = spec if isinstance(spec, tuple) else (spec, None)
            if c.startswith("seqfilter"):
                subprocess.run(cmd + ["-c"], capture_output=True)        # compile once
            t, n = timed(cmd, 1 if c == "Vector" else RUNS, stdin)
            d = n - ref[i]
            cells.append(f"{size / t:>11.0f}" + (f" [{d:+d}]" if d else "     "))
        print(f"{name:26s}" + "".join(cells))
        sys.stdout.flush()


if __name__ == "__main__":
    main()
