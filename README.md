# seqfilter

Fast row filter for delimited text (CSV, TSV, pipe-delimited logs and exports).

You give it a SQL-style condition; it generates C code specialised for your file's column
layout, compiles it once (cached), and streams the file through it. Each row is decided as
early as possible: columns are checked as they are read, and as soon as the result is
certain the rest of the row is skipped. The idea comes from *Sequential Evaluation of
Boolean Functions* (V. M. Plavšić, P.-E. Danielsson, IEEE Trans. Computers C-28(12),
1979, doi:10.1109/TC.1979.1675278).

Best for: one-pass filtering of large row-oriented text where most rows are discarded
(log and event pipelines, pre-filtering before a database load, CPU-limited gateways).
Not for: columnar files (Parquet/ORC), or data you will query many times (load it into a
database such as DuckDB instead).

## Install

From the [releases page](https://github.com/zoranpetrovvrsac-svg/seqfilter/releases):
`sudo apt install ./seqfilter_<version>_all.deb` (Debian, Ubuntu),
`sudo dnf install ./seqfilter-<version>-1.noarch.rpm` (RHEL, Rocky, Alma), a ready
virtual machine for Hyper-V, or `pip install seqfilter-<version>-py3-none-any.whl`.
See [docs/install.md](docs/install.md).

## Use

```sh
seqfilter "status >= 500 AND path LIKE '/api/%'" access.csv > errors.csv
seqfilter -d pipe -c "l_shipdate >= DATE '1994-01-01' AND l_quantity < 24" lineitem.tbl
zcat big.csv.gz | seqfilter "country IN ('RS', 'HR') AND amount > 1000"
seqfilter -H -d tab '$3 > 100 AND $1 != ""' data.tsv        # no header: $1, $2, ...
seqfilter -q "name = 'Smith, John'" quoted.csv               # quoted fields
seqfilter -H -q -l -d space '$-2 >= 500' access.log          # web log: status = 2nd-to-last field
seqfilter --json "level = 'error' AND http.status >= 500" app.jsonl   # JSON lines, nested keys
tail -F app.jsonl | seqfilter --json "level = 'error'"      # live: matches pass on as they arrive
```

Works in front of or inside log shippers (Vector, Fluent Bit): see [`integrations/`](integrations/README.md).

| option | meaning |
|---|---|
| `-d, --delimiter` | field delimiter: one byte, or `tab`, `pipe`, `comma`, `semicolon`, `space` (default `,`) |
| `-q, --quote` | fields may be in double quotes and contain delimiters/newlines (reads the whole input into memory unless `--lines`) |
| `-j, --json` | input is JSON lines; refer to keys by name or dotted path (`http.status`) |
| `-T, --threads N` | cores to use on regular files (default: all; files under 8 MB per core use fewer) |
| `--fluent-bit OUT.wasm` | with `--json`: build a Fluent Bit filter_wasm plugin and print its configuration |
| `-l, --lines` | with `--quote`: every row is one line (quoted fields contain no newlines); streams, and allows `$-N` columns and the literal prefilter |
| `--no-prefilter` | don't skip ahead to rows containing required literal text |
| `-P, --prefilter TEXT` | your assertion: every matching row contains TEXT (repeatable = any of them). Only such rows are checked, each still exactly; rows without it are never output |
| `--print-binary` | compile and print the path of the filter program, to call it directly (no Python start-up): `PROGRAM [--count] [--stats] [--skip-header] [FILE\|-]...` |
| `-H, --no-header` | input has no header row; refer to columns as `$1`, `$2`, ... |
| `-c, --count` | print only the number of matching rows |
| `--no-header-out` | don't print the header line before matching rows |
| `-t COL=num\|str` | force a column's type |
| `--stats` | throughput and "decision after X% of each row" on stderr |
| `--explain` | show the normalized filter and which columns are read |
| `--advise` | measure on a sample of the file how early rows are decided, and suggest a column order |
| `--emit-c` | print the generated C (no `main`) to embed in your own program |

### Filter syntax

```
expr      := expr OR expr | expr AND expr | NOT expr | ( expr ) | predicate
predicate := col op value | col op col              op: = == != <> < <= > >=
           | col [NOT] BETWEEN value AND value
           | col [NOT] IN (value, ...)
           | col [NOT] LIKE 'pattern'               % = any run, _ = any one character
           | col [NOT] ILIKE 'pattern'              the same, ignoring ASCII letter case
           | col IS [NOT] EMPTY
col       := name | "quoted name" | `quoted name` | $N | $-N   ($-1 = last field)
value     := number | 'text' ('' for a quote inside) | DATE 'YYYY-MM-DD'
```

Semantics:

* A column compared with a number is parsed as a number; otherwise values are compared as
  text, byte by byte. Use `-t col=num` when a column is only compared with another column.
* Empty or non-numeric values in a numeric comparison make that comparison false (like SQL
  NULL). `NOT` simply inverts the result.
* `DATE` literals are compared as text, so dates must be stored as ISO `YYYY-MM-DD`.
* Rows with fewer fields than expected: the missing fields are empty. A trailing `\r` is
  ignored. In quoted mode, `""` inside a quoted value is not un-escaped before comparing.

## seqfilter-gate: security logs before the SIEM (v0.6)

A syslog gateway that sends the events that matter to the SIEM and archives everything
compressed, with rules in the same filter syntax. Outputs: syslog over TCP/TLS/UDP
(QRadar, ArcSight, LogRhythm, Sentinel's forwarder), Splunk HEC and Elastic, with TLS. One standalone program, no compiler or
Python on the server. On 1 M FortiGate lines (543 MB) it used 0.5 s of processor
time; Vector 0.63 doing the same routing, with identical output, used 28 s
([benchmarks/gate_bench.py](benchmarks/gate_bench.py)). See [docs/gate.md](docs/gate.md) and
[integrations/gate.example.toml](integrations/gate.example.toml).

```sh
seqfilter-gate check gate.toml sample.log
seqfilter-gate build gate.toml -o gate
```

Before changing anything, `seqfilter-gate trial gate.toml` measures the saving on a copy of
the logs and sends nothing anywhere; its report shows the totals, the kinds of message kept
out with real examples for the security team, and the rules used
([docs/gate.md](docs/gate.md#trial-measuring-the-saving-before-anything-changes)).

### Web console (v0.7)

`seqfilter-console` gives the security team a browser screen for the gateway: live
volumes and the estimated saving, a rule editor that tests changes on real traffic,
four-eyes approval (a change goes live only after a second person approves it) and a
hash-chained audit log. Python standard library only. See [docs/console.md](docs/console.md).

```sh
seqfilter-console user add ana --role editor --config gate.toml
seqfilter-console serve --config gate.toml
```

### Self-check (v0.8)

`seqfilter-gate doctor gate.toml` checks the whole installation (config, rules, ports,
certificates, SIEM connection and credentials, archive disk, gateway counters, console) and
says what to do for each problem. The console's **Health** screen runs the same check. See
the [troubleshooting manual](docs/troubleshooting.md). With `--fix` it offers safe repairs
(restart, rebuild, misspelled settings, archive directory, file permissions), each only after a yes.

### Security (v0.10)

Sender allowlist and per-sender rate limit, signed and forwarded console audit log, parsers
fuzzed with sanitizers in CI, signed releases with checksums and a software bill of
materials. Deployment checklist: [docs/security.md](docs/security.md); verifying a release:
[docs/verifying-releases.md](docs/verifying-releases.md); reporting issues:
[SECURITY.md](SECURITY.md).

Also new in 0.6: `--kv` (key=value logs, e.g. FortiGate) and `--cef` (Common Event
Format) for the `seqfilter` command.

## JSON lines (v0.5)

`--json` reads one JSON object per line. Keys may come in any order; the scanner skips
everything it does not need, unescapes only the values it compares, and decides as soon
as the needed keys are seen. Dotted paths reach into nested objects. Semantics: a key
that is missing or `null` is empty; if a key appears twice, the first one counts;
`true`/`false` compare as text; numbers written as strings (`"500"`) also compare as
numbers. A value that is itself an object or array compares as its JSON text.

252 MB of JSON logs (2 M records), `level = 'error' AND http.status >= 500`:

| tool | MB/s | exact |
| --- | --- | --- |
| seqfilter, 1 core | 1709 | yes |
| seqfilter, 2 cores | 2809 | yes |
| ripgrep, quick pattern | 559 | not guaranteed |
| jq | 68 | yes |

## Multi-core (v0.5)

Regular files are split at line boundaries and filtered on all cores; the output keeps the
input order. On a 2-core machine: NASA logs 3.2 → 6.6 GB/s, TPC-H Q6 3.8 → 6.7 GB/s.
Matching rows are collected per core before being written, so memory use grows with the
size of the output, not the input.

## Two speed-ups for real-world logs (v0.2)

* **End-of-line columns.** `$-1`, `$-2`, ... count fields from the end of the line. The
  scanner jumps to the line end with `memchr` and parses only those fields backwards, and
  conditions on them are checked first. In web server logs the status code and response
  size are the last two fields, so this avoids parsing the rest of the line.
* **Literal prefilter.** If every OR-branch of the filter requires some fixed text (a text
  equality, a `LIKE` fragment), the scanner jumps between occurrences of that text with a
  SIMD two-byte search and checks only those rows exactly. If occurrences turn out to be
  dense (over a third of the data), it switches itself off for that stretch.

### Real web server logs

NASA Kennedy Space Center access logs, Jul+Aug 1995 (Common Log Format, 3.46 M lines,
373 MB), one core, matching lines written to a file, median of 5 runs, MB/s:

| filter | seqfilter | with `-P` | program direct | ripgrep exact | ripgrep quick | Vector 0.63 |
|---|---|---|---|---|---|---|
| `$-2 >= 500` | 3103 | 7910 (`-P '" 5'`) | 14926 | 438 | 12500 | 23 |
| `$-2 = 404 AND $6 LIKE '%.gif%'` | 2815 | 5028 (`-P '" 404 '`) | 7280 | 442 | 2892 | 25 |
| `$-1 >= 1000000` | 3053 | | 3789 | 379 | 830 | 23 |
| `$-2 = 200 AND $-1 >= 100000 AND $6 LIKE 'GET /shuttle/%'` | 2680 | | 3202 | 503 | 1939 | 24 |
| `$4 LIKE '[13/Jul/1995:%' AND $-2 != 200` | 3236 | | 4098 | 4232 | 5508 | 23 |

* "ripgrep quick" is the pattern people usually type (e.g. `'" 5\d\d '`); it relies on
  facts about the file (status codes are 3 digits right after the closing quote) and is not
  guaranteed exact. `-P` lets you state the same facts to seqfilter, which still checks
  every candidate row exactly.
* "program direct" runs the compiled filter from `--print-binary` (with the `-P` text where
  given), avoiding the ~20 ms Python start-up; useful for repeated runs on small inputs.
* Why numeric conditions don't get an automatic prefilter: `status >= 500` is also true for
  `0500`, `+500`, `500.0`, `5e2` or `1000`, so no fixed text is required; and a delimiter
  followed by 5-9 occurs on ~45% of these lines, which would not skip anything.
* seqfilter's extra lines in F2/F5 are malformed lines (stray quotes in the request) whose
  status seqfilter reads from the end of the line; a strict regex rejects those lines.

### Database export

TPC-H lineitem joined with part (600,572 rows, 142 MB, pipe-delimited), one core, file in
page cache, 2-core cloud VM. Matching counts are identical to DuckDB's.

| | MB/s |
|---|---|
| DuckDB 2.0 `read_csv` + WHERE, 1 thread | 490–660 |
| DuckDB 2.0, 2 threads | 905–1060 |
| **seqfilter, 1 thread, TPC-H column order** | 1300–2700 |
| **seqfilter, 1 thread, column order from `--advise`-style tuning** | **3000–3700** |

The column order matters: with the decisive, short columns first, Q6 is decided after
~8% of each row instead of 13–30%. `--advise` finds such an order from a sample of your data.

To reproduce these numbers on your machine, see [`benchmarks/`](benchmarks/README.md).

## Library use

Python:

```python
from seqfilter import Filter
f = Filter("qty < 24 AND city = 'Novi Sad'", ["id", "qty", "city"], delimiter=",")
n = f.count("orders.csv")                 # header row skipped
rows = f.filter_bytes(b"1,5,Novi Sad\n2,30,Nis\n")
print(f.explain())
```

C: `seqfilter --emit-c "<filter>" file.csv > filter.h` gives a self-contained unit with

```c
int sf_match(const char *row, const char *end, const char **stop);
/* end[-1] must be '\n'. Returns bit 0 = match, bit 1 = reached end of row (then *stop is the
   next row; otherwise skip to the next '\n' yourself). A buffer that is empty or does not end
   with '\n' is refused without reading it: returns 6 (bit 2 = refused, no match). */
```

## How it works

1. The condition is parsed and rewritten as an OR of AND-terms. If every term needs some
   fixed text, that text becomes a prefilter needle.
2. Conditions on end-relative columns are generated first (find line end, parse backwards).
   Then the generator walks the columns in file order, emitting code that skips unused columns,
   parses used ones once, and checks each condition as soon as its column is read. Each
   AND-term has a flag: a false condition kills the terms that contain it, a term whose
   last condition is true accepts the row, and the row is rejected when all terms are dead.
3. After the decision, the scanner jumps to the next newline with `memchr`.
4. The C is compiled with `-O2 -march=native` and cached in `~/.cache/seqfilter`
   (`SEQFILTER_CACHE` to change); repeated invocations skip parsing and code generation
   and `exec` the cached program directly. Regular files are memory-mapped.

## Tests

See [CONTRIBUTING.md](CONTRIBUTING.md) for the layout and the rules for changes.

```sh
pip install .[test] && pytest            # SF_SEEDS=600 pytest for a longer random sweep
```

The tests compare the generated C against a pure-Python reference implementation on random
data (quoted fields, short rows, CRLF, missing final newline) and random filters.

## Limits (v0.5)

* Single-byte delimiters; UTF-8 text compared as bytes (no collation, no case folding).
* No arithmetic in expressions, no regular expressions.
* Quoted mode without `--lines` reads the whole input into memory.
* The prefilter's SIMD search needs x86-64 (SSE2/AVX2); elsewhere it falls back to `memmem`.
* JSON: one object per line; no automatic literal prefilter (JSON may escape any character),
  `-P` still works. Paths cannot reach into arrays.
* The Fluent Bit plugin is slower than Fluent Bit's `grep` filter (see `integrations/`).
* Unix-like systems (Linux, macOS); Windows untested.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
