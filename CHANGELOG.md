# Changelog

## 0.8.0

- `seqfilter-gate doctor`: self-check of an installation. Checks the config (typos too),
  rules, listening ports, certificates (validity, key pairs, expiry), the SIEM connection
  (DNS, TCP, TLS, Splunk HEC token, Elastic credentials), archive disk space in days, the
  running gateway's counters (lost, rejected, queued) and the console (four-eyes users,
  audit chain, TLS). Every problem has a code and a fix; `--json` for monitoring,
  `--bundle` writes a diagnostics archive without secrets or log contents.
- Console: **Health** screen runs the same check; admins can download the diagnostics bundle.
- `docs/troubleshooting.md`: troubleshooting manual by self-check code and by symptom.

## 0.7.0

- `seqfilter-console`: web console for `seqfilter-gate`. Overview (volumes, saving
  estimate, throughput, SIEM status), rule editor with a test on a traffic sample,
  four-eyes approval of rule changes, hash-chained audit log; roles viewer / editor /
  approver / admin; PBKDF2 passwords, session cookies, CSRF header, login rate limit,
  strict CSP, optional TLS. Standard library only.
- `seqfilter-gate build` replaces the output binary atomically, so a running gateway's
  program can be rebuilt in place.

## 0.6.0

- `seqfilter-gate`: syslog gateway in front of a SIEM. UDP/TCP/TLS syslog in (optional
  client certificates); `keep_always` and `drop` rules; SIEM out as syslog over TCP/TLS/UDP,
  Splunk HEC or Elastic `_bulk` (TLS with CA and host-name checks, client certificates,
  secrets from files, batching, retries; a sender thread queues while the SIEM is down),
  or file / stdout;
  hourly gzip archive compressed in parallel; JSON stats; `check`, `build` (standalone
  static program), `run`, `report`.
- `--kv` (key=value logs, FortiGate-style) and `--cef` (Common Event Format), with
  `syslog.severity` / `syslog.facility` from a leading `<PRI>`.
- `benchmarks/fortigate_logs.py`: realistic FortiGate log generator.

## 0.5.0

- License: Apache License 2.0 (LICENSE, NOTICE).
- `--json`: JSON lines with keys in any order, dotted paths into nested objects, escapes,
  early decision as soon as the needed keys are seen. 1.7 GB/s per core on JSON logs.
- Multi-core: `-T/--threads` (default all cores) for regular files; output keeps input order.
- Pipes: matches are written as they arrive, so seqfilter works on live input (`tail -F`).
- Fluent Bit: `--fluent-bit OUT.wasm` builds a filter_wasm plugin; tested with Fluent Bit 5.2.1.
- `integrations/`: tested examples for Vector 0.63 and Fluent Bit.

## 0.4.0 — first public release

- Packaging for PyPI: typed metadata, CI on Linux and macOS (Python 3.9–3.13).
- `benchmarks/` with scripts that reproduce the published numbers.
- No behaviour changes since 0.3.0.

## 0.3.0

- `-P/--prefilter TEXT`: state text that every matching row contains; candidate rows are
  still checked exactly.
- Faster start-up: repeated runs skip parsing and code generation and `exec` the cached
  program; `--print-binary` gives its path for direct use.
- Regular files are memory-mapped.

## 0.2.0

- End-relative columns `$-1`, `$-2`, ... parsed backwards from the end of each line and
  checked first.
- Literal prefilter with a SIMD two-byte search that switches itself off when candidates
  are dense.
- `-l/--lines` for quoted fields that never span lines (streaming input).

## 0.1.0

- SQL-style filter compiled to C per column layout, with early decision per row.
- `--explain`, `--advise`, `--stats`, `--emit-c`; quoted CSV mode.
