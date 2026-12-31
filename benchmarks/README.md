# Benchmarks

Scripts behind the numbers in the main README. Results depend on the machine; compare
tools within one run. Every script checks that the tools return the same rows.

| Script | Data | Compares | Needs |
| --- | --- | --- | --- |
| `tpch_bench.py` | TPC-H lineitem + part, pipe-delimited (SF 0.1 = 142 MB) | seqfilter in two column orders, DuckDB | `pip install tpchgen-cli duckdb` |
| `logs_bench.py` | NASA KSC web logs, Jul + Aug 1995, 373 MB (downloaded on first run) | seqfilter, ripgrep, Vector | `rg`; Vector optional (`VECTOR=/path/to/vector`) |
| `gate_bench.py` | 1 M FortiGate syslog lines, 543 MB (generated, fixed seed) | seqfilter-gate, Vector (same rules, identical output required) | Vector optional (`VECTOR=/path/to/vector`) |
| `bank_report.py` | same FortiGate workload | — (writes a report: throughput, CPU, memory, SIEM-volume saving) | Vector optional |

```sh
cd benchmarks
python tpch_bench.py            # SF=1 RUNS=3 python tpch_bench.py for 1.4 GB
python logs_bench.py
VECTOR=/path/to/vector python gate_bench.py
python bank_report.py                   # LINES=300000 RUNS=3 OUT=report.md python bank_report.py
```

Notes:

* "ripgrep quick" is the pattern people usually type; it is not guaranteed to match the
  same rows. "seqfilter -P" adds text you assert every matching row contains, the same
  knowledge the quick pattern relies on; seqfilter still checks each candidate exactly.
* `[+n]` marks extra lines compared with a strict parse of the log format. They are
  malformed lines (stray quotes in the request) whose status seqfilter reads from the end
  of the line.
* The first run of each filter compiles it (about 0.3 s); timings use the cached program.

### Gateway: seqfilter-gate and Vector (December 2026)

Same rules as the `fortigate` pack, the lines for the SIEM written to a file; Vector 0.63.0
reads standard input and routes with VRL (`parse_key_value` and the same conditions). Both
outputs identical (172,783 of 1,000,000 lines). 2-core x86-64 cloud VM, Linux, median of 3:

| | CPU s | elapsed s |
|---|---|---|
| seqfilter-gate 0.17.0 | 0.48 | 0.48 |
| Vector 0.63.0 | 27.99 | 15.02 |

Vector is a general pipeline that turns every line into a structured event; that is the
work it does here, and most of its cost. A leaner VRL rule did not change it (27.6 s).
