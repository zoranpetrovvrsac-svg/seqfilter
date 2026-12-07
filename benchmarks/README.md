# Benchmarks

Scripts behind the numbers in the main README. Results depend on the machine; compare
tools within one run. Every script checks that the tools return the same rows.

| Script | Data | Compares | Needs |
| --- | --- | --- | --- |
| `tpch_bench.py` | TPC-H lineitem + part, pipe-delimited (SF 0.1 = 142 MB) | seqfilter in two column orders, DuckDB | `pip install tpchgen-cli duckdb` |
| `logs_bench.py` | NASA KSC web logs, Jul + Aug 1995, 373 MB (downloaded on first run) | seqfilter, ripgrep, Vector | `rg`; Vector optional (`VECTOR=/path/to/vector`) |

```sh
cd benchmarks
python tpch_bench.py            # SF=1 RUNS=3 python tpch_bench.py for 1.4 GB
python logs_bench.py
```

Notes:

* "ripgrep quick" is the pattern people usually type; it is not guaranteed to match the
  same rows. "seqfilter -P" adds text you assert every matching row contains, the same
  knowledge the quick pattern relies on; seqfilter still checks each candidate exactly.
* `[+n]` marks extra lines compared with a strict parse of the log format. They are
  malformed lines (stray quotes in the request) whose status seqfilter reads from the end
  of the line.
* The first run of each filter compiles it (about 0.3 s); timings use the cached program.
