# Contributing

seqfilter is licensed under the Apache License 2.0; contributions are accepted under the
same license.

Bug reports with a small input file and the exact command are the most useful
contribution. Wrong results are treated as the most serious kind of bug.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
pytest                      # ~130 tests, under a minute
SF_SEEDS=1000 pytest        # longer randomized sweep against the reference evaluator
```

Every change to the code generator or the C runtime must keep the differential tests
green: they compare the generated C with the pure-Python reference in `seqfilter/ref.py`.
A semantic change goes into both, with a test that shows it.

## Layout

| Path | What it does |
| --- | --- |
| `seqfilter/expr.py` | parses the filter, infers column types, rewrites it as an OR of AND-terms |
| `seqfilter/codegen.py` | generates the C filter (`sf_match`) for a column layout |
| `seqfilter/runtime.c.in` | the streaming driver: input, prefilter loop, output |
| `seqfilter/core.py` | Python API: `Filter`, compile cache |
| `seqfilter/cli.py` | command line, fast cached path |
| `seqfilter/gate.py`, `gate.c.in` | the SIEM gateway: config, build, and its C runtime |
| `seqfilter/ref.py` | pure-Python reference with the same semantics (for tests) |
| `seqfilter/advise.py` | column-order advisor |
| `benchmarks/` | scripts behind the numbers in the README |
| `integrations/` | Vector and Fluent Bit examples |
