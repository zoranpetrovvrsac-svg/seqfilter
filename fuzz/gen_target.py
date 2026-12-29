#!/usr/bin/env python3
"""Emit the generated C for the row matcher (sf_match), for the libFuzzer target to #include.

sf_match is declared ``static inline`` in the generated code, so there is no symbol to link
against - the fuzz target includes the generated source directly. Regenerate it first:

    python3 fuzz/gen_target.py [fuzz/generated_gate.c]

The routing rule below is deliberately varied so the generated scanner exercises many code
paths: equality, IN lists, a numeric comparison, ILIKE wildcards, IS [NOT] EMPTY, AND/OR/NOT,
and a whole-line LIKE.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from seqfilter.core import Filter  # noqa: E402

EXPR = ("NOT (type = 'traffic' AND action IN ('accept', 'close') "
        "OR srcport >= 1024 AND msg ILIKE '%error%' "
        "OR line LIKE '%-6-30201_:%') "
        "OR level IN ('alert', 'critical') OR srcip IS NOT EMPTY")


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "generated_gate.c"
    c = Filter(EXPR, fmt="kv").filter_c
    out.write_text(c)
    print(f"wrote {out} ({len(c)} bytes)")


if __name__ == "__main__":
    main()
