"""seqfilter command line."""
from __future__ import annotations

import argparse
import os
import sys


DELIM_NAMES = {"tab": "\t", "\\t": "\t", "pipe": "|", "comma": ",", "semicolon": ";", "space": " "}

EPILOG = """examples:
  seqfilter "status >= 500 AND path LIKE '/api/%'" access.csv
  seqfilter -d '|' -c "l_shipdate >= DATE '1994-01-01' AND l_discount BETWEEN 0.05 AND 0.07" lineitem.tbl
  zcat logs.csv.gz | seqfilter "level = 'ERROR'" > errors.csv
  seqfilter --no-header -d tab "\\$3 > 100" data.tsv
  seqfilter -H -q -l -d space '$-2 >= 500' access.log        # $-2 = second-to-last field
  seqfilter --advise "qty < 24 AND region = 'EU'" sample.csv
"""


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="seqfilter",
        description="Fast row filter for delimited text. Compiles the filter to C for the file's "
                    "column layout and decides each row as early as possible "
                    "(sequential Boolean evaluation, Plavsic & Danielsson 1979).",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("expression", help="filter, SQL WHERE syntax")
    ap.add_argument("files", nargs="*", help="input files (default: standard input)")
    ap.add_argument("-d", "--delimiter", default=",", help="field delimiter (default ','; also tab, pipe)")
    ap.add_argument("-q", "--quote", action="store_true",
                    help='fields may be "quoted" (may contain delimiters/newlines; slower)')
    ap.add_argument("-l", "--lines", action="store_true",
                    help="with --quote: every row is one line (quoted fields never contain newlines); "
                         "enables streaming, $-N columns and the literal prefilter")
    ap.add_argument("--no-prefilter", action="store_true",
                    help="do not skip ahead to rows containing required literal text")
    ap.add_argument("-P", "--prefilter", action="append", metavar="TEXT",
                    help="you assert that every matching row contains TEXT (repeatable: any of them); "
                         "only rows containing it are checked, each still exactly. Rows without it are "
                         "never output, so the assertion must hold")
    ap.add_argument("-j", "--json", action="store_true",
                    help="input is JSON lines (one object per line); refer to keys by name or "
                         "dotted path, e.g. \"level = 'error' AND http.status >= 500\"")
    ap.add_argument("--kv", action="store_true",
                    help="input is key=value logs (Fortinet and many appliances); refer to keys by "
                         "name; syslog.severity / syslog.facility come from a leading <PRI>")
    ap.add_argument("--cef", action="store_true",
                    help="input is CEF (ArcSight Common Event Format); header fields are cef.vendor, "
                         "cef.product, cef.signature_id, cef.name, cef.severity, ...")
    ap.add_argument("-H", "--no-header", action="store_true",
                    help="input has no header row; refer to columns as $1, $2, ...")
    ap.add_argument("-c", "--count", action="store_true", help="print only the number of matching rows")
    ap.add_argument("--no-header-out", action="store_true", help="do not print the header line")
    ap.add_argument("-t", "--type", action="append", default=[], metavar="COL=num|str",
                    help="force a column's type")
    ap.add_argument("-T", "--threads", type=int, default=0, metavar="N",
                    help="cores to use on regular files (default: all; small files use fewer)")
    ap.add_argument("--stats", action="store_true", help="print throughput and decision statistics to stderr")
    ap.add_argument("--explain", action="store_true", help="show how the filter will be evaluated and exit")
    ap.add_argument("--advise", action="store_true",
                    help="measure on a sample of the first file how early rows are decided, "
                         "and suggest a better column order")
    ap.add_argument("--emit-c", action="store_true",
                    help="print the generated C filter (no main) for embedding, and exit")
    ap.add_argument("--fluent-bit", metavar="OUT.wasm",
                    help="with --json: build a Fluent Bit filter_wasm plugin for this filter and "
                         "print the Fluent Bit configuration to use it (needs the WASI SDK)")
    ap.add_argument("--cc", help="C compiler to use (default: $CC, cc, gcc, clang)")
    ap.add_argument("--print-binary", action="store_true",
                    help="compile, print the path of the filter program and exit; run it later "
                         "as: PROGRAM [--count] [--stats] [--skip-header] [FILE|-]...")
    a = ap.parse_args(argv)

    delim = DELIM_NAMES.get(a.delimiter.lower(), a.delimiter)
    if a.prefilter and a.no_prefilter:
        print("seqfilter: --prefilter and --no-prefilter cannot be combined", file=sys.stderr)
        return 2
    slow = a.explain or a.emit_c or a.advise or a.fluent_bit
    try:
        header_line = None
        fmt = "json" if a.json else "kv" if a.kv else "cef" if a.cef else "csv"
        if fmt != "csv":
            a.no_header = True
        if a.no_header:
            pass
        elif a.files and a.files[0] != "-":
            with open(a.files[0], "rb") as fh:
                header_line = fh.readline()
        elif slow and not a.json:
            raise _Err("--explain/--emit-c/--advise need a file to read the header from")
        else:
            header_line = _read_stdin_line()
        prefilter = a.prefilter if a.prefilter else not a.no_prefilter
        key = _cache_key(a, delim, header_line, prefilter)
        binary = None if slow else _cached_binary(key)
        if binary is None:
            from .core import Filter, FilterError, read_header, split_header
            try:
                types = {}
                for t in a.type:
                    k, _, v = t.partition("=")
                    types[k] = v.lower()
                columns = None if a.no_header else split_header(header_line, delim, a.quote)
                if a.advise and fmt != "csv":
                    raise FilterError("--advise works on delimited text, not JSON")
                if a.files and not a.no_header:
                    for f in a.files[1:]:
                        if f != "-" and read_header(f, delim, a.quote)[1] != columns:
                            raise FilterError(f"{f}: header differs from {a.files[0]}")
                filt = Filter(a.expression, columns, delimiter=delim, quote=a.quote, types=types,
                              cc=a.cc, has_header=not a.no_header, lines=a.lines,
                              prefilter=prefilter, fmt=fmt)
                if a.emit_c:
                    sys.stdout.write(filt.c_source(with_main=False))
                    return 0
                if a.fluent_bit:
                    out = filt.build_fluent_bit_plugin(a.fluent_bit)
                    print(FLUENT_BIT_SNIPPET.format(path=os.path.abspath(out),
                                                    expr=a.expression.replace("\n", " ")))
                    return 0
                if a.explain:
                    print(filt.explain())
                    return 0
                if a.advise:
                    from .advise import advise
                    print(advise(filt, a.files[0]))
                    return 0
                binary = filt.binary()
                _remember(key, binary)
            except FilterError as e:
                raise _Err(str(e)) from None
        elif a.files and not a.no_header and len(a.files) > 1:
            for f in a.files[1:]:
                if f != "-":
                    with open(f, "rb") as fh:
                        if fh.readline().rstrip(b"\r\n") != header_line.rstrip(b"\r\n"):
                            raise _Err(f"{f}: header differs from {a.files[0]}")
        if a.print_binary:
            print(binary)
            return 0
        if header_line is not None and not a.count and not a.no_header_out:
            sys.stdout.buffer.write(header_line if header_line.endswith(b"\n") else header_line + b"\n")
        sys.stdout.flush()
        stdin_after_header = header_line is not None and (not a.files or a.files == ["-"])
        args = [binary]
        if a.count:
            args.append("--count")
        if a.stats:
            args.append("--stats")
        if a.threads:
            args.append(f"--threads={a.threads}")
        if not a.no_header and not stdin_after_header and a.files:
            args.append("--skip-header")
        args += a.files
        os.execv(binary, args)          # replace this process: no extra fork, no waiting
    except _Err as e:
        print(f"seqfilter: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


FLUENT_BIT_SNIPPET = """Built {path}

Fluent Bit configuration (classic format):

[FILTER]
    Name            wasm
    Match           *
    Wasm_Path       {path}
    Function_Name   seqfilter_filter
    Event_Format    json
    Accessible_Paths .

Records for which `{expr}` is true are kept; all others are dropped."""


class _Err(Exception):
    pass


def _cache_dir():
    base = os.environ.get("SEQFILTER_CACHE") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "seqfilter")
    os.makedirs(base, exist_ok=True)
    return base


def _cache_key(a, delim, header_line, prefilter):
    import hashlib
    from . import __version__
    parts = [__version__, a.expression, delim, a.quote, a.lines, a.json, a.kv, a.cef, sorted(a.type), prefilter,
             a.no_header, header_line, a.cc or os.environ.get("CC", ""), _runtime_mtime()]
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:24]


def _runtime_mtime():
    here = os.path.dirname(os.path.abspath(__file__))
    return tuple(int(os.path.getmtime(os.path.join(here, f))) for f in ("runtime.c.in", "codegen.py"))


def _cached_binary(key):
    idx = os.path.join(_cache_dir(), "idx_" + key)
    try:
        with open(idx) as fh:
            path = fh.read().strip()
    except OSError:
        return None
    return path if os.access(path, os.X_OK) else None


def _remember(key, binary):
    idx = os.path.join(_cache_dir(), "idx_" + key)
    tmp = f"{idx}.{os.getpid()}"
    with open(tmp, "w") as fh:
        fh.write(binary)
    os.replace(tmp, idx)


def _read_stdin_line() -> bytes:
    """Read exactly one line from fd 0 without buffering past it (the rest goes to the scanner)."""
    out = bytearray()
    while True:
        b = os.read(0, 1)
        if not b:
            break
        out += b
        if b == b"\n":
            break
    return bytes(out)


if __name__ == "__main__":
    sys.exit(main())
