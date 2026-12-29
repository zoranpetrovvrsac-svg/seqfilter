"""Python API: compile a filter expression for a column layout and run it."""
from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

from .codegen import generate, generate_json
from .expr import FilterError, infer_types, parse, to_atoms

__all__ = ["Filter", "FilterError", "read_header"]

_RUNTIME = None


def _runtime_source():
    global _RUNTIME
    if _RUNTIME is None:
        _RUNTIME = resources.files(__package__).joinpath("runtime.c.in").read_text()
    return _RUNTIME


def cache_dir() -> Path:
    base = os.environ.get("SEQFILTER_CACHE") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "seqfilter")
    p = Path(base)
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Compiled filter programs are written here and then executed, so the directory must be
    # private: a binary planted by another user would be run with our privileges. Refuse one we
    # do not own, and tighten the permissions if it is readable or writable by group or other.
    if hasattr(os, "geteuid"):
        st = p.stat()
        if st.st_uid != os.geteuid():
            raise FilterError(f"cache directory {p} is owned by another user; "
                              "set SEQFILTER_CACHE to a directory you own")
        if st.st_mode & 0o077:
            os.chmod(p, st.st_mode & ~0o077)
    return p


def find_compiler(cc=None):
    for cand in [cc, os.environ.get("CC"), "cc", "gcc", "clang"]:
        if cand and shutil.which(cand):
            return cand
    raise FilterError("no C compiler found (install gcc or clang, or set CC)")


def split_header(line: bytes, delimiter: str, quote: bool):
    text = line.decode("utf-8", errors="replace").rstrip("\r\n")
    if quote:
        return next(csv.reader(io.StringIO(text), delimiter=delimiter))
    return text.split(delimiter)


def read_header(path, delimiter=",", quote=False):
    with open(path, "rb") as fh:
        line = fh.readline()
    return line, split_header(line, delimiter, quote)


def json_paths(expression):
    """Key paths used by a filter over JSON lines, in order of first use."""
    node = parse(expression)
    out = []

    def walk(n):
        if n.op != "pred":
            for a in n.args:
                walk(a)
            return
        names = [n.pred.col] + ([n.pred.value] if n.pred.kind == "colcmp" else [])
        for name in names:
            if name.startswith("$"):
                raise FilterError(f"{name}: with --json/--kv/--cef, refer to fields by name (e.g. status, http.method)")
            if name not in out:
                out.append(name)

    walk(node)
    return out


def positional_columns(expression):
    refs = [int(m) for m in re.findall(r"\$(-?\d+)", expression)]
    if not refs:
        raise FilterError("without a header, refer to columns as $1, $2, ... or $-1 (last), $-2, ...")
    return [f"${i}" for i in range(1, max([r for r in refs if r > 0], default=0) + 1)]


class Filter:
    """A compiled early-decision row filter.

    >>> f = Filter("price < 10 AND country = 'RS'", ["id", "country", "price"])
    >>> f.count("data.csv")
    """

    def __init__(self, expression, columns=None, *, delimiter=",", quote=False, types=None,
                 cc=None, has_header=None, lines=False, prefilter=True, json=False, fmt=None):
        self.fmt = fmt or ("json" if json else "csv")
        if self.fmt not in ("csv", "json", "kv", "cef"):
            raise FilterError(f"unknown format {self.fmt!r}")
        json = self.json = self.fmt != "csv"      # keyed formats share the JSON engine
        if json:
            has_header = False
            columns = json_paths(expression)
        self._has_header = (columns is not None) if has_header is None else has_header
        if columns is None:
            columns = positional_columns(expression)
        if len(delimiter.encode()) != 1:
            raise FilterError("delimiter must be a single byte")
        self.expression = expression
        self.columns = list(columns)
        self.delimiter = delimiter
        self.quote = quote
        self.node = parse(expression)
        self.types = infer_types(self.node, self.columns, types or {})
        self.terms = to_atoms(self.node, self.columns, self.types)
        self.lines = lines or not quote or json
        self.prefilter = prefilter
        try:
            if json:
                # JSON may escape any character, so literal text is only used when you assert it
                self.filter_c, self.needles = generate_json(
                    self.terms, self.columns, expression,
                    prefilter if isinstance(prefilter, (list, tuple)) else False, fmt=self.fmt)
            else:
                self.filter_c, self.needles = generate(self.terms, self.columns, delimiter, quote,
                                                       expression, lines=self.lines, prefilter=prefilter)
        except ValueError as e:
            raise FilterError(str(e)) from None
        self.cc = cc
        self._binary = None

    # -------------------------------------------------------------- source
    def c_source(self, with_main=True):
        """Generated C. Without main it is a self-contained header-style unit exposing
        sf_match() (and sf_skip_row_q() in quoted mode) for embedding in other programs."""
        return self.filter_c + ("\n" + _runtime_source() if with_main else "")

    def explain(self):
        names = self.columns
        from .expr import colname
        if self.json:
            lines = [f"filter: {self.expression}",
                     {"json": "JSON lines", "kv": "key=value lines", "cef": "CEF lines"}[self.fmt] + ": keys are read in the order they appear; the row is decided as "
                     "soon as the needed keys are seen: " + ", ".join(self.columns)]
            if self.needles:
                lines.append("prefilter (your assertion): only rows containing " +
                             " or ".join(repr(n.decode('utf-8', 'replace')) for n in self.needles))
            lines.append(f"normalized to {len(self.terms)} AND-term(s):")
            for t in self.terms:
                lines.append("  " + " AND ".join(sorted(a.describe(names) for a in t)))
            return "\n".join(lines)
        used = sorted({c for t in self.terms for a in t for c in a.cols if c >= 0})
        back = sorted({c for t in self.terms for a in t for c in a.cols if c < 0}, reverse=True)
        num = lambda c: ", number" if self.types.get(c) == "num" else ""
        lines = [f"filter: {self.expression}"]
        if back:
            lines.append("read first, backwards from the end of each line: " +
                         ", ".join(f"{colname(names, c)}{num(c)}" for c in back))
        if used:
            lines.append("read from the start of the line: " +
                         ", ".join(f"{names[c]} (#{c + 1}{num(c)})" for c in used) +
                         f"; never past column #{max(used) + 1}")
        if self.needles:
            texts = " or ".join(repr(n.decode("utf-8", "replace")) for n in self.needles)
            if isinstance(self.prefilter, (list, tuple)):
                lines.append(f"prefilter (your assertion): only rows containing {texts} are checked")
            else:
                lines.append(f"literal prefilter: only rows containing {texts} are checked")
        lines.append(f"normalized to {len(self.terms)} AND-term(s):")
        for t in self.terms:
            parts = sorted(t, key=lambda a: (max(a.cols) >= 0, max(a.cols)))
            lines.append("  " + " AND ".join(a.describe(names) for a in parts))
        return "\n".join(lines)

    # -------------------------------------------------------------- build
    def binary(self):
        if self._binary:
            return self._binary
        src = self.c_source(with_main=True)
        cc = find_compiler(self.cc)
        key = hashlib.sha256((cc + "\0" + src).encode()).hexdigest()[:20]
        exe = cache_dir() / f"sf_{key}"
        if not exe.exists():
            cfile = cache_dir() / f"sf_{key}.c"
            cfile.write_text(src)
            tmp = cache_dir() / f"sf_{key}.{os.getpid()}.tmp"
            for flags in (["-O2", "-march=native", "-pthread"], ["-O2", "-pthread"]):
                r = subprocess.run([cc, *flags, "-o", str(tmp), str(cfile)],
                                   capture_output=True, text=True)
                if r.returncode == 0:
                    break
            else:
                raise FilterError(f"C compilation failed:\n{r.stderr}")
            os.replace(tmp, exe)
        self._binary = str(exe)
        return self._binary

    # -------------------------------------------------------------- Fluent Bit plugin
    def build_fluent_bit_plugin(self, out_path, wasi_sdk=None):
        """Compile this JSON filter to a Fluent Bit filter_wasm module (.wasm)."""
        from .codegen import FLUENT_BIT_ENTRY
        if self.fmt != "json":
            raise FilterError("the Fluent Bit plugin needs a JSON filter (--json): "
                              "Fluent Bit hands records to WASM filters as JSON")
        sdk = wasi_sdk or os.environ.get("WASI_SDK_PATH") or "/opt/wasi-sdk"
        clang = os.path.join(sdk, "bin", "clang")
        if not os.access(clang, os.X_OK):
            raise FilterError(f"WASI SDK not found at {sdk}; install it from "
                              "https://github.com/WebAssembly/wasi-sdk and set WASI_SDK_PATH")
        src = self.filter_c + FLUENT_BIT_ENTRY
        cfile = cache_dir() / ("fb_" + hashlib.sha256(src.encode()).hexdigest()[:20] + ".c")
        cfile.write_text(src)
        cmd = [clang, "--target=wasm32-wasip1", "-O3", "-mexec-model=reactor",
               "-z", "stack-size=65536", "-Wl,--export=seqfilter_filter",
               "-Wl,--export=__heap_base", "-Wl,--export=__data_end", "-Wl,--strip-all",
               "-o", str(out_path), str(cfile)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise FilterError(f"WASM compilation failed:\n{r.stderr}")
        return str(out_path)

    # -------------------------------------------------------------- run
    def run(self, files=(), *, count=False, stats=False, skip_header=None, stdout=None,
            stdin=None, threads=0):
        """Run over files (or stdin if none). Returns the CompletedProcess."""
        skip_header = self._has_header if skip_header is None else skip_header
        args = [self.binary()]
        if count:
            args.append("--count")
        if stats:
            args.append("--stats")
        if threads:
            args.append(f"--threads={threads}")
        if skip_header and files:
            args.append("--skip-header")
        args += [str(f) for f in files]
        return subprocess.run(args, stdout=stdout, stdin=stdin)

    def count(self, *files, skip_header=None):
        skip_header = self._has_header if skip_header is None else skip_header
        r = subprocess.run([self.binary(), "--count", *(["--skip-header"] if skip_header else []),
                            *map(str, files)], capture_output=True, check=True)
        return int(r.stdout)

    def filter_bytes(self, data: bytes, skip_header=False) -> bytes:
        """Filter an in-memory buffer; returns the matching rows."""
        args = [self.binary()] + (["--skip-header"] if skip_header else []) + ["-"]
        return subprocess.run(args, input=data, capture_output=True, check=True).stdout
