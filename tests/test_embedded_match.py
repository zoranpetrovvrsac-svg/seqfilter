"""The generated sf_match() on its own, as `--emit-c` gives it to other programs: compiled
with AddressSanitizer and UBSan, on heap buffers of the exact size, so one byte too far fails."""
import math
import random
import shutil
import subprocess

import pytest

from seqfilter.core import Filter
from seqfilter import ref

CASES = {
    "csv": ("b = 'zz' OR c > 5", dict(columns=["a", "b", "c"])),
    "csv-end": ("$-1 = 'zz' OR a = 'q'", dict(columns=["a", "b", "c"])),
    "quoted": ("b = 'zz' OR c > 5", dict(columns=["a", "b", "c"], quote=True)),
    "quoted-lines": ("b = 'zz' OR $-1 = 'x'", dict(columns=["a", "b", "c"], quote=True, lines=True)),
    "json": ("a = 'zz' OR b.c > 5", dict(fmt="json")),
    "kv": ("a = 'zz' OR b > 5 OR line LIKE '%zz'", dict(fmt="kv")),
    "cef": ("act = 'zz' OR cef.severity > 5", dict(fmt="cef")),
}
# reads [4-byte length, bytes]... and matches each one row by row, as an embedder would
MAIN = r"""
#include <stdio.h>
int main(void) {
    unsigned n;
    while (fread(&n, 4, 1, stdin) == 1) {
        char *b = malloc(n ? n : 1);
        if (n && fread(b, 1, n, stdin) != n) return 9;
        const char *p = b, *end = b + n, *stop = NULL;
        if (!n || end[-1] != '\n') {
            if (sf_match(p, end, &stop) != 6 || stop != end) return 3;
        } else while (p < end) {
            int r = sf_match(p, end, &stop);
            if (stop < p || stop > end) return 4;
            if (r & 2) p = stop;
#if SF_QUOTE && !SF_LINES
            else p = sf_skip_row_q(stop, end);
#else
            else p = (const char *)memchr(stop, '\n', (size_t)(end - stop)) + 1;
#endif
        }
        free(b);
    }
    return 0;
}
"""
PIECES = [b'"', b'""', b"\\", b"\\u12", b",", b" ", b"=", b"|", b"{", b"}", b"[", b"]", b":", b'"a"', b'"b"', b'"c"',
          b"a=", b"b=", b"act=", b"CEF:0|", b"<13>", b"zz", b"inf", b"6e2", b"7", b"\r", b"\x00", b"\xff", b"\n"]


@pytest.fixture(scope="module")
def cc(tmp_path_factory):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        pytest.skip("no C compiler")
    wd = tmp_path_factory.mktemp("embedded")
    (wd / "p.c").write_text("int main(void){return 0;}\n")
    r = subprocess.run([cc, "-fsanitize=address,undefined", "-o", str(wd / "p"), str(wd / "p.c")], capture_output=True)
    if r.returncode or subprocess.run([str(wd / "p")]).returncode:
        pytest.skip("no compiler with AddressSanitizer/UBSan here")
    return cc


@pytest.mark.parametrize("name", CASES)
def test_arbitrary_buffers(name, cc, tmp_path):
    expr, kw = CASES[name]
    (tmp_path / "t.c").write_text(Filter(expr, **kw).c_source(with_main=False) + MAIN)
    subprocess.run([cc, "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-o", str(tmp_path / "t"), str(tmp_path / "t.c"), "-lm"], check=True)
    rng = random.Random(name)
    bufs = [b"", b"\n", b'"\n', b"x", b"aaaa,b", b'{"a":"x\\\n', b'{"a\\\n', b'{"a\n', b'{"a":["x\\\n', b'{"a":\n',
            b'a="x\\\n', b'aa,"bb\n', b'aa,"bb""\n', b'aa,"bb"', b'CEF:0|a\\\n']
    for i in range(20000):
        b = b"".join(rng.choices(PIECES, k=rng.randint(0, 12)))
        bufs.append(b if i % 4 == 0 else b + b"\n")
    r = subprocess.run([str(tmp_path / "t")], input=b"".join(len(b).to_bytes(4, "little") + b for b in bufs),
                       capture_output=True, timeout=100)
    assert r.returncode == 0, r.stderr.decode(errors="replace")[:1500]


NUMBERS = {b"600": 600, b" 600 ": 600, b"6e2": 600, b"+.6E+3": 600, b"60000e-2": 600, b"5.": 5, b"-1.5e3": -1500,
           b"0" * 22 + b"600": 600, b"0.5": 0.5, b"000.5": 0.5, b"0": 0, b"000": 0, b"-0": 0, b"9" * 50: float(b"9" * 50),
           b"1e999": math.inf, b"1e-999": 0, b"1e99999999999999999999": math.inf, b"\t7": 7}
NOT_NUMBERS = [b"", b" ", b"inf", b"-inf", b"Infinity", b"nan", b"NAN(1)", b"0x1000", b"0x1p10", b"1_000", b"1,5", b".", b"+",
               b"+-6", b"e5", b"6e", b"6e+", b"6e2x", b"6e2.5", b"1.2.3", b"600a", b"- 6"]


def test_numbers():
    # one number per row; > and < together tell every value from "not a number"
    rows = list(NUMBERS) + NOT_NUMBERS
    data = b"".join(b"%d;%s\n" % (i, v) for i, v in enumerate(rows))
    cols = ["i", "v"]
    for op, py in ((">=", lambda x: x >= 5), ("<", lambda x: x < 5), ("!=", lambda x: x != 600), ("=", lambda x: x == 600)):
        lim = 600 if op in ("!=", "=") else 5
        got = Filter(f"v {op} {lim}", cols, delimiter=";").filter_bytes(data)
        ids = {int(l.split(b";")[0]) for l in got.splitlines()}
        assert ids == {i for i, v in enumerate(rows) if v in NUMBERS and py(NUMBERS[v])}, op
    for v in rows:
        x = ref.parse_num(v)
        assert x == NUMBERS[v] if v in NUMBERS else math.isnan(x), v


def test_numbers_like_reference():
    rng = random.Random(5)
    vals = {b"".join(rng.choices([b"0", b"00", b"5", b"61", b".", b"e", b"E", b"-", b"+", b" ", b"9", b"inf", b"x"], k=rng.randint(1, 8)))
            for _ in range(30000)}
    data = b"".join(v + b";\n" for v in sorted(vals))
    for expr in ("v > 50", "v <= 50"):
        want = b"".join(v + b";\n" for v in sorted(vals)
                        if (ref.parse_num(v) > 50 if ">" in expr else ref.parse_num(v) <= 50))
        assert Filter(expr, ["v", "w"], delimiter=";").filter_bytes(data) == want


def test_quote_never_closed():
    f = Filter("a = 'x'", ["a", "b"], quote=True)
    assert f.filter_bytes(b'x,"open, still\nopen\n') == b'x,"open, still\nopen\n'
