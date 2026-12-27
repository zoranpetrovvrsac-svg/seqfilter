"""Build the website's try-it page: the ready rule packs, compiled for the browser.

    python tools/tryit/build.py OUT.html [--font nunito.woff2]

The page is one file. It holds the C code that the gateway itself compiles for each pack, as
WebAssembly, so it decides every line as the gateway does. It has no network access of its
own (see the Content-Security-Policy in page.html). Needs clang with the wasm32 target,
wasm-ld and wasi-libc (Debian/Ubuntu: clang lld wasi-libc libclang-rt-18-dev-wasm32).
Run it again after changing a pack or the code generator.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from seqfilter import __version__, packs, rulecount                      # noqa: E402
from seqfilter.gate import make_filter                                   # noqa: E402

GLUE = r"""
typedef int (*tr_match)(const char *, const char *, const char **);
static int tr_first(const tr_match *m, int n, const char *p, const char *e) {
    const char *stop;
    for (int i = 0; i < n; i++) if (m[i](p, e, &stop) & 1) return i;
    return -1;
}
__attribute__((export_name("alloc"))) char *tr_alloc(int n) { return malloc((size_t)n); }
__attribute__((export_name("release"))) void tr_release(void *p) { free(p); }

/* Route every line of text (which ends with \n). For each line that is not empty, writes four
 * numbers: start, length, decision, rule. Decision: 0 to the SIEM, no rule matched; 1 archive
 * only; 2 to the SIEM, always kept; 3 the same, although a drop rule matched too.
 * Rule: the first part that matched, or -1. Returns the number of lines. */
__attribute__((export_name("route"))) int tr_route(int pack, char *text, int len, int *out) {
    int n = 0;
    for (char *p = text, *end = text + len; p < end; ) {
        char *nl = memchr(p, '\n', (size_t)(end - p)), *e, *next, *stop_;
        const char *stop;
        if (!nl) break;
        next = nl + 1; e = nl;
        if (e > p && e[-1] == '\r') e--;
        for (stop_ = p; stop_ < e && (*stop_ == ' ' || *stop_ == '\t'); stop_++) {}
        if (stop_ < e) {
            char was = *e; *e = '\n';
            int keep = tr_packs[pack].keep(p, e + 1, &stop) & 1, drop = tr_packs[pack].drop(p, e + 1, &stop) & 1;
            out[4 * n] = (int)(p - text); out[4 * n + 1] = (int)(e - p);
            out[4 * n + 2] = keep ? 2 + drop : drop;
            out[4 * n + 3] = keep ? tr_first(tr_packs[pack].k, tr_packs[pack].nk, p, e + 1)
                           : drop ? tr_first(tr_packs[pack].d, tr_packs[pack].nd, p, e + 1) : -1;
            *e = was; n++;
        }
        p = next;
    }
    return n;
}
"""


def c_source(all_packs):
    src, table = [], []

    def matcher(pack, expr, name):
        c = make_filter({}, pack["format"], expr).filter_c
        src.append(re.sub(r"\bSF_", name.upper() + "_", re.sub(r"\bsf_", name + "_", c)))
        return name + "_match"
    for i, p in enumerate(all_packs):
        keep, drop = rulecount.parts(p["keep_always"]), rulecount.parts(p["drop"])
        k = [matcher(p, x["expr"], f"p{i}k{j}") for j, x in enumerate(keep)]
        d = [matcher(p, x["expr"], f"p{i}d{j}") for j, x in enumerate(drop)]
        table.append("{%s, %s, %d, %d, {%s}, {%s}}" % (
            matcher(p, p["keep_always"], f"p{i}k"), matcher(p, p["drop"], f"p{i}d"),
            len(k), len(d), ", ".join(k), ", ".join(d)))
    src.append("static const struct { int (*keep)(const char *, const char *, const char **), "
               "(*drop)(const char *, const char *, const char **); int nk, nd; "
               "int (*k[64])(const char *, const char *, const char **), "
               "(*d[64])(const char *, const char *, const char **); } tr_packs[] = {\n" + ",\n".join(table) + "};")
    return "\n".join(src) + GLUE


def compile_wasm(src, clang="clang"):
    with tempfile.TemporaryDirectory() as t:
        c, out = Path(t, "try.c"), Path(t, "try.wasm")
        c.write_text(src)
        r = subprocess.run([clang, "--target=wasm32-wasi", "-Oz", "-w", "-mexec-model=reactor",
                            "-Wl,--strip-all", "-o", str(out), str(c)], capture_output=True, text=True)
        if r.returncode:
            sys.exit(r.stderr)
        return out.read_bytes()


def pack_data(p):
    return {"name": p["name"], "title": p["title"], "format": p["format"], "notes": p["notes"],
            "keep": p["keep_always"], "drop": p["drop"],
            "keepParts": [x["label"] for x in rulecount.parts(p["keep_always"])],
            "dropParts": [x["label"] for x in rulecount.parts(p["drop"])],
            "example": example(p)}


def example(p, n=60):
    """Made-up lines: the pack's own samples repeated, with other times, addresses and names."""
    rnd = random.Random(p["name"])
    noise = [l for l, siem in p["samples"] if not siem]
    other = [l for l, siem in p["samples"] if siem]
    lines = [rnd.choice(noise) if rnd.random() < 0.7 else rnd.choice(other) for _ in range(n - len(p["samples"]))]
    lines += noise + other
    rnd.shuffle(lines)
    out = []
    for i, l in enumerate(lines):
        l = re.sub(r"\b10:00:0\d", f"10:{i // 12:02d}:{i % 12 * 5:02d}", l)
        l = re.sub(r"\b10\.1\.2\.3\b", f"10.1.{rnd.randint(1, 9)}.{rnd.randint(2, 250)}", l)
        out.append(l)
    return "\n".join(out)


def build(font=None, clang="clang"):
    ps = packs.all_packs()
    wasm = compile_wasm(c_source(ps), clang)
    page = (HERE / "page.html").read_text()
    face = ""
    if font:
        face = ("@font-face{font-family:Nunito;font-weight:200 1000;src:url(data:font/woff2;base64,"
                + base64.b64encode(Path(font).read_bytes()).decode() + ") format('woff2')}")
    data = json.dumps([pack_data(p) for p in ps]).replace("<", "\\u003c")
    for key, value in (("/*FONT*/", face), ("@VERSION@", __version__), ("/*PACKS*/[]", data),
                       ("@WASM@", base64.b64encode(gzip.compress(wasm, 9, mtime=0)).decode())):
        if page.count(key) != 1:
            sys.exit(f"page.html must have {key} once")
        page = page.replace(key, value)
    return page, wasm


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--font", help="a woff2 file of Nunito, put into the page")
    ap.add_argument("--clang", default=os.environ.get("CLANG", "clang"))
    a = ap.parse_args()
    page, wasm = build(a.font, a.clang)
    Path(a.out).write_text(page)
    print(f"{a.out}: {len(page) / 1e3:.0f} kB, program {len(wasm) / 1e3:.0f} kB")


if __name__ == "__main__":
    main()
