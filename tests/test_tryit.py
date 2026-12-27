"""The website's try-it page must decide every line as the gateway does."""
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

import pytest

from seqfilter import packs, rulecount
from seqfilter.gate import make_filter

TOOL = Path(__file__).resolve().parent.parent / "tools" / "tryit" / "build.py"
if not TOOL.exists():
    pytest.skip("needs the source tree", allow_module_level=True)
spec = importlib.util.spec_from_file_location("tryit_build", TOOL)
tryit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tryit)
PACKS = packs.all_packs()

MAIN = r"""
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argc; static char t[1 << 22]; static int o[1 << 20];
    int len = (int)fread(t, 1, sizeof t, stdin), n = tr_route(atoi(argv[1]), t, len, o);
    for (int i = 0; i < n; i++) printf("%d %d %d %d\n", o[4*i], o[4*i+1], o[4*i+2], o[4*i+3]);
}
"""
NODE = r"""
const fs=require('fs'),i=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2])),{}).exports;
i._initialize();const b=fs.readFileSync(0),L=b.reduce((n,c)=>n+(c===10),0),p=i.alloc(b.length),o=i.alloc(16*L);
new Uint8Array(i.memory.buffer,p,b.length).set(b);const n=i.route(+process.argv[3],p,b.length,o),r=new Int32Array(i.memory.buffer,o,4*n);
for(let k=0;k<n;k++)console.log(r.slice(4*k,4*k+4).join(' '));
"""


def corpus(pack, n=600):
    """Lines of every pack, many of them damaged."""
    rnd = random.Random(pack["name"])
    own = [l.encode() for l, _ in pack["samples"]]
    rest = [l.encode() for p in PACKS for l, _ in p["samples"]]
    words = re.findall(r"'([^']*)'", pack["keep_always"] + pack["drop"]) or ["4634", "4625"]
    out = list(own)
    while len(out) < n:
        l = bytearray(rnd.choice(own if rnd.random() < 0.8 else rest))
        for _ in range(rnd.randint(0, 4)):
            k, at = rnd.random(), rnd.randrange(len(l)) if l else 0
            if k < 0.3:
                l[at:at + rnd.randint(1, 8)] = b""
            elif k < 0.6:
                l[at:at] = rnd.choice(words).replace("%", "").encode()
            elif k < 0.8:
                l[at:at] = rnd.choice([b'"', b"\\", b"=", b"|", b" ", b"{", b"}", b"<", b"\t", "č".encode(), b"\xff", b"\x00"])
            else:
                l += b" " + bytes(rnd.choice(own))
        l = bytes(l).replace(b"\n", b"").replace(b"\r", b"")
        if l.strip(b" \t"):
            out.append(l)
    out.append(own[0] + b' x="' + b"y" * 70000 + b'"')
    return out


def expected(pack, lines):
    def hits(expr):
        """Which lines the compiled filter lets through."""
        filt = make_filter({}, pack["format"], expr)
        got = set(filt.filter_bytes(b"\n".join(lines) + b"\n").split(b"\n"))
        return [l in got for l in lines]
    kx, dx = ([x["expr"] for x in rulecount.parts(pack[k])] for k in ("keep_always", "drop"))
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:       # each expression is compiled
        keep, drop, *rest = pool.map(hits, [pack["keep_always"], pack["drop"], *kx, *dx])
    kp, dp = rest[:len(kx)], rest[len(kx):]
    out = []
    for i in range(len(lines)):
        ps = kp if keep[i] else dp if drop[i] else []
        out.append((2 + drop[i] if keep[i] else int(drop[i]), next((j for j, h in enumerate(ps) if h[i]), -1)))
    return out


@lru_cache(None)
def case(i):
    lines = corpus(PACKS[i])
    return lines, expected(PACKS[i], lines)


def check(run):
    for i, p in enumerate(PACKS):
        lines, want = case(i)
        data = b"\r\n\n  \n".join(lines) + b"\n"          # Windows line ends and empty lines
        rows = [tuple(map(int, r.split())) for r in run(i, data).splitlines()]
        assert [data[s:s + l] for s, l, _, _ in rows] == lines, p["name"]
        assert [r[2:] for r in rows] == want, p["name"]
        for (line, siem), (verdict, rule) in zip(p["samples"], want):
            assert (verdict != 1) == siem, line
        assert all(rule >= 0 for verdict, rule in want if verdict), p["name"]


def test_page_program_decides_like_the_filters(tmp_path):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        pytest.skip("no C compiler")
    c, exe = tmp_path / "t.c", tmp_path / "t"
    c.write_text(tryit.c_source(PACKS) + MAIN)
    subprocess.run([cc, "-O1", "-w", "-o", str(exe), str(c), "-lm"], check=True)
    check(lambda i, data: subprocess.run([str(exe), str(i)], input=data, stdout=subprocess.PIPE, check=True).stdout)


def test_webassembly_decides_like_the_filters(tmp_path):
    if not (shutil.which("clang") and shutil.which("node") and Path("/usr/include/wasm32-wasi").exists()):
        pytest.skip("needs clang with wasi-libc, and node")
    page, wasm = tryit.build()
    (tmp_path / "t.wasm").write_bytes(wasm)
    (tmp_path / "t.js").write_text(NODE)
    check(lambda i, data: subprocess.run(["node", str(tmp_path / "t.js"), str(tmp_path / "t.wasm"), str(i)],
                                         input=data, stdout=subprocess.PIPE, check=True).stdout)
    assert "connect-src 'none'" in page and "http-equiv" in page


def test_examples_show_both_ways():
    for p in PACKS:
        d = tryit.pack_data(p)
        lines = d["example"].encode().split(b"\n")
        verdicts = {v == 1 for v, _ in expected(p, lines)}
        assert verdicts == {True, False} and len(lines) == 60
        json.dumps(d)


def test_the_page_knows_how_each_source_looks():
    """Without an entry, the page says of its own example that it is from another source."""
    page = (TOOL.parent / "page.html").read_text()
    looks = page[page.index("const LOOKS={"):page.index("let api,")]
    assert [p["name"] for p in PACKS if f"'{p['name']}':/" not in looks] == []
