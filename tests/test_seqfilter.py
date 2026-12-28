"""Tests: parser behaviour, CLI behaviour, and differential testing of the generated C
against the pure-Python reference on random data and random filters."""
import os
import random
import subprocess
import sys

import pytest

from seqfilter import Filter, FilterError
from seqfilter import ref
from seqfilter.expr import parse

COLS = ["id", "qty", "price", "name", "city", "d1", "d2", "note"]
NUMS = ["0", "1", "5", "17", "24", "-3", "0.05", "0.07", "1.5", "100", "2.50", "", "abc", " 7 ",
        "1e2", "-0.5", "007", "3."]
STRS = ["", "a", "ab", "abc", "b", "Belgrade", "Novi Sad", "Nis", "x_y", "50%", "BRASS",
        "LARGE BRASS", "MEDIUM POLISHED TIN", "it's"]
DATES = ["1994-01-01", "1994-06-30", "1995-01-01", "1995-09-15", "1998-12-01", "", "2000-02-29"]


def rand_value(rng, c, quote, lines=False):
    if c in ("id", "qty", "price"):
        return rng.choice(NUMS)
    if c in ("d1", "d2"):
        return rng.choice(DATES)
    v = rng.choice(STRS)
    if quote and rng.random() < 0.3:
        choices = ['a,b', 'say ""hi""', 'x', ''] + ([] if lines else ['line\nbreak'])
        v = rng.choice(choices)
        if lines and rng.random() < 0.1:
            return '"' + v                                  # malformed: unterminated quote
        return '"' + v + '"'
    return v


def rand_data(rng, n, quote=False, lines=False):
    out = [",".join(COLS) + "\n"]
    for i in range(n):
        vals = [rand_value(rng, c, quote, lines) for c in COLS]
        if rng.random() < 0.05:
            vals = vals[: rng.randint(1, len(vals))]       # short row
        end = "\r\n" if rng.random() < 0.1 else "\n"
        out.append(",".join(vals) + end)
    if rng.random() < 0.5:
        out[-1] = out[-1].rstrip("\r\n")                   # no trailing newline
    return "".join(out).encode()


def lit(rng, c):
    if c in ("id", "qty", "price"):
        return rng.choice(["0", "1", "5", "17", "24", "0.05", "-1", "2.5", "100"])
    if c in ("d1", "d2"):
        return "DATE '" + rng.choice(DATES[:-2]) + "'"
    return "'" + rng.choice(STRS[1:-1] + ["it''s"]) + "'"


END_REL = {"d2": "$-2", "city": "$-4", "price": "$-6"}   # positions counted from the end


def rand_pred(rng, end_rel=False):
    c = rng.choice(COLS[:-1])
    if end_rel and c in END_REL and rng.random() < 0.6:
        return rand_pred_col(rng, c).replace(c, END_REL[c], 1)
    return rand_pred_col(rng, c)


def rand_pred_col(rng, c):
    k = rng.random()
    if k < 0.45:
        return f"{c} {rng.choice(['=', '!=', '<', '<=', '>', '>='])} {lit(rng, c)}"
    if k < 0.55 and c not in ("name", "city", "note"):
        a, b = sorted([lit(rng, c), lit(rng, c)])
        return f"{c} {'NOT ' if rng.random() < .2 else ''}BETWEEN {a} AND {b}"
    if k < 0.7:
        vals = ", ".join(lit(rng, c) for _ in range(rng.randint(1, 4)))
        return f"{c} {'NOT ' if rng.random() < .2 else ''}IN ({vals})"
    if k < 0.82 and c in ("name", "city"):
        pat = rng.choice(["%BRASS", "MEDIUM%", "%a%", "a_c", "%", "_", "N%d", "50%%", "Nis"])
        return f"{c} {'ILIKE' if rng.random() < .3 else 'LIKE'} '{pat if rng.random() < .5 else pat.swapcase()}'"
    if k < 0.9:
        a, b = ("d1", "d2") if c in ("d1", "d2") else ("qty", "price")
        return f"{a} {rng.choice(['<', '>=', '=', '!='])} {b}"
    return f"{c} IS {'NOT ' if rng.random() < .5 else ''}EMPTY"


def rand_expr(rng, depth=0, end_rel=False):
    if depth >= 2 or rng.random() < 0.4:
        p = rand_pred(rng, end_rel)
        return f"NOT ({p})" if rng.random() < 0.1 else p
    op = rng.choice([" AND ", " OR "])
    parts = [rand_expr(rng, depth + 1, end_rel) for _ in range(rng.randint(2, 3))]
    return "(" + op.join(parts) + ")"


def reference_output(filt, data, skip_header=True):
    return ref.filter_rows(filt.terms, data, filt.delimiter.encode(), filt.quote, filt.lines,
                           skip_header)


def expected(want):
    return want if want.endswith(b"\n") or not want else want + b"\n"


@pytest.mark.parametrize("seed", range(int(os.environ.get("SF_SEEDS", "120"))))
def test_random_filters_match_reference(seed, tmp_path):
    rng = random.Random(seed)
    mode = seed % 4            # 0,1: plain   2: quoted + lines (end-relative cols)   3: quoted multi-line
    quote = mode >= 2
    lines = mode == 2
    end_rel = mode in (1, 2)
    data = rand_data(rng, 300, quote, lines)
    expr = rand_expr(rng, end_rel=end_rel)
    types = {"qty": "num", "price": "num", "id": "num", "$-6": "num"} if end_rel else \
            {"qty": "num", "price": "num", "id": "num"}
    want = None
    for prefilter in (True, False):
        filt = Filter(expr, COLS, quote=quote, lines=lines, types=types, prefilter=prefilter)
        got = filt.filter_bytes(data, skip_header=True)
        if want is None:
            want = expected(reference_output(filt, data))
        assert got == want, (expr, prefilter, filt.needles)
        # same through a regular file (memory-mapped input path)
        path = tmp_path / "in.csv"
        path.write_bytes(data)
        got_file = subprocess.run([filt.binary(), "--skip-header", str(path)],
                                  capture_output=True, check=True).stdout
        assert got_file == want, ("file", expr, prefilter)


def test_prefilter_used_and_exact():
    data = b"h\n" + b"".join(b"%d,%s,%s\n" % (i, b"GET /a.gif" if i % 7 == 0 else b"GET /b.html",
                                              b"404" if i % 3 == 0 else b"200") for i in range(5000))
    f = Filter("$2 LIKE '%.gif' AND $3 = '404'", None, has_header=True)
    assert f.needles == [b".gif"]
    got = f.filter_bytes(data, skip_header=True)
    assert got == expected(ref.filter_rows(f.terms, data, b",", False, True, True))
    assert got.count(b"\n") == len([i for i in range(5000) if i % 21 == 0])


def test_end_relative_columns_on_access_log():
    log = (b'1.2.3.4 - - [13/Jul/1995:10:00:00 -0400] "GET /a.gif HTTP/1.0" 404 -\n'
           b'h - - [13/Jul/1995:10:00:01 -0400] "GET /x y z" 500 12\n'
           b'h - - [14/Jul/1995:10:00:01 -0400] "GET /b HTTP/1.0" 200 1500000\r\n'
           b'bad line\n')
    f = Filter("$-2 >= 500 OR $-1 >= 1000000", None, delimiter=" ", quote=True, lines=True)
    assert f.filter_bytes(log) == log.split(b"\n", 1)[1].rsplit(b"bad", 1)[0]


def test_tpch_style_query():
    data = (b"k|qty|disc|ship|mode\n"
            b"1|17|0.04|1994-03-13|AIR\n"
            b"2|23|0.05|1994-12-31|MAIL\n"
            b"3|24|0.06|1994-05-01|SHIP\n"
            b"4|10|0.07|1995-01-01|AIR\n")
    f = Filter("ship >= DATE '1994-01-01' AND ship < DATE '1995-01-01' "
               "AND disc BETWEEN 0.05 AND 0.07 AND qty < 24", ["k", "qty", "disc", "ship", "mode"],
               delimiter="|")
    assert f.filter_bytes(data, skip_header=True) == b"2|23|0.05|1994-12-31|MAIL\n"


def test_parse_errors():
    for bad in ["", "price <", "price < 'a' AND price > 1", "foo = 1", "(a = 1", "1 = 2"]:
        with pytest.raises(FilterError):
            Filter(bad, ["a", "price"])


def test_column_named_date_and_empty():
    f = Filter("date >= DATE '2024-01-01' AND empty IS NOT EMPTY", ["date", "empty"])
    assert f.filter_bytes(b"2024-02-01,x\n2023-01-01,x\n2024-03-01,\n") == b"2024-02-01,x\n"


def test_contradiction_and_tautology():
    f = Filter("a = 1 AND NOT a = 1", ["a"])
    assert f.filter_bytes(b"1\n2\n") == b""
    f = Filter("a = 1 OR NOT a = 1", ["a"])
    assert f.filter_bytes(b"1\n2\n") == b"1\n2\n"


def run_cli(args, stdin=None):
    return subprocess.run([sys.executable, "-m", "seqfilter", *args], input=stdin,
                          capture_output=True)


def test_cli_files_stdin_count(tmp_path):
    p = tmp_path / "a.csv"
    q = tmp_path / "b.csv"
    p.write_bytes(b"x,y\n1,a\n5,b\n")
    q.write_bytes(b"x,y\n7,c\n2,d\n")
    r = run_cli(["x > 3", str(p), str(q)])
    assert r.stdout == b"x,y\n5,b\n7,c\n", r.stderr
    r = run_cli(["-c", "x > 3", str(p), str(q)])
    assert r.stdout.strip() == b"2"
    r = run_cli(["x > 3"], stdin=b"x,y\n1,a\n5,b\n")
    assert r.stdout == b"x,y\n5,b\n", r.stderr
    r = run_cli(["-H", "-d", "tab", "$2 = 'b'"], stdin=b"1\ta\n5\tb\n")
    assert r.stdout == b"5\tb\n", r.stderr
    r = run_cli(["nope = 1", str(p)])
    assert r.returncode == 2 and b"unknown column" in r.stderr


def test_emit_c_compiles_standalone(tmp_path):
    p = tmp_path / "a.csv"
    p.write_bytes(b"x,y\n1,a\n")
    r = run_cli(["--emit-c", "x > 3 AND y LIKE 'a%'", str(p)])
    c = tmp_path / "f.c"
    c.write_bytes(r.stdout + b"\nint main(void){const char*s,*r=\"5,ab\\n\";return sf_match(r,r+5,&s)&1?0:1;}\n")
    subprocess.run(["cc", "-O2", "-o", str(tmp_path / "f"), str(c)], check=True)
    assert subprocess.run([str(tmp_path / "f")]).returncode == 0


@pytest.mark.parametrize("density", [1, 5, 50, 5000])
def test_prefilter_adaptive_switch_is_exact(density):
    # > 1 MB of rows; the literal occurs in every `density`-th row, sometimes at a row edge
    rng = random.Random(density)
    rows = []
    for i in range(60000):
        mid = "needle!" if i % density == 0 else rng.choice(["needle", "eedle!", "x"])
        rows.append(f"{i},{rng.choice(['a', 'bb', ''])}{mid},{rng.randint(0, 9)}\n")
    data = ("h,v,n\n" + "".join(rows)).encode()
    f = Filter("v LIKE '%needle!%' AND n >= 5", ["h", "v", "n"])
    assert f.needles == [b"needle!"]
    got = f.filter_bytes(data, skip_header=True)
    assert got == expected(ref.filter_rows(f.terms, data, b",", False, True, True))


def test_cli_prefilter_assertion_and_print_binary(tmp_path):
    p = tmp_path / "log.txt"
    p.write_bytes(b'a - - [x] "GET /a" 500 1\nb - - [x] "GET /b" 200 2\nc - - [x] "GET /c" 503 3')
    r = run_cli(["-H", "-q", "-l", "-d", "space", "-P", '" 5', "$-2 >= 500", str(p)])
    assert r.stdout == b'a - - [x] "GET /a" 500 1\nc - - [x] "GET /c" 503 3\n', r.stderr
    r = run_cli(["-H", "-q", "-l", "-d", "space", "--print-binary", "$-2 >= 500", str(p)])
    exe = r.stdout.decode().strip()
    assert subprocess.run([exe, "--count", str(p)], capture_output=True).stdout.strip() == b"2"
    r = run_cli(["-P", "x", "--no-prefilter", "$1 = 1", str(p)])
    assert r.returncode == 2


# ------------------------------------------------------------------ JSON lines
JKEYS = ["id", "qty", "price", "name", "city", "d1", "d2", "http.status", "http.path"]
JSTR = ["", "a", "Belgrade", "Novi Sad", "Nis", "x_y", "50%", "BRASS", "it's", 'say "hi"',
        "back\\slash", "café", "emoji \U0001F600", "line\nbreak", "/api/v1", "/static/x.gif"]


def jvalue(rng, key):
    r = rng.random()
    if key in ("id", "qty", "price", "http.status"):
        if r < 0.7:
            return rng.choice(["0", "1", "5", "17", "24", "-3", "0.05", "1.5", "100", "200", "404",
                               "500", "503", "2.50", "1e2"])
        if r < 0.85:
            return '"' + rng.choice(["500", "17", "abc", ""]) + '"'
        return rng.choice(["null", "true", "false"])
    if key in ("d1", "d2"):
        return '"' + rng.choice(DATES) + '"'
    s = rng.choice(JSTR)
    import json
    enc = json.dumps(s, ensure_ascii=rng.random() < 0.5)
    return enc if r < 0.9 else rng.choice(["null", "true", "7"])


def jline(rng):
    top = [k for k in JKEYS if "." not in k and rng.random() < 0.8]
    items = [f'"{k}": {jvalue(rng, k)}' for k in top]
    if rng.random() < 0.8:
        inner = [f'"{k.split(".")[1]}":{jvalue(rng, k)}' for k in JKEYS if k.startswith("http.")
                 and rng.random() < 0.85]
        if rng.random() < 0.2:
            inner.append('"extra": {"deep": [1, {"status": 999}], "s": "}{"}')
        rng.shuffle(inner)
        items.append('"http": {' + ", ".join(inner) + "}")
    if rng.random() < 0.15 and top:                       # duplicate key: the first one counts
        k = rng.choice(top)
        items.append(f'"{k}": {jvalue(rng, k)}')
    if rng.random() < 0.2:
        items.append('"noise": [1, "a,b", {"x": "}"}]')
    rng.shuffle(items)
    sep = rng.choice([",", ", ", " ,\t"])
    return "{" + sep.join(items) + "}" + ("\r" if rng.random() < 0.05 else "")


def jpred(rng):
    p = rand_pred_col(rng, rng.choice(COLS[:-1]))
    if rng.random() < 0.3:
        p = p.replace("price", "http.status", 1)
    if rng.random() < 0.2:
        p = p.replace("city", "http.path", 1)
    return p


def jexpr(rng, depth=0):
    if depth >= 2 or rng.random() < 0.4:
        p = jpred(rng)
        return f"NOT ({p})" if rng.random() < 0.1 else p
    op = rng.choice([" AND ", " OR "])
    return "(" + op.join(jexpr(rng, depth + 1) for _ in range(rng.randint(2, 3))) + ")"


@pytest.mark.parametrize("seed", range(int(os.environ.get("SF_SEEDS", "120"))))
def test_random_json_filters_match_reference(seed, tmp_path):
    rng = random.Random(10_000 + seed)
    lines = [jline(rng) for _ in range(300)]
    data = ("\n".join(lines) + ("\n" if rng.random() < 0.7 else "")).encode()
    expr = jexpr(rng)
    types = {k: "num" for k in ("id", "qty", "price", "http.status") if k in expr}
    filt = Filter(expr, json=True, types=types)
    want = expected(ref.filter_json(filt.terms, filt.columns, data))
    assert filt.filter_bytes(data) == want, expr
    path = tmp_path / "in.jsonl"
    path.write_bytes(data)
    got = subprocess.run([filt.binary(), str(path)], capture_output=True, check=True).stdout
    assert got == want, ("file", expr)


def test_json_malformed_lines_do_not_crash():
    rng = random.Random(7)
    good = [jline(rng) for _ in range(200)]
    junk = []
    for g in good:
        cut = rng.randint(0, len(g))
        junk.append(g[:cut] + rng.choice(['"', "{", "}", "\\", ":", ",", "[", ""]) + g[cut:])
    data = ("\n".join(junk + ["", "[]", "{", '{"a":', '"just a string"', "}{"]) + "\n").encode()
    f = Filter("name = 'Nis' OR http.status >= 500 OR city IS EMPTY", json=True)
    out = f.filter_bytes(data)
    assert set(out.split(b"\n")) <= set(data.split(b"\n"))


def test_json_cli():
    data = b'{"level":"error","http":{"status":503}}\n{"level":"info","http":{"status":200}}\n'
    r = run_cli(["--json", "level = 'error' AND http.status >= 500"], stdin=data)
    assert r.stdout == data.split(b"\n")[0] + b"\n", r.stderr



@pytest.mark.parametrize("seed", range(int(os.environ.get("SF_SEEDS", "120")) // 4))
def test_threads_give_identical_output(seed, tmp_path):
    rng = random.Random(50_000 + seed)
    json_mode = seed % 2 == 1
    if json_mode:
        data = ("\n".join(jline(rng) for _ in range(3000)) + "\n").encode()
        expr = jexpr(rng)
        filt = Filter(expr, json=True,
                      types={k: "num" for k in ("id", "qty", "price", "http.status") if k in expr})
        skip = []
    else:
        data = rand_data(rng, 3000, False)
        filt = Filter(rand_expr(rng, end_rel=True), COLS,
                      types={"qty": "num", "price": "num", "id": "num", "$-6": "num"})
        skip = ["--skip-header"]
    path = tmp_path / "in.txt"
    path.write_bytes(data)
    one = subprocess.run([filt.binary(), *skip, "--threads=1", str(path)], capture_output=True, check=True).stdout
    for t in (2, 3, 7):
        many = subprocess.run([filt.binary(), *skip, f"--threads={t}", "--min-part=1", str(path)],
                              capture_output=True, check=True).stdout
        assert many == one, (t, filt.expression)
        cnt = subprocess.run([filt.binary(), *skip, "--count", f"--threads={t}", "--min-part=1", str(path)],
                             capture_output=True, check=True).stdout
        assert int(cnt) == one.count(b"\n")


def test_pipe_output_streams_before_input_ends():
    import time
    f = Filter("level = 'error'", json=True)
    p = subprocess.Popen([f.binary(), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    p.stdin.write(b'{"level":"info"}\n{"level":"error","n":1}\n')
    p.stdin.flush()
    t0 = time.time()
    line = p.stdout.readline()                 # must arrive while stdin is still open
    assert line == b'{"level":"error","n":1}\n' and time.time() - t0 < 5
    p.stdin.close()
    p.wait()


@pytest.mark.skipif(not os.access(os.path.join(os.environ.get("WASI_SDK_PATH", "/opt/wasi-sdk"),
                                               "bin", "clang"), os.X_OK),
                    reason="WASI SDK not installed")
def test_fluent_bit_plugin_builds(tmp_path):
    f = Filter("level = 'error' AND http.status >= 500", json=True)
    out = f.build_fluent_bit_plugin(tmp_path / "f.wasm")
    data = open(out, "rb").read()
    assert data[:4] == b"\0asm" and b"seqfilter_filter" in data


# ------------------------------------------------------------------ key=value and CEF
KVKEYS = ["action", "type", "subtype", "level", "srcip", "dstport", "user", "msg", "sentbyte"]
KVVALS = ["deny", "accept", "alert", "traffic", "utm", "ips", "10.0.0.5", "445", "53", "0",
          "admin", "", "a b", 'say "hi"', "back\\slash", "x=y", "1500000", "-3", "caf\u00e9"]


def kv_value(rng):
    v = rng.choice(KVVALS)
    if " " in v or '"' in v or "\\" in v or rng.random() < 0.4:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return v


def kv_line(rng):
    toks = [f"{k}={kv_value(rng)}" for k in KVKEYS if rng.random() < 0.7]
    if rng.random() < 0.15 and toks:
        toks.append(rng.choice(toks))                       # duplicate: first one counts
    if rng.random() < 0.3:
        toks.insert(rng.randrange(len(toks) + 1), rng.choice(["junk", '"quoted junk"', "=x", "k=", "Dec  7"]))
    rng.shuffle(toks)
    head = rng.choice(["", f"<{rng.randint(0, 191)}>", f"<{rng.randint(0, 191)}>Dec  7 10:00:00 fw01 "])
    return head + " ".join(toks) + ("\r" if rng.random() < 0.05 else "")


def cef_esc_header(s):
    return s.replace("\\", "\\\\").replace("|", "\\|")


def cef_esc_ext(s):
    return s.replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n")


def cef_line(rng):
    hdr = [rng.choice(["0", "1"]), rng.choice(["Acme", "Fortinet", "A|B"]), rng.choice(["IDS", "FW"]),
           "2.1", rng.choice(["1001", "200", "13"]), rng.choice(["Port scan", "Allowed", "x\\y"]),
           rng.choice(["0", "2", "5", "8", "10", "High"])]
    ext = []
    for k in ["src", "dst", "act", "msg", "spt", "request", "suser"]:
        if rng.random() < 0.7:
            v = rng.choice(["10.1.1.1", "blocked", "allowed", "scan from outside", "a=b", "",
                            "back\\slash", "line\nbreak", "4444", "x  y"])
            ext.append(f"{k}={cef_esc_ext(v)}")
    rng.shuffle(ext)
    head = rng.choice(["", f"<{rng.randint(0, 191)}>Dec  7 10:00:00 sensor ", "noise "])
    if rng.random() < 0.05:
        return head + "no cef here"
    return head + "CEF:" + "|".join(cef_esc_header(h) for h in hdr) + "|" + " ".join(ext)


def keyed_expr(rng, keys, numeric, depth=0):
    if depth >= 2 or rng.random() < 0.45:
        k = rng.choice(keys)
        if k in numeric:
            p = f"{k} {rng.choice(['=', '!=', '<', '>=', '<='])} {rng.choice(['0', '5', '53', '445', '7', '1000'])}"
        else:
            r = rng.random()
            if r < 0.5:
                lit = rng.choice(KVVALS + ["blocked", "scan from outside", "Acme", "A|B", "x\\\\y"])
                lit = lit.replace("'", "''")
                op = rng.choice(["=", "!="])
                p = f"{k} {op} '{lit}'"
            elif r < 0.75:
                p = f"{k} {rng.choice(['LIKE', 'ILIKE'])} '{rng.choice(['%a%', 'a%', '%ed', '%=%', '_', '%', '%A%', 'BL%'])}'"
            elif r < 0.9:
                p = f"{k} IS {'NOT ' if rng.random() < .5 else ''}EMPTY"
            else:
                p = f"{k} IN ('deny', 'alert', 'blocked', '')"
        return f"NOT ({p})" if rng.random() < 0.1 else p
    op = rng.choice([" AND ", " OR "])
    return "(" + op.join(keyed_expr(rng, keys, numeric, depth + 1) for _ in range(rng.randint(2, 3))) + ")"


@pytest.mark.parametrize("seed", range(int(os.environ.get("SF_SEEDS", "120"))))
def test_random_kv_and_cef_match_reference(seed, tmp_path):
    rng = random.Random(70_000 + seed)
    fmt = "kv" if seed % 2 == 0 else "cef"
    if fmt == "kv":
        lines = [kv_line(rng) for _ in range(300)]
        keys = KVKEYS + ["syslog.severity", "syslog.facility"]
        numeric = {"dstport", "sentbyte", "syslog.severity", "syslog.facility"}
    else:
        lines = [cef_line(rng) for _ in range(300)]
        keys = ["src", "dst", "act", "msg", "spt", "request", "suser", "cef.vendor", "cef.name",
                "cef.severity", "cef.signature_id", "syslog.severity"]
        numeric = {"spt", "cef.signature_id", "syslog.severity"}
    data = ("\n".join(lines) + "\n").encode()
    expr = keyed_expr(rng, keys, numeric)
    filt = Filter(expr, fmt=fmt, types={k: "num" for k in numeric if k in expr})
    want = expected(ref.filter_keyed(filt.terms, filt.columns, data, fmt))
    assert filt.filter_bytes(data) == want, (fmt, expr)


# ------------------------------------------------------------------ seqfilter-gate
def _gate_config(tmp_path, fmt, keep, drop, extra=""):
    cfg = tmp_path / "gate.toml"
    cfg.write_text(f'''[input]
format = "{fmt}"
[rules]
keep_always = """{keep}"""
drop = """{drop}"""
[siem]
url = "file:{tmp_path}/siem.log"
[archive]
dir = "{tmp_path}/archive"
[stats]
file = "{tmp_path}/stats.json"
{extra}''')
    return cfg


def _gate_expected(cfg, data):
    from seqfilter.gate import load_config, make_filter, routing_expression
    conf, fmt, keep, drop = load_config(cfg)
    f = make_filter(conf, fmt, routing_expression(keep, drop))
    pairs = ref.kv_pairs if fmt == "kv" else ref.cef_pairs
    lines = [l for l in data.split(b"\n") if l]
    return [l for l in lines if ref.matches(f.terms, ref.KeyedRow(pairs(l), f.columns))], lines


linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="seqfilter-gate targets Linux")


@linux_only
@pytest.mark.parametrize("fmt", ["kv", "cef"])
def test_gate_routes_exactly_and_archives_everything(fmt, tmp_path):
    import gzip, glob, json, sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "benchmarks"))
    rng = random.Random(3)
    if fmt == "kv":
        import fortigate_logs
        data = ("\n".join(fortigate_logs.line(rng, i) for i in range(20000)) + "\n").encode()
        keep = "action IN ('deny', 'blocked') OR level = 'alert' OR subtype = 'ips' OR syslog.severity <= 3"
        drop = "type = 'traffic' AND action IN ('accept', 'close', 'timeout')"
    else:
        data = ("\n".join(cef_line(rng) for _ in range(20000)) + "\n").encode()
        keep = "cef.severity >= 8 OR act = 'blocked'"
        drop = "cef.name = 'Allowed' OR act = 'allowed'"
    cfg = _gate_config(tmp_path, fmt, keep, drop)
    from seqfilter.gate import build
    exe, _ = build(str(cfg), str(tmp_path / "gate"))
    src = tmp_path / "in.log"
    src.write_bytes(data)
    subprocess.run([exe, "--in", str(src), "--siem", f"file:{tmp_path}/siem.log",
                    "--archive", str(tmp_path / "archive"), "--stats", str(tmp_path / "stats.json")],
                   check=True)
    want, lines = _gate_expected(cfg, data)
    got = [l for l in (tmp_path / "siem.log").read_bytes().split(b"\n") if l]
    assert got == want
    arch = b"".join(gzip.open(p).read() for p in sorted(glob.glob(str(tmp_path / "archive" / "*.gz"))))
    assert arch == data
    st = json.load(open(tmp_path / "stats.json"))
    assert st["in_msgs"] == len(lines) and st["siem_msgs"] == len(want)
    assert st["dropped_msgs"] == len(lines) - len(want)


@linux_only
def test_gate_tcp_input_and_output(tmp_path):
    import socket, threading, time, signal, json
    rng = random.Random(4)
    data_lines = [kv_line(rng).rstrip("\r").encode() for _ in range(5000)]
    data_lines = [l for l in data_lines if l]
    cfg = _gate_config(tmp_path, "kv", "level = 'alert'", "action IN ('accept', 'deny')")
    from seqfilter.gate import build
    exe, _ = build(str(cfg), str(tmp_path / "gate"))
    siem = socket.socket(); siem.bind(("127.0.0.1", 0)); siem.listen(1)
    sport = siem.getsockname()[1]
    probe = socket.socket(); probe.bind(("127.0.0.1", 0)); gport = probe.getsockname()[1]; probe.close()
    got = bytearray()

    def rx():
        c, _ = siem.accept()
        while True:
            b = c.recv(65536)
            if not b:
                break
            got.extend(b)
    threading.Thread(target=rx, daemon=True).start()
    p = subprocess.Popen([exe, "--tcp", str(gport), "--bind", "127.0.0.1", "--siem", f"tcp://127.0.0.1:{sport}",
                          "--stats", str(tmp_path / "s.json"), "--stats-interval", "1"])
    time.sleep(0.4)
    s = socket.create_connection(("127.0.0.1", gport))
    s.sendall(b"\n".join(data_lines) + b"\n")
    s.close()
    for _ in range(50):
        time.sleep(0.2)
        try:
            if json.load(open(tmp_path / "s.json"))["in_msgs"] >= len(data_lines):
                break
        except (OSError, ValueError):
            pass
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=20)
    time.sleep(0.3)
    want, _ = _gate_expected(cfg, b"\n".join(data_lines) + b"\n")
    assert [l for l in bytes(got).split(b"\n") if l] == want


def test_gate_check_command(tmp_path):
    cfg = _gate_config(tmp_path, "kv", "action = 'deny'", "type = 'traffic'")
    sample = tmp_path / "s.log"
    sample.write_text('type="traffic" action="accept"\ntype="traffic" action="deny"\ntype="utm" action="x"\n')
    r = subprocess.run([sys.executable, "-m", "seqfilter.gate", "check", str(cfg), str(sample)],
                       capture_output=True, text=True)
    assert "to the SIEM: 2 messages" in r.stdout and "kept by keep_always: 1" in r.stdout, r.stdout + r.stderr


# ------------------------------------------------------------------ gateway: TLS and HTTP outputs
def _free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    import shutil
    if not shutil.which("openssl"):
        pytest.skip("openssl command not available")
    d = tmp_path_factory.mktemp("pki")

    def sh(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)
    for ca in ("ca", "other"):
        sh("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{ca}.key", "-out", f"{ca}.pem",
           "-days", "2", "-subj", f"/CN={ca}", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (d / "srv.cnf").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
                               "keyUsage=critical,digitalSignature,keyEncipherment\n"
                               "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    (d / "cli.cnf").write_text("extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\n"
                               "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    for name, ca, cnf, cn in (("server", "ca", "srv.cnf", "localhost"), ("client", "ca", "cli.cnf", "fw01"),
                              ("rogue", "other", "cli.cnf", "rogue")):
        sh("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        sh("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key", "-CAcreateserial",
           "-out", f"{name}.pem", "-days", "2", "-extfile", cnf)
    return d


@pytest.fixture(scope="module")
def gate_exe(tmp_path_factory):
    d = tmp_path_factory.mktemp("gate")
    cfg = _gate_config(d, "kv", "level = 'alert'", "action = 'accept'")
    from seqfilter.gate import build
    exe, _ = build(str(cfg), str(d / "gate"))
    return exe


def _gate_feed(exe, args, payload, settle=2.5):
    import json, socket, time, signal
    port = _free_port()
    stats = f"/tmp/sf_gate_test_{port}.json"
    p = subprocess.Popen([exe, "--tcp", str(port), "--bind", "127.0.0.1", "--stats", stats,
                          "--stats-interval", "1", *args], stderr=subprocess.PIPE)
    time.sleep(0.4)
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(payload)
    s.close()
    time.sleep(settle)
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=30)
    st = json.load(open(stats))
    os.remove(stats)
    return st, p.stderr.read().decode()


def _tls_sink(pki, require_client=False):
    import socket, ssl, threading
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki / "server.pem", pki / "server.key")
    if require_client:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki / "ca.pem")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    got = bytearray()

    def run():
        while True:
            try:
                c, _ = srv.accept()
                s = ctx.wrap_socket(c, server_side=True)
                while True:
                    b = s.recv(65536)
                    if not b:
                        break
                    got.extend(b)
            except (OSError, ssl.SSLError):
                if srv.fileno() < 0:
                    return
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], got


MSGS = b"".join(b'type="utm" level="alert" n=%d\n' % i for i in range(3000)) + b'action="accept"\n' * 500


@linux_only
def test_gate_tls_output_verifies_certificates(gate_exe, pki):
    port, got = _tls_sink(pki)
    st, err = _gate_feed(gate_exe, ["--siem", f"tls://localhost:{port}", "--siem-ca", str(pki / "ca.pem")], MSGS)
    assert st["siem_msgs"] == 3000 and bytes(got).count(b"\n") == 3000 and st["siem_lost_msgs"] == 0
    port, got = _tls_sink(pki)
    st, err = _gate_feed(gate_exe, ["--siem", f"tls://localhost:{port}", "--siem-ca", str(pki / "other.pem")], MSGS, 1.5)
    assert len(got) == 0 and "not accepted" in err and st["tls_handshake_failures"] >= 1
    port, got = _tls_sink(pki)
    st, err = _gate_feed(gate_exe, ["--siem", f"tls://127.0.0.1:{port}", "--siem-ca", str(pki / "ca.pem")], MSGS, 1.5)
    assert len(got) == 0 and "mismatch" in err
    port, got = _tls_sink(pki, require_client=True)
    st, err = _gate_feed(gate_exe, ["--siem", f"tls://localhost:{port}", "--siem-ca", str(pki / "ca.pem"),
                                    "--siem-cert", str(pki / "client.pem"), "--siem-key", str(pki / "client.key")], MSGS)
    assert bytes(got).count(b"\n") == 3000


@linux_only
def test_gate_tls_input_requires_trusted_client(gate_exe, pki, tmp_path):
    import json, socket, ssl, signal, time
    port = _free_port()
    out, stats = tmp_path / "siem.log", tmp_path / "s.json"
    p = subprocess.Popen([gate_exe, "--tls-port", str(port), "--bind", "127.0.0.1",
                          "--tls-cert", str(pki / "server.pem"), "--tls-key", str(pki / "server.key"),
                          "--tls-client-ca", str(pki / "ca.pem"), "--siem", f"file:{out}",
                          "--stats", str(stats), "--stats-interval", "1"])
    time.sleep(0.4)

    def send(cert):
        ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        if cert:
            ctx.load_cert_chain(pki / f"{cert}.pem", pki / f"{cert}.key")
        try:
            with socket.create_connection(("127.0.0.1", port)) as raw, \
                    ctx.wrap_socket(raw, server_hostname="localhost") as s:
                s.sendall(MSGS)
                s.unwrap()
        except (OSError, ssl.SSLError):
            pass
    send("client")
    send("rogue")
    send(None)
    time.sleep(1.5)
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=20)
    st = json.load(open(stats))
    assert st["in_msgs"] == 3500 and st["tls_handshake_failures"] == 2
    assert out.read_bytes().count(b"\n") == 3000


def _http_sink(pki, handler_fn, tls):
    import ssl, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            status, out, chunked = handler_fn(self.path, self.headers, body)
            self.send_response(status)
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for k in range(0, len(out), 700):
                    part = out[k:k + 700]
                    self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            else:
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pki / "server.pem", pki / "server.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


@linux_only
@pytest.mark.parametrize("tls", [False, True])
def test_gate_splunk_hec_output(gate_exe, pki, tmp_path, tls):
    import json
    events, auths = [], set()

    def hec(path, headers, body):
        auths.add(headers.get("Authorization"))
        if headers.get("Authorization") != "Splunk tok-123":
            return 401, b'{"text":"Invalid authorization","code":3}', False
        assert path == "/services/collector/event"
        dec = json.JSONDecoder()
        text, i = body.decode(), 0
        while i < len(text):
            obj, j = dec.raw_decode(text, i)
            events.append(obj)
            i = j
            while i < len(text) and text[i] in "\n ":
                i += 1
        return 200, b'{"text":"Success","code":0}', len(events) % 2 == 1
    port = _http_sink(pki, hec, tls)
    (tmp_path / "tok").write_text("tok-123\n")
    url = f"{'https' if tls else 'http'}://localhost:{port}"
    st, err = _gate_feed(gate_exe, ["--siem", url, "--siem-type", "splunk_hec", "--siem-auth-file", str(tmp_path / "tok"),
                                    "--siem-ca", str(pki / "ca.pem"), "--siem-sourcetype", "fortigate",
                                    "--siem-batch-bytes", "20000"], MSGS)
    assert st["siem_delivered_msgs"] == 3000 and len(events) == 3000
    assert [e["event"] for e in events] == [l.decode() for l in MSGS.split(b"\n")[:3000]]
    assert all(e["sourcetype"] == "fortigate" for e in events)
    (tmp_path / "bad").write_text("nope\n")
    st, err = _gate_feed(gate_exe, ["--siem", url, "--siem-type", "splunk_hec", "--siem-auth-file", str(tmp_path / "bad"),
                                    "--siem-ca", str(pki / "ca.pem")], MSGS, 2)
    assert st["siem_rejected_msgs"] == 3000 and "HTTP 401" in err


@linux_only
def test_gate_elastic_output_retries_and_counts_rejections(gate_exe, pki, tmp_path):
    import json
    stored, calls = [], {"n": 0}

    def bulk(path, headers, body):
        calls["n"] += 1
        if calls["n"] <= 2:
            return 503, b"{}", False
        assert path == "/fw/_bulk" and headers.get("Authorization") == "ApiKey abc"
        rows = body.split(b"\n")[:-1]
        items, errors = [], False
        for i in range(0, len(rows), 2):
            assert json.loads(rows[i]) == {"create": {}}
            doc = json.loads(rows[i + 1])
            if doc["message"].endswith("7"):
                errors = True
                items.append({"create": {"status": 400, "error": {"type": "mapper_parsing_exception"}}})
            else:
                stored.append(doc["message"])
                items.append({"create": {"status": 201}})
        return 200, json.dumps({"errors": errors, "items": items}).encode(), calls["n"] % 2 == 0
    port = _http_sink(pki, bulk, True)
    (tmp_path / "auth").write_text("ApiKey abc\n")
    st, err = _gate_feed(gate_exe, ["--siem", f"https://localhost:{port}", "--siem-type", "elastic", "--siem-index", "fw",
                                    "--siem-auth-file", str(tmp_path / "auth"), "--siem-ca", str(pki / "ca.pem"),
                                    "--siem-batch-bytes", "30000"], MSGS, 4)
    want = [l.decode() for l in MSGS.split(b"\n")[:3000]]
    assert stored == [w for w in want if not w.endswith("7")]
    assert st["siem_rejected_msgs"] == sum(w.endswith("7") for w in want) and st["siem_lost_msgs"] == 0


def test_like_when_the_text_itself_holds_a_percent_sign():
    """'%' in the text right where a '%' of the pattern stands, against Python's own matcher (re)."""
    import re
    rng = random.Random(3)
    texts = ["admin%20page", "50%", "%", "%%", "a%b%c", "%admin"] + \
            ["".join(rng.choice("ab%_") for _ in range(rng.randint(1, 7))) for _ in range(150)]
    pats = ["%admin%", "%50%", "%0%", "a%c", "%a%b"] + \
           ["".join(rng.choice("abA%%_") for _ in range(rng.randint(1, 5))) for _ in range(35)]
    data = "".join(f"{i}|{t}|z\n" for i, t in enumerate(texts)).encode()
    for pat in pats:
        rx = "".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in pat)
        for op, flags in (("LIKE", 0), ("ILIKE", re.I)):
            want = [i for i, t in enumerate(texts) if re.fullmatch(rx, t, flags)]
            if op == "LIKE":
                assert [i for i, t in enumerate(texts) if ref.like(t.encode(), pat.encode())] == want, pat
            got = Filter(f"b {op} '{pat}'", ["a", "b", "c"], delimiter="|").filter_bytes(data).decode().splitlines()
            assert [int(l.split("|")[0]) for l in got] == want, (op, pat)
