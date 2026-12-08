"""OCSF / ECS normalisation: the gateway (C) against the Python reference, and the mappings."""
import json
import random
import subprocess

import pytest

from seqfilter import normalize, packs
from seqfilter.core import FilterError
from seqfilter.gate import build, load_config, run_args

NOW = 1796730000123
CASES = [(p, s) for p, schemas in normalize.mapping_names().items() for s in schemas]

VALUES = ["accept", "deny", "close", "dropped", "login", "logout", "success", "failed", "4625",
          "4624", "traffic", "utm", "event", "TRAFFIC", "THREAT", "allow", "10.0.0.1", "443",
          "-7", "0080", "+3", "12345678901234567890", "", "a b", 'q "x" y', "x\\y", "é ü", "warning",
          "alert", "information", "1", "9"]


def _set_path(d, path, v):
    parts = path.split(".")
    for p in parts[:-1]:
        if not isinstance(d.get(p), dict):
            d[p] = {}
        d = d[p]
    d[parts[-1]] = v


def random_line(rng, fmt, fields):
    pool = [f for f in fields if not f.startswith("cef.") and not f.startswith("syslog.")]
    pick = rng.sample(pool, k=min(len(pool), rng.randint(0, len(pool))))
    if fmt == "json":
        obj = {}
        for f in pick:
            v = rng.choice(VALUES)
            if v.lstrip("+-").isdigit() and len(v) < 6 and rng.random() < 0.5:
                v = int(v)
            _set_path(obj, f, v)
        return json.dumps(obj, ensure_ascii=rng.random() < 0.5).encode()
    def val():
        v = rng.choice(VALUES)
        if fmt == "kv":
            return '"' + v.replace('"', '\\"') + '"' if (" " in v or '"' in v or rng.random() < 0.3) else (v or '""')
        return v.replace("\\", "\\\\").replace("=", "\\=")
    body = " ".join(f"{f}={val()}" for f in pick)
    if fmt == "cef":
        name = rng.choice(["TRAFFIC", "THREAT", "AUTHENTICATION", "CONFIG", "x"])
        sev = rng.choice(["1", "5", "9", ""])
        return f"<14>Dec  7 10:00:01 pa01 CEF:0|Palo Alto Networks|PAN-OS|11.1|{rng.choice(['end', 'deny', 'vulnerability'])}|{name}|{sev}|{body}".encode()
    return (rng.choice(["", "<189>", "<185>"]) + body).encode()


def _cfg(tmp_path, pack, schema, original=False):
    fmt = packs.load(pack)["format"]
    cfg = tmp_path / "g.toml"
    cfg.write_text(f'[input]\nformat = "{fmt}"\n[rules]\ndrop = "zz = \'never\'"\n'
                   f'[siem]\nurl = "file:{tmp_path / "siem.log"}"\n'
                   f'[normalize]\nschema = "{schema}"\nmapping = "{pack}"\noriginal = {str(original).lower()}\n')
    return cfg, fmt


@pytest.mark.parametrize("pack,schema", CASES)
def test_gateway_matches_reference(pack, schema, tmp_path):
    rng = random.Random(f"{pack}{schema}")
    cfg, fmt = _cfg(tmp_path, pack, schema, original=rng.random() < 0.5)
    spec = normalize.load(load_config(str(cfg))[0], fmt)
    lines = [s.encode() for s, _ in packs.load(pack)["samples"]]
    lines += [random_line(rng, fmt, spec.fields) for _ in range(1500)]

    def mutate(b):
        b = bytearray(b)
        for _ in range(rng.randint(1, 3)):
            i = rng.randint(0, len(b))
            b[i:i] = rng.choice([b"{", b"}", b'"', b"\\", b" ", b"=", b"|", b"\xc3", b"\x01"])
        return bytes(b).replace(b"\n", b" ")
    lines = [mutate(l) if rng.random() < 0.2 else l for l in lines]
    lines = [l for l in lines if l.strip(b" \r")]
    if fmt == "json":       # the C scanner reads broken JSON leniently, the reference does not
        lines = [l for l in lines if _valid_json(l)]
    try:
        exe, _ = build(str(cfg), str(tmp_path / "gate"))
    except Exception as e:
        pytest.skip(f"cannot build the gateway: {e}")
    (tmp_path / "in.log").write_bytes(b"\n".join(lines) + b"\n")
    args = run_args(load_config(str(cfg))[0]) + ["--normalize-now", str(NOW)]
    subprocess.run([exe, *args, "--in", str(tmp_path / "in.log")], check=True, timeout=60)
    got = (tmp_path / "siem.log").read_bytes().split(b"\n")[:-1]
    want = [spec.apply(_routed(l), NOW) for l in lines]
    assert len(got) == len(want)
    rewritten = 0
    for i, (g, w) in enumerate(zip(got, want)):
        assert g == w, (i, lines[i], g, w)
        if g != _routed(lines[i]):
            rewritten += 1
            json.loads(g.decode("utf-8", "surrogateescape").encode("utf-8", "surrogateescape").decode("utf-8", "replace"))
    assert rewritten > len(lines) // 3


def _valid_json(line):
    try:
        return isinstance(json.loads(line), dict)
    except ValueError:
        return False


def _routed(line):
    """The message as the gateway hands it on: trailing newline, CR and NUL removed."""
    return line.rstrip(b"\n\0\r")


@pytest.mark.parametrize("pack,schema", CASES)
def test_pack_samples_are_valid_json_with_the_basics(pack, schema):
    p = packs.load(pack)
    spec = normalize.load({"normalize": {"schema": schema, "mapping": pack}}, p["format"])
    for line, _ in p["samples"]:
        doc = json.loads(spec.apply(line.encode(), NOW))
        if schema == "ocsf":
            for k in ("class_uid", "category_uid", "activity_id", "type_uid", "time", "metadata"):
                assert k in doc, (pack, line, k)
            assert doc["type_uid"] == doc["class_uid"] * 100 + doc["activity_id"] or doc["class_uid"] == 0
            assert doc["metadata"]["product"]["vendor_name"]
        else:
            assert doc["@timestamp"].endswith("Z") and doc["ecs"]["version"] and doc["event"]["kind"]


def _spec(classes, fmt="kv", original=False, schema="ocsf"):
    return normalize.Spec(schema, fmt, classes, original)


def test_empty_objects_and_missing_fields_are_left_out():
    s = _spec([{"set": {"a.b.c": 1}, "map": {"x.y": "f", "x.z.w": "g:int", "n": "h:int"}}])
    assert s.apply(b"f= g=abc h=0042") == b'{"a":{"b":{"c":1}},"n":42}'
    assert s.apply(b"g=-5") == b'{"a":{"b":{"c":1}},"x":{"z":{"w":-5}}}'


def test_unmatched_messages_pass_unchanged():
    s = _spec([{"when": "type = 'x'", "set": {"k": 1}}])
    assert s.apply(b"type=y a=1") == b"type=y a=1"
    assert s.apply(b"type=x") == b'{"k":1}'


def test_original_line_and_enums_and_escaping():
    s = _spec([{"map": {"act": {"field": "a", "values": {"go": 1, "stop": [2, "x"]}, "default": 0},
                        "s": "q"}}], original=True)
    assert json.loads(s.apply(b'a=stop q="x \\"y\\""')) == {"act": [2, "x"], "s": 'x "y"',
                                                             "raw_data": 'a=stop q="x \\"y\\""'}
    assert json.loads(s.apply(b"a=other"))["act"] == 0
    e = _spec([{"map": {"t": "@time_iso", "m": "@time_ms"}}], schema="ecs", original=True)
    assert json.loads(e.apply(b"x=1", NOW)) == {"t": "2026-12-08T11:40:00.123Z", "m": NOW,
                                                 "event": {"original": "x=1"}}


@pytest.mark.parametrize("bad,msg", [
    ({"schema": "xyz", "mapping": "fortigate"}, "schema"),
    ({"schema": "ocsf"}, "mapping"),
    ({"schema": "ocsf", "mapping": "no-such-thing"}, "neither"),
    ({"schema": "ocsf", "mapping": "linux"}, "has no"),
])
def test_config_errors(bad, msg):
    with pytest.raises(FilterError, match=msg):
        normalize.load({"normalize": bad}, "kv")


def test_mapping_errors():
    with pytest.raises(FilterError, match="set twice"):
        _spec([{"set": {"a": 1}, "map": {"a": "f"}}])
    with pytest.raises(FilterError, match="inside a value"):
        _spec([{"set": {"a": 1, "a.b": 2}}])
    with pytest.raises(FilterError, match="nothing to write"):
        _spec([{"when": "a = 1"}])


def test_preview_shows_lines_and_size(tmp_path):
    from seqfilter.gate import normalize_preview
    cfg = tmp_path / "g.toml"
    cfg.write_text(packs.config_text("fortigate") + '\n[normalize]\nschema = "ecs"\nmapping = "fortigate"\n')
    sample = tmp_path / "s.log"
    sample.write_text("\n".join(l for l, _ in packs.load("fortigate")["samples"]) + "\n")
    out = normalize_preview(str(cfg), str(sample), limit=1)
    assert out.count("  -> {") == 1 and "lines to the SIEM" in out and "as ECS" in out


def test_doctor_reports_a_bad_mapping(tmp_path):
    from seqfilter.doctor import Doctor
    cfg = tmp_path / "g.toml"
    cfg.write_text(packs.config_text("fortigate") + '\n[normalize]\nschema = "ocsf"\nmapping = "linux"\n')
    d = Doctor(str(cfg))
    d.check_config()
    d.check_normalize()
    assert any(getattr(r, "code", None) == "X02" or "X02" in str(r) for r in d.results)
