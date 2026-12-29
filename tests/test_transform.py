"""Field removal and masking: the gateway (C) against the Python reference, on random input."""
import json
import random
import subprocess

import pytest

from seqfilter.gate import build, load_config, run_args
from seqfilter.transform import Transform

KEYS = ["user", "srcip", "msg", "type", "a.b", "n", "devname", "x-y", "k"]

# A mix the card scanner must get right: valid (Luhn) PANs with and without separators, and
# look-alikes it must leave alone (bad Luhn, too short, too long).
VALID_CARDS = [b"4111111111111111", b"4111 1111 1111 1111", b"4111-1111-1111-1111",
               b"5500000000000004", b"378282246310005", b"4012888888881881",
               b"6011111111111117", b"3530111333300000", b"4111 1111 1111 1111 118"]
OTHER_NUMS = [b"1234567890123456", b"4111111111111112", b"12345678901234567890", b"42", b"2026-12-29"]


def num_token(rng):
    return rng.choice(VALID_CARDS + OTHER_NUMS).decode()


def kv_line(rng):
    parts = []
    if rng.random() < 0.3:
        parts.append(f"<{rng.choice([rng.randint(0, 191), 999, 99999])}>")
    toks = []
    for _ in range(rng.randint(0, 7)):
        k = rng.choice(KEYS)
        r = rng.random()
        if r < 0.3:
            v = '"' + rng.choice(["a b", 'x \\"q\\" y', "", "é ü", "a=b c"]) + '"'
        elif r < 0.9:
            v = rng.choice(["alice", "10.0.0.1", "", "x=y", "1", num_token(rng), "pan" + num_token(rng)])
        else:
            toks.append(rng.choice(["stray", '"quoted token"', "=", "a"]))
            continue
        toks.append(f"{k}={v}")
    sep = lambda: rng.choice([" ", "  ", "\t", " "])
    line = "".join(parts) + sep().join(toks) if toks else "".join(parts)
    if rng.random() < 0.2:
        line = sep() + line + sep()
    return line.encode()


def cef_line(rng):
    head = rng.choice(["", "<13>Dec  7 10:00:00 host ", "<9999>", "<13>host-CEF:proxy ", "<13>a|CEF:b|c "]) + "CEF:0|V|P|1|100|Name \\| x|5|"
    toks = []
    for _ in range(rng.randint(0, 6)):
        k = rng.choice(KEYS)
        v = rng.choice(["alice", "a b c", "x\\=y", "10.0.0.1", "", "end\\\\", "multi word value", num_token(rng)])
        toks.append(f"{k}={v}")
    return (head + rng.choice([" ", "  "]).join(toks) + rng.choice(["", " "])).encode()


def json_line(rng):
    def val(d):
        r = rng.random()
        if d < 2 and r < 0.3:
            return {rng.choice(KEYS[:5] + ["b"]): val(d + 1) for _ in range(rng.randint(0, 3))}
        if r < 0.45:
            return [1, "x", {"user": "z"}]
        return rng.choice(["alice", 7, 1.5, None, True, "a \"q\"", "é", num_token(rng), "pan " + num_token(rng)])
    obj = {rng.choice(KEYS[:6] + ["a"]): val(0) for _ in range(rng.randint(0, 6))}
    s = json.dumps(obj, ensure_ascii=rng.random() < 0.5, separators=rng.choice([(",", ":"), (", ", ": ")]))
    return (rng.choice(["", "<134>", "host app: "]) + s).encode()


GEN = {"kv": kv_line, "cef": cef_line, "json": json_line}
TF = {"kv": (["msg", "devname", "x-y"], ["user", "srcip"]),
      "cef": (["msg", "k"], ["user", "srcip"]),
      "json": (["msg", "a.b", "user.n"], ["user", "srcip", "a.user", "a.srcip"])}


@pytest.mark.parametrize("fmt", ["kv", "cef", "json"])
@pytest.mark.parametrize("with_key", [True, False])
def test_gateway_matches_reference(fmt, with_key, tmp_path):
    rng = random.Random(f"{fmt}{with_key}")
    def mutate(b):                                  # broken input must give the same result too
        b = bytearray(b)
        for _ in range(rng.randint(1, 4)):
            i = rng.randint(0, len(b))
            b[i:i] = rng.choice([b"{", b"}", b"[", b"]", b",", b":", b'"', b"\\", b" ", b"=", b"|", b"\xc3"])
        return bytes(b).replace(b"\n", b" ")
    lines = [GEN[fmt](rng) for _ in range(3000)]
    lines = [mutate(l) if rng.random() < 0.3 else l for l in lines]
    lines = [l for l in lines if l.strip()]
    remove, mask = TF[fmt]
    keyfile = tmp_path / "k"
    keyfile.write_text("0123456789abcdef-secret\n")
    cfg = tmp_path / "g.toml"
    cfg.write_text(f'[input]\nformat = "{fmt}"\n[rules]\ndrop = "zz = \'never\'"\n'
                   f'[siem]\nurl = "file:{tmp_path / "siem.log"}"\n'
                   f'[transform]\nremove = {json.dumps(remove)}\nmask = {json.dumps(mask)}\n'
                   'mask_card_numbers = true\n'
                   + (f'mask_key_file = "{keyfile}"\n' if with_key else ""))
    try:
        exe, _ = build(str(cfg), str(tmp_path / "gate"))
    except Exception as e:
        pytest.skip(f"cannot build the gateway: {e}")
    (tmp_path / "in.log").write_bytes(b"\n".join(lines) + b"\n")
    args = [a for a in run_args(load_config(str(cfg))[0])]
    subprocess.run([exe, *args, "--in", str(tmp_path / "in.log")], check=True, timeout=60)
    got = (tmp_path / "siem.log").read_bytes().split(b"\n")[:-1]
    t = Transform.from_config(load_config(str(cfg))[0])
    want = [t.apply(l.rstrip(b"\r")) for l in lines]
    assert len(got) == len(want)
    for i, (g, w) in enumerate(zip(got, want)):
        assert g == w, (i, lines[i], g, w)


def test_json_stays_valid_and_masks_consistently(tmp_path):
    t = Transform("json", remove=["msg", "a.b"], mask=["user", "a.user"], key=b"k" * 16)
    out = t.apply(b'{"user": "alice", "msg": "x", "a": {"b": 1, "user": "alice", "c": [1, 2]}, "n": 3}')
    doc = json.loads(out)
    assert "msg" not in doc and "b" not in doc["a"] and doc["n"] == 3 and doc["a"]["c"] == [1, 2]
    assert doc["user"] == doc["a"]["user"] and doc["user"].startswith("p:")
    assert Transform("json", mask=["user"]).apply(b'{"user":"bob"}') == b'{"user":"[masked]"}'


def test_unknown_fields_untouched():
    t = Transform("kv", remove=["nothere"], mask=["alsonot"])
    line = b'<134>a=1 b="x y" stray c='
    assert t.apply(line) == line


def test_card_numbers_masked():
    t = Transform("kv", mask_cards=True)                       # no key -> [masked]
    for pan in (b"4111111111111111", b"4111 1111 1111 1111", b"4111-1111-1111-1111",
                b"5500000000000004", b"378282246310005"):
        assert t.apply(pan) == b"[masked]", pan
    for keep in (b"1234567890123456", b"4111111111111112", b"12345678901234567890", b"12345", b"2026-12-29"):
        assert t.apply(keep) == keep, keep
    # a card embedded in free text, in any field name
    assert t.apply(b"user=bob card=4111111111111111 ok") == b"user=bob card=[masked] ok"
    assert t.apply(b"pan4111111111111111x") == b"pan[masked]x"
    # inactive without the option
    assert Transform("kv").apply(b"4111111111111111") == b"4111111111111111"


def test_card_mask_is_format_independent():
    # card masking runs even for a format that has no field removal/masking (plain text, csv)
    t = Transform("text", mask_cards=True)
    assert t.active
    assert t.apply(b"Dec 29 login from 4111 1111 1111 1111 failed") == b"Dec 29 login from [masked] failed"


def test_card_pseudonym_consistent_and_field_mask_combines():
    k = b"0123456789abcdef-secret"
    t = Transform("kv", mask_cards=True, key=k)
    a = t.apply(b"4111 1111 1111 1111")
    b = t.apply(b"4111111111111111")
    c = t.apply(b"4111-1111-1111-1111")
    assert a == b == c and a.startswith(b"p:")      # the digits alone decide the pseudonym
    # field mask and card mask together: the named field is masked, and a card in free text too
    t2 = Transform("kv", mask=["user"], mask_cards=True, key=k)
    out = t2.apply(b"user=alice note=card-4111111111111111-end")
    assert b"user=p:" in out and b"note=card-p:" in out and b"4111111111111111" not in out
