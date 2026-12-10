"""Regression tests for parser scratch memory, built with AddressSanitizer and UBSan.

The nightly fuzz run (Dec 2026) found that a JSON line with many long escaped keys
overflowed the fixed list of extra scratch buffers once the 16 KB arena was full.
"""
import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fuzz_gate", ROOT / "tools" / "fuzz_gate.py")
fuzz_gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fuzz_gate)


def _sanitizers_work(tmp_path):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return False
    src = tmp_path / "probe.c"
    src.write_text("int main(void){return 0;}\n")
    r = subprocess.run([cc, "-fsanitize=address,undefined", "-o", str(tmp_path / "probe"), str(src)],
                       capture_output=True)
    return r.returncode == 0 and subprocess.run([str(tmp_path / "probe")]).returncode == 0


@pytest.fixture(scope="module")
def gates(tmp_path_factory):
    wd = tmp_path_factory.mktemp("gates")
    if not _sanitizers_work(wd):
        pytest.skip("no compiler with AddressSanitizer/UBSan here")
    try:
        return wd, {fmt: fuzz_gate.build(fmt, wd) for fmt in ("json", "kv")}
    except SystemExit as e:               # e.g. macOS: OpenSSL headers not on the default path
        pytest.skip(f"sanitizer build not available here: {str(e).splitlines()[-1][:200]}")


def _run(gates, fmt, lines):
    wd, exes = gates
    data = b"\n".join(lines) + b"\n"
    assert fuzz_gate.run_batch(exes[fmt], data, wd) is None


def test_json_many_long_escaped_keys(gates):
    # 1.5 kB per key, 30 keys: the 16 kB arena fills after ~10, the rest go to the heap.
    # The whole line stays under the 64 kB message limit so it is parsed, not cut.
    key = b'"' + b'\\"x' * 500 + b'"'
    line = b"{" + b",".join(key + b":%d" % i for i in range(30)) + b',"action":"accept"}'
    assert len(line) < 65536
    _run(gates, "json", [line, line])


def test_json_many_long_escaped_values(gates):
    val = b'"' + b'\\u00e9' * 300 + b'"'
    line = b"{" + b",".join(b'"msg":' + val for _ in range(30)) + b',"type":"traffic"}'
    assert len(line) < 65536
    _run(gates, "json", [line])


def test_kv_many_long_quoted_values(gates):
    val = b'"' + b'a \\"b\\" ' * 200 + b'"'
    line = b" ".join(b"msg=" + val for _ in range(30)) + b" action=accept"
    assert len(line) < 65536
    _run(gates, "kv", [line])
