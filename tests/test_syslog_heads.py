"""What stands before the fields: syslog priorities and the start of a CEF header. The compiled
filter and the Python reference must agree, and both must be right."""
import pytest

from seqfilter import ref
from seqfilter.core import Filter

KV = [
    ("<189>action=drop b=1", {"action": "drop", "syslog.severity": "5", "syslog.facility": "23"}),
    ("<191>action=drop", {"action": "drop", "syslog.severity": "7", "syslog.facility": "23"}),
    ("<0>action=drop", {"action": "drop", "syslog.severity": "0", "syslog.facility": "0"}),
    ("<192>action=drop", {"action": "drop", "syslog.severity": "", "syslog.facility": ""}),
    ("<999>action=drop", {"action": "drop", "syslog.facility": ""}),
    ("<9999>action=drop", {"action": "drop", "syslog.severity": ""}),
    ("<99999999999999999999>action=drop", {"action": "drop", "syslog.severity": ""}),
    ("<>action=drop b=1", {"action": "", "b": "1"}),
    ("<9999", {"action": ""}),
    ("x <9999>action=drop b=1", {"action": "", "b": "1"}),        # only the start of the message
]
CEF = [
    ("CEF:0|V|P|1|42|Alert|5|act=x", "0", "x"),
    ("<134>Dec 26 18:05:00 h CEF:0|V|P|1|42|Alert|5|act=x", "0", "x"),
    ("<134>host-CEF:proxy CEF:0|V|P|1|42|Alert|5|act=x", "0", "x"),
    ("<134>h CEF:tag CEF:1.0|V|P|1|42|Alert|5|act=x", "1.0", "x"),
    ("<134>h app:CEF:0|V|P|1|42|Alert|5|act=x", "0", "x"),
    ("\ufeffCEF:0|V|P|1|42|Alert|5|act=x", "0", "x"),               # RFC 5424 text may begin with a BOM
    ("CEF: 0|V|P|1|42|Alert|5|act=x", " 0", "x"),
    ("CEF:0|V|P|1|42|see CEF:9|5|act=x", "0", "x"),
    ("CEF:|V|P|1|42|Alert|5|act=x", "", "x"),                       # no version anywhere: the first one
    ("CEF:0", "0", ""),
]


def same(fmt, line, field, want):
    data = line.encode() + b"\n"
    got = dict(reversed({"kv": ref.kv_pairs, "cef": ref.cef_pairs}[fmt](line.encode()))).get(field, b"").decode()
    assert got == want, ("reference", line, field)
    expr = f"{field} = '{want}'" if want else f"{field} IS EMPTY"
    assert Filter(expr, fmt=fmt).filter_bytes(data) == data, ("compiled", line, field)


@pytest.mark.parametrize("line,fields", KV)
def test_priority(line, fields):
    for k, v in fields.items():
        same("kv", line, k, v)


@pytest.mark.parametrize("line,version,act", CEF)
def test_cef_start(line, version, act):
    same("cef", line, "cef.version", version)
    same("cef", line, "act", act)
