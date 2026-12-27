"""Every rule pack routes its sample lines as stated, in C and in the Python reference."""
import json
import os
import subprocess
import sys

import pytest

from seqfilter import packs, ref
from seqfilter.gate import routing_expression, make_filter, main

NAMES = packs.names()


def test_all_expected_packs_present():
    for n in ("fortigate", "paloalto", "checkpoint", "cisco-asa", "windows-winlogbeat", "windows-nxlog", "linux",
              "cloudtrail", "entra", "microsoft365"):
        assert n in NAMES


@pytest.mark.parametrize("name", NAMES)
def test_pack_samples(name):
    p = packs.load(name)
    assert p["samples"] and {s for _, s in p["samples"]} == {True, False}
    expr = routing_expression(p["keep_always"], p["drop"])
    f = make_filter({}, p["format"], expr)
    data = b"".join(l.encode() + b"\n" for l, _ in p["samples"])
    want = [l.encode() for l, siem in p["samples"] if siem]
    got_c = f.filter_bytes(data).splitlines()
    assert got_c == want, name
    if p["format"] in ("kv", "cef"):
        pairs = ref.kv_pairs if p["format"] == "kv" else ref.cef_pairs
        got_py = [l.encode() for l, _ in p["samples"]
                  if ref.matches(f.terms, ref.KeyedRow(pairs(l.encode()), f.columns))]
        assert got_py == want, name


@pytest.mark.parametrize("name", NAMES)
def test_init_writes_a_valid_config(name, tmp_path, capsys):
    cfg = tmp_path / "gate.toml"
    assert main(["init", "--pack", name, str(cfg)]) == 0
    sample = tmp_path / "s.log"
    sample.write_text("".join(l + "\n" for l, _ in packs.load(name)["samples"]))
    assert main(["check", str(cfg), str(sample)]) == 0
    out = capsys.readouterr().out
    n_siem = sum(s for _, s in packs.load(name)["samples"])
    assert f"to the SIEM: {n_siem} messages" in out
    assert main(["init", "--pack", name, str(cfg)]) == 2          # never overwrites


def test_unknown_pack_and_listing(tmp_path, capsys):
    assert main(["init", "--pack", "nope", str(tmp_path / "x.toml")]) == 2
    assert main(["packs"]) == 0
    assert "paloalto" in capsys.readouterr().out


@pytest.mark.parametrize("pack,event,siem", [
    # managed identities carry the level "low" with the state "none": not a risk
    ("entra", {"category": "ManagedIdentitySignInLogs", "resultType": "0",
               "properties": {"riskState": "none", "riskLevelAggregated": "low"}}, False),
    ("entra", {"category": "NonInteractiveUserSignInLogs", "resultType": "0",
               "properties": {"authenticationProtocol": "deviceCode"}}, True),
    ("entra", {"category": "UserRiskEvents", "properties": {"riskEventType": "leakedCredentials"}}, True),
    ("cloudtrail", {"eventName": "DescribeInstanceAttribute", "readOnly": True, "userIdentity": {"type": "IAMUser"},
                    "requestParameters": {"attribute": "userData"}}, True),
    ("cloudtrail", {"eventName": "GetParameters", "readOnly": True, "userIdentity": {"type": "IAMUser"},
                    "requestParameters": {"withDecryption": True}}, True),
    ("cloudtrail", {"eventName": "GetParameters", "readOnly": True, "userIdentity": {"type": "IAMUser"},
                    "requestParameters": {"withDecryption": False}}, False),
    ("cloudtrail", {"eventName": "ListBuckets", "readOnly": True, "userIdentity": {"type": "IAMUser"}}, True),
    ("cloudtrail", {"eventName": "AssumeRoleWithSAML", "readOnly": True, "userIdentity": {"type": "SAMLUser"}}, True),
    ("cloudtrail", {"eventName": "PutObject", "readOnly": False, "userIdentity": {"type": "AWSService"}}, True),
    ("microsoft365", {"Operation": "FileAccessed", "UserId": "anonymous"}, True),
    ("microsoft365", {"Operation": "FileAccessed"}, True),
    ("microsoft365", {"Operation": "MailItemsAccessed", "UserId": "ana@bank.example"}, True),
    ("microsoft365", {"Operation": "SomethingNew", "UserId": "ana@bank.example"}, True),
])
def test_cloud_packs_on_events_detections_need(pack, event, siem):
    p = packs.load(pack)
    f = make_filter({}, p["format"], routing_expression(p["keep_always"], p["drop"]))
    line = json.dumps(event).encode() + b"\n"
    assert f.filter_bytes(line) == (line if siem else b"")
