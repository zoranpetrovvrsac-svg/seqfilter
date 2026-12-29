#!/usr/bin/env python3
"""Seed corpus for fuzz_gate (the kv-format matcher). Run once: python3 fuzz/make_corpus.py

libFuzzer grows its own corpus from these; the seeds just give it realistic starting points
(FortiGate kv, a syslog priority, empty and boundary-length fields, a NUL byte, non-UTF-8).
"""
import os

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def main():
    os.makedirs(D, exist_ok=True)
    seeds = [
        b"<134>type=traffic subtype=forward level=notice action=accept srcip=10.0.0.1 srcport=443 msg=\"a b\"\n",
        b"type=traffic action=deny srcport=1024\n",
        b"level=alert action=blocked msg=login error\n",
        b"type=utm subtype=ips level=critical action=dropped srcport=51515\n",
        b"srcip= srcport= action=\n",                 # empty values
        b"type=traffic\x00action=deny\n",             # embedded NUL
        b"action=accept msg=\xe2\x80\xff\n",          # non-UTF-8 tail
        b"A" * 4096 + b"\n",                           # long single token
        b"=\n", b"\n",                                 # degenerate frames
    ]
    for i, s in enumerate(seeds):
        with open(os.path.join(D, f"seed_{i:02d}.bin"), "wb") as fh:
            fh.write(s)
    print(f"wrote {len(seeds)} seeds to {D}")


if __name__ == "__main__":
    main()
