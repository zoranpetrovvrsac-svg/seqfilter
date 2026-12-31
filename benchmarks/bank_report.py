"""Bank-ready benchmark report for seqfilter-gate.

Runs the gateway on a representative firewall workload (FortiGate key=value syslog, the usual
bank case: firewall -> gateway -> SIEM), measures throughput, processor time, memory and the
SIEM-volume saving (how much noise is filtered out while security events are kept), and writes a
self-contained Markdown report a bank can read or reproduce.

    python benchmarks/bank_report.py                         # default 1,000,000 lines, 5 runs
    LINES=300000 RUNS=3 python benchmarks/bank_report.py
    OUT=/path/report.md VECTOR=/path/to/vector python benchmarks/bank_report.py

Honesty: the numbers are measured on THIS machine with SYNTHETIC data (fixed seed, reproducible).
They are a reproducible proof of the engine's cost and saving ratio, not a claim about any bank's
own hardware or traffic. Archive, stats and TLS are off, so only read/decide/write is measured.
"""
import os
import platform
import resource
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

LINES = int(os.environ.get("LINES", "1000000"))
RUNS = int(os.environ.get("RUNS", "5"))
OUT = os.environ.get("OUT", os.path.join(HERE, "data", "bank-benchmark-report.md"))
DATA = os.path.join(HERE, "data")


def measure(cmd, **kw):
    """Processor seconds (user+system, all children), elapsed seconds, peak child RSS (MB)."""
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, **kw)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    el = time.perf_counter() - t0
    cpu = (r1.ru_utime + r1.ru_stime) - (r0.ru_utime + r0.ru_stime)
    # ru_maxrss is kilobytes on Linux, bytes on macOS
    rss_kb = r1.ru_maxrss / 1024 if sys.platform == "darwin" else r1.ru_maxrss
    return cpu, el, rss_kb / 1024.0


def build_workload():
    from benchmarks import fortigate_logs
    from seqfilter import packs
    from seqfilter.gate import build, load_config, run_args
    os.makedirs(DATA, exist_ok=True)
    log = os.path.join(DATA, f"fortigate-{LINES}.log")
    if not os.path.exists(log):
        import random
        rng = random.Random(42)
        with open(log, "w") as fh:
            for i in range(LINES):
                fh.write(fortigate_logs.line(rng, i // 50) + "\n")
    size = os.path.getsize(log)

    cfg = os.path.join(DATA, "report-gate.toml")
    siem = os.path.join(DATA, "report-siem.log")
    text = packs.config_text("fortigate")
    text = text[:text.index("\n[siem]\n") + 1] + f'[siem]\nurl = "file:{siem}"\n'
    with open(cfg, "w") as fh:
        fh.write(text)
    exe, _ = build(cfg, os.path.join(DATA, "report-bin"))
    args = [exe, *run_args(load_config(cfg)[0]), "--in", log]
    return log, size, args, siem


def main():
    log, size, args, siem = build_workload()
    runs = []
    for _ in range(RUNS):
        if os.path.exists(siem):
            os.remove(siem)
        runs.append(measure(args, stdout=subprocess.DEVNULL))
    kept = open(siem, "rb").read().count(b"\n")
    dropped = LINES - kept
    cpu = statistics.median(r[0] for r in runs)
    el = statistics.median(r[1] for r in runs)
    rss = max(r[2] for r in runs)
    size_mb = size / 1e6

    vector = None
    VEC = os.environ.get("VECTOR")
    if VEC:
        try:
            from benchmarks.gate_bench import vector_config  # reuse the identical-output VRL rules
            vdata = os.path.join(DATA, "vector-data")
            vout = os.path.join(DATA, "vector-siem.log")
            vcfg = os.path.join(DATA, "vector.toml")
            vruns = []
            want = open(siem, "rb").read()
            import shutil
            for _ in range(RUNS):
                shutil.rmtree(vdata, ignore_errors=True)
                os.makedirs(vdata)
                if os.path.exists(vout):
                    os.remove(vout)
                with open(vcfg, "w") as fh:
                    fh.write(vector_config(vout))
                with open(log, "rb") as fin:
                    vruns.append(measure([VEC, "--quiet", "--config", vcfg], stdin=fin,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                if open(vout, "rb").read() != want:
                    raise SystemExit("Vector output differs; comparison not fair")
            vector = (statistics.median(r[0] for r in vruns), statistics.median(r[1] for r in vruns))
        except Exception as e:
            print(f"(Vector comparison skipped: {e})", file=sys.stderr)

    machine = f"{platform.processor() or platform.machine()}, {os.cpu_count()} cores, {platform.system()}"
    lines_per_cpu = LINES / cpu if cpu else 0
    lines_per_el = LINES / el if el else 0

    r = []
    r.append("# seqfilter-gate — benchmark report")
    r.append("")
    r.append(f"- **Workload:** {LINES:,} FortiGate key=value syslog lines, {size_mb:.0f} MB "
             "(firewall → gateway → SIEM); synthetic, fixed seed, reproducible.")
    r.append(f"- **Rules:** the shipped `fortigate` rule pack (keep security events, drop routine traffic).")
    r.append(f"- **Machine:** {machine}. **Median of {RUNS} runs.**")
    r.append(f"- **Measured:** read + decide + write only (archive, stats and TLS off).")
    r.append("")
    r.append("## Results")
    r.append("")
    r.append("| Metric | Value |")
    r.append("| --- | --- |")
    r.append(f"| Lines processed | {LINES:,} ({size_mb:.0f} MB) |")
    r.append(f"| Processor time (median) | {cpu:.2f} s |")
    r.append(f"| Elapsed time (median) | {el:.2f} s |")
    r.append(f"| Throughput | {lines_per_el:,.0f} lines/s · {size_mb / el:,.0f} MB/s (elapsed) |")
    r.append(f"| Throughput per CPU-second | {lines_per_cpu:,.0f} lines · {size_mb / cpu:,.0f} MB |")
    r.append(f"| Peak memory (RSS) | {rss:.0f} MB |")
    r.append(f"| Forwarded to SIEM | {kept:,} lines ({kept * 100.0 / LINES:.1f} %) |")
    r.append(f"| **Filtered out (SIEM-volume saving)** | **{dropped:,} lines ({dropped * 100.0 / LINES:.1f} %)** |")
    r.append("")
    if vector:
        vcpu, vel = vector
        r.append("## Comparison: Vector (identical output required)")
        r.append("")
        r.append("Same rules, same input, byte-identical SIEM output (the run stops otherwise).")
        r.append("")
        r.append("| Tool | CPU s | elapsed s |")
        r.append("| --- | --- | --- |")
        r.append(f"| seqfilter-gate | {cpu:.2f} | {el:.2f} |")
        r.append(f"| Vector | {vcpu:.2f} | {vel:.2f} |")
        r.append("")
        r.append(f"seqfilter-gate used **{vcpu / cpu:.1f}× less processor time** than Vector for the same output.")
        r.append("")
    r.append("## What the saving means for a bank")
    r.append("")
    r.append(f"On this workload the gateway forwards **{kept * 100.0 / LINES:.1f} %** of lines to the SIEM and "
             f"filters out **{dropped * 100.0 / LINES:.1f} %** of routine traffic. SIEM licensing is usually "
             "priced by ingested volume, so the filtered share is the direct licence-cost saving — while the "
             "security-relevant events (deny/block, IPS/AV, failed logins, high severity) are kept, and nothing "
             "is lost: filtered lines are written to the archive.")
    r.append("")
    r.append("### Retention of security events")
    r.append("")
    r.append("The `fortigate` pack's keep-rules forward every event matching a security condition, so routine "
             "traffic is dropped but alerts are not. A per-rule check that new detection rules still get the "
             "messages they need (so nothing security-relevant is filtered away) is the Enterprise **drift "
             "check** (`seqfilter-drift`).")
    r.append("")
    r.append("## Reproduce")
    r.append("")
    r.append("```sh")
    r.append(f"LINES={LINES} RUNS={RUNS} python benchmarks/bank_report.py")
    r.append("# optional, for the Vector comparison:")
    r.append(f"VECTOR=/path/to/vector LINES={LINES} RUNS={RUNS} python benchmarks/bank_report.py")
    r.append("```")
    r.append("")
    r.append("_Synthetic data on the machine above; reproduce on your own hardware and a sample of your own "
             "traffic for figures representative of your environment._")
    r.append("")
    report = "\n".join(r)
    with open(OUT, "w") as fh:
        fh.write(report)
    print(report)
    print(f"\n[report written to {OUT}]", file=sys.stderr)


if __name__ == "__main__":
    main()
