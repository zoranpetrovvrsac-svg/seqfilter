"""Shared helpers: timing commands and checking their output."""
import os
import shutil
import statistics
import subprocess
import time

OUT = os.path.join(os.environ.get("TMPDIR", "/tmp"), "seqfilter_bench_out.txt")


def timed(cmd, runs=5, stdin_path=None):
    """Median wall-clock seconds of `cmd` (output to a file) and the number of output lines."""
    times = []
    for _ in range(runs):
        with open(OUT, "wb") as out:
            inp = open(stdin_path, "rb") if stdin_path else None
            t0 = time.perf_counter()
            r = subprocess.run(cmd, stdin=inp, stdout=out, stderr=subprocess.PIPE)
            times.append(time.perf_counter() - t0)
            if inp:
                inp.close()
        if r.returncode not in (0, 1):            # ripgrep exits 1 when nothing matches
            raise RuntimeError(f"{cmd[0]} failed: {r.stderr.decode(errors='replace')[:400]}")
    with open(OUT, "rb") as fh:
        lines = sum(1 for _ in fh)
    return statistics.median(times), lines


def have(tool):
    return shutil.which(tool) is not None
