"""
experiments.py - runs all the experiments for the final report and saves CSV files in results/.

Usage (from the project folder, after compiling sim.exe):
    python experiments.py            # everything (takes a few minutes)
    python experiments.py main       # only the 6-algorithm comparison (7 scenarios x 20 seeds)
    python experiments.py series     # per-second data for two example runs (single, botnet)
    python experiments.py static     # static limiter: sweep of the per-IP limit
    python experiments.py memory     # tracking memory as a spoofed flood grows
Optional: put the path of the program last, e.g.  python experiments.py all path/to/sim.exe
"""
import os
import subprocess
import sys

SCENARIOS = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat"]
TAGS = ["baseline", "proposed", "red", "static", "choke", "drr"]

part = sys.argv[1] if len(sys.argv) > 1 else "all"
exe = sys.argv[2] if len(sys.argv) > 2 else ("sim.exe" if os.name == "nt" else "./sim")
os.makedirs("results", exist_ok=True)


def run(args):
    r = subprocess.run([exe] + args, capture_output=True, text=True)
    if r.returncode != 0:
        print("FAILED:", " ".join(args))
        print(r.stderr)
        sys.exit(1)


def fresh(prefix):
    """the program APPENDS rows to <prefix>_summary.csv, so start from an empty file"""
    p = prefix + "_summary.csv"
    if os.path.exists(p):
        os.remove(p)


def cleanup(prefix, keep_series=False):
    """remove the per-second files we do not need"""
    if keep_series:
        return
    for t in TAGS:
        p = "%s_%s_timeseries.csv" % (prefix, t)
        if os.path.exists(p):
            os.remove(p)


def part_main():
    fresh("results/main")
    for sc in SCENARIOS:
        for seed in range(1, 21):
            run(["--scenario", sc, "--seed", str(seed), "--out", "results/main"])
        print("main: done", sc)
    cleanup("results/main")


def part_series():
    for sc in ["single", "botnet"]:
        prefix = "results/ts_" + sc
        fresh(prefix)
        run(["--scenario", sc, "--seed", "42", "--out", prefix])
        os.remove(prefix + "_summary.csv")
        print("series: done", sc)


def part_static():
    for lim in [1, 2, 3, 5, 10, 20]:
        prefix = "results/static%d" % lim
        fresh(prefix)
        for sc in ["none", "single", "botnet", "nat"]:
            for seed in range(1, 11):
                run(["--scenario", sc, "--seed", str(seed), "--static-limit", str(lim), "--out", prefix])
        cleanup(prefix)
        print("static: done limit", lim)


def part_memory():
    for width in [4096, 1024]:
        for rate in [1000, 5000, 10000, 20000, 50000, 100000, 200000]:
            prefix = "results/mem%d_%d" % (width, rate)
            fresh(prefix)
            run(["--scenario", "spoofed", "--seed", "1", "--attack-rate", str(rate),
                 "--width", str(width), "--out", prefix])
            cleanup(prefix)
        print("memory: done width", width)


parts = {"main": part_main, "series": part_series, "static": part_static, "memory": part_memory}
if part == "all":
    for fn in parts.values():
        fn()
elif part in parts:
    parts[part]()
else:
    print("unknown part:", part, "- choose one of", ", ".join(parts), "or all")
    sys.exit(1)
print("finished ->", part)
