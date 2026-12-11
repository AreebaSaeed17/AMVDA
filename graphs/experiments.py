"""
experiments.py - runs the core experiments for the final report and saves CSV files in results/.

Usage:
    python experiments.py            # runs main + series + memory
    python experiments.py main       # 6-algorithm comparison (7 scenarios x 20 seeds)
    python experiments.py series     # per-second recovery data (single, botnet)
    python experiments.py memory     # tracking memory as a spoofed flood grows
"""
import os
import subprocess
import sys

SCENARIOS = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat"]
TAGS = ["baseline", "proposed", "red", "static", "choke", "drr"]

def find_exe():
    if len(sys.argv) > 2:
        return sys.argv[2]
    name = "sim.exe" if os.name == "nt" else "sim"
    for candidate in [name, os.path.join("..", name), os.path.join("backend code", name)]:
        if os.path.isfile(candidate):
            return candidate
    return "./" + name

part = sys.argv[1] if len(sys.argv) > 1 else "all"
exe = find_exe()
os.makedirs("results", exist_ok=True)


def run(args):
    r = subprocess.run([exe] + args, capture_output=True, text=True)
    if r.returncode != 0:
        print("FAILED:", " ".join(args))
        print(r.stderr)
        sys.exit(1)


def fresh(prefix):
    p = prefix + "_summary.csv"
    if os.path.exists(p):
        os.remove(p)


def cleanup(prefix, keep_series=False):
    if keep_series:
        return
    for t in TAGS:
        p = f"{prefix}_{t}_timeseries.csv"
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


def part_memory():
    for width in [4096, 1024]:
        for rate in [1000, 5000, 10000, 20000, 50000, 100000, 200000]:
            prefix = f"results/mem{width}_{rate}"
            fresh(prefix)
            run(["--scenario", "spoofed", "--seed", "1", "--attack-rate", str(rate),
                 "--width", str(width), "--out", prefix])
            cleanup(prefix)
        print("memory: done width", width)


parts = {"main": part_main, "series": part_series, "memory": part_memory}
if part == "all":
    for fn in parts.values():
        fn()
elif part in parts:
    parts[part]()
else:
    print("unknown part:", part, "- choose one of", ", ".join(parts), "or all")
    sys.exit(1)
print("finished ->", part)