"""
runs every synthetic scenario for 10 random seeds and saves the results.

Usage (from the project folder, after compiling sim.exe):
    python experiments.py            # uses sim.exe on Windows, ./sim elsewhere
    python experiments.py path/to/sim

Output:
    results/synthetic_summary.csv      one row per (scenario, seed, algorithm)
    results/ts_single_*.csv, results/ts_botnet_*.csv     per-second series for two example runs
"""
import os
import subprocess
import sys

SCENARIOS = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat"]
SEEDS = range(1, 11)

exe = sys.argv[1] if len(sys.argv) > 1 else ("sim.exe" if os.name == "nt" else "./sim")
os.makedirs("results", exist_ok=True)

summary = "results/synthetic_summary.csv"
if os.path.exists(summary):
    os.remove(summary)            # start fresh, the program APPENDS rows

def run(args):
    r = subprocess.run([exe] + args, capture_output=True, text=True)
    if r.returncode != 0:
        print("FAILED:", " ".join(args))
        print(r.stderr)
        sys.exit(1)

for sc in SCENARIOS:
    for seed in SEEDS:
        run(["--scenario", sc, "--seed", str(seed), "--out", "results/synthetic"])
    print("done:", sc)

# two example runs whose per-second series we plot
for sc in ["single", "botnet"]:
    run(["--scenario", sc, "--seed", "42", "--out", "results/ts_" + sc])
os.remove("results/ts_single_summary.csv") if os.path.exists("results/ts_single_summary.csv") else None
os.remove("results/ts_botnet_summary.csv") if os.path.exists("results/ts_botnet_summary.csv") else None

# the per-second files of the batch runs are overwritten every run and not needed
for name in ["baseline", "proposed", "static", "red", "choke", "drr"]:
    p = "results/synthetic_%s_timeseries.csv" % name
    if os.path.exists(p):
        os.remove(p)

print("all done ->", summary)
