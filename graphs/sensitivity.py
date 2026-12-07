"""
sensitivity.py - sensitivity analysis: change ONE parameter at a time, keep the rest at their defaults.
(as in the proposal: sketch width, window length, alpha, k, bucket capacity, leak rate)

Usage (from the project folder, after compiling sim.exe):
    python sensitivity.py                   # run everything (20 seeds) and draw the figure
    python sensitivity.py --seeds 5         # quicker, for a test
    python sensitivity.py --plot-only       # redraw from results/sensitivity.csv without re-running
    python sensitivity.py --exe path/to/sim
 
Output:  results/sensitivity.csv, results/fig6_sensitivity.png, and a markdown table in the terminal.
"""
import argparse
import csv
import math
import os
import re
import statistics
import subprocess
import sys
from collections import defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("--seeds", type=int, default=20)
ap.add_argument("--exe", default="sim.exe" if os.name == "nt" else "./sim")
ap.add_argument("--plot-only", action="store_true")
args = ap.parse_args()

SCENARIOS = ["none", "single", "pulsing", "botnet", "nat"]

# name -> (label on the graph, values, the flags that set one value, log x-axis?)
SWEEPS = {
    "width":    ("Sketch width (columns)",        [256, 512, 1024, 4096, 16384], lambda v: ["--width", str(v)], True),
    "window":   ("Window length (s)",             [0.5, 1.0, 1.5, 2.0, 3.0],     lambda v: ["--window", str(v)], False),
    "alpha":    ("EWMA weight alpha",             [0.1, 0.2, 0.3, 0.5, 0.7, 0.9], lambda v: ["--alpha", str(v)], False),
    "k":        ("k (default floor 0.3)",         [1, 2, 3, 5, 10],              lambda v: ["--k", str(v)], False),
    "k_lowfloor": ("k (floor lowered to 0.05)",   [1, 2, 3, 5, 10],              lambda v: ["--k", str(v), "--min-threshold", "0.05"], False),
    "capacity": ("Bucket capacity (packets)",     [10, 25, 50, 100, 200],        lambda v: ["--capacity", str(v)], True),
    "leak":     ("Leak rate (packets/s)",         [100, 150, 200, 400, 800],     lambda v: ["--leak", str(v)], True),
}
DEFAULTS = {"width": 4096, "window": 1.0, "alpha": 0.3, "k": 3, "k_lowfloor": 3, "capacity": 50, "leak": 200}

CSV_PATH = "results/sensitivity.csv"
os.makedirs("results", exist_ok=True)

RE_PROP = re.compile(r"Proposed:\s+legit throughput:\s+([\d.]+)%.*\n\s+fairness \(Jain\):\s+[\d.]+\s+memory:\s+([\d.]+) KB")
RE_BASE = re.compile(r"Baseline:\s+legit throughput:\s+([\d.]+)%")


def run_one(scenario, seed, flags):
    r = subprocess.run([args.exe, "--scenario", scenario, "--seed", str(seed)] + flags,
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("FAILED:", scenario, seed, flags)
        print(r.stderr)
        sys.exit(1)
    p = RE_PROP.search(r.stdout)
    b = RE_BASE.search(r.stdout)
    if not p or not b:
        print("could not read the output of:", scenario, seed, flags)
        print(r.stdout)
        sys.exit(1)
    return float(b.group(1)), float(p.group(1)), float(p.group(2))


if not args.plot_only:
    rows = []
    total = sum(len(v[1]) for v in SWEEPS.values()) * len(SCENARIOS) * args.seeds
    done = 0
    for name, (label, values, flagfn, _) in SWEEPS.items():
        for v in values:
            for sc in SCENARIOS:
                for seed in range(1, args.seeds + 1):
                    b, p, mem = run_one(sc, seed, flagfn(v))
                    rows.append([name, v, sc, seed, b, p, mem])
                    done += 1
        print("done: %-11s (%d / %d runs)" % (name, done, total))
    with open(CSV_PATH, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["parameter", "value", "scenario", "seed", "baseline_throughput", "proposed_throughput", "proposed_memory_kb"])
        w.writerows(rows)
    print("saved", CSV_PATH)

# ---------------------------------------------------------------- plotting
if not os.path.exists(CSV_PATH):
    print("no", CSV_PATH, "- run without --plot-only first")
    sys.exit(1)

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160,
       2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056,
       2.052, 2.048, 2.045, 2.042]


def mean_ci(vals):
    n = len(vals)
    m = statistics.mean(vals)
    if n < 2:
        return m, 0.0
    t = T95[n - 2] if n - 1 <= 30 else 1.96
    return m, t * statistics.stdev(vals) / math.sqrt(n)


prop = defaultdict(list)       # (parameter, value, scenario) -> proposed throughputs
base = defaultdict(list)
mem = defaultdict(list)
with open(CSV_PATH, newline="") as f:
    for r in csv.DictReader(f):
        key = (r["parameter"], float(r["value"]), r["scenario"])
        prop[key].append(float(r["proposed_throughput"]))
        base[key].append(float(r["baseline_throughput"]))
        mem[(r["parameter"], float(r["value"]))].append(float(r["proposed_memory_kb"]))
n_seeds = len(prop[("width", 4096.0, "single")])

COLORS = {"none": "#5f6368", "single": "#34a853", "pulsing": "#f9ab00", "botnet": "#1a73e8", "nat": "#d93025"}
LABELS = {"none": "No attack", "single": "Single attacker", "pulsing": "Pulsing", "botnet": "Botnet (1000 IPs)", "nat": "NAT"}

fig, axes = plt.subplots(2, 4, figsize=(16, 7.2))
flat = list(axes.flat)
for ax, (name, (label, values, _, logx)) in zip(flat, SWEEPS.items()):
    for sc in SCENARIOS:
        ms, cs = [], []
        for v in values:
            m, c = mean_ci(prop[(name, float(v), sc)])
            ms.append(m)
            cs.append(c)
        ax.plot(values, ms, marker="o", ms=4, color=COLORS[sc], label=LABELS[sc])
        ax.fill_between(values, [m - c for m, c in zip(ms, cs)], [m + c for m, c in zip(ms, cs)],
                        color=COLORS[sc], alpha=0.15)
    bb = [mean_ci(base[(name, float(v), "botnet")])[0] for v in values]
    ax.plot(values, bb, ls="--", color="#9aa0a6", label="Baseline (botnet)")
    ax.axvline(DEFAULTS[name], color="black", ls=":", lw=0.8)
    if logx:
        ax.set_xscale("log")
    ax.set_xticks(values)
    ax.set_xticklabels([("%g" % v) for v in values], fontsize=8)
    ax.minorticks_off()
    ax.set_xlabel(label, fontsize=9)
    ax.set_ylabel("Legit throughput (%)", fontsize=8)
    ax.set_ylim(0, 105)
    ax.grid(alpha=0.3)
handles, labels = flat[0].get_legend_handles_labels()
flat[-1].axis("off")
flat[-1].legend(handles, labels, loc="center", fontsize=9, frameon=False,
                title="Dotted vertical line = default value\nShaded band = 95%% CI (%d seeds)" % n_seeds)
fig.suptitle("Sensitivity of the proposed algorithm: one parameter changed at a time", fontsize=11)
fig.tight_layout()
fig.savefig("results/fig6_sensitivity.png", dpi=200)
print("saved results/fig6_sensitivity.png")

# ---------------------------------------------------------------- markdown tables
print("\nSensitivity tables: legit throughput %% of the proposed algorithm (mean of %d seeds)\n" % n_seeds)
for name, (label, values, _, _) in SWEEPS.items():
    print("**%s**\n" % label)
    extra = " Memory (KB) |" if name == "width" else ""
    print("| Value | " + " | ".join(LABELS[s] for s in SCENARIOS) + " |" + extra)
    print("|---|" + "---|" * len(SCENARIOS) + ("---|" if name == "width" else ""))
    for v in values:
        cells = ["%.1f" % statistics.mean(prop[(name, float(v), s)]) for s in SCENARIOS]
        mark = " (default)" if v == DEFAULTS[name] else ""
        tail = (" %.0f |" % statistics.mean(mem[(name, float(v))])) if name == "width" else ""
        print("| %g%s | %s |%s" % (v, mark, " | ".join(cells), tail))
    print()