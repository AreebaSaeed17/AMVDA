"""
plot.py - makes the report graphs and tables from the files in results/.

Usage:
    python plot.py                              # all the synthetic figures
    python plot.py --dataset dataset_full       # also the real-dataset figure
        (the prefix you gave to --out when you ran sim on the dataset)

Needs:  pip install matplotlib
Output (in results/):
    fig1_scenarios.png            6 algorithms x 7 scenarios, mean with 95% confidence interval
    fig2_dataset_timeseries.png   real dataset, legit throughput over time (needs --dataset)
    fig3_botnet_timeseries.png    synthetic botnet over time
    fig4_static_limit.png         is the static limiter just badly tuned?
    fig5_memory.png               tracking memory as a spoofed flood grows
"""


import argparse
import csv
import math
import os
import statistics
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ap = argparse.ArgumentParser()
ap.add_argument("--dataset", default=None, help="prefix used with --out for the dataset run")
args = ap.parse_args()

ALGOS = ["baseline", "red", "static", "choke", "drr", "proposed"]
NAMES = {"baseline": "Baseline (Leaky Bucket)", "red": "RED", "static": "Static per-IP limiter",
         "choke": "CHOKe", "drr": "DRR", "proposed": "Proposed"}
COLORS = {"baseline": "#9aa0a6", "red": "#f9ab00", "static": "#34a853", "choke": "#a142f4",
          "drr": "#12b5cb", "proposed": "#1a73e8"}
SCENARIOS = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat"]
NICE = {"none": "No attack", "single": "Single\nattacker", "botnet": "Botnet\n(1000 IPs)",
        "spoofed": "Spoofed\nIPs", "pulsing": "Pulsing", "flash": "Flash\ncrowd", "nat": "NAT"}

# two-sided 95% t values for 1..30 degrees of freedom (the program has no SciPy dependency)
T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160,
       2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056,
       2.052, 2.048, 2.045, 2.042]


def mean_ci(values):
    """mean and the half-width of the 95% confidence interval"""
    n = len(values)
    m = statistics.mean(values)
    if n < 2:
        return m, 0.0
    t = T95[n - 2] if n - 1 <= 30 else 1.96
    return m, t * statistics.stdev(values) / math.sqrt(n)


def read_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


os.makedirs("results", exist_ok=True)

# ------------------------------------------------------------ figure 1 + tables
main_path = "results/main_summary.csv"
if os.path.exists(main_path):
    rows = read_rows(main_path)
    thr = defaultdict(list)
    mem = defaultdict(list)
    ns = defaultdict(list)
    for r in rows:
        key = (r["label"], r["algorithm"])
        thr[key].append(float(r["legit_throughput"]))
        mem[r["algorithm"]].append(float(r["memory_bytes"]))
        ns[r["algorithm"]].append(float(r["ns_per_packet"]))
    n_seeds = len(thr[("single", "baseline")])

    fig, ax = plt.subplots(figsize=(12, 4.8))
    width = 0.13
    for i, a in enumerate(ALGOS):
        means, cis = [], []
        for s in SCENARIOS:
            m, c = mean_ci(thr[(s, a)])
            means.append(m)
            cis.append(c)
        pos = [x + (i - 2.5) * width for x in range(len(SCENARIOS))]
        ax.bar(pos, means, width, yerr=cis, capsize=2, label=NAMES[a], color=COLORS[a])
    ax.set_xticks(range(len(SCENARIOS)))
    ax.set_xticklabels([NICE[s] for s in SCENARIOS], fontsize=9)
    ax.set_ylabel("Legitimate throughput (%)")
    ax.set_ylim(0, 112)
    ax.set_title("Legitimate traffic delivered by each algorithm (mean, 95%% confidence interval, %d seeds)" % n_seeds,
                 fontsize=10)
    ax.legend(ncol=6, loc="upper center", fontsize=8, frameon=False)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig("results/fig1_scenarios.png", dpi=200)
    print("saved results/fig1_scenarios.png")

    print("\nTable A: legitimate throughput %% (mean +- 95%% CI, %d seeds)\n" % n_seeds)
    print("| Scenario | " + " | ".join(NAMES[a] for a in ALGOS) + " |")
    print("|---|" + "---|" * len(ALGOS))
    for s in SCENARIOS:
        cells = []
        best = max(statistics.mean(thr[(s, a)]) for a in ALGOS)
        for a in ALGOS:
            m, c = mean_ci(thr[(s, a)])
            txt = "%.1f +- %.1f" % (m, c)
            cells.append("**%s**" % txt if m >= best - 0.05 else txt)
        print("| %s | %s |" % (s, " | ".join(cells)))

    print("\nTable B: cost of each algorithm (averaged over all runs)\n")
    print("| Algorithm | Tracking memory (KB) | Time (ns/packet) |")
    print("|---|---|---|")
    for a in ALGOS:
        print("| %s | %.1f | %.0f |" % (NAMES[a], statistics.mean(mem[a]) / 1024.0, statistics.mean(ns[a])))
else:
    print("skipped fig1: no", main_path, "- run: python experiments.py main")


# ------------------------------------------------------------ per-second figures
def smooth(values, w):
    out = []
    for i in range(len(values)):
        lo = max(0, i - w + 1)
        out.append(sum(values[lo:i + 1]) / (i + 1 - lo))
    return out


def timeseries_figure(prefix, tags, title, out_path, window):
    paths = {t: "%s_%s_timeseries.csv" % (prefix, t) for t in tags}
    if not all(os.path.exists(p) for p in paths.values()):
        print("skipped", out_path, "(missing files for prefix %s)" % prefix)
        return
    data = {t: read_rows(p) for t, p in paths.items()}
    first = data[tags[0]]
    t_axis = [int(r["second"]) for r in first]
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(9, 5), sharex=True, gridspec_kw={"height_ratios": [3, 1.4]})
    for t in tags:
        ax1.plot(t_axis, smooth([float(r["legit_throughput"]) for r in data[t]], window),
                 label=NAMES[t], color=COLORS[t], lw=2.0 if t == "proposed" else 1.3)
    ax1.set_ylabel("Legit throughput (%)")
    ax1.set_ylim(0, 105)
    ax1.legend(loc="lower right", fontsize=8, ncol=2)
    ax1.grid(alpha=0.3)
    ax1.set_title(title + (" (smoothed over %d s)" % window if window > 1 else ""), fontsize=10)
    att = smooth([float(r["attack_arrived"]) for r in data[tags[0]]], window)
    ax2.fill_between(t_axis, att, color="#d93025", alpha=0.5)
    ax2.set_ylabel("Attack pkts/s")
    ax2.set_xlabel("Time (s)")
    ax2.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(out_path, dpi=200)
    print("saved", out_path)


timeseries_figure("results/ts_botnet", ["baseline", "static", "proposed"],
                  "Synthetic botnet (1000 IPs): attack from t = 5 s to t = 15 s",
                  "results/fig3_botnet_timeseries.png", 1)
if args.dataset:
    timeseries_figure(args.dataset, ALGOS, "CIC-DDoS2019 DrDoS_UDP: legitimate throughput over time",
                      "results/fig2_dataset_timeseries.png", 10)

# ------------------------------------------------------------ figure 4: static limiter sweep
LIMITS = [1, 2, 3, 5, 10, 20]
if all(os.path.exists("results/static%d_summary.csv" % l) for l in LIMITS) and os.path.exists(main_path):
    stat = defaultdict(dict)                      # stat[scenario][limit] = mean throughput of the static limiter
    for l in LIMITS:
        d = defaultdict(list)
        for r in read_rows("results/static%d_summary.csv" % l):
            if r["algorithm"] == "static":
                d[r["label"]].append(float(r["legit_throughput"]))
        for sc, v in d.items():
            stat[sc][l] = statistics.mean(v)
    prop = {sc: statistics.mean(thr[(sc, "proposed")]) for sc in ["none", "botnet"]}

    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8))
    for ax, sc, title in [(axes[0], "botnet", "Botnet (1000 IPs)"), (axes[1], "none", "No attack")]:
        ax.plot(LIMITS, [stat[sc][l] for l in LIMITS], marker="o", color=COLORS["static"], label="Static limiter")
        ax.axhline(prop[sc], color=COLORS["proposed"], ls="--", label="Proposed")
        ax.set_ylim(50, 102)                       # same honest scale on both panels
        ax.set_xscale("log")
        ax.set_xticks(LIMITS)
        ax.set_xticklabels([str(l) for l in LIMITS])
        ax.set_xlabel("Static limit (packets per IP per second)")
        ax.set_ylabel("Legit throughput (%)")
        ax.set_title(title, fontsize=10)
        ax.grid(alpha=0.3)
        ax.legend(fontsize=8)
    fig.suptitle("Is the static limiter just badly tuned? (mean of 10 seeds)", fontsize=10)
    fig.tight_layout()
    fig.savefig("results/fig4_static_limit.png", dpi=200)
    print("saved results/fig4_static_limit.png")
else:
    print("skipped fig4: run  python experiments.py static  and  python experiments.py main")

# ------------------------------------------------------------ figure 5: memory vs flood size
RATES = [1000, 5000, 10000, 20000, 50000, 100000, 200000]
if all(os.path.exists("results/mem%d_%d_summary.csv" % (w, r)) for w in (4096, 1024) for r in RATES):
    static_kb, p4096, p1024 = [], [], []
    for rate in RATES:
        for w, store in ((4096, p4096), (1024, p1024)):
            for r in read_rows("results/mem%d_%d_summary.csv" % (w, rate)):
                if r["algorithm"] == "proposed":
                    store.append(float(r["memory_bytes"]) / 1024)
                if r["algorithm"] == "static" and w == 4096:
                    static_kb.append(float(r["memory_bytes"]) / 1024)
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.plot(RATES, static_kb, marker="o", color=COLORS["static"], label="Static limiter (hash map)")
    ax.plot(RATES, p4096, marker="s", color=COLORS["proposed"], label="Proposed (width 4096)")
    ax.plot(RATES, p1024, marker="^", color="#8ab4f8", label="Proposed (width 1024)")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Spoofed attack rate (packets/s)")
    ax.set_ylabel("Tracking memory (KB)")
    ax.set_title("Memory under a spoofed flood (map size is a lower estimate)", fontsize=10)
    ax.grid(alpha=0.3, which="both")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig("results/fig5_memory.png", dpi=200)
    print("saved results/fig5_memory.png")
else:
    print("skipped fig5: run  python experiments.py memory")
