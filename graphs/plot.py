"""
plot.py - makes the report graphs and a results table.

Usage:
    python plot.py                               # synthetic results only
    python plot.py --dataset dataset_full        # also the real-dataset time series
        (the prefix you gave to --out when running sim on the dataset)

Needs:  pip install matplotlib
Output: results/fig1_scenarios.png, results/fig2_dataset_timeseries.png, results/fig3_botnet_timeseries.png
"""
import argparse
import csv
import os
import statistics
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ap = argparse.ArgumentParser()
ap.add_argument("--summary", default="results/synthetic_summary.csv")
ap.add_argument("--dataset", default=None, help="prefix used with --out for the dataset run")
args = ap.parse_args()

SCENARIO_ORDER = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat"]
NICE = {"none": "No attack", "single": "Single\nattacker", "botnet": "Botnet\n(1000 IPs)",
        "spoofed": "Spoofed\nIPs", "pulsing": "Pulsing", "flash": "Flash\ncrowd", "nat": "NAT"}
COLORS = {"baseline": "#9aa0a6", "proposed": "#1a73e8"}


def read_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------- figure 1 + table
if os.path.exists(args.summary):
    rows = read_rows(args.summary)
    data = defaultdict(lambda: defaultdict(list))        # data[(scenario, algo)][metric] -> values
    for r in rows:
        for key in ["legit_throughput", "false_positive", "attack_drop", "jain",
                    "mitigation_mean_s", "attackers_caught_pct"]:
            data[(r["label"], r["algorithm"])][key].append(float(r[key]))

    def mean_std(sc, algo, key, skip_negative=False):
        vals = data[(sc, algo)][key]
        if skip_negative:
            vals = [v for v in vals if v >= 0]
        if not vals:
            return None, None
        return statistics.mean(vals), (statistics.stdev(vals) if len(vals) > 1 else 0.0)

    scenarios = [s for s in SCENARIO_ORDER if (s, "baseline") in data]
    n_seeds = len(data[(scenarios[0], "baseline")]["legit_throughput"])

    # --- bar chart with error bars (std over seeds)
    fig, ax = plt.subplots(figsize=(9, 4.2))
    width = 0.38
    xs = range(len(scenarios))
    for i, algo in enumerate(["baseline", "proposed"]):
        means = [mean_std(s, algo, "legit_throughput")[0] for s in scenarios]
        stds = [mean_std(s, algo, "legit_throughput")[1] for s in scenarios]
        pos = [x + (i - 0.5) * width for x in xs]
        ax.bar(pos, means, width, yerr=stds, capsize=3, label=algo.capitalize(), color=COLORS[algo])
    ax.set_xticks(list(xs))
    ax.set_xticklabels([NICE[s] for s in scenarios], fontsize=9)
    ax.set_ylabel("Legitimate throughput (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Legitimate traffic delivered: baseline vs proposed (mean ± std, %d seeds)" % n_seeds, fontsize=10)
    ax.legend(loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig("results/fig1_scenarios.png", dpi=200)
    print("saved results/fig1_scenarios.png")

    # --- table to paste into the report (markdown)
    print("\nResults table (mean over %d seeds):\n" % n_seeds)
    print("| Scenario | Legit thr. baseline | Legit thr. proposed | Attack drop proposed | Jain proposed | Mean mitigation (s) | Attackers caught |")
    print("|---|---|---|---|---|---|---|")
    for s in scenarios:
        b = mean_std(s, "baseline", "legit_throughput")[0]
        p, pstd = mean_std(s, "proposed", "legit_throughput")
        a = mean_std(s, "proposed", "attack_drop")[0]
        j = mean_std(s, "proposed", "jain")[0]
        mit = mean_std(s, "proposed", "mitigation_mean_s", skip_negative=True)[0]
        caught = mean_std(s, "proposed", "attackers_caught_pct")[0]
        print("| %s | %.1f%% | %.1f%% ± %.1f | %.1f%% | %.3f | %s | %s |" % (
            s, b, p, pstd, a, j,
            ("%.2f" % mit) if mit is not None else "n/a",
            "%.0f%%" % caught if s not in ("none", "flash", "nat") else "n/a"))
else:
    print("no", args.summary, "- run experiments.py first")


# ---------------------------------------------------------------- per-second graphs
def smooth(values, w):
    """moving average over w seconds, so the lines are readable"""
    out = []
    for i in range(len(values)):
        lo = max(0, i - w + 1)
        out.append(sum(values[lo:i + 1]) / (i + 1 - lo))
    return out


def timeseries_figure(base_path, prop_path, title, out_path, window):
    if not (os.path.exists(base_path) and os.path.exists(prop_path)):
        print("skipped", out_path, "(missing", base_path, "or", prop_path + ")")
        return
    b = read_rows(base_path)
    p = read_rows(prop_path)
    t = [int(r["second"]) for r in b]
    thr_b = smooth([float(r["legit_throughput"]) for r in b], window)
    thr_p = smooth([float(r["legit_throughput"]) for r in p], window)
    att = smooth([float(r["attack_arrived"]) for r in p], window)

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(9, 5), sharex=True, gridspec_kw={"height_ratios": [3, 1.4]})
    ax1.plot(t, thr_b, label="Baseline", color=COLORS["baseline"], lw=1.6)
    ax1.plot(t, thr_p, label="Proposed", color=COLORS["proposed"], lw=1.6)
    ax1.set_ylabel("Legit throughput (%)")
    ax1.set_ylim(0, 105)
    ax1.legend(loc="lower right")
    ax1.grid(alpha=0.3)
    ax1.set_title(title + (" (smoothed over %d s)" % window if window > 1 else ""), fontsize=10)
    ax2.fill_between(t, att, color="#d93025", alpha=0.5)
    ax2.set_ylabel("Attack pkts/s")
    ax2.set_xlabel("Time (s)")
    ax2.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(out_path, dpi=200)
    print("saved", out_path)


timeseries_figure("results/ts_botnet_baseline_timeseries.csv", "results/ts_botnet_proposed_timeseries.csv",
                  "Synthetic botnet (1000 IPs): attack starts at t = 5 s, ends at t = 15 s",
                  "results/fig3_botnet_timeseries.png", 1)

if args.dataset:
    timeseries_figure(args.dataset + "_baseline_timeseries.csv", args.dataset + "_proposed_timeseries.csv",
                      "CIC-DDoS2019 DrDoS_UDP: legitimate throughput over time",
                      "results/fig2_dataset_timeseries.png", 10)