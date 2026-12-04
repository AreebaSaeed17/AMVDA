import csv, glob, os, subprocess, sys
import pandas as pd
from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                                  
exe = os.path.join(ROOT, "backend code", "output", "main.exe")
res = os.path.join(ROOT, "results")
os.makedirs(res, exist_ok=True)
tmp = os.path.join(res, "_cmp")                               # temporary files, deleted after every run

SCENARIOS = ["none", "single", "botnet", "spoofed", "pulsing", "flash", "nat"]
ALGOS = ["baseline", "proposed", "static", "red", "choke", "drr"]
SEEDS = range(1, 21)                                          # 20 seeds, as the proposal says
METRICS = ["legit_throughput", "false_positive", "attack_drop", "jain", "memory_bytes", "ns_per_packet"]

rows = []
for sc in SCENARIOS:
    for seed in SEEDS:
        r = subprocess.run([exe, "--scenario", sc, "--seed", str(seed), "--out", tmp],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("FAILED:", sc, seed)
            print(r.stderr)
            sys.exit(1)
        with open(tmp + "_summary.csv") as f:
            rows.extend(csv.DictReader(f))
        for p in glob.glob(tmp + "_*"):                       # remove the summary and all time-series files
            os.remove(p)
    print("done:", sc)

df = pd.DataFrame(rows)
for m in METRICS:
    df[m] = pd.to_numeric(df[m])
df.to_csv(os.path.join(res, "compare_raw.csv"), index=False)

# mean and 95% confidence half-width (t-distribution, because only 20 seeds)
out = []
for (sc, algo), g in df.groupby(["label", "algorithm"]):
    rec = {"scenario": sc, "algorithm": algo, "n": len(g)}
    for m in METRICS:
        t = stats.t.ppf(0.975, len(g) - 1)
        rec[m] = g[m].mean()
        rec[m + "_ci"] = g[m].sem() * t
    out.append(rec)
summ = pd.DataFrame(out)
summ.to_csv(os.path.join(res, "compare_summary.csv"), index=False)

# print: legit throughput, mean +- 95% CI
print("\nLegit throughput (%), mean +- 95% CI, 20 seeds\n")
print("%-9s" % "scenario" + "".join("%16s" % a for a in ALGOS))
for sc in SCENARIOS:
    line = "%-9s" % sc
    for a in ALGOS:
        row = summ[(summ.scenario == sc) & (summ.algorithm == a)].iloc[0]
        line += "%16s" % ("%.1f +- %.1f" % (row.legit_throughput, row.legit_throughput_ci))
    print(line)
print("\nsaved -> results/compare_summary.csv and results/compare_raw.csv")