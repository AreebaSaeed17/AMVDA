import sys
import pandas as pd
import matplotlib.pyplot as plt
from scipy import stats

if len(sys.argv) < 2:
    print("usage: python graphs/plot_sens.py <option>   (e.g. max-drop)")
    sys.exit(1)

param = sys.argv[1]
df = pd.read_csv("results/sens_%s.csv" % param)
df["value"] = df["value"].astype(float)

fig, axes = plt.subplots(1, 4, figsize=(16, 4), sharey=True)
for ax, sc in zip(axes, ["none", "single", "botnet", "nat"]):
    for algo in ["baseline", "proposed", "static"]:
        d = df[(df["label"] == sc) & (df["algorithm"] == algo)]
        if d.empty:
            continue
        g = d.groupby("value")["legit_throughput"]
        mean = g.mean()
        n = g.count()
        err = g.sem().values * stats.t.ppf(0.975, n.values - 1)   # 95% confidence half-width
        ax.errorbar(mean.index, mean.values, yerr=err, marker="o", capsize=3, label=algo)
    ax.set_title(sc)
    ax.set_xlabel(param)
    if param == "width":
        ax.set_xscale("log")
axes[0].set_ylabel("legit throughput (%)")
axes[0].legend()
fig.tight_layout()
fig.savefig("results/fig_sens_%s.png" % param, dpi=150)
print("saved -> results/fig_sens_%s.png" % param)