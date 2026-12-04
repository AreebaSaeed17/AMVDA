import csv, os, subprocess, sys

SCENARIOS = ["none", "single", "botnet", "nat"]
SEEDS = range(1, 11)

SWEEPS = {
    
    "max-drop":      ["0", "0.3", "0.6", "0.9", "1.0"],
    "alpha":         ["0.1", "0.2", "0.3", "0.5", "0.7", "0.9"],
    "min-threshold": ["0.1", "0.3", "0.6", "1.0", "2.0"],
    "window":        ["0.25", "0.5", "1.0", "2.0"],
    "width":         ["256", "1024", "4096", "16384"],
    "capacity":      ["10", "25", "50", "100"],
    "leak":          ["150", "200", "300"],
    "alpha-tied":    ["0.1", "0.2", "0.3", "0.5", "0.7", "0.9"],
    "static-limit":  ["1", "2", "3", "5", "10", "20"],
}

if len(sys.argv) < 2 or sys.argv[1] not in SWEEPS:
    print("usage: python graphs/sweeps.py <option> [exe]   options:", ", ".join(SWEEPS))
    sys.exit(1)

param = sys.argv[1]
exe = sys.argv[2] if len(sys.argv) > 2 else os.path.join("backend code", "output", "main.exe")
os.makedirs("results", exist_ok=True)

tmp = "results/_tmp"                      # the program writes here, we read it back and delete it
out_path = "results/sens_%s.csv" % param
rows = []


for value in SWEEPS[param]:
    for sc in SCENARIOS:
        for seed in SEEDS:
            if param == "alpha-tied":                 # alpha and the floor move together
                extra = ["--alpha", value, "--min-threshold", value]
            else:
                extra = ["--" + param, value]
            r = subprocess.run([exe, "--scenario", sc, "--seed", str(seed)] + extra + ["--out", tmp],
                               capture_output=True, text=True)
            if r.returncode != 0:
                print("FAILED:", param, value, sc, seed)
                print(r.stderr)
                sys.exit(1)
            with open(tmp + "_summary.csv") as f:
                for row in csv.DictReader(f):
                    row["param"] = param
                    row["value"] = value
                    rows.append(row)
            for name in ["_summary", "_baseline_timeseries", "_proposed_timeseries", "_static_timeseries",
                         "_red_timeseries", "_choke_timeseries", "_drr_timeseries"]:
                if os.path.exists(tmp + name + ".csv"):
                    os.remove(tmp + name + ".csv")
    print("done:", param, value)

with open(out_path, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print("saved ->", out_path)