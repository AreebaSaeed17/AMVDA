import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)          # the AMVDA---CN folder

PARAMS = ["static-limit", "window", "width", "capacity", "leak"]

for p in PARAMS:
    for script in ["sweeps.py", "plot_sensitivity.py"]:
        r = subprocess.run([sys.executable, os.path.join(HERE, script), p], cwd=ROOT)
        if r.returncode != 0:
            print("FAILED:", script, p)
            sys.exit(1)

print("all done -> see the results folder")