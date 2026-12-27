import re, pandas as pd, matplotlib
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family": "serif", "font.serif": ["DejaVu Serif"], "font.size": 9,
                     "axes.edgecolor": "#666666", "axes.labelcolor": "#191919", "xtick.color": "#666666",
                     "ytick.color": "#666666", "axes.spines.top": False, "axes.spines.right": False,
                     "pdf.fonttype": 42})
C = {"SEVER-Cut": "#257de0", "top-50 greedy": "#f47230", "CVSS-first": "#00b894", "EPSS-first": "#f2a600"}
M = {"SEVER-Cut": "o", "top-50 greedy": "s", "CVSS-first": "^", "EPSS-first": "D"}
LBL = {"SEVER-Cut": "SEVER-Cut (exact cut)", "top-50 greedy": "Top-50 greedy (previous)",
       "CVSS-first": "CVSS-first", "EPSS-first": "EPSS-first"}

d = pd.read_csv(ROOT / "paper/data/budget_curves.csv")
g = d.groupby(["vuln_rate", "strategy", "budget"]).risk_pct.mean().reset_index()
n = d[d.budget == 0].groupby("vuln_rate").seed.nunique()
fig, axes = plt.subplots(1, 2, figsize=(6.8, 2.7), sharey=True)
for ax, vr in zip(axes, (0.35, 0.50)):
    for s in C:
        r = g[(g.vuln_rate == vr) & (g.strategy == s)]
        ax.plot(r.budget, r.risk_pct, color=C[s], lw=2, marker=M[s], ms=5,
                mec="white", mew=1.2, label=LBL[s], zorder=3 if s == "SEVER-Cut" else 2)
    ax.set_title(f"Vulnerability rate {vr:.2f} ({n[vr]} networks)", fontsize=9, color="#191919")
    ax.set_xlabel("Fixes applied")
    ax.set_xticks(range(6)); ax.set_ylim(-3, 103); ax.set_yticks([0, 25, 50, 75, 100])
    ax.grid(axis="y", color="#e6e6e6", lw=0.8); ax.set_axisbelow(True)
axes[0].set_ylabel("Risk left (% of unpatched)")
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="upper center", ncol=4, frameon=False, fontsize=8, bbox_to_anchor=(0.5, 1.04))
fig.tight_layout(rect=(0, 0, 1, 0.9))
fig.savefig(str(ROOT / "paper/fig") + "/risk_vs_budget.pdf", bbox_inches="tight")

rows = [tuple(map(float, m.groups())) for m in re.finditer(
    r"^\s+(\d+) \|\s+([\d.]+) \|\s+(\d+) \|\s+([\d.]+) \|\s+([\d.]+)", open(ROOT / "docs/results/E6d_scale.txt").read(), re.M)]
t = pd.DataFrame(rows, columns=["hosts", "vr", "edges", "old", "new"]).sort_values("edges")
fig, ax = plt.subplots(figsize=(3.4, 2.7))
ax.plot(t.edges, t.old, ls="none", color=C["top-50 greedy"], marker="s", ms=5.5, mec="white", mew=1)
ax.plot(t.edges, t.new, ls="none", color=C["SEVER-Cut"], marker="o", ms=5.5, mec="white", mew=1)
ax.set_xscale("log"); ax.set_yscale("log")
ax.set_xlabel("Attack-graph edges"); ax.set_ylabel("Planning time (ms, mean)")
ax.grid(color="#e6e6e6", lw=0.8, which="major"); ax.set_axisbelow(True)
first = t.iloc[0]
ax.plot([150], [330], ls="none", marker="s", ms=5.5, color=C["top-50 greedy"], mec="white", mew=1)
ax.text(185, 330, "Top-50 greedy (previous)", ha="left", va="center", fontsize=8, color="#191919")
ax.annotate("SEVER-Cut", (first.edges, first.new), xytext=(8, -3), textcoords="offset points", ha="left", va="center", fontsize=8, color="#191919")
fig.tight_layout()
fig.savefig(str(ROOT / "paper/fig") + "/runtime.pdf", bbox_inches="tight")
print(t.to_string())
