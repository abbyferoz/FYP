"""Figure for E8: what mixing upgrades and firewall rules buys, and against which baselines.
Data: docs/results/E8_*.json (scripts/mixed_experiment.py --json) and E8e_*.json (--stronger)."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "docs/results"
plt.rcParams.update({"font.family": "sans-serif", "font.size": 8, "axes.titlesize": 9, "axes.labelsize": 9,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.titlelocation": "left",
                     "axes.titleweight": "regular", "pdf.fonttype": 42, "savefig.dpi": 400})
e8 = {vr: json.loads((RES / f"E8_{vr}.json").read_text()) for vr in ("0.35", "0.5")}
e8e = json.loads((RES / "E8e_0.5.json").read_text())["stronger"]["0.5/0.5"]
base = e8["0.5"]["curves"]["0.5/0.5"]

BLUE, ORANGE, GREY = "#1f6fc4", "#c8551b", "#767676"
curves = [  # label, source, key, colour, marker, dash
    ("SEVER, upgrades + rules", e8e, "SEVER, upgrades + rules", BLUE, "o", "-"),
    ("SEVER, upgrades only", e8e, "SEVER, upgrades only", BLUE, "s", "--"),
    ("Greedy, upgrades + rules", e8e, "Greedy loss, upgrades + rules", ORANGE, "o", "-"),
    ("Greedy, upgrades only", e8e, "Greedy loss, upgrades only", ORANGE, "s", "--"),
    ("KEV first", base, "KEV-first", GREY, "^", "-"),
    ("CVSS first", base, "CVSS-first", GREY, "D", "--"),
    ("EPSS first", base, "EPSS-first", GREY, "v", ":")]

fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 3.1), gridspec_kw={"width_ratios": [1.45, 1]})
ks = ["1", "2", "3", "4", "5"]
for i, (label, src, key, c, m, ls) in enumerate(curves):
    y = [100 * src["rr"][key][k][0] for k in ks]
    e = [100 * src["rr"][key][k][1] for k in ks]
    x = [int(k) + (i - 3) * 0.035 for k in ks]
    a.errorbar(x, y, yerr=e, color=c, marker=m, ls=ls, lw=1.4, ms=4.5, elinewidth=0.8,
               mfc="white" if ls != "-" else c, label=label)
a.set(xlabel="Changes made", ylabel="Expected loss removed (%)", xticks=range(1, 6), ylim=(-6, 106),
      title="Risk removed by the first changes")
a.margins(x=0.05)
a.legend(frameon=False, loc="upper left", bbox_to_anchor=(1.0, 1.0), handlelength=2.6, borderaxespad=0.2)

for vr, m in (("0.35", "o"), ("0.5", "s")):
    rows = e8[vr]["looseness"][vr]
    x = [r["loose"] for r in rows]
    s, e = [r["changes"][3] for r in rows], [r["changes"][4] for r in rows]
    b.errorbar(x, s, yerr=e, color=BLUE, marker=m, ls="-" if vr == "0.5" else "--", lw=1.4, ms=4.5,
               elinewidth=0.8, mfc=BLUE if vr == "0.5" else "white")
    b.annotate(f"{round(100 * float(vr))}% of services\nvulnerable", (x[-1], s[-1]), xytext=(6, 0),
               textcoords="offset points", va="center", fontsize=7)
b.axhline(0, color="#bbbbbb", lw=0.8, zorder=0)
b.set(xlabel="How loose the inside firewall is", ylabel="Changes saved per network",
      xticks=[0, 0.25, 0.5, 0.75, 1], ylim=(-0.08, 1.2), title="Saving from adding firewall rules")
b.set_xticklabels(["0\ntight", "0.25", "0.5", "0.75", "1\nflat"])
b.margins(x=0.06)
for ax, letter in ((a, "a"), (b, "b")):
    ax.text(-0.13, 1.04, letter, transform=ax.transAxes, fontsize=10, fontweight="bold")
fig.tight_layout(w_pad=1.2)
if __name__ == "__main__":
    out = ROOT / "paper/fig"
    out.mkdir(exist_ok=True)
    fig.savefig(out / "mixed_fixes.pdf", bbox_inches="tight")
    fig.savefig(RES / "E8_mixed_fixes.png", bbox_inches="tight")
