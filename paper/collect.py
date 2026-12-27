"""Per-network results for the paper's figures (budgets 0-5, two densities)."""
import csv, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from apg.attackgraph import INTERNET, derive_attack_graph
from apg.generator import generate_network
from apg.hardening import RiskOracle, plan_hardening
from apg.paths import paths_to_all
from apg.remediation import greedy_plan
from scripts.hardening_experiment import ranked_cvss, ranked_epss

rows = []
for vr in (0.35, 0.50):
    for seed in range(100):
        net = generate_network(seed, vuln_rate=vr)
        A = derive_attack_graph(net); J = net.crown_jewels()
        o = RiskOracle(A, J); base = o.risk(frozenset())
        if not base:
            continue
        paths = [p for ps in paths_to_all(A, INTERNET, J, 50).values() for p in ps]
        orders = {"top-50 greedy": [s.patch for s in greedy_plan(A, paths, 5)],
                  "CVSS-first": ranked_cvss(net), "EPSS-first": ranked_epss(net)}
        for b in range(6):
            plans = {"SEVER-Cut": plan_hardening(A, J, b, with_bottlenecks=False).controls if b else [],
                     **{k: v[:b] for k, v in orders.items()}}
            for name, S in plans.items():
                S = frozenset(S)
                rows.append({"vuln_rate": vr, "seed": seed, "budget": b, "strategy": name,
                             "risk_pct": round(100 * o.risk(S) / base, 4),
                             "jewels_reachable": len(o.reachable(S)), "jewels": len(J)})
with open(ROOT / "paper/data/budget_curves.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n"); w.writeheader(); w.writerows(rows)
print(len(rows), "rows")
