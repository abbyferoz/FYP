"""E5c: time to the exact minimum cut, full attack graph vs host classes (apg/aggregate.py).

python -m scripts.aggregate_scale                 # about 2 minutes

Both columns start from the same Network object and end with the same list of fixes; the
script stops if they ever differ. Above --full-max hosts the full graph is not built.
"""
from __future__ import annotations

import argparse
import time
from statistics import mean

from apg.aggregate import aggregated_cut
from apg.attackgraph import derive_attack_graph
from apg.generator import generate_network
from apg.hardening import min_cut


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workstations", type=int, nargs="+", default=[30, 200, 500, 1000, 10000, 50000])
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--full-max", type=int, default=1100, help="largest network to build in full")
    ap.add_argument("--vuln-rate", type=float, default=0.35)
    a = ap.parse_args()
    print(f"E5c  Exact minimum cut: full graph vs host classes ({a.seeds} networks per row, means,\n"
          f"     vulnerability rate {a.vuln_rate}; time = build graph + minimum cut)\n")
    print("      hosts | classes | edges, full | edges, classes | full (ms) | classes (ms) | same fixes")
    for ws in a.workstations:
        rows = []
        for seed in range(a.seeds):
            net = generate_network(seed, ws, vuln_rate=a.vuln_rate)
            t = time.perf_counter()
            got = aggregated_cut(net)
            t_agg = time.perf_counter() - t
            full = None
            if len(net.hosts) <= a.full_max:
                t = time.perf_counter()
                A = derive_attack_graph(net)
                ref = min_cut(A, net.crown_jewels())
                full = (time.perf_counter() - t, A.number_of_edges())
                if (got.value, got.cut) != ref:
                    raise SystemExit(f"DIFFERENT CUT: seed {seed}, {ws} workstations")
            rows.append((len(net.hosts), got.classes, got.edges, t_agg, full))
        fulls = [r[4] for r in rows if r[4]]
        f_e = f"{mean(x[1] for x in fulls):11,.0f}" if fulls else f"{'not built':>11}"
        f_t = f"{1000 * mean(x[0] for x in fulls):9,.0f}" if fulls else f"{'-':>9}"
        same = f"{len(fulls)}/{len(rows)}" if fulls else "-"
        print(f"     {rows[0][0]:6,d} | {mean(r[1] for r in rows):7.0f} | {f_e} | {mean(r[2] for r in rows):14,.0f}"
              f" | {f_t} | {1000 * mean(r[3] for r in rows):12.1f} | {same}", flush=True)


if __name__ == "__main__":
    main()
