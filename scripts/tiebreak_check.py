"""Tie-break check: do the E6 results depend on how ties happen to be ordered?

python -m scripts.tiebreak_check --seeds 100 --draws 10

Every planner breaks exact ties somehow: CVSS-first and EPSS-first by patch id (the same CVE on
two hosts has the same score), route-count and the old greedy planner by patch id, SEVER-Cut by
the order in which networkx visits nodes and edges. For each network this script makes `draws`
copies of the attack graph with nodes, edges and attack options inserted in a random order, gives
every finding a random tie-break rank, and reruns every strategy. All metrics are computed on the
original graph's RiskOracle, so only the plans change.

Reported per strategy:
  fixes until no crown jewel is reachable (E6a) and best-route risk left after 1 and 2 fixes (E6b):
    mean over networks for the default order, and the lowest and highest such mean over the draws
  networks where the metric differs between draws
"""
from __future__ import annotations

import argparse
import random
from collections import defaultdict
from statistics import mean

import networkx as nx

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.generator import generate_network
from apg.hardening import RiskOracle, plan_hardening
from apg.paths import paths_to_all
from apg.remediation import all_patchable, greedy_plan, route_count_order
from apg.scoring import cve_base_score

STRATS = ("SEVER-Cut", "top-50 greedy", "Route-count", "CVSS-first", "EPSS-first")
METRICS = ("fixes to cut off", "risk left, 1 fix (%)", "risk left, 2 fixes (%)")


def shuffled(A: nx.DiGraph, rng: random.Random) -> nx.DiGraph:
    """The same graph, with nodes, edges and each edge's options inserted in a random order."""
    B = nx.DiGraph(**A.graph)
    nodes = list(A.nodes(data=True))
    rng.shuffle(nodes)
    B.add_nodes_from(nodes)
    edges = list(A.edges(data=True))
    rng.shuffle(edges)
    for u, v, d in edges:
        opts = list(d["options"])
        rng.shuffle(opts)
        B.add_edge(u, v, **{**d, "options": opts})
    return B


def orders(net, A, J, tiebreak):
    paths = [p for ps in paths_to_all(A, INTERNET, J, 50).values() for p in ps]
    epss = lambda p: VULNS[p[1]].epss if VULNS[p[1]].epss is not None else -1.0
    found = sorted(set(all_patchable(net)), key=tiebreak)
    return paths, {
        "top-50 greedy": [s.patch for s in greedy_plan(A, paths, 20, tiebreak=tiebreak)],
        "Route-count": route_count_order(net, A, paths, tiebreak=tiebreak),
        "CVSS-first": sorted(found, key=lambda p: (-cve_base_score(p[1]), tiebreak(p))),
        "EPSS-first": sorted(found, key=lambda p: (-epss(p), tiebreak(p))),
    }


def measure(oracle, base, A, J, order_of) -> dict[str, tuple]:
    out = {}
    exact = plan_hardening(A, J, with_bottlenecks=False).controls
    plans = {"SEVER-Cut": (len(exact), {b: plan_hardening(A, J, b, with_bottlenecks=False).controls
                                        for b in (1, 2)})}
    for name, order in order_of.items():
        n = next((i for i in range(len(order) + 1) if not oracle.reachable(frozenset(order[:i]))), None)
        plans[name] = (n, {b: order[:b] for b in (1, 2)})
    for name, (n, by_b) in plans.items():
        out[name] = (n, *(100 * oracle.risk(frozenset(by_b[b])) / base for b in (1, 2)))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=100)
    ap.add_argument("--draws", type=int, default=10)
    ap.add_argument("--vuln-rate", type=float, default=0.35)
    a = ap.parse_args()

    default = defaultdict(list)                      # strategy -> [per-network metric tuple]
    draws = defaultdict(lambda: defaultdict(list))   # strategy -> draw -> [tuples]
    differs = defaultdict(lambda: [0, 0, 0])
    never = defaultdict(int)
    used = 0
    for seed in range(a.seeds):
        net = generate_network(seed, vuln_rate=a.vuln_rate)
        A = derive_attack_graph(net)
        J = net.crown_jewels()
        oracle = RiskOracle(A, J)
        base = oracle.risk(frozenset())
        if not base:
            continue
        used += 1
        _, o = orders(net, A, J, tiebreak=lambda p: p)
        d0 = measure(oracle, base, A, J, o)
        per = {s: [d0[s]] for s in STRATS}
        for s in STRATS:
            default[s].append(d0[s])
        for r in range(a.draws):
            rng = random.Random(f"tie:{seed}:{r}")
            B = shuffled(A, rng)
            rank = {p: rng.random() for p in sorted(set(all_patchable(net)))}
            _, o = orders(net, B, J, tiebreak=lambda p: rank.get(p, 2.0))
            d = measure(oracle, base, B, J, o)
            for s in STRATS:
                draws[s][r].append(d[s])
                per[s].append(d[s])
        for s in STRATS:
            for m in range(3):
                vals = {round(x[m], 9) if x[m] is not None else None for x in per[s]}
                differs[s][m] += len(vals) > 1
            never[s] += any(x[0] is None for x in per[s])

    def avg(rows, m):
        v = [x[m] for x in rows if x[m] is not None]
        return mean(v)

    print(f"Tie-break check: {used} networks with a reachable crown jewel (vulnerability rate "
          f"{a.vuln_rate}), {a.draws} random tie orders each, plus the default order.\n")
    for m, label in enumerate(METRICS):
        print(f"{label}")
        print("     strategy       | default order | lowest / highest over draws | networks that change")
        for s in STRATS:
            lo = min(avg(draws[s][r], m) for r in range(a.draws))
            hi = max(avg(draws[s][r], m) for r in range(a.draws))
            print(f"     {s:14} | {avg(default[s], m):13.2f} | {lo:9.2f} / {hi:<14.2f} |"
                  f" {differs[s][m]:3d}/{used}")
        print()
    if any(never.values()):
        print("Never cut every jewel off (in some order):", dict(never))


if __name__ == "__main__":
    main()
