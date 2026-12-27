"""SEVER-Cut vs the previous top-50 greedy planner vs route-count vs CVSS-first vs EPSS-first.

python -m scripts.hardening_experiment --seeds 100
python -m scripts.hardening_experiment --scale --seeds 20     # runtime, 300 networks

Every metric here is computed on the attack graph REBUILT after the fixes (or on the
RiskOracle, which tests/test_hardening.py proves equal to a rebuild), never on the
planner's own path set:

  E6a  fixes needed until no crown jewel is reachable (SEVER-Cut's is provably minimal)
  E6b  at a budget of 1/2/3/5 fixes:
         jewels still reachable
         best-route risk left (% of unpatched)      <- SEVER-Cut optimises this when budgeted
         expected loss left, Monte Carlo (% )       <- nobody optimises this: each attack
                                                       option succeeds independently with
                                                       its probability; loss = sum of
                                                       criticality of compromised jewels
  E6c  optimality gap of the budgeted heuristic against brute force (every k-subset of
       relevant patches)
  E6d  runtime, old planner vs SEVER-Cut
"""
from __future__ import annotations

import argparse
import itertools
import math
import random
import time
from collections import defaultdict
from statistics import mean, median

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.generator import generate_network
from apg.hardening import (RiskOracle, availability_cost, control_of, min_cut,
                           plan_hardening, relevant_nodes)
from apg.paths import paths_to_all
from apg.remediation import all_patchable, greedy_plan, route_count_order
from apg.scoring import cve_base_score

BUDGETS = (1, 2, 3, 5)
STRATS = ("SEVER-Cut", "top-50 greedy", "Route-count", "CVSS-first", "EPSS-first")


def ranked_cvss(net):
    return sorted(all_patchable(net), key=lambda p: (-cve_base_score(p[1]), p))


def ranked_epss(net):
    e = lambda p: VULNS[p[1]].epss if VULNS[p[1]].epss is not None else -1.0
    return sorted(all_patchable(net), key=lambda p: (-e(p), p))


class MonteCarlo:
    """Common random numbers: the same sampled worlds are used for every plan."""

    def __init__(self, A, jewels, samples, seed):
        rng = random.Random(seed)
        keep = relevant_nodes(A, jewels)
        self.jewels = jewels
        self.crit = {j: A.nodes[j]["criticality"] for j in jewels}
        edges = [(u, v, [(control_of(o), o.p) for o in d["options"]])
                 for u, v, d in A.edges(data=True) if u in keep and v in keep]
        self.worlds = []
        for _ in range(samples):
            adj = defaultdict(list)
            for u, v, opts in edges:
                ok = tuple(c for c, p in opts if rng.random() < p)
                if ok:
                    adj[u].append((v, ok))
            self.worlds.append(adj)

    def loss(self, S) -> float:
        S = set(S)
        total = 0.0
        for adj in self.worlds:
            seen, stack = {INTERNET}, [INTERNET]
            while stack:
                u = stack.pop()
                for v, ok in adj.get(u, ()):
                    if v not in seen and any(c not in S for c in ok):
                        seen.add(v)
                        stack.append(v)
            total += sum(self.crit[j] for j in self.jewels if j in seen)
        return total / len(self.worlds)


def fixes_to_cut_off(oracle, order) -> int | None:
    for i in range(len(order) + 1):
        if not oracle.reachable(frozenset(order[:i])):
            return i
    return None


def run_quality(seeds: int, samples: int, brute_limit: int, ws: int = 30, vr: float = 0.35) -> None:
    need = defaultdict(list)
    never = defaultdict(int)
    reach = {s: {b: [] for b in BUDGETS} for s in STRATS}
    risk = {s: {b: [] for b in BUDGETS} for s in STRATS}
    loss = {s: {b: [] for b in BUDGETS} for s in STRATS}
    gap = {s: {b: [] for b in (1, 2, 3)} for s in ("SEVER-Cut", "top-50 greedy")}
    optimal = {s: {b: 0 for b in (1, 2, 3)} for s in gap}
    brute_n = {b: 0 for b in (1, 2, 3)}
    budgeted_cases = 0
    used = 0

    for seed in range(seeds):
        net = generate_network(seed, ws, vuln_rate=vr)
        A = derive_attack_graph(net)
        J = net.crown_jewels()
        oracle = RiskOracle(A, J)
        base = oracle.risk(frozenset())
        if not base:
            continue
        used += 1
        mc = MonteCarlo(A, J, samples, seed)
        base_loss = mc.loss(())
        paths = [p for ps in paths_to_all(A, INTERNET, J, 50).values() for p in ps]

        old = [s.patch for s in greedy_plan(A, paths, 20)]
        orders = {"top-50 greedy": old, "Route-count": route_count_order(net, A, paths),
                  "CVSS-first": ranked_cvss(net), "EPSS-first": ranked_epss(net)}
        exact = plan_hardening(A, J, with_bottlenecks=False)
        need["SEVER-Cut"].append(len(exact.controls))
        for name, order in orders.items():
            n = fixes_to_cut_off(oracle, order)
            if n is None:
                never[name] += 1
            else:
                need[name].append(n)

        for b in BUDGETS:
            p = plan_hardening(A, J, b, with_bottlenecks=False)
            budgeted_cases += p.mode == "budgeted"
            plans = {"SEVER-Cut": p.controls, **{k: v[:b] for k, v in orders.items()}}
            for name, S in plans.items():
                S = frozenset(S)
                reach[name][b].append(len(oracle.reachable(S)))
                risk[name][b].append(100 * oracle.risk(S) / base)
                loss[name][b].append(100 * mc.loss(S) / base_loss if base_loss else 0.0)

        keep = relevant_nodes(A, J)
        cands = sorted({control_of(o) for u, v, d in A.edges(data=True)
                        if u in keep and v in keep for o in d["options"] if o.kind == "exploit"})
        for b in (1, 2, 3):
            if math.comb(len(cands), b) > brute_limit or b >= len(exact.controls):
                continue          # too big to brute-force, or the exact cut fits the budget
            best = min(oracle.risk(frozenset(S)) for S in itertools.combinations(cands, b))
            brute_n[b] += 1
            for name, S in (("SEVER-Cut", plan_hardening(A, J, b, with_bottlenecks=False).controls),
                            ("top-50 greedy", old[:b])):
                r = oracle.risk(frozenset(S))
                gap[name][b].append(100 * (r - best) / base)
                optimal[name][b] += r <= best + 1e-12

    print(f"Generator: {ws} workstations, vulnerability rate {vr}")
    print(f"{used} of {seeds} networks have a route to a crown jewel; {samples} Monte Carlo "
          f"worlds each; {budgeted_cases} (network, budget) cases needed the budgeted mode.\n")
    print("E6a  Fixes needed until no crown jewel is reachable (rebuilt graph)")
    print("     strategy       | mean | median | max | never got there")
    for s in STRATS:
        v = need[s]
        print(f"     {s:14} | {mean(v):4.2f} | {median(v):6.1f} | {max(v):3d} | {never[s]}")
    print("\nE6b  After a budget of b fixes (means over networks)")
    print("     strategy       |  b | jewels reachable | best-route risk left | expected loss left (MC)")
    for s in STRATS:
        for b in BUDGETS:
            print(f"     {s:14} | {b:2d} | {mean(reach[s][b]):16.2f} | {mean(risk[s][b]):18.1f}% |"
                  f" {mean(loss[s][b]):22.1f}%")
    print("\nE6c  Gap to the brute-force optimum of best-route risk (only cases where the exact")
    print("     cut does NOT fit the budget, so a heuristic is actually needed)")
    for b in (1, 2, 3):
        if not brute_n[b]:
            print(f"     b={b}: no such cases")
            continue
        for s in gap:
            print(f"     b={b} {s:14}: optimal in {optimal[s][b]}/{brute_n[b]}, "
                  f"mean gap {mean(gap[s][b]):.2f} pts, worst {max(gap[s][b]):.2f} pts")


def run_scale(seeds: int) -> None:
    print("E6d  Runtime per network, mean ms (old = Yen top-50 per jewel + 5-patch greedy;")
    print("     new = SEVER-Cut, budget 5, incl. dominators and minimum cut)\n")
    print("     hosts | vuln rate | edges  | old ms | new ms | speed-up")
    for ws in (10, 30, 60, 100, 200):
        for vr in (0.20, 0.35, 0.50):
            to, tn, edges, hosts = [], [], [], []
            for seed in range(seeds):
                net = generate_network(seed, ws, vuln_rate=vr)
                A = derive_attack_graph(net)
                J = net.crown_jewels()
                hosts.append(len(net.hosts))
                edges.append(A.number_of_edges())
                t = time.perf_counter()
                paths = [p for ps in paths_to_all(A, INTERNET, J, 50).values() for p in ps]
                if paths:
                    greedy_plan(A, paths, 5)
                to.append(time.perf_counter() - t)
                t = time.perf_counter()
                plan_hardening(A, J, 5)
                tn.append(time.perf_counter() - t)
            o, n = 1000 * mean(to), 1000 * mean(tn)
            print(f"     {mean(hosts):5.0f} | {vr:9.2f} | {mean(edges):6.0f} | {o:6.1f} | {n:6.1f} |"
                  f" {o / n:5.1f}x")


def run_costs(seeds: int) -> None:
    """E6e: every fix costs 1 vs downtime-weighted costs (DOWNTIME_TIERS)."""
    print("E6e  Exact cut with unit costs vs availability-weighted costs (downtime tiers by")
    print("     host criticality: 1-3 -> 1, 4-6 -> 2, 7-10 -> 4). Totals over usable networks.\n")
    print("     vuln rate | networks | plan changed | fixes unit -> weighted | downtime unit -> weighted | crown jewel patched (unit / weighted)")
    for vr in (0.35, 0.50):
        n = changed = fu = fw = du = dw = ju = jw = 0
        for seed in range(seeds):
            net = generate_network(seed, vuln_rate=vr)
            A = derive_attack_graph(net)
            J = net.crown_jewels()
            _, unit = min_cut(A, J)
            if not unit:
                continue
            cost = availability_cost(A)
            down, weighted = min_cut(A, J, cost=cost)
            n += 1
            changed += set(unit) != set(weighted)
            fu, fw = fu + len(unit), fw + len(weighted)
            du, dw = du + sum(map(cost, unit)), dw + down
            ju += any(c[0] in J for c in unit)
            jw += any(c[0] in J for c in weighted)
        print(f"     {vr:9.2f} | {n:8d} | {changed:4d} ({100 * changed / n:4.1f}%) |"
              f" {fu:6d} -> {fw:<6d} (+{100 * (fw - fu) / fu:4.1f}%) |"
              f" {du:6d} -> {dw:<6.0f} ({100 * (dw - du) / du:+5.1f}%) | {ju} / {jw}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=100)
    ap.add_argument("--samples", type=int, default=200, help="Monte Carlo worlds per network")
    ap.add_argument("--brute-limit", type=int, default=60000,
                    help="skip brute force when it would test more subsets than this")
    ap.add_argument("--workstations", type=int, default=30)
    ap.add_argument("--vuln-rate", type=float, default=0.35)
    ap.add_argument("--scale", action="store_true", help="run the runtime experiment instead")
    ap.add_argument("--costs", action="store_true",
                    help="run E6e: unit vs availability-weighted fix costs")
    a = ap.parse_args()
    if a.costs:
        run_costs(a.seeds)
    elif a.scale:
        run_scale(a.seeds)
    else:
        run_quality(a.seeds, a.samples, a.brute_limit, a.workstations, a.vuln_rate)


if __name__ == "__main__":
    main()
