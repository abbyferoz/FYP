"""E8: do service upgrades and firewall rules work better together than alone, and when?

python -m scripts.mixed_experiment --seeds 100                # E8a-c, two vulnerability rates
python -m scripts.mixed_experiment --scale                    # E8d
python -m scripts.mixed_experiment --stronger                 # E8e

E8a  exact cheapest plan per family of fixes as the internal firewall gets looser
     (generator.loosen_firewall): 0 = the generator's own tight policy, 1 = flat inside
E8b  how much of the gain depends on what we assume about rules and needed traffic
E8c  risk reduction RR(k) = 1 - expected loss after k changes / expected loss before, with 95%
     confidence intervals over networks (the measure CAPG-v2 reports, Issa et al. 2026). Expected
     loss is Monte Carlo and is never shown to any planner. Baselines rank findings without the
     graph; ties are broken at random, once per network.
E8d  time and size of the integer program
E8e  baselines that know the attack graph: CVSS among findings on a route, and greedy planners that
     may also use firewall rules (the kind of method Babenko et al. 2026 describe; this is our own
     implementation of a greedy planner, not their code). `--stronger`
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import time
from collections import Counter, defaultdict
from statistics import mean, median, stdev

import networkx as nx
from scipy.stats import t as student

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.generator import generate_network, loosen_firewall
from apg.mixed import (FAMILIES, KINDS, StepRisk, _useful, apply_actions, attack_steps, budget_plan,
                       declared_needs, downtime_cost, exact_plan, generator_needs, ordered,
                       unit_cost)
from apg.scoring import cve_base_score

KS = (1, 2, 3, 4, 5, 10)
LOOSE = (0.0, 0.25, 0.5, 0.75, 1.0)


def ci(xs) -> float:
    return student.ppf(0.975, len(xs) - 1) * stdev(xs) / math.sqrt(len(xs)) if len(xs) > 1 else 0.0


def findings(net):
    return [(("upgrade", h.id, s.port, s.name), c) for h in net.hosts.values()
            for s in h.services for c in s.cve_ids]


def epss(c):
    return VULNS[c].epss if VULNS[c].epss is not None else -1.0


def urgent(c) -> bool:
    """Vulnerability Management Chaining (Shimizu and Hashimoto 2026): known exploited or EPSS of
    at least 0.088, and then CVSS of at least 7.0."""
    return (VULNS[c].kev or epss(c) >= 0.088) and cve_base_score(c) >= 7.0


RANKS = {
    "CVSS-first": lambda c: -cve_base_score(c),
    "EPSS-first": lambda c: -epss(c),
    "KEV-first": lambda c: (not VULNS[c].kev, -cve_base_score(c)),
    "KEV+EPSS+CVSS chain": lambda c: not urgent(c),
    "Random": lambda c: 0,
}


def baseline_order(net, name, rng):
    f = findings(net)
    rng.shuffle(f)
    return [a for a, c in sorted(f, key=lambda x: RANKS[name](x[1]))]


def still_reachable(net, actions, needs) -> bool:
    A = derive_attack_graph(apply_actions(net, actions, needs))
    return bool(set(net.crown_jewels()) & nx.descendants(A, INTERNET))


def networks(seeds, vr, loose):
    """Generated networks that have a route to a crown jewel."""
    for seed in range(seeds):
        net = loosen_firewall(generate_network(seed, vuln_rate=vr), loose, seed)
        J, need = net.crown_jewels(), generator_needs(net)
        full = exact_plan(net, J, need)
        if full.status != "nothing-to-cut":
            yield seed, net, J, need, full


def looseness(seeds: int, vr: float, out: dict) -> None:
    print(f"\nE8a  vulnerability rate {vr}: exact cheapest plan as the internal firewall gets looser. Means over")
    print("     networks that upgrades alone can close; saving = upgrades only minus upgrades + rules, paired,")
    print("     mean +/- 95% CI")
    print("     loose | routes | up only | rules only |      changes: up only -> up + rules -> all three |"
          "          saving |     downtime: up only -> up + rules -> all three |          saving | mix beats both")
    checked = 0
    for x in LOOSE:
        rows, exists, n = [], Counter(), 0
        for seed, net, J, need, _ in networks(seeds, vr, x):
            n += 1
            r = {}
            for f, kinds in FAMILIES.items():
                for tag, cost in (("n", unit_cost), ("d", downtime_cost(net))):
                    p = exact_plan(net, J, need, kinds, cost)
                    if p.status == "optimal":
                        assert not still_reachable(net, p.actions, need), (seed, f)
                        checked += 1
                    r[f, tag] = p.cost
                exists[f] += r[f, "n"] < math.inf
            rows.append(r)
        U, R, B, T = FAMILIES
        ok = [r for r in rows if r[U, "n"] < math.inf]
        cells = []
        for tag in "nd":
            save = [r[U, tag] - r[B, tag] for r in ok]
            cells.append((mean(r[U, tag] for r in ok), mean(r[B, tag] for r in ok),
                          mean(r[T, tag] for r in ok), mean(save), ci(save)))
        both = sum(r[B, "n"] < min(r[U, "n"], r[R, "n"]) for r in ok)
        c, d = cells
        print(f"     {x:5.2f} | {n:6d} | {exists[U]:3d}/{n:<3d} | {exists[R]:4d}/{n:<3d}   |"
              f" {c[0]:14.2f} -> {c[1]:10.2f} -> {c[2]:8.2f}   | {c[3]:5.2f} +/- {c[4]:4.2f}  |"
              f" {d[0]:14.2f} -> {d[1]:10.2f} -> {d[2]:8.2f}   | {d[3]:5.2f} +/- {d[4]:4.2f}  |"
              f" {both}/{len(ok)}")
        out.setdefault("looseness", {}).setdefault(str(vr), []).append(
            {"loose": x, "networks": len(ok), "changes": c, "downtime": d, "both": both})
    print(f"     {checked} plans rebuilt with the attack-graph engine: no crown jewel reachable after any of them")


def curves(seeds: int, vr: float, loose: float, worlds: int, out: dict) -> None:
    rr = defaultdict(lambda: defaultdict(list))
    done = defaultdict(lambda: defaultdict(int))
    flagged = total = n = 0
    for seed, net, J, need, full in networks(seeds, vr, loose):
        up = exact_plan(net, J, need, ("upgrade",))
        if up.status != "optimal":
            continue
        n += 1
        risk = StepRisk(net, J, need)
        risk.sample(worlds, seed)
        base = risk.expected_loss(())
        plans = {}
        for name, (order, kinds) in {"SEVER, all fixes": (ordered(full.actions, risk), KINDS),
                                     "SEVER, upgrades only": (ordered(up.actions, risk), ("upgrade",))}.items():
            plans[name] = {k: budget_plan(net, J, need, k, risk, order, kinds) for k in KS}
        rng = random.Random(f"ties:{seed}")
        for name in RANKS:
            order = baseline_order(net, name, rng)
            plans[name] = {k: order[:k] for k in KS}
        for name, by_k in plans.items():
            for k, S in by_k.items():
                rr[name][k].append(1 - risk.expected_loss(S) / base)
                done[name][k] += not still_reachable(net, S, need)
        flagged += sum(urgent(c) for _, c in findings(net))
        total += len(findings(net))
    print(f"\nE8c  vulnerability rate {vr}, looseness {loose}: risk reduction RR(k), % of expected loss removed,")
    print(f"     mean +/- 95% CI over {n} networks ({worlds} Monte Carlo worlds each); in brackets, networks with")
    print("     no crown jewel reachable any more")
    print("     strategy             | " + " | ".join(f"k={k}".center(19) for k in KS))
    for name in rr:
        print(f"     {name:20} | " + " | ".join(
            f"{100 * mean(rr[name][k]):5.1f} +/- {100 * ci(rr[name][k]):4.1f} ({done[name][k]:2d})" for k in KS))
    print(f"     the KEV+EPSS+CVSS chain calls {flagged} of {total} findings urgent ({100 * flagged / total:.0f}%): the")
    print("     generator's catalogue is mostly KEV, so this filter and KEV-first cannot separate them here")
    out.setdefault("curves", {})[f"{vr}/{loose}"] = {
        "networks": n, "rr": {s: {k: [mean(v), ci(v)] for k, v in d.items()} for s, d in rr.items()}}


def greedy(risk: StepRisk, kinds, score) -> list:
    """Add the change that lowers `score` most until no route is left. Only changes that close a
    step on a route still open are considered, and ties go to the one that closes most of them, so
    the planner is never stuck where no single change lowers the score."""
    done = []
    while True:
        live = _useful([s for s in risk.steps if not s.closers & set(done)], risk.net, risk.jewels)
        closes = Counter(a for s in live for a in s.closers if a[0] in kinds)
        if not live or not closes:
            return done
        done.append(min(closes, key=lambda a: (round(score(done + [a]), 9), -closes[a], repr(a))))


def clean_up(risk: StepRisk, plan: list) -> list:
    keep = list(plan)
    for a in reversed(plan):
        if risk.best_route([x for x in keep if x != a]) == 0:
            keep.remove(a)
    return keep


def stronger(seeds: int, vr: float, loose: float, worlds: int, out: dict) -> None:
    rr = defaultdict(lambda: defaultdict(list))
    size, optimal, n = defaultdict(list), Counter(), 0
    for seed, net, J, need, full in networks(seeds, vr, loose):
        up = exact_plan(net, J, need, ("upgrade",))
        if up.status != "optimal":
            continue
        n += 1
        judge, planner = StepRisk(net, J, need), StepRisk(net, J, need)
        judge.sample(worlds, seed)
        planner.sample(100, 10_000 + seed)      # the greedy planner never sees the judge's worlds
        base = judge.expected_loss(())
        rng = random.Random(f"ties:{seed}")
        on_route = {a for s in planner.steps for a in s.closers}
        ranked = list(findings(net))
        rng.shuffle(ranked)
        ranked.sort(key=lambda f: -cve_base_score(f[1]))
        both = ("upgrade", "rule")
        plans = {
            "SEVER, upgrades + rules": ordered(exact_plan(net, J, need, both).actions, judge),
            "SEVER, upgrades only": ordered(up.actions, judge),
            "Greedy loss, upgrades + rules": greedy(planner, both, planner.expected_loss),
            "Greedy loss, upgrades only": greedy(planner, ("upgrade",), planner.expected_loss),
            "Greedy best route, upgr. + rules": greedy(planner, both, planner.best_route),
            "CVSS-first, on a route only": list(dict.fromkeys(a for a, _ in ranked if a in on_route))}
        for name, plan in plans.items():
            for k in KS:
                S = budget_plan(net, J, need, k, judge, plan, both if "rules" in name else ("upgrade",)) \
                    if name.startswith("SEVER") else plan[:k]
                rr[name][k].append(1 - judge.expected_loss(S) / base)
            closed = next(k for k in range(len(plan) + 1) if judge.best_route(plan[:k]) == 0)
            short = plan[:closed] if name.startswith("SEVER") else clean_up(judge, plan[:closed])
            assert not still_reachable(net, short, need), (seed, name)
            size[name].append((closed, len(short)))
            best = len(plans["SEVER, upgrades + rules" if "rules" in name else "SEVER, upgrades only"])
            assert len(short) >= best, (seed, name)
            optimal[name] += len(short) == best
    print(f"\nE8e  vulnerability rate {vr}, looseness {loose}: baselines that know the attack graph, {n} networks,")
    print(f"     {worlds} Monte Carlo worlds. RR(k) in %, mean +/- 95% CI; then changes until every route is closed,")
    print("     as chosen and after dropping unnecessary ones, and networks where that is the exact minimum")
    print("     strategy                         | " + " | ".join(f"k={k}".center(14) for k in KS)
          + " | to close all | cleaned | minimum")
    for name in rr:
        a, b = zip(*size[name])
        print(f"     {name:32} | " + " | ".join(
            f"{100 * mean(rr[name][k]):5.1f} +/- {100 * ci(rr[name][k]):4.1f}" for k in KS)
            + f" | {mean(a):12.2f} | {mean(b):7.2f} | {optimal[name]}/{n}")
    out.setdefault("stronger", {})[f"{vr}/{loose}"] = {
        "networks": n, "rr": {s: {k: [mean(v), ci(v)] for k, v in d.items()} for s, d in rr.items()},
        "size": {s: [mean(x[0] for x in v), mean(x[1] for x in v), optimal[s]] for s, v in size.items()}}


def sensitivity(seeds: int, vr: float, loose: float) -> None:
    print(f"\nE8b  Sensitivity, vulnerability rate {vr}, looseness {loose}: mean downtime cost of the cheapest plan, upgrades only -> "
          "upgrades + rules")
    print("     assumption                                    | networks | upgrades only | + rules | saving | plans using a rule")
    nets = [loosen_firewall(generate_network(s, vuln_rate=vr), loose, s) for s in range(seeds)]
    host_only = lambda base: (lambda a: 10**4 if a[0] == "rule" and a[2].startswith("zone:") else base(a))
    everything = lambda net: (lambda z, h, p: True)
    cases = [("default: rule 1, needed traffic protected", generator_needs, lambda n: downtime_cost(n))]
    cases += [(f"a rule for a whole zone costs {c}", generator_needs,
               lambda n, c=c: downtime_cost(n, zone_rule=c)) for c in (2, 4, 8)]
    cases += [("only rules for a single host allowed", generator_needs, lambda n: host_only(downtime_cost(n))),
              ("every rule costs 2", generator_needs, lambda n: downtime_cost(n, rule=2)),
              ("every rule costs 4", generator_needs, lambda n: downtime_cost(n, rule=4)),
              ("no traffic is needed", lambda n: declared_needs(), lambda n: downtime_cost(n)),
              ("all allowed traffic is needed", everything, lambda n: downtime_cost(n))]
    for label, needs, cost in cases:
        a, b, rule = [], [], 0
        for net in nets:
            J, need, c = net.crown_jewels(), needs(net), cost(net)
            u = exact_plan(net, J, need, ("upgrade",), c)
            if u.status != "optimal":
                continue
            m = exact_plan(net, J, need, ("upgrade", "rule"), c)
            a.append(u.cost); b.append(m.cost)
            rule += any(x[0] == "rule" for x in m.actions)
        print(f"     {label:45} | {len(a):8d} | {mean(a):13.2f} | {mean(b):7.2f} | {100 * (1 - mean(b) / mean(a)):5.1f}% |"
              f" {rule}/{len(a)}")


def scale() -> None:
    print("E8d  Integer program, all three kinds of fix, median of 5 networks (rate 0.50; servers and apps")
    print("     grow with the workstations). The attack graph is not built.\n")
    print("     hosts | variables | constraints | listing steps, ms | solving, ms")
    for ws, m in ((30, 1), (200, 5), (1000, 25), (5000, 125), (10000, 250)):
        r = []
        for seed in range(5):
            net = generate_network(seed, ws, web=3 * m, app=4 * m, fileservers=2 * m, dbs=2 * m, vuln_rate=0.5)
            J, need = net.crown_jewels(), generator_needs(net)
            t0 = time.perf_counter()
            st = attack_steps(net, need)
            t1 = time.perf_counter()
            p = exact_plan(net, J, need, steps=st)
            r.append((len(net.hosts), p.variables, p.constraints, 1000 * (t1 - t0),
                      1000 * (time.perf_counter() - t1)))
        print("     " + " | ".join(f"{median(x):{w}.0f}" for x, w in zip(zip(*r), (5, 9, 11, 17, 11))))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=100)
    ap.add_argument("--worlds", type=int, default=300)
    ap.add_argument("--vuln-rates", type=float, nargs="+", default=[0.35, 0.50])
    ap.add_argument("--scale", action="store_true")
    ap.add_argument("--stronger", action="store_true", help="only E8e")
    ap.add_argument("--json", help="also save the curves for the figure")
    a = ap.parse_args()
    if a.scale:
        return scale()
    out: dict = {}
    for vr in a.vuln_rates:
        if a.stronger:
            for x in (0.0, 0.5):
                stronger(a.seeds, vr, x, a.worlds, out)
            continue
        looseness(a.seeds, vr, out)
        for x in (0.0, 0.5):
            curves(a.seeds, vr, x, a.worlds, out)
        sensitivity(a.seeds, vr, 0.5)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f)


if __name__ == "__main__":
    main()
