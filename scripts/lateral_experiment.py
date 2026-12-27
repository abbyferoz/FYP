"""E7: can credential-reuse steps a scan cannot see be predicted, and does it change the fixes?

python -m scripts.lateral_experiment                 # all parts, about 10 minutes on 2 cores
python -m scripts.lateral_experiment --part e        # just one part (a, b, c or e)

Splits by network, never by pair: train seeds 0-59, validation 60-79, test 80-199.
Default generator (30 workstations, vulnerability rate 0.35) plus the optional admin clue
(WinRM on hosts holding an admin session with probability `signal`, on other non-DMZ
hosts with probability `noise` = 0.05). signal = 0 is the generator used everywhere else.

E7a  prediction quality vs clue strength (role prior, logistic regression, GraphSAGE)
E7b  size generalisation: train on 30-workstation networks, test on 100-workstation ones
E7c  downstream: plan the exact minimum cut on the scan-only graph, on the scan graph plus
     predicted steps, on "every possible step exists", and on the true graph; judge every
     plan on the TRUE graph (crown jewels still reachable, fixes used, risk left); also the
     best 1 and 2 fixes (budgeted SEVER-Cut), with predictions thresholded or weighted
E7e  assume breach: a phished workstation is already held; credential hygiene on a host
     ("cred", "admin", host) is allowed at cost 1. Include the top share f of candidate
     steps by predicted score, plan the exact cut, judge on the true graph.
"""
from __future__ import annotations

import argparse
import time
from statistics import mean

import numpy as np

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.gnn import GraphSAGELink, RGCNLink
from apg.hardening import RiskOracle, plan_hardening
from apg.lateral import (PairLogReg, RolePrior, augment, best_threshold, breach, breach_cost,
                         breach_point, build, host_level, scan_view, scores)

TRAIN, VAL, TEST = range(0, 60), range(60, 80), range(80, 200)
NOISE = 0.05


def graphs(seeds, signal, **kw):
    return [build(s, admin_signal=signal, admin_noise=NOISE if signal else 0.0, **kw) for s in seeds]


def models(tr, va):
    out = {"Role prior": RolePrior().fit(tr), "Logistic regression": PairLogReg().fit(tr),
           "GraphSAGE": GraphSAGELink(epochs=30).fit(tr, va),
           "R-GCN": RGCNLink(epochs=30).fit(tr, va)}
    return out


def part_a(signals):
    print("E7a  Prediction quality on 120 test networks (pairs pooled; R-precision per network)\n")
    print("     clue strength | model               | AUC-PR | ROC-AUC | R-precision | P@20  | Brier")
    trained = {}
    for s in signals:
        tr, va, te = graphs(TRAIN, s), graphs(VAL, s), graphs(TEST, s)
        ms = models(tr, va)
        trained[s] = (ms, va, te)
        base = None
        for name, m in ms.items():
            r = scores(te, [m.predict(g) for g in te])
            base = r["base rate"]
            print(f"     {s:13.2f} | {name:19s} | {r['AUC-PR']:6.3f} | {r['ROC-AUC']:7.3f} |"
                  f" {r['R-precision']:11.3f} | {r['P@20']:.3f} | {r['Brier']:.3f}")
        print(f"     {'':13s} | {'(random)':19s} | {base:6.3f} |   0.500 |")
    return trained


def part_b(signal):
    print(f"\nE7b  Size generalisation at clue strength {signal}: trained on 30 workstations\n")
    print("     test networks          | model               | AUC-PR | ROC-AUC | R-precision")
    tr, va = graphs(TRAIN, signal), graphs(VAL, signal)
    ms = models(tr, va)
    for ws in (30, 100):
        te = graphs(range(80, 120), signal, workstations=ws)
        for name, m in ms.items():
            r = scores(te, [m.predict(g) for g in te])
            print(f"     {ws:3d} ws ({len(te[0].ids):3d} hosts), 40 | {name:19s} | {r['AUC-PR']:6.3f} |"
                  f" {r['ROC-AUC']:7.3f} | {r['R-precision']:11.3f}")


def judge(o, base, S):
    """Plan S judged on the TRUE graph's risk oracle."""
    S = frozenset(S)
    return {"cut": not o.reachable(S), "fixes": len(S), "risk": 100 * o.risk(S) / base}


def part_c(signals, trained=None):
    print("\nE7c  SEVER-Cut planned on different graphs, judged on the TRUE graph (test networks"
          " with a reachable crown jewel)\n")
    print("     clue | planned on                          | all jewels cut off | fixes | risk left"
          " | risk left, 1 fix | 2 fixes | first fix = oracle's")
    for s in signals:
        if trained and s in trained:
            ms, va, te = trained[s]
        else:
            tr, va, te = graphs(TRAIN, s), graphs(VAL, s), graphs(TEST, s)
            ms = models(tr, va)
        taus = {n: best_threshold(va, [m.predict(g) for g in va]) for n, m in ms.items()}
        rows = {}
        for g in te:
            J = g.net.crown_jewels()
            o = RiskOracle(derive_attack_graph(g.net), J)
            base = o.risk(frozenset())
            if not base:
                continue
            A_scan = derive_attack_graph(scan_view(g.net))
            plans = {"True graph (oracle)": derive_attack_graph(g.net), "Scan only": A_scan,
                     "Every possible step": augment(A_scan, g, np.ones(len(g.y)), 0.5)}
            for n, m in ms.items():
                p = m.predict(g)
                plans[f"{n}, thresholded"] = augment(A_scan, g, p, taus[n])
                plans[f"{n}, weighted"] = augment(A_scan, g, p, 1e-9)
            first_true = None
            for k, A in plans.items():
                full = plan_hardening(A, J, with_bottlenecks=False)
                r = judge(o, base, full.min_cut)
                first = full.controls[0] if full.controls else None
                first_true = first if k == "True graph (oracle)" else first_true
                r["first"] = first == first_true
                for b in (1, 2):
                    steps = plan_hardening(A, J, budget=b, with_bottlenecks=False).steps
                    r[f"b{b}"] = judge(o, base, [st.control for st in steps])["risk"]
                rows.setdefault(k, []).append(r)
        for k, r in rows.items():
            print(f"     {s:4.2f} | {k:35s} | {sum(x['cut'] for x in r):3d}/{len(r)} ({100 * mean(x['cut'] for x in r):5.1f}%)"
                  f" | {mean(x['fixes'] for x in r):5.2f} | {mean(x['risk'] for x in r):8.1f}%"
                  f" | {mean(x['b1'] for x in r):15.2f}% | {mean(x['b2'] for x in r):6.2f}%"
                  f" | {sum(x['first'] for x in r):3d}/{len(r)}")
        print()


FRACS = (0.05, 0.1, 0.15, 0.2, 0.3, 0.4, 0.5, 0.7, 1.0)


def part_e(signals, trained=None):
    print("\nE7e  Assume breach: phished workstation held; host credential hygiene allowed (cost 1)."
          "\n     Top share f of candidate steps by score included; exact cut judged on the TRUE graph"
          " (120 test networks)\n")
    print("     clue | planned on                 |    f | recall | all jewels cut off | fixes | risk left")
    for s in signals:
        if trained and s in trained:
            ms, va, te = trained[s]
        else:
            tr, va, te = graphs(TRAIN, s), graphs(VAL, s), graphs(TEST, s)
            ms = models(tr, va)
        rows = {}
        for g in te:
            J = g.net.crown_jewels()
            ws = breach_point(g.net, g.seed)
            T = breach(host_level(derive_attack_graph(g.net)), g.net, ws)
            o = RiskOracle(T, J)
            base = o.risk(frozenset())
            if not base:
                continue
            A_scan = derive_attack_graph(scan_view(g.net))

            def plan(A):
                return plan_hardening(A, J, cred_cost=1, cost=breach_cost, with_bottlenecks=False).min_cut

            rows.setdefault(("True graph (oracle)", 1.0), []).append({**judge(o, base, plan(T)), "rec": 1.0})
            rows.setdefault(("Scan only", 0.0), []).append(
                {**judge(o, base, plan(breach(A_scan, g.net, ws))), "rec": 0.0})
            jitter = np.random.default_rng(g.seed).random(len(g.y)) * 1e-9
            for n, m in ms.items():
                order = np.argsort(-(m.predict(g) + jitter))
                for f in FRACS:
                    inc = np.zeros(len(g.y))
                    inc[order[:max(1, round(f * len(g.y)))]] = 1.0
                    A = breach(host_level(augment(A_scan, g, inc, 0.5)), g.net, ws)
                    rows.setdefault((n, f), []).append(
                        {**judge(o, base, plan(A)), "rec": float(inc[g.y == 1].mean())})
        for (k, f), r in rows.items():
            print(f"     {s:4.2f} | {k:26s} | {f:4.2f} | {mean(x['rec'] for x in r):6.3f} |"
                  f" {sum(x['cut'] for x in r):3d}/{len(r)} ({100 * mean(x['cut'] for x in r):5.1f}%)"
                  f" | {mean(x['fixes'] for x in r):5.2f} | {mean(x['risk'] for x in r):8.1f}%")
        print()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", choices=["a", "b", "c", "e"])
    a = ap.parse_args()
    t = time.time()
    trained = None
    if a.part in (None, "a"):
        trained = part_a([0.0, 0.25, 0.5, 0.75, 0.9])
    if a.part in (None, "b"):
        part_b(0.75)
    if a.part in (None, "c"):
        part_c([0.0, 0.75], trained)
    if a.part in (None, "e"):
        part_e([0.0, 0.75], trained)
    print(f"({time.time() - t:.0f} s)")


if __name__ == "__main__":
    main()
