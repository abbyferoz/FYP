"""Command-line demo: python -m scripts.run_demo  (from the attack-path-intel folder)."""
from __future__ import annotations

import argparse

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.chokepoints import path_participation
from apg.generator import generate_network
from apg.infragraph import build_infrastructure_graph
from apg.hardening import describe, plan_hardening
from apg.paths import paths_to_all
from apg.remediation import (
    baseline_risk,
    cvss_plan,
    epss_plan,
    greedy_plan,
    rank_single_patches,
)


def patch_label(step) -> str:
    host, cve = step.patch
    vuln = VULNS[cve]

    epss_text = (
        f"{vuln.epss:.4f}"
        if vuln.epss is not None
        else "N/A"
    )

    return (
        f"{cve} on {host} "
        f"(CVSS={step.cvss:.1f}, EPSS={epss_text})"
    )


def main() -> None:
    ap = argparse.ArgumentParser()

    ap.add_argument(
        "--seed",
        type=int,
        default=7,
    )

    ap.add_argument(
        "--workstations",
        type=int,
        default=30,
    )

    ap.add_argument(
        "--vuln-rate",
        type=float,
        default=0.35,
    )

    ap.add_argument(
        "--k",
        type=int,
        default=50,
        help="paths kept per crown jewel",
    )

    ap.add_argument(
        "--patches",
        type=int,
        default=5,
    )

    a = ap.parse_args()

    net = generate_network(
        a.seed,
        a.workstations,
        vuln_rate=a.vuln_rate,
    )

    G = build_infrastructure_graph(net)
    A = derive_attack_graph(net)
    jewels = net.crown_jewels()

    print(
        f"Network: {len(net.hosts)} hosts, "
        f"{len(net.users)} users | "
        f"knowledge graph {G.number_of_nodes()} nodes / "
        f"{G.number_of_edges()} edges | "
        f"attack graph {A.number_of_edges()} edges | "
        f"crown jewels: {', '.join(jewels)}"
    )

    by_jewel = paths_to_all(
        A,
        INTERNET,
        jewels,
        a.k,
    )

    baseline = [
        p
        for ps in by_jewel.values()
        for p in ps
    ]

    for j, ps in by_jewel.items():
        print(
            f"\n== {j}: {len(ps)} paths found "
            f"(showing top 2)"
        )

        for p in ps[:2]:
            print(
                f"  p={p.probability:.3f} "
                f"risk={p.risk:.2f}  "
                + " -> ".join(p.nodes)
            )

            for s in p.steps:
                print(
                    f"      - {s}"
                )

    print(
        "\n== Chokepoints "
        "(risk-weighted path participation)"
    )

    for host, risk, n in path_participation(
        baseline
    )[:5]:
        print(
            f"  {host:14s} "
            f"risk={risk:6.2f} "
            f"paths={n}"
        )

    base = baseline_risk(
        A,
        baseline,
    )

    print(
        f"\n== Best single patches "
        f"(baseline residual risk {base:.2f})"
    )

    for s in rank_single_patches(
        A,
        baseline,
    )[:5]:
        print(
            f"  patch {s.patch[1]} "
            f"on {s.patch[0]:12s} "
            f"-> residual {s.residual_risk:6.2f}, "
            f"paths broken "
            f"{s.paths_broken}/{len(baseline)}"
        )

    g = greedy_plan(
        A,
        baseline,
        a.patches,
    )

    c = cvss_plan(
        net,
        A,
        baseline,
        a.patches,
    )

    e = epss_plan(
        net,
        A,
        baseline,
        a.patches,
    )

    print(
        "\n== Remediation comparison: "
        "graph-aware vs CVSS-first vs EPSS-first"
    )

    rows = min(
        len(g),
        len(c),
        len(e),
    )

    for i in range(rows):
        graph_pct = (
            100
            * g[i].residual_risk
            / base
        )

        cvss_pct = (
            100
            * c[i].residual_risk
            / base
        )

        epss_pct = (
            100
            * e[i].residual_risk
            / base
        )

        print(
            f"\n  n={i + 1}"
        )

        print(
            f"    graph-aware: "
            f"{graph_pct:5.1f}% residual / "
            f"{g[i].paths_broken:3d} paths broken"
        )

        print(
            f"      selected: "
            f"{patch_label(g[i])}"
        )

        print(
            f"    cvss-first:  "
            f"{cvss_pct:5.1f}% residual / "
            f"{c[i].paths_broken:3d} paths broken"
        )

        print(
            f"      selected: "
            f"{patch_label(c[i])}"
        )

        print(
            f"    epss-first:  "
            f"{epss_pct:5.1f}% residual / "
            f"{e[i].paths_broken:3d} paths broken"
        )

        print(
            f"      selected: "
            f"{patch_label(e[i])}"
        )

    print_sever_cut(A, jewels, a.patches)


def print_sever_cut(A, jewels, budget: int) -> None:
    """SEVER-Cut (apg/hardening.py): exact minimum cut, dominators, no path enumeration."""
    plan = plan_hardening(A, jewels, budget)
    bn = plan.bottlenecks
    print("\n== SEVER-Cut: bottlenecks by definition")
    print(f"  single fixes that cut every crown jewel off (dominators): "
          f"{', '.join(describe(c) for c in bn.single_fix_all) or 'none'}")
    for j in jewels:
        print(f"  hosts on every route to {j:7s}: {', '.join(bn.chokepoint_hosts[j]) or 'none'}")
    print(f"  minimum cut: {plan.min_cut_size:g} fix(es) cut every route to every jewel "
          f"(max-flow min-cut, exact)")
    print(f"\n== SEVER-Cut plan, budget {budget} ({plan.mode}"
          + (f", best candidate: {plan.strategy}" if plan.mode == "budgeted" else "") + ")")
    for i, s in enumerate(plan.steps, 1):
        cvss = f"CVSS={s.cvss:.1f}" if s.cvss is not None else "non-patch control"
        print(f"  {i}. {describe(s.control)} ({cvss}) -> best-route risk left "
              f"{100 * s.risk_after / plan.baseline_risk:5.1f}%, "
              f"jewels reachable {s.jewels_reachable}/{len(jewels)}")
    if plan.mode == "exact" and len(plan.steps) < budget:
        print(f"  The remaining {budget - len(plan.steps)} fix(es) of the budget are not needed "
              f"to cut the jewels off.")


if __name__ == "__main__":
    main()