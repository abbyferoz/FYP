"""The worked example behind the SEVER-Cut explainer page.

    python -m scripts.explain_example            # human-readable walkthrough
    python -m scripts.explain_example --json     # the data the explainer page embeds

A seven-host company small enough to follow by hand. Every number the explainer shows is
computed here by the real engine (attackgraph, hardening), not typed in.
"""
from __future__ import annotations

import argparse
import json
import math

import networkx as nx
from networkx.algorithms.flow import edmonds_karp

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.hardening import (SINK, SOURCE, availability_cost, build_cut_network, describe,
                           min_cut, plan_hardening, single_points)
from apg.model import Host, Network, Service, User

LOG4SHELL, PULSE, SPRING, SSRS, ZEROLOGON = (
    "CVE-2021-44228", "CVE-2019-11510", "CVE-2022-22965", "CVE-2020-0618", "CVE-2020-1472")


def example_network() -> Network:
    hosts = {
        "web-01": Host("web-01", "web", "dmz", 3, [Service("https", 443, "Apache + Log4j 2.14", (LOG4SHELL,))]),
        "vpn-01": Host("vpn-01", "web", "dmz", 3, [Service("https", 443, "Pulse Connect Secure 9.0", (PULSE,))]),
        "app-01": Host("app-01", "app", "servers", 7, [Service("http-alt", 8080, "Spring MVC on JDK 11", (SPRING,))]),
        "db-01": Host("db-01", "db", "data", 9, [Service("http", 80, "SQL Server Reporting Services", (SSRS,))]),
        "dc-01": Host("dc-01", "dc", "data", 9, [Service("microsoft-ds", 445, "Windows Server 2019 SMB", ())]),
        "hr-01": Host("hr-01", "fileserver", "corp", 4, [Service("msrpc", 135, "Windows Server 2016 Netlogon", (ZEROLOGON,))]),
    }
    return Network(
        hosts=hosts,
        users={"domadmin": User("domadmin", "domain_admin")},
        sessions=[("domadmin", "app-01")],          # an admin left a session on app-01
        admin_of=[("domadmin", "dc-01")],
        firewall={("internet", "dmz"): frozenset({443}),
                  ("dmz", "servers"): frozenset({8080}),
                  ("servers", "data"): frozenset({80, 445})},
        # no rule reaches the corp zone: hr-01 is on no route at all
    )


def fix_id(c) -> str:
    return f"{c[1]}@{c[0]}" if len(c) == 2 else f"{c[1]}-session@{c[2]}"


def build() -> dict:
    net = example_network()
    A = derive_attack_graph(net)
    jewels = net.crown_jewels()
    unit, weighted = (lambda c: 1), availability_cost(A)

    hosts = [{"id": h.id, "zone": h.zone, "crit": h.criticality, "role": h.role,
              "services": [{"port": s.port, "product": s.product,
                            "cves": [{"id": c, "title": VULNS[c].title, "cvss": VULNS[c].nvd_base,
                                      "kev": VULNS[c].kev} for c in s.cve_ids]}
                           for s in h.services]} for h in net.hosts.values()]

    edges = []
    for u, v, d in A.edges(data=True):
        edges.append({"from": u, "to": v, "p": round(d["p"], 3),
                      "options": [{"kind": o.kind, "fix": fix_id((o.target, o.ref) if o.kind == "exploit"
                                                                   else ("cred", o.ref, o.source)),
                                   "label": o.label, "p": round(o.p, 3)} for o in d["options"]]})

    routes = []
    for j in jewels:
        for nodes in nx.all_simple_paths(A, INTERNET, j):
            p = math.prod(A[a][b]["p"] for a, b in zip(nodes, nodes[1:]))
            routes.append({"jewel": j, "nodes": nodes, "p": round(p, 3),
                           "risk": round(p * net.hosts[j].criticality, 2)})
    routes.sort(key=lambda r: (r["jewel"], -r["p"]))

    bn = single_points(A, jewels)

    def flow(cost):
        N = build_cut_network(A, jewels, cost=cost)
        for *_, d in N.edges(data=True):      # show the flow in cost units, without the
            if "control" in d:                # "fewest fixes" tie term build_cut_network adds
                d["capacity"] = d["cost"]
        value, fd = nx.maximum_flow(N, SOURCE, SINK, flow_func=edmonds_karp)
        used = sorted(fix_id(d["control"]) for u, v, d in N.edges(data=True)
                      if "control" in d and fd[u][v] > 0)
        return value, used

    def plan(budget, cost):
        p = plan_hardening(A, jewels, budget, cost=cost)
        return {"mode": p.mode, "strategy": p.strategy, "min_cut": [fix_id(c) for c in p.min_cut],
                "cut_cost": p.min_cut_size, "baseline_risk": round(p.baseline_risk, 3),
                "candidates": {k: round(v, 3) for k, v in p.candidates.items()},
                "steps": [{"fix": fix_id(s.control), "label": describe(s.control),
                           "cost": cost(s.control), "risk_after": round(s.risk_after, 3),
                           "jewels_reachable": s.jewels_reachable} for s in p.steps]}

    patchable = [(h.id, c) for h in net.hosts.values() for s in h.services for c in s.cve_ids]
    cvss_first = sorted(patchable, key=lambda p: (-VULNS[p[1]].nvd_base, p))

    return {
        "hosts": hosts, "jewels": jewels, "edges": edges, "routes": routes,
        "costs": {fix_id(p): {"unit": 1, "downtime": weighted(p)} for p in patchable},
        "dominators": {"fix_all": [fix_id(c) for c in bn.single_fix_all],
                       "fix_by_jewel": {j: [fix_id(c) for c in v] for j, v in bn.single_fix_by_jewel.items()},
                       "hosts_by_jewel": bn.chokepoint_hosts},
        "maxflow": {"unit": flow(unit), "downtime": flow(weighted)},
        "plans": {"unit": plan(None, unit), "downtime": plan(None, weighted),
                  "unit_budget1": plan(1, unit), "downtime_budget1": plan(1, weighted)},
        "cvss_first": [fix_id(p) for p in cvss_first],
        "min_cut_check": {"unit": min_cut(A, jewels)[0], "downtime": min_cut(A, jewels, cost=weighted)[0]},
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    data = build()
    if ap.parse_args().json:
        print(json.dumps(data, indent=1))
        return
    print("Routes to the crown jewels:")
    for r in data["routes"]:
        print(f"  {r['jewel']:6s} p={r['p']:.3f}  " + " -> ".join(r["nodes"]))
    print("\nSingle points of failure (dominators):", data["dominators"])
    for k in ("unit", "downtime"):
        p = data["plans"][k]
        print(f"\nMinimum cut, {k} costs: value {p['cut_cost']}, max-flow {data['maxflow'][k][0]}: "
              + ", ".join(s["label"] for s in p["steps"]))
    for k in ("unit_budget1", "downtime_budget1"):
        p = data["plans"][k]
        print(f"Budget 1, {k}: mode {p['mode']} ({p['strategy']}): "
              + ", ".join(s["label"] for s in p["steps"]))
    print("\nCVSS-first would patch first:", data["cvss_first"][0])


if __name__ == "__main__":
    main()
