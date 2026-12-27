"""Phase 4: the faster derive_attack_graph builds exactly the graph the straightforward
version built: same nodes, same edges in the same order, same probabilities, same options in
the same order. `reference_derive` below is the code it replaced, kept verbatim."""
from __future__ import annotations

from collections import defaultdict

import networkx as nx
import pytest

from apg.attackgraph import (ADMIN_PORTS, INTERNET, Option, cred_control, derive_attack_graph)
from apg.catalog import VULNS
from apg.generator import generate_network
from apg.scoring import CRED_THEFT_P, edge_cost, exploit_probability, grants_foothold


def reference_derive(net: Network, patched: frozenset | set = frozenset()) -> nx.DiGraph:
    A = nx.DiGraph()
    A.add_node(INTERNET, kind="internet", zone="internet", criticality=0)

    zone_hosts: dict[str, list[str]] = defaultdict(list)

    for h in net.hosts.values():
        A.add_node(
            h.id,
            kind="host",
            zone=h.zone,
            role=h.role,
            criticality=h.criticality,
        )
        zone_hosts[h.zone].append(h.id)

    # Sorted, not a set: iteration order here decides the order edges are added to the
    # graph, and networkx breaks ties between equal-cost paths in graph order. Iterating
    # a set of strings makes that order depend on PYTHONHASHSEED, so the same seed gave
    # different top-k paths between runs and the experiments were not reproducible.
    zones = sorted(set(zone_hosts) | {"internet"})
    opts: dict[tuple[str, str], list[Option]] = defaultdict(list)

    # Network exploits: a source can attack any vulnerable service its zone may reach.
    for t in net.hosts.values():
        for svc in t.services:
            for cve in svc.cve_ids:
                vuln = VULNS.get(cve)

                if vuln is None:
                    raise KeyError(
                        f"{t.id}:{svc.port} claims {cve}, which is not in the catalog. "
                        f"Add it to data/cve_seeds.txt and run `python -m scripts.fetch_feeds`, "
                        f"or filter it out when importing "
                        f"(see network_from_scan's known_cves)."
                    )

                if (t.id, cve) in patched or not grants_foothold(vuln):
                    continue

                p = exploit_probability(vuln)

                for zone in zones:
                    if not net.allows(zone, t.zone, svc.port):
                        continue

                    for s in (
                        [INTERNET]
                        if zone == "internet"
                        else zone_hosts[zone]
                    ):
                        if s != t.id:
                            opts[(s, t.id)].append(
                                Option(
                                    "exploit",
                                    cve,
                                    p,
                                    f"exploit {cve} on {t.id}:{svc.port}",
                                    t.id,
                                    status="inferred",
                                    evidence=svc.evidence
+ (
    f"[INFERRED] model infers {cve} can provide a foothold on {t.id}",
    f"[INFERRED] exploit probability computed as {p:.3f}",
),
                                )
                            )

    # Credential reuse: attacker on H harvests users logged in there and logs on where
    # they are admin.
    admin_targets: dict[str, list[str]] = defaultdict(list)

    for u, h in net.admin_of:
        admin_targets[u].append(h)

    for u, h in net.sessions:
        if cred_control(u, h) in patched:
            continue
        src = net.hosts[h]

        for t_id in admin_targets[u]:
            t = net.hosts[t_id]

            if t_id == h:
                continue

            if any(
                net.allows(src.zone, t.zone, port)
                and any(s.port == port for s in t.services)
                for port in ADMIN_PORTS
            ):
                opts[(h, t_id)].append(
                    Option(
                        "cred",
                        u,
                        CRED_THEFT_P,
                        f"reuse {u} credentials harvested on {h}",
                        t_id,
                        source=h,
                    )
                )

    for (s, t), options in sorted(opts.items()):
        best = max(o.p for o in options)
        A.add_edge(
            s,
            t,
            p=best,
            cost=edge_cost(best),
            options=options,
        )

    return A

def _same(a: nx.DiGraph, b: nx.DiGraph):
    assert list(a.nodes(data=True)) == list(b.nodes(data=True))
    assert list(a.edges) == list(b.edges)
    for (u, v, da), (_, _, db) in zip(a.edges(data=True), b.edges(data=True)):
        assert da["p"] == db["p"] and da["cost"] == db["cost"]
        assert da["options"] == db["options"]


@pytest.mark.parametrize("seed,ws,rate", [(0, 30, 0.35), (3, 30, 0.5), (7, 60, 0.2), (11, 100, 0.35)])
def test_identical_to_reference(seed, ws, rate):
    net = generate_network(seed, ws, vuln_rate=rate)
    _same(derive_attack_graph(net), reference_derive(net))


@pytest.mark.parametrize("seed", range(4))
def test_identical_with_patches_and_credential_controls(seed):
    net = generate_network(seed)
    A = reference_derive(net)
    exploits = sorted({(o.target, o.ref) for *_, d in A.edges(data=True) for o in d["options"] if o.kind == "exploit"})
    creds = sorted({cred_control(o.ref, o.source) for *_, d in A.edges(data=True) for o in d["options"] if o.kind == "cred"})
    patched = frozenset(exploits[::3] + creds[::2])
    _same(derive_attack_graph(net, patched), reference_derive(net, patched))
