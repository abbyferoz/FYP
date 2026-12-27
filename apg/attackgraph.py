"""Derives the attack graph from a Network.

Nodes are 'internet' plus every host. A directed edge A -> B means: an attacker who has a
foothold on A can get a foothold on B. Each edge carries the list of ways to do it
(Options): a network exploit of a vulnerable service on B that A's zone can reach, or reuse
of an admin credential harvested from a logon session on A. Edge probability is the best
available option, so patching one option may only weaken an edge instead of removing it.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

import networkx as nx

from apg.catalog import VULNS
from apg.model import Network
from apg.scoring import CRED_THEFT_P, edge_cost, exploit_probability, grants_foothold

INTERNET = "internet"
ADMIN_PORTS = (445, 3389)     # ports an admin uses to log on to another host


@dataclass(frozen=True)
class Option:
    kind: str        # "exploit" | "cred"
    ref: str         # CVE id, or user id for credential reuse
    p: float
    label: str
    target: str      # host the option gives access to
    status: str = "inferred"
    evidence: tuple[str, ...] = ()
    source: str = ""     # host the option is launched from (used to block credential reuse)


def cred_control(user: str, host: str) -> tuple[str, str, str]:
    """A non-patch control: stop `user` leaving a reusable admin session on `host`."""
    return ("cred", user, host)


def blocked(o: Option, patched: frozenset | set) -> bool:
    """Patches are (host, CVE) pairs; credential controls are ("cred", user, source host)."""
    if o.kind == "exploit":
        return (o.target, o.ref) in patched
    return cred_control(o.ref, o.source) in patched


def derive_attack_graph(net: Network, patched: frozenset | set = frozenset()) -> nx.DiGraph:
    """The attack graph of `net` with `patched` fixes applied.

    Options are immutable, so one Option object per (target, service, CVE) is shared by
    every source that can reach it; the best probability per edge is kept as options are
    collected. Both only remove repeated work: tests/test_attackgraph_build.py checks the
    graph is identical, edge order and option order included, to the straightforward
    version this replaced (Phase 4; 1,012 hosts: 8.1 s before, 3.6 s after, measured alone;
    docs/results/phase4_graph_build.txt).
    """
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
    best: dict[tuple[str, str], float] = {}
    sources = {z: ([INTERNET] if z == "internet" else zone_hosts[z]) for z in zones}

    # Network exploits: a source can attack any vulnerable service its zone may reach.
    for t in net.hosts.values():
        for svc in t.services:
            from_zones = None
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
                o = Option(
                    "exploit",
                    cve,
                    p,
                    f"exploit {cve} on {t.id}:{svc.port}",
                    t.id,
                    status="inferred",
                    evidence=svc.evidence + (
                        f"[INFERRED] model infers {cve} can provide a foothold on {t.id}",
                        f"[INFERRED] exploit probability computed as {p:.3f}",
                    ),
                )
                if from_zones is None:
                    from_zones = [z for z in zones if net.allows(z, t.zone, svc.port)]
                for zone in from_zones:
                    for s in sources[zone]:
                        if s != t.id:
                            key = (s, t.id)
                            opts[key].append(o)
                            if p > best.get(key, -1.0):
                                best[key] = p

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
                key = (h, t_id)
                opts[key].append(
                    Option(
                        "cred",
                        u,
                        CRED_THEFT_P,
                        f"reuse {u} credentials harvested on {h}",
                        t_id,
                        source=h,
                    )
                )
                if CRED_THEFT_P > best.get(key, -1.0):
                    best[key] = CRED_THEFT_P

    A.add_edges_from(
        (s, t, {"p": best[(s, t)], "cost": edge_cost(best[(s, t)]), "options": options})
        for (s, t), options in sorted(opts.items())
    )

    return A