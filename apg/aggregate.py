"""Host-class aggregation: the exact minimum cut without building the full attack graph
(Phase 4, "zone aggregation" in the proposal).

A 1,000-host network has about 580,000 attack-graph edges, almost all of them between
workstations that look the same to an attacker. Two hosts are put in one CLASS when they
agree on everything the attack graph is built from:

    zone, role, criticality, services (port and CVEs), who is logged on, who is admin there

counting only users who can produce an attack step: logged on to one host and admin on a
different one. (Everyone else, such as a workstation's ordinary user, adds no edge.)

One representative per class is kept, the ordinary attack graph and flow network are built
on the representatives, and each fix costs the sum over its class. The cut found there is
expanded back to every member.

Why this returns exactly the cut SEVER-Cut finds on the full graph
------------------------------------------------------------------
1. Swapping two hosts a, b of one class maps the attack graph onto itself: every edge rule
   in derive_attack_graph reads only the attributes above, and the crown jewels and the fix
   costs are preserved too. So the swap is a symmetry of the full flow network.
2. A symmetry maps minimum cuts to minimum cuts. The minimum cut closest to the source is
   unique, so every symmetry maps it to itself: a class is entirely on the attacker's side
   or entirely not, and a fix is chosen for all members of a class or for none.
3. So that cut survives merging each class into one node with capacities added, and every
   cut of the merged network expands to a cut of the full one with the same cost. The two
   minimum values are equal, and so are the cuts closest to the source.
4. Edges inside a class become self-loops when it is merged. A self-loop never crosses a
   cut, so leaving them out changes nothing.

Point 2 needs min_cut() to return the source-side cut, and it needs costs that agree within
a class; aggregated_cut() raises ValueError if they do not. tests/test_aggregate.py compares
the result with the full graph fix by fix.

What this does not cover: budgets below the minimum cut. Fixing SOME members of a class
breaks the symmetry, so budgeted plans still use the full graph (plan_hardening).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Callable

from apg.attackgraph import derive_attack_graph
from apg.hardening import Control, build_cut_network, default_cost, is_patch, min_cut
from apg.model import Host, Network


@dataclass
class Aggregated:
    net: Network                       # one representative host per class
    members: dict[str, list[str]]      # representative -> every host it stands for


@dataclass
class AggregatedCut:
    value: float                       # cost of the cut on the full network
    cut: list[Control]                 # every fix, on every member host
    grouped: list[tuple[Control, int]] # the fix on the representative, and how many hosts it covers
    classes: int
    edges: int                         # attack-graph edges actually built


def aggregate(net: Network) -> Aggregated:
    logged_on: dict[str, set[str]] = defaultdict(set)
    admins: dict[str, set[str]] = defaultdict(set)
    where: dict[str, set[str]] = defaultdict(set)
    rights: dict[str, set[str]] = defaultdict(set)
    for u, h in net.sessions:
        where[u].add(h)
    for u, h in net.admin_of:
        rights[u].add(h)
    for u in where.keys() & rights.keys():
        if len(where[u] | rights[u]) > 1:             # some session on h, admin on t != h
            for h in where[u]:
                logged_on[h].add(u)
            for h in rights[u]:
                admins[h].add(u)

    classes: dict[tuple, list[str]] = defaultdict(list)
    for h in net.hosts.values():
        classes[_signature(h, logged_on[h.id], admins[h.id])].append(h.id)
    members = {min(ids): sorted(ids) for ids in classes.values()}
    small = replace(
        net,
        hosts={h: x for h, x in net.hosts.items() if h in members},
        sessions=[(u, h) for u, h in net.sessions if h in members],
        admin_of=[(u, h) for u, h in net.admin_of if h in members],
    )
    return Aggregated(small, members)


def _signature(h: Host, sessions: set[str], admins: set[str]) -> tuple:
    services = tuple(sorted((s.port, tuple(sorted(s.cve_ids))) for s in h.services))
    return h.zone, h.role, h.criticality, services, frozenset(sessions), frozenset(admins)


def _on(c: Control, host: str) -> Control:
    return (host, c[1]) if is_patch(c) else (c[0], c[1], host)


def aggregated_cut(net: Network, *, cred_cost: int | None = None,
                   cost: Callable[[Control], int] = default_cost,
                   jewels: list[str] | None = None) -> AggregatedCut:
    """The same minimum cut as min_cut(derive_attack_graph(net), jewels), via host classes."""
    jewels = net.crown_jewels() if jewels is None else jewels
    agg = aggregate(net)
    wanted = set(jewels)
    reps = []
    for r, ms in agg.members.items():
        inside = wanted.intersection(ms)
        if inside and len(inside) != len(ms):
            raise ValueError(f"crown jewels {sorted(inside)} are interchangeable with hosts that are "
                             f"not crown jewels; aggregation needs whole classes")
        if inside:
            reps.append(r)

    A = derive_attack_graph(agg.net)
    N = build_cut_network(A, reps, cred_cost=cred_cost, cost=cost)
    fixes = [d for *_, d in N.edges(data=True) if "control" in d]
    size = lambda c: len(agg.members[c[0] if is_patch(c) else c[2]])
    big = sum(size(d["control"]) for d in fixes) + 1      # as in build_cut_network, full-size
    for d in fixes:
        c, n = d["control"], size(d["control"])
        if is_patch(c) and any(cost(_on(c, m)) != d["cost"] for m in agg.members[c[0]]):
            raise ValueError(f"fix {c} does not cost the same on every host of its class")
        d["capacity"], d["cost"] = n * (d["cost"] * big + 1), n * d["cost"]
    value, cut = min_cut(A, reps, network=N)
    grouped = [(c, size(c)) for c in cut]
    full = sorted(_on(c, m) for c in cut for m in agg.members[c[0] if is_patch(c) else c[2]])
    return AggregatedCut(value, full, grouped, len(agg.members), A.number_of_edges())

