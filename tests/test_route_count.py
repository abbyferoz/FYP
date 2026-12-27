"""O11 route-count baseline."""
from __future__ import annotations

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.generator import generate_network
from apg.paths import paths_to_all
from apg.remediation import (all_patchable, evaluate, relevant_patches, route_count_order,
                             route_count_plan, route_counts)


def _setup(seed=3):
    net = generate_network(seed)
    A = derive_attack_graph(net)
    paths = [p for ps in paths_to_all(A, INTERNET, net.crown_jewels(), 50).values() for p in ps]
    return net, A, paths


def test_counts_are_routes_broken_alone():
    net, A, paths = _setup()
    counts = route_counts(A, paths)
    assert set(counts) == relevant_patches(A, paths)
    for patch, c in counts.items():
        assert c == sum(1 for p in paths if evaluate(A, [p], frozenset({patch}))[1] == 1)


def test_order_is_descending_and_covers_every_finding():
    net, A, paths = _setup()
    order = route_count_order(net, A, paths)
    assert sorted(order) == sorted(set(all_patchable(net)))
    counts = route_counts(A, paths)
    on = [counts.get(p, 0) for p in order]
    head = [c for c in on if c > 0]
    assert head == sorted(head, reverse=True) and all(c == 0 for c in on[len(head):])


def test_plan_follows_order_and_reports_residual():
    net, A, paths = _setup()
    plan = route_count_plan(net, A, paths, 3)
    assert [s.patch for s in plan] == route_count_order(net, A, paths)[:3]
    assert all(a.residual_risk >= b.residual_risk for a, b in zip(plan, plan[1:]))
