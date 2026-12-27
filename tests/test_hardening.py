"""SEVER-Cut (apg/hardening.py): the exactness claims are checked against brute force and
against an independent rebuild of the attack graph, never against the planner itself."""
from __future__ import annotations

import itertools
import math
import random

import networkx as nx
import pytest

from apg.attackgraph import INTERNET, cred_control, derive_attack_graph
from apg.generator import generate_network
from apg.hardening import (
    RiskOracle,
    build_cut_network,
    control_of,
    min_cut,
    plan_hardening,
    relevant_nodes,
    single_points,
)
from apg.paths import path_probability

SMALL = [(seed, 4) for seed in range(12)]   # (seed, workstations): small enough to brute-force


def jewels_reachable(net, fixes) -> list[str]:
    """Independent check: rebuild the attack graph with the fixes applied, then search."""
    A = derive_attack_graph(net, frozenset(fixes))
    reach = nx.descendants(A, INTERNET)
    return [j for j in net.crown_jewels() if j in reach]


def rebuilt_risk(net, fixes) -> float:
    fixes = frozenset(fixes)
    A = derive_attack_graph(net, fixes)
    total = 0.0
    for j in net.crown_jewels():
        try:
            nodes = nx.shortest_path(A, INTERNET, j, weight="cost")
        except nx.NetworkXNoPath:
            continue
        total += path_probability(A, nodes, fixes) * A.nodes[j]["criticality"]
    return total


def relevant_patches(A, jewels):
    keep = relevant_nodes(A, jewels)
    return sorted({control_of(o) for u, v, d in A.edges(data=True) if u in keep and v in keep
                   for o in d["options"] if o.kind == "exploit"})


@pytest.mark.parametrize("seed,ws", SMALL)
def test_min_cut_disconnects_every_jewel(seed, ws):
    net = generate_network(seed, ws)
    A = derive_attack_graph(net)
    _, cut = min_cut(A, net.crown_jewels())
    assert jewels_reachable(net, cut) == []


@pytest.mark.parametrize("seed,ws", SMALL)
def test_min_cut_is_minimal_and_minimum(seed, ws):
    net = generate_network(seed, ws)
    A = derive_attack_graph(net)
    J = net.crown_jewels()
    value, cut = min_cut(A, J)
    assert value == len(cut)
    if not cut:
        assert jewels_reachable(net, []) == []
        return
    # minimal: drop any one fix and some jewel is reachable again
    for c in cut:
        assert jewels_reachable(net, set(cut) - {c}) != []
    # minimum: no smaller set of patches works (brute force over every relevant patch)
    cands = relevant_patches(A, J)
    for size in range(len(cut)):
        for S in itertools.combinations(cands, size):
            assert jewels_reachable(net, S) != [], f"{S} beats the min cut {cut}"


@pytest.mark.parametrize("seed,ws", SMALL)
def test_single_points_are_exactly_the_one_fix_cuts(seed, ws):
    net = generate_network(seed, ws)
    A = derive_attack_graph(net)
    J = net.crown_jewels()
    found = set(single_points(A, J).single_fix_all)
    brute = {c for c in relevant_patches(A, J) if jewels_reachable(net, [c]) == []}
    if jewels_reachable(net, []) == []:
        brute = set()
    assert found == brute


def test_chokepoint_hosts_lie_on_every_route():
    net = generate_network(7)
    A = derive_attack_graph(net)
    bn = single_points(A, net.crown_jewels())
    for j, hosts in bn.chokepoint_hosts.items():
        for h in hosts:
            B = A.copy()
            B.remove_node(h)
            assert not nx.has_path(B, INTERNET, j)


@pytest.mark.parametrize("seed", range(6))
def test_risk_oracle_matches_independent_rebuild(seed):
    net = generate_network(seed)
    A = derive_attack_graph(net)
    J = net.crown_jewels()
    oracle = RiskOracle(A, J)
    rng = random.Random(seed)
    cands = relevant_patches(A, J)
    for _ in range(10):
        S = frozenset(rng.sample(cands, min(len(cands), rng.randint(0, 4))))
        assert math.isclose(oracle.risk(S), rebuilt_risk(net, S), rel_tol=1e-9, abs_tol=1e-12)
        assert oracle.reachable(S) == jewels_reachable(net, S)


def test_demo_network_one_fix_cuts_everything():
    net = generate_network(7)
    A = derive_attack_graph(net)
    plan = plan_hardening(A, net.crown_jewels())
    assert plan.mode == "exact"
    assert plan.min_cut == [("app-03", "CVE-2022-22965")]
    assert plan.steps[-1].risk_after == 0 and plan.steps[-1].jewels_reachable == 0


@pytest.mark.parametrize("seed", range(10))
def test_exact_mode_ends_with_nothing_reachable(seed):
    net = generate_network(seed)
    A = derive_attack_graph(net)
    plan = plan_hardening(A, net.crown_jewels())
    if plan.mode == "exact":
        assert jewels_reachable(net, plan.controls) == []
        assert len(plan.controls) == plan.min_cut_size


@pytest.mark.parametrize("seed", range(10))
def test_budgeted_plan_respects_budget_and_beats_its_own_candidates(seed):
    net = generate_network(seed, vuln_rate=0.5)
    A = derive_attack_graph(net)
    for budget in (1, 2, 3):
        plan = plan_hardening(A, net.crown_jewels(), budget)
        assert len(plan.controls) <= budget
        if plan.mode == "budgeted":
            assert plan.steps[-1].risk_after <= min(plan.candidates.values()) + 1e-12
            assert math.isclose(plan.steps[-1].risk_after, rebuilt_risk(net, plan.controls))


def test_planner_is_deterministic():
    net = generate_network(3, vuln_rate=0.5)
    A1, A2 = derive_attack_graph(net), derive_attack_graph(generate_network(3, vuln_rate=0.5))
    p1 = plan_hardening(A1, net.crown_jewels(), 2)
    p2 = plan_hardening(A2, net.crown_jewels(), 2)
    assert p1.controls == p2.controls and p1.min_cut == p2.min_cut


def test_credential_controls_are_blockable():
    net = generate_network(7)
    u, h = next((u, h) for u, h in net.sessions if u == "domadmin")
    c = cred_control(u, h)
    A0 = derive_attack_graph(net)
    A1 = derive_attack_graph(net, frozenset({c}))
    creds = lambda A: {(o.ref, o.source) for *_, d in A.edges(data=True)
                       for o in d["options"] if o.kind == "cred"}
    assert (u, h) in creds(A0) and (u, h) not in creds(A1)


def test_patch_only_cut_never_contains_credential_controls():
    for seed in range(10):
        net = generate_network(seed)
        _, cut = min_cut(derive_attack_graph(net), net.crown_jewels())
        assert all(len(c) == 2 for c in cut)


def test_allowing_credential_controls_never_needs_more_fixes():
    for seed in range(10):
        net = generate_network(seed)
        A = derive_attack_graph(net)
        v_patch, _ = min_cut(A, net.crown_jewels())
        v_any, cut = min_cut(A, net.crown_jewels(), cred_cost=1)
        assert v_any <= v_patch
        assert jewels_reachable(net, cut) == []


def test_fix_nodes_carry_their_cost():
    net = generate_network(7)
    A = derive_attack_graph(net)
    N = build_cut_network(A, net.crown_jewels(), cost=lambda c: 3)
    fixes = [d for *_, d in N.edges(data=True) if "control" in d]
    assert {d["cost"] for d in fixes} == {3}
    # Capacity orders sets by (total cost, number of fixes): one extra unit of cost always
    # outweighs the count term, even summed over every fix.
    big = len(fixes) + 1
    assert {d["capacity"] for d in fixes} == {3 * big + 1}


def _reference_network(A, jewels, cred_cost):
    """Uncompressed construction straight from the module docstring: one edge per option."""
    from apg.hardening import SINK, SOURCE
    keep = relevant_nodes(A, jewels)
    N = nx.DiGraph()
    N.add_nodes_from([SOURCE, SINK])
    for u, v, d in A.edges(data=True):
        if u in keep and v in keep:
            for o in d["options"]:
                c = control_of(o)
                if o.kind == "cred" and cred_cost is None:
                    N.add_edge(("h", u), ("h", v))
                    continue
                cap = cred_cost if o.kind == "cred" else 1
                N.add_edge(("in",) + c, ("out",) + c, capacity=cap, cost=cap, control=c)
                N.add_edge(("h", u), ("in",) + c)
                N.add_edge(("out",) + c, ("h", v))
    for j in jewels:
        if ("h", j) in N:
            N.add_edge(("h", j), SINK)
    return N


@pytest.mark.parametrize("seed", range(8))
@pytest.mark.parametrize("vr", [0.35, 0.5])
@pytest.mark.parametrize("cred_cost", [None, 1])
def test_compressed_network_matches_reference(seed, vr, cred_cost):
    net = generate_network(seed, 60, vuln_rate=vr)
    A = derive_attack_graph(net)
    J = net.crown_jewels()
    ref = _reference_network(A, J, cred_cost)
    v_ref, cut_ref = min_cut(A, J, network=ref)
    v, cut = min_cut(A, J, cred_cost=cred_cost)
    assert (v, cut) == (v_ref, cut_ref)
    assert set(single_points(A, J, network=ref).single_fix_all) == \
        set(single_points(A, J, cred_cost=cred_cost).single_fix_all)
    assert jewels_reachable(net, cut) == []


# --- availability-aware costs (jury: the CIA trade-off) ---------------------------------

from apg.hardening import DOWNTIME_TIERS, availability_cost  # noqa: E402


def test_downtime_tiers_follow_criticality():
    net = generate_network(7)
    A = derive_attack_graph(net)
    cost = availability_cost(A)
    for h in net.hosts.values():
        for s in h.services:
            for c in s.cve_ids:
                want = next(w for top, w in DOWNTIME_TIERS if h.criticality <= top)
                assert cost((h.id, c)) == want
    assert cost(cred_control("domadmin", "fileserver-01")) == 1


@pytest.mark.parametrize("seed,ws", SMALL)
def test_weighted_cut_is_the_cheapest_by_brute_force(seed, ws):
    net = generate_network(seed, ws)
    A = derive_attack_graph(net)
    J = net.crown_jewels()
    cost = availability_cost(A)
    value, cut = min_cut(A, J, cost=cost)
    assert value == sum(cost(c) for c in cut)
    if not cut:
        return
    assert jewels_reachable(net, cut) == []
    cands = relevant_patches(A, J)
    for size in range(1, int(value)):               # every fix costs >= 1, so a cheaper
        for S in itertools.combinations(cands, size):   # set has fewer than `value` fixes
            if sum(cost(c) for c in S) < value:
                assert jewels_reachable(net, S) != [], f"{S} is cheaper than {cut}"


def test_weighted_plan_never_causes_more_downtime_than_the_unit_plan():
    for seed in range(20):
        net = generate_network(seed, vuln_rate=0.5)
        A = derive_attack_graph(net)
        cost = availability_cost(A)
        unit = plan_hardening(A, net.crown_jewels(), with_bottlenecks=False)
        weighted = plan_hardening(A, net.crown_jewels(), cost=cost, with_bottlenecks=False)
        assert sum(map(cost, weighted.min_cut)) <= sum(map(cost, unit.min_cut))
        assert len(weighted.min_cut) >= len(unit.min_cut)


def test_equal_cuts_return_the_one_closest_to_the_internet():
    """Three web servers each lead to three app servers: patching either layer costs 3."""
    cut = min_cut(*_layered())[1]
    assert {c[0] for c in cut} == {"web-01", "web-02", "web-03"}


def _layered():
    from apg.attackgraph import Option
    A = nx.DiGraph()
    A.add_node(INTERNET, criticality=0)
    webs, apps = [f"web-0{i}" for i in (1, 2, 3)], [f"app-0{i}" for i in (1, 2, 3)]
    for h in webs + apps + ["db-01"]:
        A.add_node(h, criticality=10 if h == "db-01" else 3)

    def link(u, v, ref):
        A.add_edge(u, v, p=0.9, cost=0.1, options=[Option("exploit", ref, 0.9, "", v)])
    for w in webs:
        link(INTERNET, w, "CVE-W")
        for a in apps:
            link(w, a, "CVE-A")
    for i, a in enumerate(apps):
        for k in range(4):                       # four holes on the database: never the cheap layer
            A.add_edge(a, "db-01", p=0.9, cost=0.1, options=[
                Option("exploit", f"CVE-D{k}", 0.9, "", "db-01") for k in range(4)])
    return A, ["db-01"]


def test_equally_cheap_cuts_prefer_fewer_fixes():
    """Two web patches costing 1 each, or one app patch costing 2: same cost, take the one patch."""
    from apg.attackgraph import Option
    A = nx.DiGraph()
    for h, c in ((INTERNET, 0), ("web-01", 3), ("web-02", 3), ("app-01", 5), ("db-01", 10)):
        A.add_node(h, criticality=c)
    for u, v, ref in ((INTERNET, "web-01", "W"), (INTERNET, "web-02", "W"), ("web-01", "app-01", "A"),
                      ("web-02", "app-01", "A"), ("app-01", "db-01", "D")):
        A.add_edge(u, v, p=0.9, cost=0.1, options=[Option("exploit", ref, 0.9, "", v)])
    assert min_cut(A, ["db-01"], cost=availability_cost(A)) == (2, [("app-01", "A")])
