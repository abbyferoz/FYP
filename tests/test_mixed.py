"""Mixed plans (apg/mixed.py): exactness and agreement with the rest of the engine."""
from __future__ import annotations

import itertools

import networkx as nx
import pytest

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.generator import generate_network as _generate, loosen_firewall
from apg.hardening import RiskOracle, min_cut
from apg.mixed import (FAMILIES, KINDS, StepRisk, apply_actions, attack_steps, budget_plan,
                       declared_needs, describe_action, downtime_cost, exact_plan, generator_needs,
                       ordered, unit_cost)
from apg.model import Host, Network, Service

SEEDS = range(12)
LOOSE = (0.0, 0.3, 1.0)


def generate_network(seed, *a, **kw):
    """Networks with tight, permissive and flat internal firewalls in turn, so that plans with
    shared firewall rules are tested as much as plans without."""
    return loosen_firewall(_generate(seed, *a, **kw), LOOSE[seed % 3], seed)


def reachable(net, actions, needs):
    A = derive_attack_graph(apply_actions(net, actions, needs))
    seen = nx.descendants(A, INTERNET) if INTERNET in A else set()
    return [j for j in net.crown_jewels() if j in seen]


@pytest.mark.parametrize("seed", SEEDS)
def test_steps_describe_the_same_graph_as_the_engine(seed):
    net = generate_network(seed, vuln_rate=0.5)
    A = derive_attack_graph(net)
    zone = {h.id: h.zone for h in net.hosts.values()} | {INTERNET: "internet"}
    mine = {}
    for s in attack_steps(net, generator_needs(net)):
        origins = [h for h, z in zone.items() if s.origin == f"hub:{z}"] or [s.origin]
        for o in origins:
            if o != s.target:
                mine[o, s.target] = max(mine.get((o, s.target), 0), s.p)
    assert mine == pytest.approx({(u, v): d["p"] for u, v, d in A.edges(data=True)})


@pytest.mark.parametrize("seed", SEEDS)
def test_upgrades_only_equals_the_minimum_cut(seed):
    """Without shared fixes the integer program must return SEVER-Cut's value."""
    net = generate_network(seed, vuln_rate=0.5)
    A, J, need = derive_attack_graph(net), net.crown_jewels(), generator_needs(net)
    value, cut = min_cut(A, J)
    plan = exact_plan(net, J, need, ("upgrade",))
    if not cut:                                  # no route, or one that upgrades cannot close
        assert plan.status in ("nothing-to-cut", "impossible")
    else:
        assert plan.status == "optimal" and plan.cost == value


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_plans_really_cut_every_route(seed, family):
    net = generate_network(seed, vuln_rate=0.5)
    J, need = net.crown_jewels(), generator_needs(net)
    plan = exact_plan(net, J, need, FAMILIES[family])
    if plan.status == "optimal":
        assert reachable(net, plan.actions, need) == []
        for a in plan.actions:                   # and no action is superfluous
            assert reachable(net, set(plan.actions) - {a}, need)
    elif plan.status == "impossible":            # even every allowed action together fails
        everything = {a for s in attack_steps(net, need) for a in s.closers
                      if a[0] in FAMILIES[family]}
        assert reachable(net, everything, need)


@pytest.mark.parametrize("seed", range(60))
def test_exact_against_brute_force(seed):
    """Small networks: no smaller set of actions, of any kind, cuts every route."""
    net = generate_network(seed, workstations=4, web=2, app=2, fileservers=1, dbs=1, vuln_rate=0.5)
    J, need = net.crown_jewels(), generator_needs(net)
    plan = exact_plan(net, J, need)
    if plan.status != "optimal":
        return
    acts = sorted({a for s in attack_steps(net, need) for a in s.closers}, key=repr)
    for k in range(len(plan.actions)):
        for S in itertools.combinations(acts, k):
            assert reachable(net, S, need), f"{S} is cheaper than {plan.actions}"


def test_mixing_never_costs_more_than_one_kind():
    for seed in SEEDS:
        net = generate_network(seed, vuln_rate=0.5)
        J, need = net.crown_jewels(), generator_needs(net)
        for cost in (unit_cost, downtime_cost(net)):
            best = exact_plan(net, J, need, KINDS, cost).cost
            for kinds in FAMILIES.values():
                assert best <= exact_plan(net, J, need, kinds, cost).cost + 1e-9


def tiny(need_db: bool):
    """internet -> web (needed, vulnerable) -> db with two holes, one on a needed port."""
    web = Host("web", "web", "dmz", 3, [Service("http", 80, "x", ("CVE-2021-41773",)),
                                        Service("smb", 445, "x", ("CVE-2017-0144",))])
    db = Host("db", "db", "data", 9, [Service("mssql", 1433, "x", ("CVE-2020-0618",)),
                                      Service("smb", 445, "x", ("CVE-2017-0144",))])
    net = Network({"web": web, "db": db}, {}, [], [],
                  {("internet", "dmz"): frozenset({80, 445}), ("dmz", "data"): frozenset({1433, 445})})
    return net, declared_needs({("internet", "web", 80)} | ({("dmz", "db", 1433)} if need_db else set()))


def test_a_rule_never_blocks_needed_traffic():
    net, need = tiny(True)
    after = apply_actions(net, {("rule", "dmz", "zone:data"), ("rule", "internet", "web")}, need)
    assert after.allows("web", "db", 1433) and not after.allows("web", "db", 445)
    assert after.allows("internet", "web", 80) and not after.allows("internet", "web", 445)


def test_mixed_beats_both_when_a_needed_service_is_vulnerable():
    net, need = tiny(True)
    assert exact_plan(net, ["db"], need, ("upgrade",)).cost == 2
    assert exact_plan(net, ["db"], need, ("rule",)).status == "impossible"
    net, need = tiny(False)
    one = exact_plan(net, ["db"], need)
    assert one.actions == [("rule", "dmz", "db")]          # narrower than the whole zone
    assert "needed traffic only" in describe_action(one.actions[0])


def test_no_route_gives_nothing_to_cut():
    net, need = tiny(True)
    net.firewall.pop(("dmz", "data"))
    assert exact_plan(net, ["db"], need).status == "nothing-to-cut"


@pytest.mark.parametrize("seed", SEEDS)
def test_best_route_risk_equals_the_engines(seed):
    net = generate_network(seed, vuln_rate=0.5)
    J, need = net.crown_jewels(), generator_needs(net)
    assert StepRisk(net, J, need).best_route(()) == pytest.approx(
        RiskOracle(derive_attack_graph(net), J).risk(frozenset()))


@pytest.mark.parametrize("seed", SEEDS)
def test_budget_plans_keep_to_the_budget_and_never_add_risk(seed):
    net = generate_network(seed, vuln_rate=0.5)
    J, need = net.crown_jewels(), generator_needs(net)
    risk = StepRisk(net, J, need)
    plan = exact_plan(net, J, need)
    full = ordered(plan.actions, risk)
    assert set(full) == set(plan.actions)
    last = risk.best_route(())
    for k in range(1, len(full) + 1):
        S = budget_plan(net, J, need, k, risk, full)
        assert len(S) <= k
        r = risk.best_route(S)
        assert r <= last + 1e-9
        last = r
    if full:
        assert last == 0


def test_the_brute_force_networks_do_exercise_shared_rules():
    kinds = []
    for seed in range(60):
        net = generate_network(seed, workstations=4, web=2, app=2, fileservers=1, dbs=1, vuln_rate=0.5)
        p = exact_plan(net, net.crown_jewels(), generator_needs(net))
        kinds.append(({a[0] for a in p.actions}, len(p.actions)))
    assert sum("rule" in k and n >= 2 for k, n in kinds) >= 5
    assert sum(n >= 2 for _, n in kinds) >= 10


def test_loosening_is_nested_and_never_touches_the_internet():
    net = _generate(3)
    last = net
    for x in (0.0, 0.2, 0.6, 1.0):
        now = loosen_firewall(net, x, 3)
        for key, ports in last.firewall.items():
            assert ports <= now.firewall[key]
        assert now.firewall["internet", "dmz"] == net.firewall["internet", "dmz"]
        last = now
    assert loosen_firewall(net, 0.0, 3).firewall == net.firewall
