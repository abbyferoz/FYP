"""Phase 4: the cut found on host classes is the cut found on the full attack graph, fix by fix."""
from __future__ import annotations

import random

import pytest

from apg.aggregate import aggregate, aggregated_cut
from apg.attackgraph import derive_attack_graph
from apg.generator import generate_network
from apg.hardening import RiskOracle, availability_cost, default_cost, min_cut
from apg.model import Host, Network, Service


@pytest.mark.parametrize("ws,rate", [(10, 0.35), (30, 0.35), (30, 0.5), (60, 0.8)])
@pytest.mark.parametrize("cred_cost", [None, 1])
def test_same_cut_as_the_full_graph(ws, rate, cred_cost):
    for seed in range(12):
        net = generate_network(seed, ws, vuln_rate=rate)
        A, J = derive_attack_graph(net), net.crown_jewels()
        for cost in (None, availability_cost(A)):
            kw = {"cred_cost": cred_cost, **({"cost": cost} if cost else {})}
            value, cut = min_cut(A, J, **kw)
            got = aggregated_cut(net, **kw)
            assert (got.value, got.cut) == (value, cut)


def _random_network(seed):
    """Random host templates, each cloned 1-6 times, with random firewall, holes and admins, so
    minimum cuts often run through groups of identical hosts."""
    rng = random.Random(f"agg:{seed}")
    cves = ["CVE-2021-44228", "CVE-2017-5638", "CVE-2022-22965", "CVE-2021-26084", "CVE-2020-1472"]
    zones = ["z0", "z1", "z2", "z3"]
    hosts, sessions, admin_of = {}, [], []
    for t in range(rng.randint(5, 9)):
        zone = "z3" if t == 0 else rng.choice(zones[:3])
        crit = 9 if t == 0 else rng.choice([2, 5, 7])
        services = [(p, tuple(rng.sample(cves, rng.randint(0, 2)))) for p in rng.sample([80, 445, 1433], 2)]
        users = [u for u in ("u1", "u2") if rng.random() < 0.3]
        rights = [u for u in ("u1", "u2") if rng.random() < 0.4]
        for i in range(rng.randint(1, 6)):
            h = f"t{t}-{i}"
            hosts[h] = Host(h, "server", zone, crit, [Service("s", p, "x", c) for p, c in services])
            sessions += [(u, h) for u in users] + [(f"own-{h}", h)]
            admin_of += [(u, h) for u in rights]
    fw = {("internet", "z0"): frozenset({80, 445})}
    for a in zones[:3]:
        for b in zones:
            fw[(a, b)] = frozenset(p for p in (80, 445, 1433) if rng.random() < 0.5)
    return Network(hosts, {}, sessions, admin_of, fw)


@pytest.mark.parametrize("cred_cost", [None, 1, 3])
def test_same_cut_on_random_networks_of_cloned_hosts(cred_cost):
    usable = grouped = creds = 0
    for seed in range(250):
        net = _random_network(seed)
        A, J = derive_attack_graph(net), net.crown_jewels()
        for cost in (default_cost, availability_cost(A)):
            value, cut = min_cut(A, J, cred_cost=cred_cost, cost=cost)
            got = aggregated_cut(net, cred_cost=cred_cost, cost=cost)
            assert (got.value, got.cut) == (value, cut), seed
        if cut:
            usable += 1
            grouped += any(n > 1 for _, n in got.grouped)
            creds += any(len(c) == 3 for c in cut)
            assert not RiskOracle(A, J).reachable(frozenset(cut))
    assert usable > 50 and grouped > 25              # the interesting cases really occur
    assert creds > 0 or cred_cost is None


def _three_webs():
    web = lambda i: Host(f"web-{i}", "web", "dmz", 3, [Service("http", 80, "x", ("CVE-2021-44228",))])
    db = Host("db", "db", "data", 10, [Service("sql", 1433 + i, "x", (c,)) for i, c in enumerate(
        ("CVE-2021-44228", "CVE-2017-5638", "CVE-2022-22965", "CVE-2021-26084"))])
    return Network({h.id: h for h in (web(1), web(2), web(3), db)}, {}, [], [],
                   {("internet", "dmz"): frozenset({80}), ("dmz", "data"): frozenset(range(1433, 1437))})


def test_multi_host_fixes_are_priced_and_expanded_per_host():
    """Internet -> 3 identical web servers -> db with 4 holes: the cut is the same patch 3 times."""
    net = _three_webs()
    got = aggregated_cut(net)
    assert got.value == 3 and got.classes == 2
    assert got.cut == [(f"web-{i}", "CVE-2021-44228") for i in (1, 2, 3)]
    assert got.grouped == [(("web-1", "CVE-2021-44228"), 3)]
    assert min_cut(derive_attack_graph(net), ["db"]) == (3, got.cut)


def test_classes_partition_the_hosts():
    net = generate_network(3, 200)
    agg = aggregate(net)
    assert sorted(h for ms in agg.members.values() for h in ms) == sorted(net.hosts)
    assert len(agg.members) < len(net.hosts) / 3


def test_refuses_costs_or_jewels_that_split_a_class():
    net = generate_network(3, 200)
    big = max(aggregate(net).members.values(), key=len)
    with pytest.raises(ValueError):
        aggregated_cut(net, jewels=[big[0]])
    with pytest.raises(ValueError):
        aggregated_cut(_three_webs(), cost=lambda c: 5 if c[0] == "web-2" else 1)
