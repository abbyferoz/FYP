"""O12 credential-reuse prediction: dataset invariants, the generator guarantee, augment()."""
from __future__ import annotations

import hashlib
import re

import networkx as nx
import numpy as np
import pytest

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.generator import generate_network
from apg.hardening import plan_hardening
from apg.lateral import augment, build, candidate_pairs, scan_view, true_cred_edges

# sha256 of the network's repr, with every frozenset's items sorted (Python may print a set in a
# different order when a module is compiled than when it is loaded from cache), seeds 0-5,
# recorded BEFORE the admin clue was added.
BEFORE = {0: 'a42491ea20dce3b1', 1: '1acab8bd9d240894', 2: '0571e17fb3d98de3', 3: '266c25cab5dd8e2a', 4: 'a9b0e0af5c1e2856', 5: '903d886d525f07c7'}


def _canonical(net) -> str:
    return re.sub(r"frozenset\(\{([^}]*)\}\)",
                  lambda m: "frozenset({" + ", ".join(sorted(m.group(1).split(", "))) + "})", repr(net))


def test_default_networks_are_identical_to_before_the_clue():
    for s, h in BEFORE.items():
        assert hashlib.sha256(_canonical(generate_network(s)).encode()).hexdigest()[:16] == h


@pytest.mark.parametrize("seed", range(6))
def test_clue_changes_what_a_scan_sees_not_the_attack_graph(seed):
    a = derive_attack_graph(generate_network(seed))
    b = derive_attack_graph(generate_network(seed, admin_signal=0.9, admin_noise=0.1))
    assert sorted(a.edges) == sorted(b.edges)


def test_full_signal_marks_exactly_the_admin_hosts():
    net = generate_network(3, admin_signal=1.0, admin_noise=0.0)
    clue = {h.id for h in net.hosts.values() if any(s.port == 5985 for s in h.services)}
    admin = {h for u, h in net.sessions if u in ("helpdesk1", "helpdesk2", "dba", "domadmin")}
    assert clue == {h for h in admin if net.hosts[h].zone != "dmz"}


@pytest.mark.parametrize("seed", range(5))
def test_every_true_credential_step_is_a_candidate(seed):
    net = generate_network(seed)
    truth = true_cred_edges(net)
    assert truth and truth <= set(candidate_pairs(net))


def test_scan_view_has_no_credential_steps():
    A = derive_attack_graph(scan_view(generate_network(0)))
    assert not any(o.kind == "cred" for *_, d in A.edges(data=True) for o in d["options"])


def test_labels_match_truth():
    g = build(2)
    truth = true_cred_edges(g.net)
    assert int(g.y.sum()) == len(truth)
    assert g.pair_features().shape == (len(g.y), 2 * g.x.shape[1] + 1)


def test_augment_adds_inferred_cred_options_above_threshold_only():
    g = build(1)
    A_scan = derive_attack_graph(scan_view(g.net))
    p = np.zeros(len(g.y)); p[0] = 0.9
    A = augment(A_scan, g, p, 0.5)
    u, v = g.ids[g.pairs[0][0]], g.ids[g.pairs[0][1]]
    opts = [o for o in A[u][v]["options"] if o.ref == "predicted"]
    assert len(opts) == 1 and opts[0].status == "inferred"
    assert A.number_of_edges() - A_scan.number_of_edges() <= 1


@pytest.mark.parametrize("seed", range(8))
def test_planning_against_every_possible_step_cuts_the_true_graph(seed):
    g = build(seed)
    J = g.net.crown_jewels()
    A_all = augment(derive_attack_graph(scan_view(g.net)), g, np.ones(len(g.y)), 0.5)
    plan = plan_hardening(A_all, J, with_bottlenecks=False).min_cut
    A_true = derive_attack_graph(g.net, frozenset(plan))
    assert not any(nx.has_path(A_true, INTERNET, j) for j in J if j in A_true)


def test_baselines_and_graphsage_produce_probabilities():
    pytest.importorskip("sklearn")
    jax = pytest.importorskip("jax")
    from apg.gnn import GraphSAGELink
    from apg.lateral import PairLogReg, RolePrior
    tr = [build(s, admin_signal=0.75, admin_noise=0.05) for s in range(4)]
    va = [build(s, admin_signal=0.75, admin_noise=0.05) for s in range(4, 6)]
    for m in (RolePrior().fit(tr), PairLogReg().fit(tr), GraphSAGELink(epochs=2).fit(tr, va)):
        p = m.predict(va[0])
        assert p.shape == va[0].y.shape and np.all((p >= 0) & (p <= 1))


def test_assume_breach_foothold_is_never_bought_off_and_hygiene_closes_cred_paths():
    from apg.hardening import RiskOracle
    from apg.lateral import breach, breach_cost, breach_point, host_level
    g = build(4)
    J = g.net.crown_jewels()
    ws = breach_point(g.net, 4)
    assert g.net.hosts[ws].role == "workstation" and ws == breach_point(g.net, 4)
    T = breach(host_level(derive_attack_graph(g.net)), g.net, ws)
    assert all(o.ref == "admin" for *_, d in T.edges(data=True) for o in d["options"] if o.kind == "cred")
    plan = plan_hardening(T, J, cred_cost=1, cost=breach_cost, with_bottlenecks=False)
    assert not any(len(c) == 2 and c[1] == "phish" for c in plan.min_cut)
    assert not RiskOracle(T, J).reachable(frozenset(plan.min_cut))


def test_typed_edges_cover_reachability_and_classify_admin_ports():
    from apg.lateral import RELATIONS, typed_edges
    g = build(2)
    e = g.rel_edges
    assert e.shape[0] == 3 and set(e[2]) <= set(range(len(RELATIONS)))
    assert {(a, b) for a, b in zip(e[0], e[1])} == {(a, b) for a, b in zip(*g.edge_index)}
    admin = RELATIONS.index("admin")
    for a, b in g.pairs[:50]:          # every candidate pair reaches an admin port
        assert ((e[0] == a) & (e[1] == b) & (e[2] == admin)).any()


def test_precision_at_k_is_reported():
    pytest.importorskip("sklearn")
    from apg.lateral import scores
    g = build(0)
    perfect = scores([g], [g.y.copy()])
    assert perfect["P@10"] == 1.0 and perfect["R-precision"] == 1.0 and perfect["AUC-PR"] == 1.0


def test_rgcn_trains_and_predicts():
    pytest.importorskip("jax")
    from apg.gnn import RGCNLink
    tr = [build(s, admin_signal=0.75, admin_noise=0.05) for s in range(3)]
    va = [build(5, admin_signal=0.75, admin_noise=0.05)]
    m = RGCNLink(epochs=2).fit(tr, va)
    p = m.predict(va[0])
    assert p.shape == va[0].y.shape and np.all((p >= 0) & (p <= 1)) and len(m.history) == 2
