"""O12: predicting credential-reuse steps a scan cannot see.

A network scan shows hosts, zones, open ports and software. It does not show who is logged
on where or who is an administrator of what, so the attack graph built from a real scan
has no credential-reuse steps. This module turns generated networks (where sessions and
admin rights ARE known) into a supervised link-prediction task over scan-observable data:

    candidate pair (u, v)  every ordered pair where v exposes an admin port (445 / 3389)
                           that the firewall lets u's zone reach. A credential step can
                           exist only between such pairs, and that much IS scan-visible.
    label                  1 if the true attack graph has a credential-reuse option u -> v.
    features               only what a scan reveals: role, zone, open ports (incl. the
                           optional WinRM admin clue), number of correlated CVEs.

Predicted steps re-enter the attack graph as INFERRED credential options (`augment`), so
SEVER-Cut can plan against them and every plan can be judged on the TRUE graph.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, replace

import networkx as nx
import numpy as np

from apg.attackgraph import ADMIN_PORTS, INTERNET, Option, derive_attack_graph
from apg.model import Network
from apg.scoring import CRED_THEFT_P

ROLES = ("web", "app", "fileserver", "dc", "db", "workstation")
ZONES = ("dmz", "servers", "data", "corp")
PORTS = (22, 80, 135, 443, 445, 1433, 3306, 3389, 5432, 5985, 8080, 8090, 88, 389, 636)


def scan_view(net: Network) -> Network:
    """The same network as a scanner sees it: no users, sessions or admin rights."""
    return replace(net, users={}, sessions=[], admin_of=[])


def node_features(net: Network) -> tuple[list[str], np.ndarray]:
    """Scan-observable features per host, in a fixed column order."""
    ids = sorted(net.hosts)
    rows = []
    for hid in ids:
        h = net.hosts[hid]
        ports = {s.port for s in h.services}
        rows.append([h.role == r for r in ROLES] + [h.zone == z for z in ZONES]
                    + [p in ports for p in PORTS]
                    + [min(sum(len(s.cve_ids) for s in h.services), 5) / 5])
    return ids, np.asarray(rows, dtype=np.float32)


def candidate_pairs(net: Network) -> list[tuple[str, str]]:
    """Ordered pairs between which a credential step is possible, judged from the scan."""
    out = []
    for u, hu in sorted(net.hosts.items()):
        for v, hv in sorted(net.hosts.items()):
            if u != v and any(net.allows(hu.zone, hv.zone, p) and any(s.port == p for s in hv.services)
                              for p in ADMIN_PORTS):
                out.append((u, v))
    return out


def true_cred_edges(net: Network) -> set[tuple[str, str]]:
    """Ground truth: pairs joined by a credential-reuse option in the true attack graph."""
    A = derive_attack_graph(net)
    return {(u, v) for u, v, d in A.edges(data=True) if u != INTERNET
            and any(o.kind == "cred" for o in d["options"])}


# Relation types for the R-GCN: which kind of service on v the source u can reach.
REL_PORTS = {
    "admin": (135, 445, 3389, 5985),
    "web": (80, 443, 8080, 8090),
    "database": (1433, 3306, 5432),
    "directory": (88, 389, 636),
    "other": (),                      # anything else, e.g. SSH
}
RELATIONS = tuple(REL_PORTS)


def _relation(port: int) -> int:
    for i, (_, ports) in enumerate(REL_PORTS.items()):
        if port in ports:
            return i
    return RELATIONS.index("other")


def typed_edges(net: Network, ids: list[str]) -> np.ndarray:
    """Scan-observable reachability split by service class: rows src, dst, relation. One
    edge per (u, v, relation) where u can reach some open port of that class on v."""
    pos = {h: i for i, h in enumerate(ids)}
    rows = set()
    for u, hu in net.hosts.items():
        for v, hv in net.hosts.items():
            if u == v:
                continue
            for s in hv.services:
                if net.allows(hu.zone, hv.zone, s.port):
                    rows.add((pos[u], pos[v], _relation(s.port)))
    rows = sorted(rows)
    return np.asarray(rows, dtype=np.int64).T.reshape(3, -1)


def observable_edges(net: Network, ids: list[str]) -> np.ndarray:
    """Scan-observable reachability between hosts (u can reach some open port on v)."""
    pos = {h: i for i, h in enumerate(ids)}
    src, dst = [], []
    for u, hu in net.hosts.items():
        for v, hv in net.hosts.items():
            if u != v and any(net.allows(hu.zone, hv.zone, s.port) for s in hv.services):
                src.append(pos[u]); dst.append(pos[v])
    return np.asarray([src, dst], dtype=np.int64)


@dataclass
class Graph:
    """One network, ready for any link predictor."""
    seed: int
    net: Network
    ids: list[str]
    x: np.ndarray                 # node features
    edge_index: np.ndarray        # observable reachability, 2 x m
    pairs: np.ndarray             # candidate pairs as node indices, n x 2
    y: np.ndarray                 # labels, n
    rel_edges: np.ndarray | None = None   # typed reachability, 3 x m' (src, dst, relation)

    def pair_features(self) -> np.ndarray:
        u, v = self.pairs[:, 0], self.pairs[:, 1]
        same = (self.x[u, len(ROLES):len(ROLES) + len(ZONES)] * self.x[v, len(ROLES):len(ROLES) + len(ZONES)]).sum(1, keepdims=True)
        return np.hstack([self.x[u], self.x[v], same]).astype(np.float32)

    def role_pairs(self) -> list[tuple[str, str]]:
        return [(self.net.hosts[self.ids[a]].role, self.net.hosts[self.ids[b]].role) for a, b in self.pairs]


def build(seed: int, **gen_kw) -> Graph:
    from apg.generator import generate_network
    net = generate_network(seed, **gen_kw)
    ids, x = node_features(net)
    pos = {h: i for i, h in enumerate(ids)}
    cands = candidate_pairs(net)
    truth = true_cred_edges(net)
    assert truth <= set(cands), "a true credential step outside the candidate set"
    return Graph(seed, net, ids, x, observable_edges(net, ids),
                 np.asarray([(pos[u], pos[v]) for u, v in cands], dtype=np.int64),
                 np.asarray([(u, v) in truth for u, v in cands], dtype=np.float32),
                 typed_edges(net, ids))


# --------------------------------------------------------------------------------------
# Baselines
# --------------------------------------------------------------------------------------

class RolePrior:
    """P(credential step | role of source, role of target), counted on training networks."""

    def fit(self, graphs: list[Graph]):
        pos, tot = {}, {}
        for g in graphs:
            for rp, y in zip(g.role_pairs(), g.y):
                tot[rp] = tot.get(rp, 0) + 1
                pos[rp] = pos.get(rp, 0) + y
        self.rate = {k: (pos[k] + 0.5) / (tot[k] + 1) for k in tot}
        self.default = 0.5 / 1
        return self

    def predict(self, g: Graph) -> np.ndarray:
        return np.asarray([self.rate.get(rp, 0.0) for rp in g.role_pairs()], dtype=np.float32)


class PairLogReg:
    """Logistic regression on the concatenated scan features of source and target."""

    def fit(self, graphs: list[Graph]):
        from sklearn.linear_model import LogisticRegression
        X = np.vstack([g.pair_features() for g in graphs])
        y = np.concatenate([g.y for g in graphs])
        self.m = LogisticRegression(max_iter=3000, C=1.0).fit(X, y)
        return self

    def predict(self, g: Graph) -> np.ndarray:
        return self.m.predict_proba(g.pair_features())[:, 1].astype(np.float32)


# --------------------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------------------

def scores(graphs: list[Graph], preds: list[np.ndarray]) -> dict[str, float]:
    from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
    y = np.concatenate([g.y for g in graphs])
    p = np.concatenate(preds)
    rprec, p10, p20 = [], [], []
    for g, q in zip(graphs, preds):        # precision in the top-k pairs, per network
        order = np.argsort(-q, kind="stable")
        k = int(g.y.sum())
        if k:
            rprec.append(float(g.y[order[:k]].mean()))
        p10.append(float(g.y[order[:10]].mean()))
        p20.append(float(g.y[order[:20]].mean()))
    return {"AUC-PR": float(average_precision_score(y, p)), "ROC-AUC": float(roc_auc_score(y, p)),
            "R-precision": float(np.mean(rprec)), "P@10": float(np.mean(p10)),
            "P@20": float(np.mean(p20)), "Brier": float(brier_score_loss(y, p)),
            "base rate": float(y.mean())}


def best_threshold(graphs: list[Graph], preds: list[np.ndarray]) -> float:
    """Threshold maximising F1 on validation networks."""
    y = np.concatenate([g.y for g in graphs]).astype(bool)
    p = np.concatenate(preds)
    best, tau = -1.0, 0.5
    for t in np.unique(np.round(p, 4)):
        hat = p >= t
        tp = (hat & y).sum()
        f1 = 2 * tp / max(hat.sum() + y.sum(), 1)
        if f1 > best:
            best, tau = f1, float(t)
    return tau


# --------------------------------------------------------------------------------------
# Back into the attack graph
# --------------------------------------------------------------------------------------

def augment(A_scan: nx.DiGraph, g: Graph, p_hat: np.ndarray, tau: float) -> nx.DiGraph:
    """Add predicted credential steps (p_hat >= tau) as INFERRED options, probability
    CRED_THEFT_P x p_hat, unblockable by patches (they are not software flaws)."""
    A = A_scan.copy()
    for (a, b), q in zip(g.pairs, p_hat):
        if q < tau:
            continue
        u, v = g.ids[a], g.ids[b]
        if u not in A or v not in A:
            A.add_nodes_from([n for n in (u, v) if n not in A],
                             criticality=0)
            for n in (u, v):
                A.nodes[n]["criticality"] = g.net.hosts[n].criticality
                A.nodes[n].setdefault("zone", g.net.hosts[n].zone)
        p = max(min(CRED_THEFT_P * float(q), 0.99), 1e-6)
        o = Option("cred", "predicted", p, f"predicted credential reuse {u} -> {v} (p_hat={q:.2f})",
                   v, status="inferred", source=u)
        if A.has_edge(u, v):
            A[u][v]["options"] = list(A[u][v]["options"]) + [o]
        else:
            A.add_edge(u, v, options=[o])
        best = max(x.p for x in A[u][v]["options"])
        A[u][v]["p"], A[u][v]["cost"] = best, -math.log(best)
    return A


# --- Assume breach (E7e) ---------------------------------------------------------------

PHISH = "phish"


def host_level(A: nx.DiGraph) -> nx.DiGraph:
    """Key every credential step by its source host only, so the fix is "admin hygiene on u"
    (tiering, LAPS, no cached admin logons) whether the step is true or predicted."""
    B = A.copy()
    for _, _, d in B.edges(data=True):
        d["options"] = [replace(o, ref="admin") if o.kind == "cred" else o for o in d["options"]]
    return B


def breach_point(net: Network, seed: int) -> str:
    """The phished workstation for this network: fixed per seed, independent of the clue."""
    import random
    ws = sorted(h for h, x in net.hosts.items() if x.role == "workstation")
    return random.Random(f"breach:{seed}").choice(ws)


def breach(A: nx.DiGraph, net: Network, ws: str, p: float = 0.99) -> nx.DiGraph:
    """Assume breach: the attacker already holds `ws`. The foothold is an option no fix
    should remove: plan with `breach_cost` so the cut never pays for it."""
    B = A.copy()
    if ws not in B:
        h = net.hosts[ws]
        B.add_node(ws, criticality=h.criticality, zone=h.zone)
    o = Option("exploit", PHISH, p, "assumed foothold (phishing)", ws)
    B.add_edge(INTERNET, ws, options=[o], p=p, cost=-math.log(p))
    return B


def breach_cost(c) -> int:
    """Unit cost for every fix, except that the assumed foothold cannot be bought off."""
    return 10**6 if (len(c) == 2 and c[1] == PHISH) else 1
