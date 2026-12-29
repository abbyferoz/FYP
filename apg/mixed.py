"""Exact plans that mix three kinds of fix: service upgrades, firewall rules, session removals.

SEVER-Cut (apg/hardening.py) treats every fix as one node of a flow network. That is exact while
each fix belongs to one place. A firewall rule does not: "zone corp may reach zone servers only on
the ports the business needs" closes many steps on many hosts at once. With shared fixes the
problem is a minimum-cost labelled cut, NP-hard in general, so this module solves it exactly as an
integer program (HiGHS, through scipy) instead of as a flow.

Actions (one action = one change an administrator makes)
    ("upgrade", host, port, service)   replace the vulnerable version: closes every CVE on it
    ("rule", zone, target)             allow only needed traffic from `zone` to `target`, where the
                                       target is a host id or "zone:<name>"
    ("cred", user, host)               stop `user` leaving a reusable admin session on `host`

Needed traffic. `needs(src_zone, host, port)` says which flows the business depends on. A rule never
blocks those, so a vulnerable service that must stay reachable has to be upgraded, and "block
everything" is not a plan. For generated networks the needed flows are GENERATOR_NEEDS below, a
modelling ASSUMPTION; for a scan they are given by the user.

The program. x_a = 1 if action a is taken; r_n = 1 if the attacker can hold node n. Nodes are the
internet, every host, and one hub per zone (r_hub >= r_h for each host h in it):

    minimise   sum_a cost_a x_a
    subject to r_internet = 1,  r_jewel = 0
               r_target >= r_origin - sum_{a in closers(step)} x_a      for every attack step

For fixed x the smallest feasible r is exactly the set of nodes the attacker reaches (least fixed
point of the steps left open), so r_jewel = 0 can hold iff the actions cut every route. r can stay
continuous. Hubs make the size O(zones x vulnerable services + credential steps), not O(edges),
so the attack graph is never built.
"""
from __future__ import annotations

import math
import random
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Iterable

import networkx as nx
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import csr_matrix

from apg.attackgraph import ADMIN_PORTS, INTERNET
from apg.catalog import VULNS
from apg.hardening import DOWNTIME_TIERS
from apg.model import Network
from apg.scoring import CRED_THEFT_P, exploit_probability, grants_foothold

Action = tuple
KINDS = ("upgrade", "rule", "cred")
FAMILIES = {"upgrades only": ("upgrade",), "rules only": ("rule",),
            "upgrades + rules": ("upgrade", "rule"), "all three": KINDS}

# (source zone, role of the target) -> ports the business needs open. ASSUMPTION for the generator:
# public web, web -> app, users -> apps / file shares / domain logon, app -> database.
GENERATOR_NEEDS: dict[tuple[str, str], frozenset[int]] = {
    ("internet", "web"): frozenset({443}),
    ("corp", "web"): frozenset({80, 443}),
    ("dmz", "app"): frozenset({8080}),
    ("corp", "app"): frozenset({8080}),
    ("corp", "fileserver"): frozenset({445}),
    ("servers", "fileserver"): frozenset({445}),
    ("corp", "dc"): frozenset({135, 445}),
    ("servers", "dc"): frozenset({135, 445}),
    ("servers", "db"): frozenset({1433}),
}

Needs = Callable[[str, str, int], bool]


def generator_needs(net: Network) -> Needs:
    return lambda z, h, port: port in GENERATOR_NEEDS.get((z, net.hosts[h].role), ())


def declared_needs(flows: Iterable[tuple[str, str, int]] = ()) -> Needs:
    """Needs given explicitly as (source zone, host, port); everything else may be blocked."""
    flows = set(flows)
    return lambda z, h, port: (z, h, port) in flows


@dataclass(frozen=True)
class Step:
    """One way for the attacker to move from `origin` (a host, or "hub:<zone>") to `target`."""
    origin: str
    target: str
    p: float
    closers: frozenset      # actions that remove this step; empty = cannot be closed
    label: str


def _hub(zone: str) -> str:
    return f"hub:{zone}"


def attack_steps(net: Network, needs: Needs, per_cve: bool = False) -> list[Step]:
    """Every attack step of the network, with the actions that close it. Same modelling rules as
    derive_attack_graph; tests/test_mixed.py checks that the two agree. With per_cve=False the CVEs
    of one service are one step, because one upgrade closes them all."""
    zones = sorted({h.zone for h in net.hosts.values()} | {"internet"})

    def rules(z: str, t: str, port: int) -> frozenset:
        if needs(z, t, port):
            return frozenset()
        return frozenset({("rule", z, t), ("rule", z, f"zone:{net.hosts[t].zone}")})

    out: list[Step] = []
    for t in net.hosts.values():
        for s in t.services:
            hits = [(exploit_probability(VULNS[c]), c) for c in s.cve_ids if grants_foothold(VULNS[c])]
            if not hits:
                continue
            for z in zones:
                if net.allows(z, t.zone, s.port):
                    closers = rules(z, t.id, s.port) | {("upgrade", t.id, s.port, s.name)}
                    for p, c in (hits if per_cve else [max(hits)]):
                        out.append(Step(_hub(z), t.id, p, closers, f"{c} on {t.id}:{s.port}"))
    admin = defaultdict(list)
    for u, h in net.admin_of:
        admin[u].append(h)
    for u, h in net.sessions:
        z = net.hosts[h].zone
        for t_id in admin[u]:
            t = net.hosts[t_id]
            for port in ADMIN_PORTS:
                if t_id != h and net.allows(z, t.zone, port) and any(s.port == port for s in t.services):
                    out.append(Step(h, t_id, CRED_THEFT_P, rules(z, t_id, port) | {("cred", u, h)},
                                    f"{u} from {h} to {t_id}:{port}"))
    return out


# ---------------------------------------------------------------- costs

def unit_cost(a: Action) -> int:
    return 1


def downtime_cost(net: Network, rule: int = 1, zone_rule: int | None = None,
                  cred: int = 1) -> Callable[[Action], int]:
    """Upgrades cost downtime by the host's criticality (DOWNTIME_TIERS); rules and session changes
    cost a fixed amount. `zone_rule` prices a rule that covers a whole zone separately."""
    def cost(a: Action) -> int:
        if a[0] == "upgrade":
            crit = net.hosts[a[1]].criticality
            return next(w for top, w in DOWNTIME_TIERS if crit <= top)
        if a[0] == "rule":
            return (rule if zone_rule is None else zone_rule) if a[2].startswith("zone:") else rule
        return cred
    return cost


def describe_action(a: Action) -> str:
    if a[0] == "upgrade":
        return f"upgrade {a[3]} on {a[1]}:{a[2]}"
    if a[0] == "rule":
        where = f"zone {a[2][5:]}" if a[2].startswith("zone:") else a[2]
        return f"firewall: {a[1]} -> {where}, needed traffic only"
    return f"remove reusable {a[1]} session on {a[2]}"


# ---------------------------------------------------------------- the exact plan

@dataclass
class MixedPlan:
    status: str                       # "optimal" | "nothing-to-cut" | "impossible"
    actions: list[Action] = field(default_factory=list)
    cost: float = 0.0
    variables: int = 0
    constraints: int = 0


def _useful(steps: list[Step], net: Network, jewels: list[str]) -> list[Step]:
    """Steps on some internet -> jewel route."""
    G = nx.DiGraph()
    G.add_edge(INTERNET, _hub("internet"))
    G.add_edges_from((h.id, _hub(h.zone)) for h in net.hosts.values())
    G.add_edges_from((s.origin, s.target) for s in steps)
    keep = nx.descendants(G, INTERNET) | {INTERNET}
    back = set().union(*({j} | nx.ancestors(G, j) for j in jewels if j in G)) if jewels else set()
    keep &= back
    return [s for s in steps if s.origin in keep and s.target in keep]


def exact_plan(net: Network, jewels: Iterable[str], needs: Needs, kinds: Iterable[str] = KINDS,
               cost: Callable[[Action], int] = unit_cost, budget: int | None = None,
               steps: list[Step] | None = None) -> MixedPlan:
    """The cheapest set of allowed actions that cuts every route to every jewel.

    Among equally cheap plans: fewest changes, then the narrowest rules. With a `budget` (number of
    changes) the program instead leaves as little crown-jewel criticality reachable as it can."""
    kinds, jewels = set(kinds), sorted(jewels)
    steps = _useful(attack_steps(net, needs) if steps is None else steps, net, jewels)
    if not steps:
        return MixedPlan("nothing-to-cut")
    reach = sorted({n for s in steps for n in (s.origin, s.target)})
    # Rules are only useful together with the steps they close, so candidates come from the steps.
    acts = sorted({a for s in steps for a in s.closers if a[0] in kinds}, key=repr)
    ia = {a: i for i, a in enumerate(acts)}
    ir = {n: len(acts) + i for i, n in enumerate(reach)}
    nvar = len(acts) + len(reach)

    rows, cols, vals, low = [], [], [], []

    def add(terms, lo):
        r = len(low)
        for c, v in terms:
            rows.append(r); cols.append(c); vals.append(v)
        low.append(lo)

    seen = set()
    for s in steps:
        cl = frozenset(a for a in s.closers if a in ia)
        key = (s.origin, s.target, cl)
        if key not in seen:
            seen.add(key)
            add([(ir[s.target], 1), (ir[s.origin], -1)] + [(ia[a], 1) for a in cl], 0)
    for h in net.hosts.values():
        if h.id in ir and _hub(h.zone) in ir:
            add([(ir[_hub(h.zone)], 1), (ir[h.id], -1)], 0)

    lb, ub = np.zeros(nvar), np.ones(nvar)
    lb[ir[_hub("internet")]] = 1
    obj = np.zeros(nvar)
    # cost first, then the number of changes, then how much a rule covers
    small = {a: 1 + (0.01 if a[0] == "rule" and a[2].startswith("zone:") else 0.0) for a in acts}
    present = [j for j in jewels if j in ir]
    if budget is None:
        for j in present:
            ub[ir[j]] = 0
        for a in acts:
            obj[ia[a]] = 1000 * cost(a) + small[a]
    else:
        add([(ia[a], -1) for a in acts] or [(0, 0)], -budget)
        for j in present:
            obj[ir[j]] = 1000 * net.hosts[j].criticality
        for a in acts:
            obj[ia[a]] = small[a]
    integrality = np.r_[np.ones(len(acts)), np.zeros(len(reach))]
    M = csr_matrix((vals, (rows, cols)), shape=(len(low), nvar))
    res = milp(obj, constraints=LinearConstraint(M, low, np.inf), bounds=Bounds(lb, ub),
               integrality=integrality, options={"mip_rel_gap": 0})
    if res.status == 2:
        return MixedPlan("impossible", [], math.inf, nvar, len(low))
    if res.status != 0:
        raise RuntimeError(f"solver stopped without an optimum: {res.message}")
    chosen = [a for a in acts if res.x[ia[a]] > 0.5]
    return MixedPlan("optimal", chosen, sum(cost(a) for a in chosen), nvar, len(low))


# ---------------------------------------------------------------- independent check

def apply_actions(net: Network, actions: Iterable[Action], needs: Needs) -> Network:
    """The network after the changes, as a plain Network that derive_attack_graph can rebuild.
    Every host gets a zone of its own so that host-level rules can be expressed as firewall
    entries. Shares no code with the integer program: it is the check on it."""
    from apg.model import Host, Service
    actions = set(actions)
    up = {a[1:] for a in actions if a[0] == "upgrade"}
    hosts = {}
    for h in net.hosts.values():
        hosts[h.id] = Host(h.id, h.role, h.id, h.criticality,
                           [Service(s.name, s.port, s.product,
                                    () if (h.id, s.port, s.name) in up else s.cve_ids,
                                    s.evidence_status, s.evidence) for s in h.services])
    fw = {}
    origins = [("internet", "internet")] + [(h.id, h.zone) for h in net.hosts.values()]
    for o, z in origins:
        for t in net.hosts.values():
            ports = net.firewall.get((z, t.zone), frozenset())
            if ("rule", z, t.id) in actions or ("rule", z, f"zone:{t.zone}") in actions:
                ports = frozenset(p for p in ports if needs(z, t.id, p))
            if ports:
                fw[(o, t.id)] = ports
    gone = {(a[1], a[2]) for a in actions if a[0] == "cred"}
    return Network(hosts, net.users, [s for s in net.sessions if s not in gone], net.admin_of, fw)


# ---------------------------------------------------------------- risk of a partial plan

class StepRisk:
    """Best-route risk (what the planner may look at) and Monte Carlo expected loss (evaluation
    only). Expected loss: each step from each host works with its own probability, independently;
    loss = total criticality of the jewels the attacker ends up holding."""

    def __init__(self, net: Network, jewels: Iterable[str], needs: Needs):
        self.net, self.jewels = net, sorted(jewels)
        self.crit = {j: net.hosts[j].criticality for j in self.jewels}
        self.steps = _useful(attack_steps(net, needs, per_cve=True), net, self.jewels)
        self.members = defaultdict(list)
        for h in net.hosts.values():
            self.members[_hub(h.zone)].append(h.id)
        self.members[_hub("internet")] = [INTERNET]

    def best_route(self, actions) -> float:
        S, G = set(actions), nx.DiGraph()
        G.add_edge(INTERNET, _hub("internet"), w=0.0)
        for hub, hs in self.members.items():
            G.add_edges_from((h, hub, {"w": 0.0}) for h in hs)
        for s in self.steps:
            if not (s.closers & S):
                w = -math.log(s.p)
                if not G.has_edge(s.origin, s.target) or G[s.origin][s.target]["w"] > w:
                    G.add_edge(s.origin, s.target, w=w)
        d = nx.single_source_dijkstra_path_length(G, INTERNET, weight="w")
        return sum(self.crit[j] * math.exp(-d[j]) for j in self.jewels if j in d)

    def sample(self, worlds: int, seed: int) -> None:
        rng = random.Random(seed)
        self.worlds = []
        for _ in range(worlds):
            adj = defaultdict(list)
            for s in self.steps:
                for o in self.members.get(s.origin, [s.origin]):
                    if o != s.target and rng.random() < s.p:
                        adj[o].append((s.target, s.closers))
            self.worlds.append(adj)

    def expected_loss(self, actions) -> float:
        S, total = set(actions), 0.0
        for adj in self.worlds:
            seen, stack = {INTERNET}, [INTERNET]
            while stack:
                for v, closers in adj.get(stack.pop(), ()):
                    if v not in seen and not (closers & S):
                        seen.add(v)
                        stack.append(v)
            total += sum(self.crit[j] for j in self.jewels if j in seen)
        return total / len(self.worlds)


def ordered(plan: Iterable[Action], risk: StepRisk) -> list[Action]:
    """The plan's actions, each step the one that lowers best-route risk most."""
    left, done = sorted(plan, key=repr), []
    while left:
        a = min(left, key=lambda a: (risk.best_route(done + [a]), repr(a)))
        left.remove(a)
        done.append(a)
    return done


def budget_plan(net: Network, jewels, needs: Needs, k: int, risk: StepRisk, full: list[Action],
                kinds=KINDS) -> list[Action]:
    """k changes: the better, by best-route risk, of (a) the first k steps of the ordered full plan
    and (b) the exact plan that leaves the least criticality reachable, filled up from the full
    plan. Best-route risk itself is not optimised exactly here."""
    a = full[:k]
    if k >= len(full):
        return full
    b = exact_plan(net, jewels, needs, kinds, budget=k).actions
    b = ordered(b, risk) + [x for x in full if x not in b][:k - len(b)]
    return min((a, b), key=lambda s: (risk.best_route(s), s is b))
