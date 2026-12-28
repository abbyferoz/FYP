"""SEVER-Cut: which fixes cut the attacker off, with an exactness guarantee where one exists.

This replaces "top-50 paths + greedy" as the way SEVER chooses fixes. It answers the jury's
question "how do you decide something is a bottleneck?" with three separate, standard
definitions, each computed by a known graph algorithm:

1. Single point of failure  -- a fix that lies on EVERY route to a crown jewel.
   Graph theory: a *dominator* of the jewel in the flow network below.
   Algorithm: Cooper-Harvey-Kennedy iterative dominators (networkx.immediate_dominators).

2. Minimum cut set  -- the fewest fixes that together cut EVERY route to EVERY jewel.
   Graph theory: a minimum s-t vertex cut (Menger's theorem / max-flow min-cut).
   Algorithm: Edmonds-Karp max-flow, then read the cut off the residual graph.
   This is EXACT in our model (see "Why the cut is exact" below).

3. Risk-weighted centrality  -- the hosts the most risk flows through (chokepoints.py).
   Used for explanation, not for choosing fixes.

When the patch budget is smaller than the minimum cut, no budget-k set can cut every route
and the question becomes "which k fixes remove the most risk?". That problem (k most vital
edges / shortest-path interdiction) is NP-hard in general, so we use a polynomial
heuristic and MEASURE its gap against brute force (scripts/hardening_experiment.py) rather
than claim optimality.

Why the cut is exact
--------------------
In our attack graph a foothold on a host is a single fact, and an edge A -> B exists if ANY
of its options (an exploitable CVE on B, or a reusable credential harvested on A) is live:
the graph is pure OR, with no AND preconditions. So "the attacker can reach jewel J" is
plain s-t reachability, and a set of fixes stops every attack iff it separates the internet
from every jewel. We make that a vertex cut by giving each fix its own node:

    host u --inf--> [fix (t, CVE)]_in --cost--> [fix (t, CVE)]_out --inf--> host t

Every exploit of that CVE on t, from any source, has to pass through that one node, so
cutting it removes exactly the options that `blocked()` removes. Hosts and jewel->sink
edges have infinite capacity, so a finite minimum cut can only consist of fix nodes, and its
capacity is the total cost of those fixes. By max-flow min-cut, no cheaper set of fixes
disconnects the jewels.

(Sheyner et al. 2002 showed the minimum critical attack set is NP-hard; that result is for
state-based attack graphs with AND-conditions. Adding AND-conditions to our model would
bring that hardness back, and this module would no longer be exact. That is a stated
boundary, not an oversight.)

Complexity, with V, E the attack graph's nodes and edges, o the mean options per edge,
P the number of distinct fixes, F the minimum-cut value (number of fixes needed, small):

    relevance pruning                         O(V + E)
    flow network build                        O(E * o)        -> V' = V + 2P + G, E' = O(sum_g |U_g| + P*T)
                                              (G hubs = distinct attacker-host sets; exact compression)
    single points of failure (dominators)     O(V' * E') worst, near-linear in practice
    minimum cut (Edmonds-Karp)                O(F * E')       (unit costs: <= F augmentations)
    risk of a plan                            one Dijkstra, O(E + V log V)
    budgeted greedy                           O(k * |J| * L) Dijkstras  (L = path length)

Compare the previous planner: Yen's top-K paths, O(|J| * K * V * (E + V log V)), then a greedy
over every relevant patch scored on all |J|*K stored paths -- and it only sees those K paths.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Hashable, Iterable

import networkx as nx
from networkx.algorithms.flow import edmonds_karp

from apg.attackgraph import INTERNET, Option, blocked, cred_control
from apg.scoring import cve_base_score

Control = tuple            # (host, CVE) patch, or ("cred", user, host) session control
SINK = ("sink",)
SOURCE = ("h", INTERNET)


def control_of(o: Option) -> Control:
    """The fix that removes this option."""
    return (o.target, o.ref) if o.kind == "exploit" else cred_control(o.ref, o.source)


def is_patch(c: Control) -> bool:
    return len(c) == 2


def describe(c: Control) -> str:
    if is_patch(c):
        return f"patch {c[1]} on {c[0]}"
    return f"remove reusable {c[1]} session on {c[2]}"


def by_service(net, controls: Iterable[Control]) -> list[tuple[str, int, str, int]]:
    """Group patches into the upgrades an administrator would do: (host, port, product, number
    of CVE fixes it covers). A CVE reported on two services counts under both."""
    want = {c for c in controls if is_patch(c)}
    out = []
    for h in sorted({c[0] for c in want}):
        for s in sorted(net.hosts[h].services, key=lambda s: s.port):
            n = sum((h, cve) in want for cve in set(s.cve_ids))
            if n:
                out.append((h, s.port, s.product or s.name, n))
    return out


def default_cost(c: Control) -> int:
    return 1


# Downtime tiers by host criticality (1-10). An ASSUMPTION, stated and configurable:
# patching a workstation is routine, patching a business server needs a window, patching a
# crown jewel risks the availability of the asset the whole exercise is protecting.
DOWNTIME_TIERS: tuple[tuple[int, int], ...] = ((3, 1), (6, 2), (10, 4))   # (max criticality, cost)


def availability_cost(A: nx.DiGraph, tiers=DOWNTIME_TIERS,
                      cred: int = 1) -> Callable[[Control], int]:
    """Cost of a fix = downtime it causes, by the criticality of the host it touches.

    This is the jury's CIA point made computable: with these costs the minimum cut is the
    set of fixes that cuts every route for the least downtime, so it prefers an upstream
    patch on a low-criticality host over patching the crown jewel itself.
    """
    def cost(c: Control) -> int:
        if not is_patch(c):
            return cred
        crit = A.nodes[c[0]].get("criticality", 1) if c[0] in A else 1
        return next(w for top, w in tiers if crit <= top)
    return cost


# --------------------------------------------------------------------------------------
# 0. Relevance: only nodes on SOME internet -> jewel route matter
# --------------------------------------------------------------------------------------

def relevant_nodes(A: nx.DiGraph, jewels: Iterable[str]) -> set[str]:
    """Nodes reachable from the internet AND able to reach a jewel. O(V + E)."""
    if INTERNET not in A:
        return set()
    forward = nx.descendants(A, INTERNET) | {INTERNET}
    backward: set[str] = set()
    for j in jewels:
        if j in A:
            backward |= nx.ancestors(A, j) | {j}
    return forward & backward


# --------------------------------------------------------------------------------------
# 1 + 2. The fix-split flow network, dominators and the minimum cut
# --------------------------------------------------------------------------------------

def build_cut_network(
    A: nx.DiGraph,
    jewels: Iterable[str],
    *,
    cred_cost: int | None = None,
    cost: Callable[[Control], int] = default_cost,
    done: frozenset = frozenset(),
) -> nx.DiGraph:
    """Flow network in which every fix is a node whose capacity encodes (cost(fix), 1).

    cred_cost=None means credential reuse cannot be blocked (patch-only planning, the same
    action space as the CVSS and EPSS baselines). An integer makes "remove this admin
    session" a fix with that cost. `done` are fixes already applied.
    """
    jewels = [j for j in jewels if j in A]
    keep = relevant_nodes(A, jewels)
    fix_caps: dict[Control, int] = {}
    sources: dict[Control, set[str]] = defaultdict(set)      # hosts that can use each fix's option
    targets: dict[Control, set[str]] = defaultdict(set)      # hosts each fix's option reaches
    free: list[tuple] = []                                   # unblockable credential edges
    for u, v, d in A.edges(data=True):
        if u not in keep or v not in keep:
            continue
        for o in d["options"]:
            if blocked(o, done):
                continue
            if o.kind == "cred" and cred_cost is None:
                free.append((("h", u), ("h", v)))
                continue
            c = control_of(o)
            if c not in fix_caps:
                fix_caps[c] = cred_cost if o.kind == "cred" else cost(c)
            sources[c].add(u)
            targets[c].add(v)

    # Compression (exact): fixes whose option can be launched from the same set of hosts
    # share one hub node, so k hosts x m fixes costs k + m edges instead of k*m. A patch's
    # key also contains its own target host t: the only extra route that adds is
    # t -> hub -> fix(t, CVE) -> t, a loop back to a host already held, so the set of
    # internet -> jewel routes (minus loops), every cut and every dominator are unchanged.
    # Credential controls reach several targets, so they are keyed by their sources only.
    groups: dict[tuple, list[Control]] = defaultdict(list)
    for c, us in sources.items():
        key = ("patch", frozenset(us | {c[0]})) if is_patch(c) else ("cred", frozenset(us))
        groups[key].append(c)
    N = nx.DiGraph()
    N.add_node(SOURCE)
    N.add_node(SINK)
    N.add_edges_from(free)
    for i, ((_, us), cs) in enumerate(sorted(groups.items(), key=lambda g: sorted(g[1]))):
        hub = ("hub", i)
        N.add_edges_from((("h", u), hub) for u in sorted(us))
        N.add_edges_from((hub, ("in",) + c) for c in cs)
    # Capacity = cost x big + 1, with big larger than the number of fixes: the minimum cut is
    # then the cheapest set, and among equally cheap sets the one with the fewest fixes. With
    # unit costs every capacity is the same number, so this only scales the network.
    big = len(fix_caps) + 1
    N.add_edges_from((("in",) + c, ("out",) + c, {"capacity": cap * big + 1, "cost": cap, "control": c})
                     for c, cap in fix_caps.items())
    N.add_edges_from((("out",) + c, ("h", v)) for c in fix_caps for v in targets[c])
    N.add_edges_from((("h", j), SINK) for j in jewels if ("h", j) in N)
    return N


def _dominator_chain(idom: dict, node) -> list:
    chain = []
    while node in idom and idom[node] != node:
        node = idom[node]
        chain.append(node)
    return chain


@dataclass
class Bottlenecks:
    single_fix_all: list[Control]                 # one fix that cuts every jewel off
    single_fix_by_jewel: dict[str, list[Control]]
    chokepoint_hosts: dict[str, list[str]]        # hosts on every route to that jewel


def single_points(A: nx.DiGraph, jewels: Iterable[str], network: nx.DiGraph | None = None,
                  **kw) -> Bottlenecks:
    """Definition 1: dominators. A node d dominates x if every path SOURCE -> x passes d."""
    jewels = [j for j in jewels if j in A]
    N = network if network is not None else build_cut_network(A, jewels, **kw)
    if SOURCE not in N or not nx.has_path(N, SOURCE, SINK):
        return Bottlenecks([], {j: [] for j in jewels}, {j: [] for j in jewels})
    idom = nx.immediate_dominators(N, SOURCE)

    def fixes(chain):
        return [n[1:] for n in chain if n[0] == "in"]

    def hosts(chain):
        return [n[1] for n in chain if n[0] == "h" and n[1] != INTERNET]

    by_jewel, choke = {}, {}
    for j in jewels:
        chain = _dominator_chain(idom, ("h", j)) if ("h", j) in idom else []
        by_jewel[j], choke[j] = fixes(chain), hosts(chain)
    return Bottlenecks(fixes(_dominator_chain(idom, SINK)), by_jewel, choke)


def min_cut(A: nx.DiGraph, jewels: Iterable[str], network: nx.DiGraph | None = None,
            **kw) -> tuple[float, list[Control]]:
    """Definition 2: the cheapest set of fixes that cuts every route to every jewel.

    Several sets can be equally cheap. We take one with the fewest fixes (see the capacities in
    build_cut_network) and, among those, the one closest to the internet: the fixes on the border of what the source still reaches in the residual graph of a maximum flow.
    That border is the same for every maximum flow, so the answer is unique and does not
    depend on graph order. (networkx.minimum_cut searches back from the sink instead and
    returns the cut closest to the crown jewels; SEVER used it until 27 Dec 2026.)
    """
    N = network if network is not None else build_cut_network(A, jewels, **kw)
    if not nx.has_path(N, SOURCE, SINK):
        return 0.0, []
    R = edmonds_karp(N, SOURCE, SINK)
    reach, stack = {SOURCE}, [SOURCE]
    while stack:
        for v, d in R[stack.pop()].items():
            if v not in reach and d["flow"] < d["capacity"]:
                reach.add(v)
                stack.append(v)
    chosen = [d for u, v, d in N.edges(data=True)
              if "control" in d and u in reach and v not in reach]
    return sum(d["cost"] for d in chosen), sorted(d["control"] for d in chosen)


# --------------------------------------------------------------------------------------
# Risk of a plan: best surviving route to each jewel (one Dijkstra, no path enumeration)
# --------------------------------------------------------------------------------------

class RiskOracle:
    """Risk(S) = sum over jewels of criticality x probability of the most probable route
    that survives fix set S. Computed exactly by one Dijkstra on -ln p, re-weighting only
    the edges S touches."""

    def __init__(self, A: nx.DiGraph, jewels: Iterable[str]):
        self.A = A
        self.jewels = [j for j in jewels if j in A]
        self.crit = {j: A.nodes[j]["criticality"] for j in self.jewels}
        self._touches: dict[Control, set[tuple[str, str]]] = {}
        self._cache: dict[frozenset, tuple] = {}

    def touches(self, c: Control) -> set[tuple[str, str]]:
        """Edges carrying an option this fix removes (looked up lazily, then cached)."""
        if c not in self._touches:
            A = self.A
            if is_patch(c):
                t = c[0]
                e = {(u, t) for u in A.predecessors(t) if any(
                    o.kind == "exploit" and o.ref == c[1] for o in A[u][t]["options"])} \
                    if t in A else set()
            else:
                src = c[2]
                e = {(src, v) for v in A.successors(src) if any(
                    o.kind == "cred" and o.ref == c[1] for o in A[src][v]["options"])} \
                    if src in A else set()
            self._touches[c] = e
        return self._touches[c]

    def _search(self, S: frozenset):
        if S in self._cache:
            return self._cache[S]
        hit = set().union(*(self.touches(c) for c in S)) if S else set()

        def w(u, v, d):
            if (u, v) not in hit:
                return d["cost"]
            live = [o.p for o in d["options"] if not blocked(o, S)]
            return -math.log(max(live)) if live else None     # None hides the edge

        pred, dist = nx.dijkstra_predecessor_and_distance(self.A, INTERNET, weight=w)
        self._cache[S] = (pred, dist)
        return pred, dist

    def risk(self, S: frozenset) -> float:
        _, dist = self._search(S)
        return sum(self.crit[j] * math.exp(-dist[j]) for j in self.jewels if j in dist)

    def reachable(self, S: frozenset) -> list[str]:
        _, dist = self._search(S)
        return [j for j in self.jewels if j in dist]

    def best_route_controls(self, S: frozenset) -> set[Control]:
        """Fixes used on the current best route to each reachable jewel. Only these can
        lower Risk(S): a fix off every best route leaves every best probability as it is."""
        pred, dist = self._search(S)
        out: set[Control] = set()
        for j in self.jewels:
            if j not in dist:
                continue
            node = j
            while pred.get(node):
                u = pred[node][0]
                live = [o for o in self.A[u][node]["options"] if not blocked(o, S)]
                out.add(control_of(max(live, key=lambda o: o.p)))
                node = u
        return out


# --------------------------------------------------------------------------------------
# The planner
# --------------------------------------------------------------------------------------

@dataclass
class HardeningStep:
    control: Control
    cvss: float | None
    risk_after: float
    jewels_reachable: int


@dataclass
class HardeningPlan:
    steps: list[HardeningStep]
    baseline_risk: float
    min_cut_size: float                 # cost to cut every jewel off (exact)
    min_cut: list[Control]
    mode: str                           # "exact" | "budgeted" | "nothing-to-cut"
    strategy: str                       # which candidate won in budgeted mode
    bottlenecks: Bottlenecks | None = None
    candidates: dict[str, float] = field(default_factory=dict)

    @property
    def controls(self) -> list[Control]:
        return [s.control for s in self.steps]


def _greedy(oracle: RiskOracle, k: int, allowed, start=frozenset(), prefer=frozenset(),
            pool: Iterable[Control] | None = None) -> list[Control]:
    """Repeatedly add the fix that lowers Risk most. Candidates are fixes on the current
    best routes (or a fixed pool); ties prefer min-cut members, then a stable order."""
    S, order = set(start), []
    pool = set(pool) if pool is not None else None
    while len(order) < k:
        fs = frozenset(S)
        cands = (pool - S) if pool is not None else oracle.best_route_controls(fs) - S
        cands = {c for c in cands if allowed(c)}
        if not cands:
            break
        best = min(cands, key=lambda c: (oracle.risk(fs | {c}), c not in prefer, repr(c)))
        S.add(best)
        order.append(best)
    return order


def plan_hardening(
    A: nx.DiGraph,
    jewels: Iterable[str],
    budget: int | None = None,
    *,
    cred_cost: int | None = None,
    cost: Callable[[Control], int] = default_cost,
    with_bottlenecks: bool = True,
) -> HardeningPlan:
    """SEVER-Cut.

    budget=None or budget >= minimum cut: return the exact minimum cut, ordered so each
    step removes the most remaining risk (mode "exact").
    budget < minimum cut: build three candidate plans and keep the one that leaves the least
    risk (mode "budgeted"):
      prefix  -- the first `budget` fixes of the ordered minimum cut
      greedy  -- risk-greedy over fixes on the current best routes
      jewel   -- cut jewels off one at a time (most critical per fix first, using each
                 jewel's own minimum cut), then fill the rest greedily
    """
    jewels = [j for j in jewels if j in A]
    kw = dict(cred_cost=cred_cost, cost=cost)
    oracle = RiskOracle(A, jewels)
    base = oracle.risk(frozenset())
    allowed = (lambda c: True) if cred_cost is not None else is_patch
    N = build_cut_network(A, jewels, **kw)
    cut_value, cut = min_cut(A, jewels, network=N)
    bn = single_points(A, jewels, network=N) if with_bottlenecks else None

    if not cut:
        return HardeningPlan([], base, 0, [], "nothing-to-cut", "-", bn)

    ordered_cut = _greedy(oracle, len(cut), allowed, pool=cut)
    # Budget is counted in fixes, as for the baselines; with unit costs it equals the cut value.
    if budget is None or budget >= len(cut):
        chosen, mode, strategy, cands = ordered_cut, "exact", "min-cut", {}
    else:
        cand = {
            "prefix": ordered_cut[:budget],
            "greedy": _greedy(oracle, budget, allowed, prefer=frozenset(cut)),
        }
        S: set[Control] = set()
        per_jewel = []
        for j in jewels:
            v, cj = min_cut(A, [j], **kw)
            if cj:
                per_jewel.append((-oracle.crit[j] / len(cj), j, cj))
        for _, _, cj in sorted(per_jewel):
            if len(S | set(cj)) <= budget:
                S |= set(cj)
        jw = _greedy(oracle, len(S), allowed, pool=S)
        jw += _greedy(oracle, budget - len(jw), allowed, start=frozenset(jw),
                      prefer=frozenset(cut))
        cand["jewel"] = jw
        score = {name: (oracle.risk(frozenset(c)), len(oracle.reachable(frozenset(c))))
                 for name, c in cand.items()}
        strategy = min(cand, key=lambda n: (score[n], n))
        chosen, mode = cand[strategy], "budgeted"
        cands = {n: s[0] for n, s in score.items()}

    steps, S = [], set()
    for c in chosen:
        S.add(c)
        fs = frozenset(S)
        steps.append(HardeningStep(c, cve_base_score(c[1]) if is_patch(c) else None,
                                   oracle.risk(fs), len(oracle.reachable(fs))))
    return HardeningPlan(steps, base, cut_value, cut, mode, strategy, bn, cands)
