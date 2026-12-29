# SEVER-Cut — how SEVER chooses fixes

Code: `apg/hardening.py` · Tests: `tests/test_hardening.py` · Experiment: `scripts/hardening_experiment.py`

This document answers the jury's questions from the 30 October defence:
*what is a bottleneck, which algorithm finds it, what known computer-science problem is
this, what is its complexity, and does it scale?*

---

## 1. Why it changed

The previous planner (`apg/remediation.py`, kept for comparison) took the 50 most probable
routes to each crown jewel (Yen's algorithm) and greedily picked patches that lowered the
risk of **those 150 routes**. Three weaknesses, two of them raised by the jury:

1. **No definition of "bottleneck".** It ranked hosts by risk participation, but never stated what
   a bottleneck *is* in graph-theoretic terms.
2. **It only saw 150 routes.** One graph-aware patch left 5.6% risk on those routes but
   22.4% once the graph was searched again (E4b). The top 50 routes are not the network.
3. **No guarantee.** Greedy came with no statement of how far it could be from the best plan.

SEVER-Cut keeps everything before planning (scan → vulnerabilities → attack graph →
evidence labels) and replaces the planning step.

---

## 2. The problem, stated precisely

**Input.** The attack graph `A` from `apg/attackgraph.py`: nodes are `internet` and hosts;
an edge `u → v` means "a foothold on `u` can give a foothold on `v`". Each edge carries one or
more **options**: an exploitable CVE on `v`, or reuse of an admin credential harvested
on `u`. Each option has a probability `p`. Some hosts are **crown jewels** with criticality
1–10.

**Fixes.** Patch CVE `c` on host `t` removes every option that exploits `c` on `t`, from
every source. Optionally, "remove user `x`'s reusable admin session on host `h`" removes
every credential option harvested from `h` for `x` (off by default, so the action space
matches the CVSS and EPSS baselines).

**Semantics.** An edge is usable if **any** of its options is live: the graph is pure **OR**.
A foothold is one fact per host, with no AND-preconditions.

**Questions.**
- *Q1.* Which single fixes cut every route to a jewel?
- *Q2.* What is the cheapest set of fixes that cuts every route to every jewel?
- *Q3.* With a budget of `k` fixes, smaller than Q2's answer, which `k` remove the most risk?

Risk of a plan `S` = Σ over jewels of *criticality × probability of the most probable route
that survives `S`*, the same quantity `scripts/reachability_check.py` reports as
"re-discovered risk".

---

## 3. Three definitions of a bottleneck

The jury was right that a graph does not have one bottleneck, and that the definition has
to be chosen. SEVER-Cut computes three, each with a standard algorithm:

| # | Definition | Graph theory | Algorithm | Used for |
|---|---|---|---|---|
| 1 | A fix (or host) that lies on **every** route to a jewel | **Dominator** of the jewel | Cooper–Harvey–Kennedy iterative dominators (`networkx.immediate_dominators`) | "One fix cuts it all" (Q1), and the hosts every route passes |
| 2 | The **fewest fixes that together** cut every route | **Minimum s–t vertex cut** (Menger's theorem; max-flow min-cut) | Edmonds–Karp max-flow, then read the cut from the residual graph | The plan when the budget allows (Q2): **exact** |
| 3 | The hosts the most risk **flows through** | Risk-weighted path participation; betweenness centrality | `apg/chokepoints.py` | Explanation only |

A single bottleneck (definition 1) often does not exist. In the dense experiment, 45 of 82
networks need two or more fixes together. Definition 2 always gives an answer.

---

## 4. Q2 is solved exactly: minimum cut

### Construction

Every fix becomes a node with capacity = its cost (1 by default):

```
host u ──∞──► [fix (t, CVE)]_in ──cost──► [fix (t, CVE)]_out ──∞──► host t
                                                      jewel ──∞──► SINK
```

Every exploit of that CVE on `t`, from any source, passes through that one node, so cutting
the node removes exactly the options `blocked()` removes. Credential options either connect
hosts directly with infinite capacity (patch-only mode), or pass through their own control
node.

### Why the cut is exact

Because the graph is pure OR, "the attacker can reach a jewel" is plain reachability from
`internet` to `SINK`. A set of fixes stops every attack **if and only if** it separates them.
Only fix nodes have finite capacity, so a finite cut consists of fix nodes only, and its
capacity is their total cost. By the max-flow min-cut theorem, the maximum flow equals the
cheapest such set. A finite cut always exists in patch-only mode: every route starts with an
exploit from the internet, and those are patchable.

Which minimum cut we return, when several cost the same: one with the fewest fixes, and among
those the one closest to the internet. The first rule is built into the capacities
(`cost × big + 1`, with `big` larger than the number of fixes). The second is read off the residual
graph: the fixes on the border of what the source still reaches. That border is the same for every
maximum flow, so the answer is unique and does not depend on the order of the graph.
(Until 27 Dec 2026 the code returned the cut closest to the crown jewels; EXPERIMENTS.md § E6
says which results that changed.)

### The known hard case, and why it does not apply

Sheyner et al. (2002) showed that finding a minimum critical set of attacks is NP-hard.
That result is for attack graphs with **AND-conditions** (for example, an exploit that needs
both network access and a stolen credential). Our model has none, so the problem reduces to
min-cut and is polynomial. **If AND-conditions are added later, the hardness returns and
this module is no longer exact.** That is a stated boundary.

### Exact compression

In generated networks the firewall works zone by zone, so thousands of hosts can launch the
same set of exploits. Fixes that can be launched from the same set of hosts share one hub
node, so `k` hosts × `m` fixes costs `k + m` edges instead of `k × m`. A patch's group key
includes its own target: the only extra route this creates is `t → hub → fix(t) → t`, a loop
back to a host already held, so routes, cuts and dominators are unchanged. On the 212-host
dense network this takes the flow network from about 46,000 to 2,721 edges.
`test_compressed_network_matches_reference` checks it against the plain construction.

---

## 5. Q3 (budget below the cut) is NP-hard, so we bound it

Choosing `k` fixes to minimise best-route risk is a **shortest-path interdiction / k most
vital arcs** problem, which is NP-hard in general (Bar-Noy, Khuller & Schieber 1995;
Israeli & Wood 2002). We do not claim optimality. We use a polynomial heuristic and
**measure** its gap against brute force (E6c).

SEVER-Cut builds three candidate plans and keeps the one with the least risk left:

- **prefix** — the first `k` fixes of the minimum cut, ordered by risk removed;
- **greedy** — repeatedly add the fix that lowers risk most;
- **jewel-first** — cut whole jewels off, most criticality per fix first (each jewel's own
  min cut), then fill the rest greedily.

**Pruning that keeps greedy cheap and loses nothing.** A fix can only lower the risk if it
lies on the current most probable route to some jewel. A fix off every best route leaves
every best probability unchanged. So each greedy step tries only `|J| × L` candidates
(jewels × route length) instead of every patch in the network.

---

## 6. Complexity

`V`, `E`: attack-graph nodes and edges · `o`: options per edge · `P`: distinct fixes ·
`F`: min-cut value (fixes needed, at most 3 in every generated network) · `K`: routes kept
per jewel (old method, 50) · `|J|`: jewels · `L`: route length · `k`: budget

| Step | Old planner | SEVER-Cut |
|---|---|---|
| Relevance pruning | — | O(V + E): forward and backward reachability |
| Route discovery | Yen: O(\|J\| · K · V · (E + V log V)) | none: no route enumeration |
| Bottleneck (def. 1) | — | dominators, O(V′·E′) worst case, near-linear in practice |
| Exact cut (def. 2) | — | Edmonds–Karp, O(F · E′) with unit costs: at most F augmenting paths. Weighted costs: O(V′ · E′²) worst case |
| Risk of a plan | O(\|J\| · K · L) over stored routes | one Dijkstra, O(E + V log V) |
| Budgeted plan | O(k · P · \|J\| · K · L) | O(k · \|J\| · L) Dijkstras |
| Guarantee | none | exact for Q1 and Q2; measured gap for Q3 |

`V′`, `E′` = flow-network size after compression (V′ = V + 2P + hubs).

---

### Large networks: host classes

`apg/aggregate.py` computes the same cut without building the full graph. Hosts an attacker cannot
tell apart (same zone, role, criticality, services, CVEs and useful logins) form a class. Swapping
two of them leaves the flow network unchanged, and the returned cut is unique, so it contains a fix
for all members of a class or for none. Classes can therefore be merged with their costs added. At
1,012 hosts this takes 6 ms instead of 5.7 s, with the same fixes (EXPERIMENTS.md § E5c).

## 7. Results

Reproduce:

```
python -m scripts.hardening_experiment --seeds 100                   # E6a-c, default density
python -m scripts.hardening_experiment --seeds 100 --vuln-rate 0.5   # E6a-c, dense
python -m scripts.hardening_experiment --scale --seeds 20            # E6d
```

All metrics use the attack graph **rebuilt** after the fixes, never a planner's own route
set. The Monte Carlo metric is optimised by **no** planner: each option succeeds
independently with its probability, and loss = criticality of the jewels compromised
(300 sampled attacks per network, the same samples for every plan).

### E6a — fixes needed until no crown jewel is reachable (100 networks; 71 / 82 usable)

| Strategy | default: mean (max) | dense 0.5: mean (max) |
|---|---|---|
| **SEVER-Cut (provably minimal)** | **1.28 (3)** | **1.67 (3)** |
| Top-50 greedy (old) | 1.35 (4) | 1.90 (6) |
| CVSS-first | 4.25 (8) | 5.49 (9) |
| EPSS-first | 9.49 (16) | 14.41 (24) |

### E6b — after a budget of b fixes (default density, 71 networks)

| Strategy | b | Jewels reachable (of 3) | Best-route risk left | Expected loss left (MC) |
|---|---:|---:|---:|---:|
| **SEVER-Cut** | 1 | 0.76 | **19.4%** | **22.7%** |
| | 2 | **0.08** | **2.1%** | **2.1%** |
| | 3 | **0.00** | **0.0%** | **0.0%** |
| Top-50 greedy (old) | 1 | 0.76 | 22.4% | 23.9% |
| | 2 | 0.25 | 6.4% | 7.4% |
| | 3 | 0.04 | 1.0% | 1.3% |
| CVSS-first | 1 / 3 / 5 | 2.92 / 1.94 / 0.68 | 93.6 / 57.5 / 20.7% | 94.7 / 61.1 / 22.1% |
| EPSS-first | 1 / 3 / 5 | 3.00 / 2.66 / 2.20 | 99.9 / 85.3 / 67.8% | 100.0 / 87.2 / 69.5% |

Dense setting (82 networks), after 1 / 2 / 3 fixes: SEVER-Cut leaves 44.0% / 7.8% / 0.0%
best-route risk (Monte Carlo 49.0% / 9.7% / 0.0%). The old planner leaves 52.0% / 17.5% / 5.0%
(Monte Carlo 52.6% / 18.5% / 5.9%), and still 1.7% after 5 fixes. Full output:
`docs/results/`.

Consistency check: the CVSS-first and EPSS-first figures at b = 5 (20.7%, 67.8%) and the
old planner at b = 1 (22.4%) reproduce E4b exactly.

### E6c — gap to the brute-force optimum (only cases where the budget is below the cut)

Brute force tries every k-subset of relevant patches. This covers **every** such case: 20
in the default setting, 55 in the dense one.

| Setting | Budget | SEVER-Cut optimal | SEVER-Cut mean (worst) gap | Old planner optimal | Old mean (worst) gap |
|---|---:|---:|---:|---:|---:|
| default | 1 | 18/18 | 0.00 (0.00) pts | 6/18 | 11.99 (26.70) pts |
| default | 2 | 1/2 | 0.80 (1.61) pts | 0/2 | 20.36 (22.86) pts |
| dense | 1 | 45/45 | 0.00 (0.00) pts | 7/45 | 14.66 (34.58) pts |
| dense | 2 | 10/10 | 0.00 (0.00) pts | 0/10 | 32.39 (42.63) pts |

Gap = percentage points of the unpatched risk. This is the metric SEVER-Cut's budgeted mode
optimises, so read it as "how close the heuristic gets to its own optimum". The Monte Carlo
column in E6b is the independent check.

### E6d — runtime of the planning step (mean per network, 20 networks per row)

| Hosts | Vuln rate | Edges | Old (ms) | SEVER-Cut (ms) | Speed-up |
|---:|---:|---:|---:|---:|---:|
| 22 | 0.35 | 222 | 32.5 | 1.4 | 23× |
| 42 | 0.35 | 941 | 67.5 | 3.5 | 19× |
| 72 | 0.35 | 2,836 | 100.5 | 7.8 | 13× |
| 112 | 0.35 | 6,980 | 175.6 | 14.8 | 12× |
| 212 | 0.20 | 16,476 | 191.9 | 16.5 | 12× |
| 212 | 0.35 | 25,057 | 417.7 | 42.3 | 10× |
| 212 | 0.50 | 33,010 | 380.8 | 69.8 | 5.5× |

Beyond the tested range (2 networks each, rate 0.35): 512 hosts, about 150,000 edges, 0.2–0.3 s;
1,012 hosts, about 570,000 edges, 0.8–1.5 s. At that size the bottleneck is building the
attack graph (7–9 s), not planning. Timings are from the development sandbox CPU (Intel
Xeon, 2.1 GHz). They measure planning only, not graph construction, so they are not
comparable with E5's end-to-end times.

---

### E6e — availability: every fix costs 1 vs downtime-weighted costs

The jury raised availability: patching takes a system down. With `availability_cost`, a
fix costs 1 on a host of criticality 1–3, 2 on criticality 4–6, and 4 on criticality 7–10.
The minimum cut then becomes the set of fixes that cuts every route **for the least
downtime**. `test_weighted_cut_is_the_cheapest_by_brute_force` checks it is exact.

```
python -m scripts.hardening_experiment --costs --seeds 100
```

| Vuln rate | Networks | Plan changed | Fixes, unit → weighted | Downtime, unit → weighted |
|---:|---:|---:|---:|---:|
| 0.35 | 71 | 7 (9.9%) | 91 → 97 (+6.6%) | 160 → 152 (−5.0%) |
| 0.50 | 82 | 14 (17.1%) | 137 → 153 (+11.7%) | 237 → 221 (−6.8%) |

Weighting buys 5–7% less downtime for 7–12% more patches. The gain is small because the
unit-cost cut closest to the internet already falls on low-criticality perimeter hosts. (An earlier
version reported 15–18%. It compared against the equally small cut closest to the crown jewels,
which costs more downtime.) Neither plan ever patches a crown jewel in these networks.
The dashboard's Bottlenecks tab switches between the two.

### Two further checks (27 Dec 2026)

**Route-count baseline (O11).** Ranking findings by how many retained routes each one breaks
needs 1.41 / 2.01 fixes on average to cut every jewel off (rates 0.35 / 0.50), against
SEVER-Cut's 1.28 / 1.67 and CVSS-first's 4.25 / 5.49. Most of the gain over score-only
ordering comes from using the graph at all; the exact cut adds a smaller, consistent margin.

**Tie order.** Re-planning every network with its graph built in 10 random orders and random
tie-breaks leaves every SEVER-Cut result unchanged (0 of 71 networks change, on all three
metrics). The baselines move, and the default host-name order flatters them: CVSS-first needs
8.2–9.2 fixes with random tie order against 4.25 by default. Details: EXPERIMENTS.md § E6t.

## 8. What this does not claim

- **Exactness holds inside the model**: OR-semantics, a single foothold per host, unit
  (or given) fix costs. AND-conditions or partial footholds would break it (Section 4).
- The minimum cut is **not unique**. We return the fewest fixes, then the cut closest to the
  internet. A different tie-break (for example, closest to the jewels) is a policy choice.
- Best-route risk treats steps as independent and ignores how many alternative routes there
  are. That is why the Monte Carlo metric is reported alongside it.
- Results are on **generated networks**, plus one real two-machine lab (EXPERIMENTS.md § E3b). These
  numbers say nothing about real breaches.
- Downtime costs (E6e) use three tiers by host criticality. The tiers are an assumption:
  a real deployment would take them from change-management data.

---

## 8b. Fixes that close many steps at once: upgrades, firewall rules, sessions together

The min cut above needs every fix to sit in one place. A firewall rule does not: "zone corp may
reach zone servers only on the ports the business needs" closes many steps on many hosts. The
problem is then a minimum-cost **labelled cut** (each step carries the labels of the actions that
close it), which is NP-hard in general. We have not shown that our special shape stays hard, and we
do not need to: `apg/mixed.py` solves it exactly as an integer program (HiGHS).

- Variables: x = 1 for each action taken, r = 1 for each node the attacker can hold (the internet,
  hosts, and one hub per zone, so the size does not grow with the number of edges).
- Minimise the total cost of the actions, subject to: r(internet) = 1, r(crown jewel) = 0, and for
  each attack step r(target) ≥ r(origin) − (sum of the actions that close it).
- For fixed actions the smallest r that fits is the set of nodes the attacker reaches, so the
  program has a solution exactly when the actions cut every route.
- A rule never blocks traffic the business declared as needed. A vulnerable service that must stay
  reachable therefore has to be upgraded, and "block everything" is not an answer.

Checks (`tests/test_mixed.py`): with upgrades only, the answer equals the min cut; on 60 small
networks it equals brute force; every plan is applied to the network, the attack graph is rebuilt by
the normal engine, and no crown jewel may be reachable; no plan contains an unnecessary change.
Results: EXPERIMENTS.md § E8.

`apg/playbook.py` turns a plan into an Ansible playbook and one shell script per host. The text
comes from fixed templates, not from a language model. Names read from scan files are cleaned before
they reach a script. Upgrades are automatic only where the package is known; session changes are
always listed as manual steps.

---

## 9. Answers to the jury's questions

**"How do you decide something is a bottleneck?"**
We use three definitions. A dominator is a fix on every route to a jewel. A minimum cut is
the fewest fixes that together cut every route. Risk participation is where the most risk
flows. The first two are computed exactly, with dominator analysis and max-flow min-cut.

**"Which known CS problem is this?"**
A minimum s–t vertex cut, via Menger's theorem and max-flow min-cut, on a network where
each fix is a node. Under a budget it becomes shortest-path interdiction, which is NP-hard,
so we use a heuristic and measure its gap against brute force.

**"What's the complexity? Is it feasible?"**
The exact cut costs O(F · E′), where F is the number of fixes needed, at most 3 in our
networks. Each risk evaluation is one Dijkstra. No routes are enumerated. 212 hosts with
33,000 edges plan in about 70 ms, and 1,000 hosts in under 1.5 s.

**"Are you enumerating all paths?"**
No. Enumerating them is exponential. Min-cut reasons about *all* routes at once without
listing any, which is why it fixes the 5.6% vs 22.4% blind spot of the old method.

**"Is the graph directed and weighted?"**
Yes. Edges are directed, foothold to foothold. Dijkstra uses weights of −ln p, and the cut
uses fix costs as capacities.

**"How do you 'block the door' if you don't patch?"**
A fix removes its options from the graph (`blocked()`). The same removal models a
compensating control (a firewall rule or a disabled service), and credential controls are
first-class (`cred_cost=`). Since 29 December firewall rules are planned directly, together with
upgrades and session changes (Section 8b).

---

## References

- Menger, K. (1927). Zur allgemeinen Kurventheorie. *Fundamenta Mathematicae*.
- Ford, L. R. & Fulkerson, D. R. (1956). Maximal flow through a network. *Canadian J. Math.*
- Edmonds, J. & Karp, R. M. (1972). Theoretical improvements in algorithmic efficiency for network flow problems. *JACM*.
- Yen, J. Y. (1971). Finding the k shortest loopless paths in a network. *Management Science*.
- Cooper, K. D., Harvey, T. J. & Kennedy, K. (2001). A simple, fast dominance algorithm.
- Sheyner, O., Haines, J., Jha, S., Lippmann, R. & Wing, J. (2002). Automated generation and analysis of attack graphs. *IEEE S&P*.
- Wang, L., Noel, S. & Jajodia, S. (2006). Minimum-cost network hardening using attack graphs. *Computer Communications*.
- Bar-Noy, A., Khuller, S. & Schieber, B. (1995). The complexity of finding most vital arcs and nodes. Tech. report, Univ. of Maryland.
- Israeli, E. & Wood, R. K. (2002). Shortest-path network interdiction. *Networks*.
- Ou, X., Govindavajhala, S. & Appel, A. (2005). MulVAL: a logic-based network security analyzer. *USENIX Security*.
