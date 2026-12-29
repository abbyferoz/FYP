# Changelog

---

## Upgrades, firewall rules and scripts in one plan — 2026-12-29

- `apg/mixed.py`: exact plans that may mix service upgrades, firewall rules and session changes, by
  integer programming. Needs `scipy`. ALGORITHM.md § 8b.
- `apg/playbook.py`, `scripts/plan_fixes.py`, dashboard tab "Fix plan and script": Ansible playbook
  and shell scripts from fixed templates. Applied and undone in a simulated copy of the lab.
- `scripts/mixed_experiment.py`: E8, including greedy planners that know the attack graph.
- `apg/generator.py: loosen_firewall`.
- Fixed: after a firewall fix, a crown jewel with no open port vanished from the import and the tool
  said "no crown jewel". It is now kept and shown as unreachable. Hosts named on the command line but
  absent from every scan are reported.
- `docs/LAB.md` step 8b: apply the fix on VM2 and scan again. **Run on the real machines on
  29 December**: path open, closed by one rule, open again through MySQL, as predicted (E3b).

---

## Cut correction, host classes, first push — 2026-12-27

First push of everything since 27 October, on branch `sever-next`. `START_HERE_RAYYAN.md` says
what to do with it.

**Correction**
- `apg/hardening.py: min_cut` now returns the minimum cut closest to the internet, as our documents
  always said. It used `networkx.minimum_cut`, which returns the one closest to the crown jewels.
  Among equally cheap cuts it now also prefers fewer fixes.
- Unchanged: the number of fixes in every network. Slightly better: two-fix budgets.
- **Do not quote the old figures** for these two: downtime saving is 5–7% (was 15–18%), and planning
  on the scan alone leaves 20% of networks open (was 44%). E6, E6e, E6t and E7 were rerun; details in
  EXPERIMENTS.md § E6. Entries below keep the numbers as first reported.
- `scripts/tiebreak_check.py` gave slightly different baseline ranges on each run, because it
  iterated over a set. Fixed, and rate 0.50 added.

**Phase 4: host classes**
- `apg/aggregate.py`, `scripts/aggregate_scale.py` (E5c): the exact cut without building the full
  graph. 1,012 hosts in 6 ms instead of 5.7 s, 50,012 hosts in about 1 s, same fixes. Checked fix by
  fix on 250 random networks as well as the generator's.
- Paper draft corrected to match, including the tie-break effect on the CVSS-first baseline.

---

## Proposal work plan, continued — 2026-12-27

**O11: coverage and the route-count baseline**
- `apg/remediation.py`: route-count baseline (`route_count_order`, `route_count_plan`): rank
  findings by how many retained routes each breaks alone. Added to E6 (`hardening_experiment`)
  and E4b (`reachability_check`). It needs 1.41 / 2.01 fixes to cut every jewel off against
  SEVER-Cut's 1.28 / 1.67 and CVSS-first's 4.25 / 5.49. All earlier E6 numbers unchanged.
- CVSS v2: `apg/cvss.py` scores v2 vectors (10 published scores reproduced); probabilities use
  each version's own maximum exploitability; `fetch_feeds` falls back to v2 when NVD has no v3
  (`--v3-only` for the old behaviour); the catalogue loads v2 records with `cvss_version`.
- `scripts/scan_coverage.py`: how many of a scan's CVEs are scored with v3, v2, or missing.
  The real fetch needs NVD access and has not been run.

**Phase 4**
- `scripts/tiebreak_check.py` (E6t): SEVER-Cut's results are identical under 10 random tie
  orders on every network; the baselines' are not, and the default order flattered them
  (CVSS-first 4.25 fixes by default, 8.1–9.4 at random).
- `derive_attack_graph` builds each attack option once and adds edges in bulk: 8.1 s → 3.6 s
  at 1,012 hosts, identical graphs (`tests/test_attackgraph_build.py` keeps the old code as
  the reference). Zone aggregation followed the same day (above).

**O12**
- R-GCN (`apg/gnn.py: RGCNLink`), reachability typed by service class
  (`apg/lateral.py: typed_edges`), precision@10/20, and the "does the first fix change"
  comparison in E7c. E7 rerun: R-GCN ≈ GraphSAGE on ranking; with a strong clue it is the first
  learned model to match the role prior after a breach (120/120 at 30% of candidates, 5.78
  fixes against 5.93). GraphSAGE moved slightly because JAX went 0.12.1 → 0.12.2; research
  packages are now pinned.
- `apg/bloodhound.py` + `import_scan --bloodhound`: real sessions and admin rights from
  SharpHound/BloodHound CE JSON (nested groups, zip input, host matching). Round trips exact;
  not yet run on a real collection.
- 343 tests.

---

## O12: credential steps a scan cannot see — 2026-12-15

- `apg/generator.py`: optional `admin_signal` / `admin_noise` add a scan-visible clue
  (WinRM 5985) to hosts holding admin sessions. Off by default; default networks are
  byte-identical (tested against recorded hashes) and the clue never changes the attack graph.
- `apg/lateral.py`: scan-only view, candidate credential pairs, labels from the true graph,
  role-prior and logistic-regression baselines, metrics, threshold choice, and `augment()`
  to add predicted steps to a scan-derived attack graph as inferred options.
- `apg/gnn.py`: GraphSAGE link predictor in JAX + optax (PyTorch would not install here).
- `scripts/lateral_experiment.py` (E7a–c, E7e) and `docs/results/E7_lateral.txt`; design and
  findings in `docs/O12_LATERAL.md`, tables and figure in `docs/EXPERIMENTS.md` § E7.
  Assume-breach helpers (`breach`, `breach_point`, `host_level`, `breach_cost`) in
  `apg/lateral.py`. Finding: after a breach, the scan alone cuts 1/120 networks; assuming
  every credential step needs 6.5× the fixes; a role prior's top 15% is safe on all 120 at
  1.7×; GraphSAGE ranks better on average but plans worse.
- `requirements-research.txt` (scikit-learn, jax, optax): only for O12; the dashboard does
  not need it. `tests/test_lateral.py`: 26 tests (1 skips without the extras).

---

## Journal manuscript draft — 2026-12-15

- `paper/sever_paper.tex`: draft research article for *Future Internet* (MDPI) on SEVER-Cut.
  Every number comes from `docs/EXPERIMENTS.md`, `docs/ALGORITHM.md` and `docs/results/`.
  Items only the authors can settle are marked `TODO(authors)`.
- `paper/collect.py` regenerates `paper/data/budget_curves.csv` (per network, budgets 0-5,
  vulnerability rates 0.35 and 0.50); `paper/figs.py` draws `paper/fig/*.pdf`.
  Build: `cd paper && pdflatex sever_paper.tex` (twice).

---

## Jury follow-up: availability costs and Bottlenecks tab — 2026-12-02

- `availability_cost` in `apg/hardening.py`: a fix's cost is the downtime it causes, by
  the criticality of its host (tiers 1 / 2 / 4). The exact cut then minimises downtime.
  Brute-force test. E6e (`hardening_experiment --costs`): plans change in 27–33% of
  networks; downtime falls 15–18% for 7–12% more patches.
- Dashboard: new **Bottlenecks (how fixes are chosen)** tab with the three definitions
  computed on the current network, the exact cut, a budget slider, cost mode and
  credential-control toggles, and the cut shown on the graph. It replaces the Chokepoints
  tab. Scan upload now takes several files with a scan position each (the O10 lab).
- `network_from_files` in `apg/nmap_import.py` (tested) backs the upload.
- `tests/test_app.py`: headless dashboard smoke test.
- `docs/DEMO.md`: explain how a fix is chosen before showing numbers.
- `scripts/explain_example.py` + `tests/test_explain_example.py`: the six-server worked
  example behind the interactive SEVER-Cut explainer page; every number on the page is
  computed here and pinned by a test.

---

## Lab kit for O10 and scan-driven catalogue (O11) — 2026-12-02

Proposal Phase 1: the multi-machine lab. Everything needed to run it, plus a rehearsal.

- `docs/LAB.md`: two-subnet VirtualBox lab (Kali, VM1 dual-homed in the DMZ, VM2
  internal only), segmentation proof, scan from outside, scan through the VM1 pivot,
  catalogue extension, import command, pass criteria and known traps.
- `scripts/fetch_feeds.py --from-scan`: adds every CVE the scans reported and fetches
  only the missing ones. Existing NVD/EPSS entries and the KEV snapshot are not
  refreshed, so published results stay reproducible. CVSS-v2-only CVEs are counted and
  remembered. EPSS is now requested in batches of 50 (the API returns at most 100 rows).
- `merge_scans` warns when a scan's vantage zone holds no scanned host (a mistyped
  `FILE=ZONE` used to drop the pivot step silently).
- Rehearsal: `tests/fixtures/lab2_rehearsal_scan_b.xml` (derived from the real scan and
  marked as such) and `tests/test_lab_rehearsal.py`; `tests/test_fetch_from_scan.py`
  (no network). 259 tests with SEVER-Cut.
- `evidence/lab2/README.md`: run record and evidence checklist to fill in on the day.
## SEVER-Cut planner — 2026-11-17

Response to the defence jury's questions on how bottlenecks are defined and found.

- New `apg/hardening.py`: three explicit bottleneck definitions. Dominators give single
  points of failure. Max-flow min-cut on a fix-split network gives the exact minimum set
  of fixes that cuts every route to every crown jewel. Budgeted mode picks the best of
  three polynomial candidates (cut prefix, risk-greedy, jewel-first) when the budget is
  below the cut. No route enumeration; risk is one Dijkstra.
- Exact hub compression of the flow network (46,000 → 2,721 edges at 212 hosts).
- `Option.source` and credential controls `("cred", user, host)`: removing a reusable admin
  session is now a blockable fix (off by default). Existing results are unchanged.
- `scripts/hardening_experiment.py` (E6): fixes to full cut-off, risk at budgets 1/2/3/5,
  an independent Monte Carlo expected-loss metric, brute-force optimality gap, and runtime.
- `scripts/run_demo.py` prints the SEVER-Cut bottlenecks and plan.
- `tests/test_hardening.py`: min cut checked against brute force and an uncompressed
  reference, dominators against brute force, the risk oracle against an independent rebuild.
  247 tests total.
- `docs/ALGORITHM.md`: the method, why it is exact, complexity, results, limits, and answers
  to the jury's questions.

---

## Pre-defence consolidation — 2026-10-27 (`main`)

Developed on `feature/provenance` → `feature/epss-comparison` →
`feature/scalability-experiments`, one linear line of history, then fast-forwarded into
`main`. Engine results are unchanged from commit `c171606`.

### Real lab scan (2026-10-20/21)
- Scanned a Metasploitable 2 VM on a host-only network with `nmap -sV --script vulners`:
  23 open ports, 417 CVE identifiers reported. None of the 417 were in the 69-CVE catalog,
  so the first import produced no attack edge — a catalog-coverage limitation, not a
  parser failure.
- Added CVE-2011-2523 (vsftpd 2.3.4 backdoor) to `data/cve_seeds.txt`; catalog now 70 CVEs.
  The import then yields one host, one edge, one path (p = 0.990, risk 8.91); 416 CVEs are
  still dropped and reported.
- The scan XML and the importer's output are committed in `evidence/real_scan/`.

### Evidence provenance
- `Service` gains `evidence_status` and `evidence`. Scan-derived services are labelled
  `[OBSERVED]` (open port, identified product) and `[CORRELATED]` (CVE from vulnerability
  enrichment); generated services carry no such labels.
- Exploit options in the attack graph add `[INFERRED]` lines (foothold, computed
  probability), and each `AttackPath` carries per-hop provenance. `import_scan` prints it.

### EPSS
- `scripts/fetch_feeds.py` fetches FIRST EPSS scores into `data/epss.json` (70 scores,
  snapshot 2026-10-21). KEV cache refreshed to catalog 2026.10.21 (1,754 entries).
- `Vuln` gains `epss` and `epss_percentile`.
- `remediation.epss_plan` — highest-EPSS-first baseline. EPSS is **not** used in the
  attack-graph edge probability, which still uses the CVSS sub-score and the KEV
  multiplier.

### Experiments
- `compare_seeds` now compares graph-aware, CVSS-first and EPSS-first. 100 seeds, 71
  usable: graph-aware ≤ both baselines on 71/71.
- `scripts/scale_experiment.py` — 22–212 hosts × three vulnerability densities.
- `scripts/reachability_check.py` — rebuilds the attack graph after each plan and
  searches again, a metric the planner does not optimise. After 5 patches every crown
  jewel is cut off in 71/71 networks (graph-aware), 55/71 (CVSS-first), 19/71 (EPSS-first).
- `docs/EXPERIMENTS.md` — the single record of every result, with commands, parameters,
  feed snapshots and limitations.

### Tests
129 → 146. `tests/test_epss_provenance.py` adds direct tests for EPSS loading and
ordering, evidence labels on services and path steps, the real scan, the reachability
check and the seed-7 demo. (The 129th test was the NVD cross-check for CVE-2011-2523.)

### Documentation corrections
- `PROPOSAL.md` §1 and §6.4, `README.md`, `docs/ARCHITECTURE.md` and `docs/RUNNING.md`
  described the `tests/fixtures/lab_scan.xml` result as "real scan data". That file is a
  hand-built fixture; no host was scanned to produce it. Corrected throughout, and the
  real scan is now reported separately.
- Figures updated across all documents (70 CVEs, 146 tests, three-way comparison). The
  proposal keeps its M1 figures, with a dated status note.

---

## Documentation restructure — 2026-09-26

- `docs/RUNNING.md` — complete install/run/test guide for macOS, Linux and Windows, with
  the expected output of every command and a troubleshooting section.
- `docs/ARCHITECTURE.md` — what the system does, how data flows through it, the ideas it
  rests on, and what it deliberately does not know.
- `docs/ROADMAP.md` — current status, known gaps in priority order, and planned work.
- `CONTRIBUTING.md` — branch model, project rules, invariants, common changes.
- `README.md` rewritten as a front door.

---

## Milestone 1 — 2026-09-23 (tagged as branch `milestone-1`)

### Real vulnerability data
Replaced the hand-entered CVE catalog with real data from the NVD API, cross-referenced
against the CISA Known Exploited Vulnerabilities catalog.

- `apg/feeds.py` — reads the cached NVD and KEV data. Pure and deterministic; no network
  I/O, so tests run offline and demos work without internet.
- `scripts/fetch_feeds.py` — downloads both feeds. Standard library only. Rate-limit aware
  (NVD allows 5 requests per 30 s anonymously), and merges into the existing cache so a
  re-run only fetches what is missing.
- 69 CVEs covering every host role; 62 are in CISA KEV, 44 flagged for ransomware use.
- Service templates now carry several candidate CVEs each, so two hosts of the same role
  get different weaknesses — which is what makes chokepoint analysis non-trivial.
- `Vuln` extended with provenance: NVD's published base score, publication date, KEV date,
  ransomware flag, CWEs.

**Found a real error in the process.** The hand-typed EternalBlue vector was
`AV:N/AC:H/PR:N` (8.1); NVD scores it `AV:N/AC:L/PR:L` (8.8). The old test did not catch
it because it compared a hand-typed vector against a hand-typed expected score — both
wrong in the same direction, so they agreed. `tests/test_cvss.py` now cross-checks every
cached CVE against NVD's published score: **69 of 69 agree**.

### Real scan ingestion
- `apg/nmap_import.py` — parses `nmap -oX` output and builds a `Network`. Deliberately
  split into a pure parsing stage (only what nmap literally reported) and an explicit
  modelling stage (every inference documented, and returned to the caller as warnings
  rather than hidden).
- `merge_scans()` — combines scans from several vantage points, replacing assumed
  zone-to-zone reachability with measured reachability.
- `scripts/import_scan.py` — runs the full analysis against a scan file.
- `tests/fixtures/` — three nmap XML fixtures covering the normal case, the no-CVE case,
  and a second vantage point. Hand-built to mirror nmap 7.94 output; no host was scanned
  to produce them.

### Neo4j export
- `apg/neo4j_export.py` — emits idempotent `MERGE`-based Cypher plus example queries.
  Uniqueness constraints are written first so loading does not degrade to full label
  scans.
- `scripts/export_graph.py`.

### Fixes
- **Reproducibility.** `derive_attack_graph` iterated a Python `set` of zone names, so
  edge insertion order depended on `PYTHONHASHSEED`. networkx breaks ties between
  equal-cost paths in graph order, so the same seed produced different top-k paths between
  runs and the 100-network figures moved by 2–3 percentage points each time. All
  order-sensitive iteration is now sorted, and
  `test_results_do_not_depend_on_pythonhashseed` runs the engine in subprocesses under
  different hash seeds to prevent regression.
- **`merge_scans` aliasing.** It reused the caller's `ScannedHost` objects, so merging one
  scan's services mutated the other's and every vantage point appeared to have observed
  every port. Reachability is now measured before merging, into copies.
- **Role inference order.** `app` was ranked above `web`, misclassifying any web server
  that also ran an application container on 8080.
- `derive_attack_graph` now raises a descriptive error for a CVE missing from the catalog
  instead of a bare `KeyError` three frames deep.

### Dashboard
- Shows data provenance as a banner — green for real feed data, orange when the catalog
  has fallen back to the hand-entered set, so illustrative numbers can never be mistaken
  for real ones.
- Accepts an uploaded nmap XML file as an alternative to the synthetic generator.
- Surfaces import warnings.
- New "Vulnerability data" tab cross-checking our computed CVSS scores against NVD's.

### Tests
16 → 128.

### Documentation
- `PROPOSAL.md` — the academic proposal.
- `docs/WALKTHROUGH.md` — module-by-module explanation with likely examiner questions.

---

## Initial demonstrator — 2026-09-22

First working version:

- `apg/cvss.py` — CVSS v3.1 base-score calculator from vector strings.
- `apg/model.py` — Host, Service, User, Vuln, Network.
- `apg/scoring.py` — CVSS to attacker-success probability.
- `apg/generator.py` — seeded synthetic enterprise network.
- `apg/infragraph.py` — knowledge graph.
- `apg/attackgraph.py` — derived attack graph with exploit and credential-reuse edges.
- `apg/paths.py` — k most probable attack paths via Yen's algorithm.
- `apg/chokepoints.py` — risk-weighted path participation and betweenness centrality.
- `apg/remediation.py` — patch ranking and the severity-first baseline comparison.
- `app.py` — Streamlit + PyVis dashboard.
- `scripts/run_demo.py`, `scripts/compare_seeds.py`.
- 16 tests.

The modelling assumptions documented in `docs/ARCHITECTURE.md` were established here:
exploit probability from the CVSS Exploitability sub-score, the integrity-impact foothold
rule, credential reuse, and the fixed-baseline evaluation design.
