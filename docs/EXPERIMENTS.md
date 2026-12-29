# Experiments and Evidence

This file is the single source of truth for every result quoted in the proposal, report,
README and defence slides. If a number appears anywhere else, it should come from here.

Code version: branch `feature/scalability-experiments` at commit `e51e37d`. The engine code is
unchanged since `c171606`; later commits add the real-scan evidence,
`scripts/reachability_check.py`, tests and documentation.

## 0. Five kinds of evidence — never merge them

| # | Evidence | Input | What it can show | What it cannot show |
|---|---|---|---|---|
| E1 | Synthetic demo (seed 7) | `generate_network(7)` | How the method behaves on one network | Anything general |
| E2 | Hand-built nmap fixtures | `tests/fixtures/*.xml` | The parser and importer handle realistic XML | Anything about a real host: **no host was scanned** to produce them |
| E3 | Real Metasploitable 2 scan | `evidence/real_scan/metasploitable-vulners.xml` | The pipeline runs end to end on genuine scanner output | Multi-hop paths, strategy comparison, enterprise accuracy |
| E4 | Multi-seed remediation comparison | 100 generated networks | How the strategies compare across many synthetic networks | Real-world breach reduction |
| E5 | Scalability experiment | 300 generated networks | Runtime and graph size at the tested scale | Unbounded or enterprise-scale performance |

The "one 8.8-rated patch breaks all five paths while severity-first breaks none" result
comes from **E2** (`tests/fixtures/lab_scan.xml`), a hand-built fixture. It must not be
described as real scan data.

## Feed snapshots (shared by all experiments)

| Feed | Snapshot | Count | File |
|---|---|---|---|
| NVD CVE records | fetched 2026-10-20 19:26 UTC | 70 CVEs (0 failed, 0 without CVSS v3) | `data/nvd_cves.json` |
| CISA KEV | catalogue 2026.10.21, fetched 2026-10-21 18:49 UTC | 1,754 entries; 62 of our 70 CVEs listed | `data/kev.json` |
| FIRST EPSS | fetched 2026-10-21 18:49 UTC | 70 scores | `data/epss.json` |

EPSS scores change daily. Re-fetching the feeds will change the EPSS-first rankings, so these
cached files are part of the experimental record and must not be overwritten before the
defence.

## Shared definitions

- **Edge probability (exploit):** `min(0.99, ExploitabilitySubscore / 3.9 × (1.25 if KEV))`.
  This is a modelling heuristic, not a calibrated probability.
- **Edge probability (credential reuse):** fixed at 0.5. Synthetic networks only.
- **Path probability:** product of edge probabilities, which assumes the steps are independent.
- **Path risk:** path probability × criticality of the target (1–10).
- **Baseline paths:** the top-k most probable simple paths (Yen's algorithm on −ln p) from
  `internet` to each crown jewel (criticality ≥ 8) on the unpatched network. Default k = 50.
- **Fixed-path residual risk:** sum over the baseline paths of (path probability with the plan's
  patches applied × criticality), reported as a percentage of the unpatched value.
- **Re-discovered risk:** after patching, rebuild the attack graph and search again from
  scratch. Sum over crown jewels of (probability of the best surviving path × criticality), as
  a percentage of the unpatched value. The planner does **not** optimise this metric.
- **Usable network:** a generated network with at least one path to a crown jewel. Networks
  without one are skipped because residual risk as a percentage of zero is undefined.
- **Strategies:**
  - *Graph-aware:* `greedy_plan`. Repeatedly picks the patch that most lowers fixed-path
    residual risk.
  - *CVSS-first:* `cvss_plan`. Highest CVSS base score first, over every finding in the network.
  - *EPSS-first:* `epss_plan`. Highest EPSS score first, over every finding in the network.

## E1 — Synthetic demo, seed 7

```
python -m scripts.run_demo
```

Default network: 30 workstations, vulnerability rate 0.35, 42 hosts. 150 baseline paths
(50 per crown jewel: db-01, db-02, dc-01).

| First patch | Strategy | CVSS | EPSS | Fixed-path residual | Paths broken |
|---|---|---:|---:|---:|---:|
| CVE-2022-22965 on app-03 | graph-aware | 9.8 | 0.9964 | 0.0% | 150/150 |
| CVE-2020-0796 on fileserver-01 | CVSS-first | 10.0 | 0.9981 | 23.9% | 115/150 |
| CVE-2022-26134 on app-01 | EPSS-first | 9.8 | 1.0000 | 100.0% | 0/150 |

Independent check: after patching CVE-2022-22965 on app-03 and rebuilding the graph, all three
crown jewels are unreachable. In this network app-03 is a genuine cut, not an artefact of
the 50-path limit.

Limitation: this is one network, and it was chosen for illustration. E4 is the general result.

## E2 — Hand-built nmap fixtures

```
python -m pytest tests/test_nmap_import.py -q
python -m scripts.import_scan tests/fixtures/lab_scan.xml --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=servers --zone 192.168.58.0/24=data
```

`lab_scan.xml`, `dmz_scan.xml` and `metasploitable.xml` were written by hand to mirror nmap
7.94 output. They test parsing, role inference, warnings, zone mapping and multi-vantage
merging. `tests/fixtures/metasploitable.xml` is a mock with no CVEs. It is **not** the real
scan in E3.

## E3 — Real Metasploitable 2 lab scan

Lab: VirtualBox, Kali Linux (192.168.56.101), Metasploitable 2 (192.168.56.102), host-only
network. Run on 20 October 2026.

```
# on Kali
nmap -sV --script vulners -oX metasploitable-vulners.xml 192.168.56.102
# in the project
python -m scripts.import_scan evidence\real_scan\metasploitable-vulners.xml --criticality 192.168.56.102=9
```

Saved output: `evidence/real_scan/import-output.txt`.

| Quantity | Value |
|---|---|
| Hosts up | 1 |
| Open TCP ports | 23 |
| CVE identifiers reported by nmap/vulners | 417 |
| CVEs in local catalogue (retained) | 1: CVE-2011-2523 (vsftpd 2.3.4 backdoor; EPSS 0.9618) |
| CVEs dropped (not in catalogue) | 416 |
| Inferred role | `db` (MySQL 3306 / PostgreSQL 5432 open) |
| Criticality | 9 (equal to the default for role `db`; also passed explicitly) |
| Attack graph | 2 nodes, 1 edge |
| Paths | 1: `internet → 192.168.56.102`, p = 0.990, risk = 8.91 |
| Best single patch | CVE-2011-2523 → residual 0.00, 1/1 paths broken |
| Strategy comparison at n = 1 | all three strategies identical (0.0%) |

Provenance recorded for the path step:
`[OBSERVED]` TCP/21 open → `[OBSERVED]` vsftpd 2.3.4 → `[CORRELATED]` CVE-2011-2523 via
vulners → `[INFERRED]` foothold → `[INFERRED]` p = 0.990.

What it shows: the full pipeline (parse → enrich → catalogue join → attack graph → path →
provenance → remediation) runs on genuine scanner output.

What it does not show:
- Multi-hop paths. There is one host and one edge.
- Any difference between strategies. Only one finding is modelled, so every strategy picks it.
- Exploitability. The exploit was not executed. The CVE is a version-based correlation.
- Role correctness. "db" is a port heuristic, and Metasploitable is a deliberately vulnerable
  general-purpose VM.

It also exposed a real limitation. Before CVE-2011-2523 was added to `data/cve_seeds.txt`,
none of the 417 identifiers were in the 69-CVE catalogue, so no attack edge was produced. The
416 dropped CVEs are reported as a warning. They are unknown to the model, not judged safe.

**O11 follow-up (27 Dec 2026).** SEVER now scores CVEs that NVD scores with CVSS v2 only
(`apg/cvss.py`, checked against ten published v2 scores) and `scripts/scan_coverage.py`
reports how many of a scan's CVEs are scored with v3, with v2, or still missing. On the
cached catalogue today: 417 reported, 1 scored (v3), 416 missing. The fetch that fills the
gap needs NVD access and has **not been run yet**; until it is, no coverage figure for v2
exists. v2 and v3 scores are on different scales: probabilities divide each exploitability
subscore by its own maximum (10.0 and 3.9), and CVSS-first orders mixed findings by their
published base scores, which mixes two scales that were never calibrated against each other.

## E3b — Two-machine lab (O10), run on 29 December 2026

Procedure: [`LAB.md`](LAB.md). Files and run record: `evidence/lab2/`. Two Metasploitable 2 machines
in two subnets; Kali reaches the inner one only through the outer one.

| | Result |
|---|---|
| Before the pivot | Kali finds no host in 192.168.57.0/24 (100% ping loss, 0 hosts up) |
| CVEs reported | 692 distinct (456 scored with CVSS v3, 236 with v2, 20 without EPSS) |
| Attack graph | 3 nodes, 2 edges, one path: internet → VM1 → VM2 |
| SEVER-Cut, CVE patches | 337, all on VM1 = 7 service upgrades |

**Plans by kind of fix** (`scripts/plan_fixes.py`; every plan checked by rebuilding the graph).
Downtime cost: an upgrade on VM1 (criticality 4) costs 2, a rule 1.

| Allowed | Only the public web site is needed | The web server also needs MySQL on VM2 |
|---|---|---|
| Upgrades only | 7 changes, downtime 14 | 7 changes, downtime 14 |
| Rules only | **1 change, downtime 1** (VM2 accepts nothing from the DMZ) | impossible: MySQL is vulnerable and must stay open |
| Upgrades + rules | 1 change, downtime 1 | **2 changes, downtime 3** (VM1 accepts only port 80; upgrade the web server) |

For comparison, the KEV-or-EPSS-then-CVSS filter of Shimizu and Hashimoto (2026) marks 68 of VM1's
692 CVEs as urgent, spread over all 7 services, so it does not shorten the upgrade list here.

The rule also closes services the scan reports without any CVE (16 on VM1, one of them a root shell),
which upgrades chosen by CVE do not touch.

**Closed loop: the rule applied on VM2, then scanned again** (29 Dec, 04:54 to 05:14; LAB.md, step 8b).
The predictions were written down before the scans.

| Scan of VM2 through VM1 | Predicted | Open ports | Path in SEVER |
|---|---|---:|---|
| `scan-c0-before.xml` | path open | 23 | internet → VM1 → VM2, p 0.980 |
| `scan-c1-blocked.xml`: VM2 drops everything from VM1 | path closed | 0 (1000 filtered) | none |
| `scan-c2-mysql.xml`: the same, but MySQL allowed | path open, through MySQL | 1 (3306) | internet → VM1 → VM2, now by CVE-2008-0226 on MySQL |

The third scan is also the control: MySQL answered through the same route, so the second scan was
blocked by the rule and not by a broken connection. With MySQL needed, SEVER finds that no rule can
finish the job and asks for one more change, the MySQL upgrade on VM2. That upgrade was not done:
Metasploitable 2 has no current package for it.

What this shows: reachability changed as predicted. No exploit was run, so the steps themselves stay
modelled. The `vulners` data also moved: three hours after scan B, the same OpenSSH on VM2 had 34 more
CVEs (CVE-2026-…), 726 distinct in all. They are not in our catalogue and are reported as dropped;
OpenSSH was already on the upgrade list, so no plan changes. Scan results need a date.

## E4 — Multi-seed remediation comparison

```
python -m scripts.compare_seeds --seeds 100
python -m scripts.reachability_check --seeds 100
```

Parameters: seeds 0–99; 30 workstations; vulnerability rate 0.35; k = 50 paths per crown
jewel; patch budget n = 5. Results are deterministic: identical output under different
`PYTHONHASHSEED` values. 71 networks usable; 29 skipped (no path to a crown jewel).

### E4a — Fixed-path residual risk (the metric the planner optimises)

| Patches | Graph-aware | CVSS-first | EPSS-first |
|---:|---:|---:|---:|
| 1 | 5.6% | 58.1% | 97.7% |
| 2 | 0.4% | 36.2% | 82.4% |
| 3 | 0.0% | 18.6% | 60.4% |
| 4 | 0.0% | 10.6% | 43.7% |
| 5 | 0.0% | 5.1% | 31.4% |

After 5 patches, graph-aware was less than or equal to CVSS-first in 71/71 networks, to
EPSS-first in 71/71, and to both in 71/71.

### E4b — Re-discovered risk and reachability (a metric the planner does not optimise)

| Strategy | Patches | Fixed-path residual | Re-discovered risk | Crown jewels still reachable (of 3) |
|---|---:|---:|---:|---:|
| Graph-aware | 1 | 5.6% | 22.4% | 0.76 |
| Graph-aware | 5 | 0.0% | 0.0% | 0.00 |
| CVSS-first | 1 | 58.1% | 93.6% | 2.92 |
| CVSS-first | 5 | 5.1% | 20.7% | 0.68 |
| EPSS-first | 1 | 97.7% | 99.9% | 3.00 |
| EPSS-first | 5 | 31.4% | 67.8% | 2.20 |

Networks with **every** crown jewel unreachable after 5 patches: graph-aware 71/71,
CVSS-first 55/71, EPSS-first 19/71.

### Interpretation

1. E4a is partly expected by design: the greedy planner minimises exactly the quantity it is
   scored on.
2. E4b is the stronger result. Measured by rebuilding the graph rather than by the fixed path
   set, five graph-aware patches disconnected every crown jewel in all 71 networks. The
   score-only baselines did so in 55 and 19.
3. The fixed-path metric understates residual risk after a single patch: 5.6% fixed-path
   versus 22.4% re-discovered. The top-50 paths concentrate around one chokepoint, so
   alternative routes are not in the retained set. Fixed-path "0%" after one patch must
   therefore not be read as "the crown jewels are cut off".
4. EPSS-first performs worst because it ranks findings anywhere in the network, many of them
   on hosts that no retained path uses. This says nothing about EPSS as a predictor of
   exploitation. EPSS answers a different question.
5. All of this is within our generator and modelling assumptions. It is not evidence of
   real-world breach reduction.

Earlier figures: a 30-seed run (23 usable networks) gave 5.8 / 1.0 / 0.0 / 0.0 / 0.0% for
graph-aware, 56.2 / 37.1 / 13.3 / 4.5 / 2.8% for CVSS-first and 97.4 / 83.6 / 58.5 / 39.9 /
32.2% for EPSS-first. Its conclusions are the same, but quote the 100-seed run.

## E5 — Scalability and vulnerability density

```
python -m scripts.scale_experiment --seeds 20
python -m scripts.hardening_experiment --seeds 100
python -m scripts.hardening_experiment --scale --seeds 20
python -m scripts.mixed_experiment --seeds 100
python -m scripts.mixed_experiment --stronger --seeds 100
python -m scripts.mixed_experiment --scale
python paper/figs_mixed.py
python -m scripts.lateral_experiment          # needs requirements-research.txt
```

Parameters: workstations ∈ {10, 30, 60, 100, 200}; vulnerability rate ∈ {0.20, 0.35, 0.50};
20 seeds per configuration (300 networks); k = 50 (maximum 150 retained paths); graph-aware
plan of 5 patches (default `--patches 5`), of which "Risk after 1 patch" reports the first
step. Total hosts = workstations + 12 servers.

Timing columns: *Graph ms* is attack-graph construction; *Path ms* is path discovery for
all crown jewels; *Remed ms* is the 5-patch greedy plan (zero for networks with no path,
which are included in the mean); *Total ms* is end to end including network generation.

The structural columns (hosts, edges, paths, risk after one patch, usable networks) are
deterministic. They were reproduced exactly on a second machine. Timings depend on hardware
and vary between runs.

Timings below: team laptop, Windows, Python 3.12.10, 13th Gen Intel(R) Core(TM) i3-1315U, run on
22 October 2026.

| Workstations | Vuln. rate | Mean hosts | Mean edges | Mean paths | Graph ms | Path ms | Remed. ms | Total ms | Risk after 1 patch | Usable |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 0.20 | 22 | 174.9 | 64.1 | 0.88 | 10.36 | 4.96 | 16.64 | 2.8% | 9/20 |
| 10 | 0.35 | 22 | 222.1 | 112.5 | 1.09 | 19.29 | 15.68 | 36.69 | 7.4% | 15/20 |
| 10 | 0.50 | 22 | 270.1 | 135.0 | 1.53 | 22.87 | 29.11 | 54.23 | 22.8% | 18/20 |
| 30 | 0.20 | 42 | 676.7 | 62.5 | 2.88 | 19.61 | 8.24 | 31.21 | 2.5% | 9/20 |
| 30 | 0.35 | 42 | 940.8 | 112.5 | 4.32 | 40.41 | 27.22 | 72.63 | 7.2% | 15/20 |
| 30 | 0.50 | 42 | 1,153.5 | 135.0 | 5.36 | 48.37 | 37.85 | 92.36 | 23.0% | 18/20 |
| 60 | 0.20 | 72 | 1,953.5 | 57.5 | 8.11 | 35.96 | 11.25 | 55.85 | 3.8% | 8/20 |
| 60 | 0.35 | 72 | 2,835.8 | 107.5 | 12.87 | 67.85 | 36.90 | 118.48 | 8.7% | 15/20 |
| 60 | 0.50 | 72 | 3,620.4 | 135.0 | 16.99 | 90.81 | 44.09 | 152.74 | 23.2% | 18/20 |
| 100 | 0.20 | 112 | 4,785.8 | 65.0 | 20.79 | 70.65 | 18.34 | 110.52 | 3.6% | 9/20 |
| 100 | 0.35 | 112 | 6,980.1 | 110.0 | 32.43 | 140.55 | 47.59 | 221.52 | 8.1% | 15/20 |
| 100 | 0.50 | 112 | 9,009.1 | 135.0 | 54.81 | 179.30 | 51.24 | 286.58 | 23.8% | 18/20 |
| 200 | 0.20 | 212 | 16,476.1 | 65.0 | 90.33 | 181.47 | 28.60 | 302.30 | 2.6% | 9/20 |
| 200 | 0.35 | 212 | 25,056.9 | 110.0 | 159.74 | 354.59 | 48.22 | 564.04 | 9.3% | 15/20 |
| 200 | 0.50 | 212 | 33,010.2 | 135.0 | 250.73 | 341.64 | 48.84 | 642.85 | 23.5% | 18/20 |

Denominators: "Risk after 1 patch" averages over usable networks only. The other columns
average over all 20 networks in the configuration, so mean paths and mean remediation time
include networks that had no path at all.

On a 2-core cloud Linux container (Python 3.13, NetworkX 3.7), the same command gave a total
of 1,180 ms at 200 / 0.50. The structural columns were identical.

### Interpretation

- Cost grows with network size and vulnerability density, mainly through attack-graph edges
  (about 33,000 at the largest setting). Timings are not perfectly monotonic because each
  configuration generates different graphs.
- At the largest tested setting (212 hosts, about 33,010 edges), mean end-to-end analysis
  stayed under about 1.2 s on both machines. This shows practicality at the tested scale
  **with the path cap**. It does not show unbounded enterprise-scale performance, and it is
  not compared against other tools.
- Mean paths plateau at 135 because of the cap (k = 50 × 3 crown jewels). The cap is what
  keeps path discovery and remediation time bounded.
- At vulnerability rate 0.50, one graph-aware patch leaves about 23% fixed-path residual risk,
  compared with about 3–9% at lower densities. A plausible model-level reading is that denser
  vulnerability creates more alternative routes, so a single patch removes less. This is
  an observation about our generator, not a general law.

### E5b — Faster graph construction (Phase 4, 27 Dec 2026)

Graph construction, not planning, was the bottleneck at scale (7–9 s at 1,012 hosts). It
built one identical attack option per source host. `derive_attack_graph` now builds each
option once and shares it, tracks each edge's best probability as it goes, and adds edges in
bulk. `tests/test_attackgraph_build.py` keeps the old code verbatim and checks the new graph
is identical, edge order and option order included, with and without patches and credential
controls. Result (`docs/results/phase4_graph_build.txt`): 1.7–1.9× faster from 212 hosts up
(measured while another job shared the two cores); 8.1 s → 3.6 s at 1,012 hosts measured alone.
No experiment number changes.

What is left: the graph has about 580,000 edges at 1,012 hosts because every workstation
can reach every other one, and inserting them into networkx is now most of the time. The
next step named in the proposal, zone aggregation (one node for hosts that are identical to
the attacker: same zone, services, CVEs and identity relations), removes that: see E5c.

### E5c — Host classes: the exact cut without the full graph (Phase 4, 27 Dec 2026)

`python -m scripts.aggregate_scale` → `docs/results/E5c_aggregate.txt`. `apg/aggregate.py` groups
hosts an attacker cannot tell apart, computes the minimum cut on one host per group with each
fix priced for the whole group, and expands the answer back to every host. The proof that this
is the same cut is in the module docstring. It rests on one fact: the minimum cut closest to the
internet is unique, so interchangeable hosts are always treated alike.

| Hosts | Groups | Edges, full graph | Edges, groups | Full graph | Groups | Same fixes |
|---:|---:|---:|---:|---:|---:|---:|
| 42 | 22 | 851 | 263 | 4 ms | 2.7 ms | 5/5 |
| 212 | 26 | 24,722 | 369 | 108 ms | 3.2 ms | 5/5 |
| 512 | 27 | 147,143 | 421 | 1,058 ms | 4.7 ms | 5/5 |
| 1,012 | 26 | 583,443 | 405 | 5,672 ms | 6.1 ms | 5/5 |
| 10,012 | 27 | not built | 418 | — | 218 ms | — |
| 50,012 | 27 | not built | 422 | — | 1,037 ms | — |

Five networks per row, rate 0.35; time = build the graph + minimum cut. `tests/test_aggregate.py`
also compares the two fix by fix on 250 random networks of cloned hosts, for three credential
settings and two cost models.

Limitations: our generator uses few host templates, so its networks compress unusually well. A
real estate has more variety, hence more groups and a smaller gain. Budgets below the minimum
cut still use the full graph, because fixing only some hosts of a group breaks the symmetry.

## E6 — SEVER-Cut: exact minimum cut vs the top-50 greedy planner

Added after the defence, in response to the jury's questions on bottleneck definition,
algorithm and complexity. Method, proofs and full tables: [`ALGORITHM.md`](ALGORITHM.md).
Raw output: `docs/results/E6_0.35.txt`, `E6_0.5.txt`, `E6d_scale.txt`, `tiebreak.txt`.

```
python -m scripts.hardening_experiment --seeds 100
python -m scripts.hardening_experiment --seeds 100 --vuln-rate 0.5
python -m scripts.hardening_experiment --scale --seeds 20
```

Parameters: seeds 0–99, 30 workstations, rates 0.35 and 0.50, 300 Monte Carlo worlds per
network (seeded, shared across plans), brute force wherever it needs at most 60,000 subsets
(this covered every budgeted case). All metrics are computed on the rebuilt graph.

| | SEVER-Cut | Top-50 greedy | Route-count | CVSS-first | EPSS-first |
|---|---:|---:|---:|---:|---:|
| Fixes to cut every jewel off, mean (rate 0.35) | **1.28** (minimal) | 1.35 | 1.41 | 4.25 | 9.49 |
| Fixes to cut every jewel off, mean (rate 0.50) | **1.67** (minimal) | 1.90 | 2.01 | 5.49 | 14.41 |
| Best-route risk left after 1 / 2 fixes (rate 0.35) | **19.4 / 2.1%** | 22.4 / 6.4% | 25.5 / 7.1% | 93.6 / 81.7% | 99.9 / 95.7% |
| Best-route risk left after 1 / 2 fixes (rate 0.50) | **44.0 / 7.8%** | 52.0 / 17.5% | 51.9 / 26.8% | 99.2 / 88.6% | 99.8 / 99.2% |
| Expected loss left (MC) after 1 / 2 fixes (rate 0.35) | **22.7 / 2.1%** | 23.9 / 7.4% | 27.5 / 8.3% | 94.7 / 85.1% | 100.0 / 96.4% |
| Brute-force optimal, budget 1 (rate 0.35 / 0.50) | **18/18, 45/45** | 6/18, 7/45 | — | — | — |
| Planning time, 212 hosts, rate 0.50 | **70 ms** | 381 ms | — | — | — |

**Route-count (O11 baseline, added 27 Dec 2026).** Ranks every finding by how many of the
retained routes (top 50 per crown jewel) it breaks on its own, once, without weights or
re-ranking (`apg/remediation.py: route_count_order`). It asks the question CVSS and EPSS
ignore, "where does this sit?", in the simplest way. Reading: most of the gap between
score-only orderings and SEVER-Cut is closed by using the graph at all (route-count needs
1.41 fixes against CVSS-first's 4.25); SEVER-Cut's remaining edge over route-count is
smaller but consistent: 9–17% fewer fixes (1.28 vs 1.41; 1.67 vs 2.01), and 5–19 points less
risk left after one or two fixes. Adding the row changed no other number in these tables.

**Correction (27 Dec 2026): which minimum cut is returned.** Several sets of fixes can be equally
cheap. Our documents said SEVER-Cut returns the one closest to the internet, but the code used
`networkx.minimum_cut`, which returns the one closest to the crown jewels. The code now does what
the documents say, and among equally cheap sets it first prefers fewer fixes. The number of fixes
(E6a) is unchanged in every network. The fixes themselves change in 14 of 71 networks at rate 0.35
and 13 of 82 at rate 0.50. With two fixes the planner is slightly better (2.2 → 2.1% and 8.1 → 7.8%
risk left; brute-force optimal in 11 of 12 cases instead of 9). Two results changed more, and
earlier figures for them should no longer be quoted: the downtime saving (E6e, 15–18% → 5–7%) and
planning on the scan alone (E7c, 44% → 20% of networks left open).

### E6t — Tie-break check (Phase 4)

`python -m scripts.tiebreak_check --seeds 100 --draws 10` → `docs/results/tiebreak.txt`
(and `--vuln-rate 0.5` → `tiebreak_0.5.txt`).
Each network is re-planned 10 times with its attack graph built in a random node, edge and
option order and every finding given a random tie-break rank; metrics on the original graph.
71 networks at rate 0.35 and 82 at rate 0.50.

| Strategy | Fixes to cut off, rate 0.35: default → 10 random orders | networks that change | rate 0.50: default → random | networks that change |
|---|---:|---:|---:|---:|
| SEVER-Cut | 1.28 → 1.28 | **0/71** | 1.67 → 1.67 | **0/82** |
| Top-50 greedy | 1.35 → 1.62–2.14 | 9/71 | 1.90 → 1.96–2.85 | 15/82 |
| Route-count | 1.41 → 1.45–1.49 | 7/71 | 2.01 → 2.05–2.12 | 16/82 |
| CVSS-first | 4.25 → 8.20–9.24 | 68/71 | 5.49 → 13.37–15.28 | 81/82 |
| EPSS-first | 9.49 → 9.97–10.41 | 22/71 | 14.41 → 14.95–15.29 | 14/82 |

Ranges are the lowest and highest mean over the 10 orders. In some order the greedy planner never
cut every jewel off in 3 networks (rate 0.35) and 7 (rate 0.50); its means leave those out, so they
understate it.

Reading: SEVER-Cut's results do not depend on tie order at all (also after 1 and 2 fixes).
The baselines' do, and the default order (ties broken by host name) **flatters** them on this
metric: CVSS-first needs two to three times as many fixes when equal scores are ordered at
random, because host names happen to list servers near the crown jewels first. The published
baseline figures are therefore optimistic for the baselines; the comparison's direction holds
in every order. After 1 fix, CVSS-first's risk left is 87.3–92.4% at random against 93.6% by
default, so the effect is not one-sided on every metric; see the file for all three metrics.

Limitations: exact only under the model's OR-semantics; generated networks only; budget
counted in fixes of cost 1; timings from the development sandbox CPU, planning step only.

## E7 — Predicting credential steps a scan cannot see (O12)

Design and discussion: [`O12_LATERAL.md`](O12_LATERAL.md). Command:
`python -m scripts.lateral_experiment` (about 12 minutes; needs `requirements-research.txt`).
Output: `docs/results/E7_lateral.txt`. Train networks 0–59, validation 60–79, test 80–199;
30 workstations, vulnerability rate 0.35; clue noise 0.05.

**E7a — prediction quality** (120 test networks, 1,346 candidate pairs each, base rate 0.146)

| Clue strength | Role prior AUC-PR | Logistic regression AUC-PR | GraphSAGE AUC-PR | R-GCN AUC-PR | GraphSAGE / R-GCN ROC-AUC | GraphSAGE / R-GCN R-precision |
|---:|---:|---:|---:|---:|---:|---:|
| 0 (default generator) | 0.453 | 0.500 | **0.519** | 0.512 | 0.768 / 0.757 | 0.451 / 0.446 |
| 0.25 | 0.453 | 0.561 | **0.581** | 0.580 | 0.815 / 0.814 | 0.532 / 0.532 |
| 0.50 | 0.453 | 0.672 | 0.701 | **0.702** | 0.878 / 0.880 | 0.645 / 0.646 |
| 0.75 | 0.453 | 0.797 | 0.831 | **0.835** | 0.939 / 0.942 | 0.768 / 0.766 |
| 0.90 | 0.453 | 0.868 | **0.900** | **0.900** | 0.975 / 0.975 | 0.823 / 0.822 |

Precision in each network's top 20 pairs (P@20) is 0.996–1.000 for every model at every
clue strength: the easiest true steps are found by all of them, so P@20 does not separate
the models; R-precision (top |true| pairs) and AUC-PR do.

**E7b — size generalisation** (clue 0.75; trained on 30 workstations; 40 test networks each)

| Test networks | Base rate | Role prior AUC-PR / ROC | Logistic AUC-PR / ROC | GraphSAGE AUC-PR / ROC | R-GCN AUC-PR / ROC |
|---|---:|---:|---:|---:|---:|
| 30 workstations (42 hosts) | 0.145 | 0.454 / 0.762 | 0.763 / 0.916 | 0.790 / 0.935 | **0.794 / 0.940** |
| 100 workstations (112 hosts) | 0.055 | 0.336 / 0.699 | 0.588 / 0.892 | 0.612 / **0.909** | **0.623** / 0.895 |

**E7c — what it does to the fixes (attacker starts on the internet).** SEVER-Cut planned on
each graph, judged on the true graph (79 of the 120 test networks have a crown jewel reachable).
"Thresholded" keeps predicted steps with score ≥ τ (best F1 on validation); "weighted" keeps
every candidate with probability 0.5 × score. Last column: the proposal's question, does the
first fix in the plan match the first fix planned on the true graph?

| Planned on (clue 0 / clue 0.75) | All jewels cut off | Risk left | Risk left, best 1 fix | best 2 fixes | First fix = oracle's |
|---|---:|---:|---:|---:|---:|
| True graph (oracle) | 79/79 | 0.0% | 20.0% | 2.5% | 79/79 |
| Scan only (SEVER without session data) | **63/79** | **17.8%** | **29.2%** | **18.7%** | **62/79** |
| Every candidate assumed real | 79/79 | 0.0% | 20.2% | 2.5% | 77/79 |
| Role prior, thresholded | 79/79 | 0.0% | 20.2% | 2.5% | 77/79 |
| Logistic regression, thresholded | 79/79 | 0.0% | 20.5% / 20.0% | 2.6% / 2.5% | 77/79 |
| GraphSAGE, thresholded | 79/79 / 78/79 | 0.0% / 0.8% | 20.2% / 20.0% | 2.5% | 77/79 / 76/79 |
| R-GCN, thresholded | 79/79 | 0.0% | 20.2% / 20.0% | 2.5% | 77/79 |
| GraphSAGE or R-GCN, weighted | 79/79 | 0.0% | 20.2% / 20.0% | 2.5% | 77/79 |

Mean fixes in the full cut: 1.30 for every row except scan only (1.06) and GraphSAGE
thresholded at clue 0.75 (1.29). From the internet, the cheapest cut sits at the perimeter, so
knowing the sessions barely matters once credential steps are modelled at all. Without them, 16
of 79 networks (20%) stay open and the first fix differs from the oracle's in 17 of 79.

**E7e — assume breach.** One workstation per network is already phished (fixed per seed;
no fix removes it). Fixes are patches and *credential hygiene on a host* (tiering / LAPS: no
reusable admin session left on it), cost 1 each. The top share f of candidate steps by score is
added to the scan graph; the exact cut is judged on the true graph (all 120 test networks).

| Planned on | All jewels cut off | Mean fixes | Risk left |
|---|---:|---:|---:|
| True graph (oracle) | 120/120 | 3.42 | 0.0% |
| Scan only | **1/120** | 1.92 | **63.7%** |
| Every candidate assumed real | 120/120 | **22.14** | 0.0% |
| Role prior, top 10% (either clue) | 117/120 | 5.92 | 1.0% |
| Role prior, top 15% (either clue) | **120/120** | **5.93** | 0.0% |
| GraphSAGE, top 15%, clue 0 / 0.75 | 17/120 / 84/120 | 4.64 / 3.72 | 40.7% / 14.9% |
| GraphSAGE, top 70%, clue 0 / 0.75 | 17/120 / 120/120 | 4.64 / 5.93 | 40.7% / 0.0% |
| R-GCN, top 15%, clue 0 / 0.75 | 17/120 / 91/120 | 4.64 / 3.89 | 40.7% / 11.0% |
| R-GCN, top 40%, clue 0 / 0.75 | 17/120 / **120/120** | 4.67 / **5.79** | 40.6% / 0.0% |
| R-GCN, top 70%, clue 0 / 0.75 | 50/120 / 120/120 | 5.58 / 5.84 | 25.2% / 0.0% |
| Logistic regression, top 70%, clue 0 / 0.75 | 17/120 / 77/120 | 3.20 / 8.27 | 43.7% / 13.7% |

![Assume breach: safety and cost against the share of predicted steps included](results/E7e_assume_breach.png)

Reading: after a breach, ignoring credential steps fails almost everywhere, and assuming all of
them costs 6.5× the fixes the true sessions need. The role prior's top 15% is safe on every
network at 1.7× the oracle's fixes. Without a clue, the learned models rank pairs better on
average (E7a) yet plan worse: they miss a few steps that lie on the only routes to a crown
jewel, and one missed step is enough. With a strong clue (0.75), R-GCN is the first learned
model to match the role prior's safety, at 40% of candidates and slightly fewer fixes (5.79 vs
5.93). Average link-prediction accuracy is still the wrong target for defence planning.
Full grid: `docs/results/E7_lateral.txt`.

**Reproducibility note (27 Dec 2026).** E7a and E7b are unaffected by the cut correction described
under E6; E7c and E7e were rerun with it. How many networks a plan made on an *incomplete* graph
protects depends on which of several equal minimum cuts it picks, so those rows moved (scan only,
E7c: 44 → 63 of 79; learned models, E7e: mostly down). The rows planned on complete information,
the role prior's top 15% and the ordering of the methods did not. The learned models' rows also
shift by a few networks between JAX versions; `requirements-research.txt` pins the ones used.

Limitations: synthetic networks; the clue is one idealised feature; predicted-step probability
0.5 × p̂ is our choice; one breach point per network; hygiene priced like a patch.

## E8 — Upgrades, firewall rules and session changes in one exact plan (29 Dec 2026)

`apg/mixed.py`, `scripts/mixed_experiment.py`. Raw output: `docs/results/E8_*.txt`, `E8e_*.txt`,
`E8d_scale.txt`. 100 seeds per setting; networks with no route are left out. Intervals are 95%
confidence intervals over networks. *Looseness* says how open the inside firewall is: 0 is the
generator's own tight policy, 1 is flat inside. A rule means "only needed traffic"; what is needed
is an assumption (`GENERATOR_NEEDS`). Every plan was checked by rebuilding the attack graph.

**E8a — Does adding firewall rules help? Only if the inside firewall is loose.**
Changes needed, upgrades only → upgrades + rules:

| Looseness | Rate 0.35 | Saving | Rate 0.50 | Saving |
|---|---|---|---|---|
| 0 (tight) | 1.28 → 1.28 | 0.00 ± 0.00 | 1.67 → 1.66 | 0.01 ± 0.02 |
| 0.25 | 2.25 → 1.85 | 0.40 ± 0.13 | 3.30 → 2.43 | 0.88 ± 0.21 |
| 0.50 | 2.63 → 2.18 | 0.45 ± 0.13 | 3.60 → 2.71 | 0.89 ± 0.18 |
| 0.75 | 2.68 → 2.29 | 0.39 ± 0.12 | 3.62 → 2.83 | 0.79 ± 0.16 |
| 1 (flat) | 2.68 → 2.34 | 0.34 ± 0.12 | 3.62 → 2.88 | 0.74 ± 0.15 |

Rules alone close every route in 1–32% of networks, because needed ports stay open. Session changes
add almost nothing on top (at most 0.04 changes).

**E8b — The saving depends on what a zone-wide rule costs** (looseness 0.5, downtime cost):

| Assumption | Saving, rate 0.35 | Saving, rate 0.50 |
|---|---:|---:|
| Default: any rule costs 1 | 17.3% | 23.7% |
| A rule for a whole zone costs 2 | 3.7% | 7.2% |
| A rule for a whole zone costs 4, or only single-host rules exist | 1.8% | 0.8% |
| No traffic is needed | 63.2% | 72.4% |
| All allowed traffic is needed | 0.0% | 0.0% |

So the claim is conditional: rules help when the inside is loosely segmented **and** one rule can
protect a whole zone for about the effort of one upgrade.

**E8c, E8e — Risk removed by the first k changes, RR(k)** (rate 0.50, looseness 0.5, 99 networks,
300 Monte Carlo worlds; the measure used by CAPG-v2, Issa et al. 2026):

| Strategy | k = 1 | k = 2 | k = 3 | k = 5 | Changes to close all | After clean-up | Exact minimum |
|---|---:|---:|---:|---:|---:|---:|---:|
| SEVER, upgrades + rules | 19.9 ± 5.2 | **66.0 ± 5.7** | **95.4 ± 2.6** | **100.0** | **2.71** | 2.71 | 99/99 |
| Greedy on expected loss, upgrades + rules | **25.3 ± 4.6** | 49.0 ± 4.7 | 63.6 ± 4.5 | 75.0 ± 4.9 | 7.45 | 4.31 | 47/99 |
| Greedy on best route, upgrades + rules | 21.4 ± 4.8 | 48.4 ± 5.2 | 63.9 ± 4.5 | 78.8 ± 3.7 | 6.76 | 5.86 | 17/99 |
| SEVER, upgrades only | 4.2 ± 3.5 | 21.4 ± 7.1 | 53.0 ± 9.3 | 96.0 ± 3.6 | 3.60 | 3.60 | 99/99 |
| Greedy on expected loss, upgrades only | 13.9 ± 3.4 | 21.1 ± 4.7 | 28.6 ± 5.8 | 48.0 ± 7.6 | 9.62 | 5.14 | 81/99 |
| CVSS-first, only findings on a route | 2.3 ± 2.2 | 6.2 ± 4.1 | 9.9 ± 4.9 | 14.1 ± 5.8 | 20.25 | 3.75 | 96/99 |
| KEV-first | 2.8 ± 2.3 | 8.4 ± 4.5 | 10.1 ± 4.9 | 13.0 ± 5.5 | – | – | – |
| CVSS-first | 2.3 ± 2.2 | 6.2 ± 4.1 | 9.9 ± 4.9 | 14.1 ± 5.8 | – | – | – |
| EPSS-first | 0.0 ± 0.0 | 0.4 ± 0.5 | 2.0 ± 2.2 | 3.1 ± 3.0 | – | – | – |

![Risk removed, and saving from rules](results/E8_mixed_fixes.png)

Reading, including what does not favour us:
- **For a single change, greedy is as good or better.** SEVER wins from the second change on, because
  it aims at closing every route, and half a cut can remove little.
- **For upgrades alone, exactness matters less than it seems.** The two simple lists we tried, once
  unnecessary items are dropped, reach the exact minimum in 81 and 96 of 99 networks. With rules
  allowed, the better greedy planner does so in 47 of 99. The exact method earns its place in the
  mixed problem.
- SEVER plans on the same model that judges it. Expected loss is not what it optimises, but it uses
  the same steps and probabilities. This is not evidence about real attacks.
- The greedy planner is our own implementation of the kind of method Babenko et al. (2026) describe,
  not their code. It sees 100 sampled worlds, never the 300 used for judging.
- KEV-first and the KEV+EPSS+CVSS chain (Shimizu and Hashimoto 2026) cannot show their strength here:
  99–100% of the generator's findings pass that filter, because its catalogue is mostly KEV.

**E8d — Time of the integer program** (rate 0.50, median of 5 networks): 42 hosts 11 ms; 1,276 hosts
0.3 s; 6,376 hosts 4.7 s; 12,751 hosts 25 s. Peak memory of the whole process, one network each:
89 MB, 133 MB (1,276 hosts) and 574 MB (12,751 hosts).

## Reproducing everything

```cmd
cd "C:\Users\Nazia Kashif\Desktop\Rayyan\fyp\fypgithub"
.venv\Scripts\activate.bat
python -m pytest -q
python -m scripts.run_demo
python -m scripts.compare_seeds --seeds 100
python -m scripts.reachability_check --seeds 100
python -m scripts.scale_experiment --seeds 20
python -m scripts.hardening_experiment --seeds 100
python -m scripts.hardening_experiment --scale --seeds 20
python -m scripts.import_scan evidence\real_scan\metasploitable-vulners.xml --criticality 192.168.56.102=9
```

Do not run `scripts.fetch_feeds` before the defence. It would replace the snapshots above.
