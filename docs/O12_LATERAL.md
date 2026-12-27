# O12 — Credential steps a scan cannot see

**Status:** built and measured on synthetic networks (E7). Not yet tried on a real network.

## 1. The problem

SEVER builds its attack graph from what an Nmap scan sees: hosts, open ports, product
versions, CVEs. Two kinds of attacker step come out of that:

* **exploit** — a vulnerable service reachable through the firewall;
* **credential reuse** — an admin logged on to host *u* leaves a reusable session there;
  an attacker who takes *u* can use it on any host *v* where that admin has rights and an
  admin port (445 SMB, 3389 RDP) is reachable.

A scan cannot see the second kind. It shows that *v* has port 445 open; it does not show who
logs on to *u*. In a real deployment those facts come from Active Directory (BloodHound-style
session collection), and many teams do not have them. Today SEVER's synthetic networks carry
the sessions as ground truth, so the planner has always been given information a scan-only
user would not have.

**Question.** Using only what a scan can see, can we predict which possible credential steps
are real, and does planning on the predicted graph give the right fixes?

## 2. Why this is not already done

Graph neural networks on authentication logs detect lateral movement *after it happens*
(Euler — King & Huang, ACM TOPS 2023; Jbeil — Khoury et al., IEEE S&P 2024; Bowman et al.,
RAID 2020). Goel et al. (arXiv 2505.11710) use a GNN to approximate a dynamic-programming
defence on Active Directory attack graphs, where the sessions are known. O12 is different:
it predicts *possible* credential steps from scan data alone, before any attack, and asks
whether the predictions change the planner's choice of fixes. We found no prior work that
measures that downstream effect.

## 3. Design

**Pairs.** For each network every ordered pair (*u*, *v*) where *v* exposes an admin port
reachable from *u*'s zone is a candidate (`candidate_pairs`). Label 1 if the true attack graph
has a credential step *u → v* (`true_cred_edges`). All true steps are candidates (tested).
30-workstation networks: 1,346 candidates, about 197 true (base rate 0.146).

**Features** (scan-visible only, `scan_view` strips sessions and rights): role and zone
one-hot, open-port multi-hot, CVE count; pair feature = same-zone flag. The proposal also
lists the operating system. The generator assigns no OS separately from role and services, so
in synthetic data an OS feature would repeat information the model already has; it belongs in
the feature set once real scans (nmap's OS guess, kept by `apg/nmap_import.py`) are used.

**The clue.** In the default generator, which host an admin logs on to is chosen at random,
so no scan feature can reveal it: prediction is capped by design. Real networks leak hints
(WinRM 5985 open on admin jump hosts, management agents, naming). The generator therefore takes
an optional `admin_signal` *s*: each non-DMZ host that holds an admin session gets WinRM with
probability *s*, every other non-DMZ host with probability `admin_noise` (0.05). With *s* = 0
the generator is byte-identical to before (regression-tested on recorded hashes), and the clue
never changes the attack graph, only what the scan sees (tested). Sweeping *s* turns "can we
predict it?" into "how much signal does prediction need?".

**Models.**

| Model | What it learns |
|---|---|
| Role prior | rate of true steps per (role of *u*, role of *v*) in training |
| Logistic regression | on [features of *u*, features of *v*, same-zone] |
| GraphSAGE (JAX) | 2 layers, mean aggregation over in- and out-neighbours of the scan-derived reachability graph, MLP decoder on [h_u, h_v, pair features]; best epoch by validation AUC-PR |
| R-GCN (JAX) | the same, but one weight matrix per relation and direction, where the relation is the class of service *u* can reach on *v*: admin, web, database, directory, other (Schlichtkrull et al., 2018) |

**Splits by network, never by pair:** seeds 0–59 train, 60–79 validation (early stopping,
threshold τ by best F1), 80–199 test. Metrics: AUC-PR (the main one; random = base rate),
ROC-AUC, R-precision and precision@20 per network, Brier.

**Downstream (the part that matters to SEVER).** For each test network plan on:
scan only (what SEVER does today without session data); scan + predicted steps (thresholded
at τ, or every candidate weighted by p̂); every candidate assumed real; the true graph
(oracle). Judge every plan on the **true** graph: are all crown jewels cut off, how many
fixes, how much risk is left with a budget of 1 or 2 fixes, and (the proposal's question)
does the first fix match the one planned on the true graph. Predicted steps are added as
`inferred` credential options with probability 0.5 × p̂ that no patch removes.
Two attacker starts: the internet (E7c, patches only), and **assume breach** (E7e): one
workstation per network is already phished, and *credential hygiene on a host* (no reusable
admin session left on it) is allowed as a fix at the same cost as a patch.

## 4. Results (E7, `python -m scripts.lateral_experiment`, `docs/results/E7_lateral.txt`)

See `docs/EXPERIMENTS.md` § E7 for the tables. In short:

* **Without a clue** GraphSAGE reaches AUC-PR 0.519 and R-GCN 0.512 (role prior 0.453,
  logistic regression 0.500, random 0.146). Most of what is learnable is the role structure.
* **With a clue** the learned models track its strength. GraphSAGE and R-GCN are level with
  each other and ahead of logistic regression at every strength (AUC-PR 0.581 / 0.701 / 0.831 /
  0.900 for GraphSAGE and 0.580 / 0.702 / 0.835 / 0.900 for R-GCN at *s* = 0.25 / 0.5 / 0.75 /
  0.9, against 0.561 / 0.672 / 0.797 / 0.868). Typing edges by service class adds nothing
  measurable on these networks. P@20 is 0.996–1.000 for every model: it does not separate them.
* **Size:** trained on 30-workstation networks, tested on 100-workstation ones (base rate
  falls to 0.055): GraphSAGE AUC-PR 0.612 / ROC-AUC 0.909, R-GCN 0.623 / 0.895 (logistic
  0.588 / 0.892, prior 0.336 / 0.699).
* **Downstream, attacker on the internet (E7c):** planning on the scan alone leaves crown
  jewels reachable on the true graph in 16 of 79 networks (20%), with 17.8% of the risk left,
  and picks a different first fix from the oracle in 17 of 79. Planning as if every candidate
  step were real cuts all 79 with the oracle's mean of 1.30 fixes and the same first fix in 77
  of 79; the best single fix leaves 20.2% against the oracle's 20.0%. Here prediction has
  almost nothing to add: the cheapest cut sits at the perimeter.
* **Downstream, assume breach (E7e), the main finding:** with a phished workstation and
  credential hygiene allowed as a fix, the scan alone cuts 1 of 120 networks; assuming every
  candidate cuts all 120 but needs 22.1 fixes against the oracle's 3.4. Adding the role
  prior's top 15% of candidates cuts all 120 with 5.9 fixes. Without a clue, GraphSAGE never
  passes 17/120 and R-GCN 50/120 below 100% of candidates. With a strong clue (0.75), R-GCN
  is the first learned model to match the prior: 120/120 at 40% of candidates with 5.79 fixes.
  (Figures after the cut correction of 27 Dec 2026, EXPERIMENTS.md § E6.)

## 5. What this means for SEVER

1. Ignoring credential steps is the dangerous default: 20% of "fixed" networks are not, and
   after a breach almost none are.
2. Attacker from the internet: assume every admin-port path may be a credential step. It costs
   no extra fixes in these networks.
3. Assume breach: assuming everything is safe but 6.5× too expensive. Ranking candidates by a
   role prior and including the top 15% is safe on every test network at 1.7× the oracle's fixes.
   This is the setting where prediction pays.
4. **Research finding:** better average link prediction (GraphSAGE and R-GCN > logistic >
   prior on AUC-PR) gave *worse* plans without a clue, and at best equal ones with a strong clue. A plan fails if one step on the only route to a crown jewel is
   missed, so what matters is recall on the steps that lead to jewels, not accuracy over all
   pairs. The next step is to train for that directly: weight each candidate by whether it lies
   on a route to a crown jewel, or learn the scores end to end through the planner
   (decision-focused learning).

![Assume breach](results/E7e_assume_breach.png)

## 6. Threats to validity

* Synthetic networks; one generator; the clue is a single, idealised feature. Real leaks are
  weaker and messier. Results at *s* = 0 are the conservative reading.
* "Every candidate costs no extra fixes" holds where the cut sits at the perimeter. A network
  whose perimeter cannot be patched (fixes cost more there, or credential controls are allowed)
  can behave differently; that case is not yet measured.
* Probability 0.5 × p̂ for predicted steps is our choice, not calibrated on data.
* Assume breach uses one phished workstation per network, chosen by seed, and prices
  credential hygiene on a host like one patch.
* GraphSAGE and R-GCN are implemented in JAX because PyTorch would not install in our build
  environment; the architectures are standard (`apg/gnn.py`). Their thresholded and
  partial-inclusion planning results moved by a few networks when JAX went from 0.12.1 to
  0.12.2 (see EXPERIMENTS.md § E7, reproducibility note); the conclusions did not.

## 7. Real identity data: BloodHound import

The ground truth these models are measured against exists in real networks as Active Directory
data. `apg/bloodhound.py` reads SharpHound/BloodHound CE JSON (computers, users, groups, or the
collector's zip), expands nested groups, matches computers to scanned hosts by short name (or a
given map), and fills in sessions and admin rights; `import_scan --bloodhound` uses it. Round
trips through `export_bloodhound` reproduce every credential step of generated networks
exactly (tested on 4 networks), but the reader has **not yet been run on a real SharpHound
collection**: the format was written from the documented schema. With real collections, the
E7 measurement can be repeated on real labels, which is what the synthetic results cannot show.

## 8. Reproduce

```bash
pip install -r requirements-research.txt          # scikit-learn, jax[cpu], optax
python -m scripts.lateral_experiment              # E7a-c and E7e, about 12 minutes on 2 cores
python -m pytest tests/test_lateral.py
```
