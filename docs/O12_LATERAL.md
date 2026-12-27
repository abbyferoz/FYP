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
one-hot, open-port multi-hot, CVE count; pair feature = same-zone flag.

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

**Splits by network, never by pair:** seeds 0–59 train, 60–79 validation (early stopping,
threshold τ by best F1), 80–199 test. Metrics: AUC-PR (the main one; random = base rate),
ROC-AUC, R-precision per network, Brier.

**Downstream (the part that matters to SEVER).** For each test network plan on:
scan only (what SEVER does today without session data); scan + predicted steps (thresholded
at τ, or every candidate weighted by p̂); every candidate assumed real; the true graph
(oracle). Judge every plan on the **true** graph: are all crown jewels cut off, how many
fixes, how much risk is left with a budget of 1 or 2 fixes. Predicted steps are added as
`inferred` credential options with probability 0.5 × p̂ that no patch removes.
Two attacker starts: the internet (E7c, patches only), and **assume breach** (E7e): one
workstation per network is already phished, and *credential hygiene on a host* (no reusable
admin session left on it) is allowed as a fix at the same cost as a patch.

## 4. Results (E7, `python -m scripts.lateral_experiment`, `docs/results/E7_lateral.txt`)

See `docs/EXPERIMENTS.md` § E7 for the tables. In short:

* **Without a clue** GraphSAGE reaches AUC-PR 0.519 (role prior 0.453, logistic regression
  0.500, random 0.146). Most of what is learnable is the role structure.
* **With a clue** both learned models track its strength; GraphSAGE is ahead of logistic
  regression at every strength (AUC-PR 0.581 / 0.701 / 0.831 / 0.900 at *s* = 0.25 / 0.5 /
  0.75 / 0.9, against 0.561 / 0.672 / 0.797 / 0.868). The margin is small (0.02–0.035).
* **Size:** trained on 30-workstation networks, tested on 100-workstation ones (base rate
  falls to 0.055), GraphSAGE keeps ROC-AUC 0.906 and AUC-PR 0.610 (logistic 0.892 / 0.588,
  prior 0.699 / 0.336).
* **Downstream, attacker on the internet (E7c):** planning on the scan alone leaves crown
  jewels reachable on the true graph in 35 of 79 networks (44%), with 33.6% of the risk left.
  Planning as if every candidate step were real cuts all 79 with the oracle's mean of 1.30
  fixes, and the best single fix leaves 20.2% against the oracle's 20.0%. Here prediction has
  almost nothing to add: the cheapest cut sits at the perimeter.
* **Downstream, assume breach (E7e), the main finding:** with a phished workstation and
  credential hygiene allowed as a fix, the scan alone cuts 1 of 120 networks; assuming every
  candidate cuts all 120 but needs 22.1 fixes against the oracle's 3.4. Adding the role
  prior's top 15% of candidates cuts all 120 with 5.9 fixes. GraphSAGE, the best ranker by
  AUC-PR, reaches 120/120 only with a strong clue and 70% of candidates included, and without a
  clue never passes 56/120 below 100%.

## 5. What this means for SEVER

1. Ignoring credential steps is the dangerous default: 44% of "fixed" networks are not, and
   after a breach almost none are.
2. Attacker from the internet: assume every admin-port path may be a credential step. It costs
   no extra fixes in these networks.
3. Assume breach: assuming everything is safe but 6.5× too expensive. Ranking candidates by a
   role prior and including the top 15% is safe on every test network at 1.7× the oracle's fixes.
   This is the setting where prediction pays.
4. **Research finding:** better average link prediction (GraphSAGE > logistic > prior on
   AUC-PR) gave *worse* plans. A plan fails if one step on the only route to a crown jewel is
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
* GraphSAGE is implemented in JAX because PyTorch would not install in our build environment;
  the architecture is standard and the code is ~150 lines (`apg/gnn.py`).

## 7. Reproduce

```bash
pip install -r requirements-research.txt          # scikit-learn, jax[cpu], optax
python -m scripts.lateral_experiment              # E7a-c and E7e, about 10 minutes on 2 cores
python -m pytest tests/test_lateral.py
```
