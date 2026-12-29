"""Streamlit dashboard: streamlit run app.py

Two data sources, the same engine behind both:
  - a seeded synthetic enterprise network (reproducible, good for experiments)
  - a real `nmap -oX` scan you upload (what makes this a demonstrator, not a simulation)
"""
from __future__ import annotations

import json

import networkx as nx
import pandas as pd
import streamlit as st
from pyvis.network import Network as PyvisNetwork

from apg import cvss
from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import FEED_META, VULNS
from apg.chokepoints import path_participation
from apg.generator import generate_network
from apg.infragraph import build_infrastructure_graph
from apg.hardening import availability_cost, describe, plan_hardening
from apg.mixed import (FAMILIES, declared_needs, describe_action, downtime_cost, exact_plan,
                       generator_needs, unit_cost)
from apg.nmap_import import network_from_files
from apg.paths import paths_to_all
from apg.playbook import ansible_playbook, manual_steps, safe_name, shell_scripts
from apg.remediation import baseline_risk, cvss_plan, greedy_plan, rank_single_patches

ZONE_COLOR = {"internet": "#8b949e", "dmz": "#e3a008", "corp": "#3b82f6",
              "servers": "#8b5cf6", "data": "#ef4444"}
ZONE_LEVEL = {"internet": 0, "dmz": 1, "corp": 2, "servers": 3, "data": 4}
FALLBACK_COLOR, FALLBACK_LEVEL = "#888888", 2

st.set_page_config(page_title="Attack-Path Intelligence", layout="wide")
st.title("Enterprise Cyber Attack-Path Intelligence")
st.caption("Attack-path discovery, risk scoring, exact bottleneck analysis (SEVER-Cut) "
           "and patch prioritisation, on synthetic or real scan data.")

if FEED_META.source == "cache":
    st.success(f"Vulnerability data: {FEED_META.summary()}", icon=":material/verified:")
else:
    st.warning(f"Vulnerability data: {FEED_META.summary()} - numbers shown are "
               "ILLUSTRATIVE, not real.", icon=":material/warning:")

with st.sidebar:
    st.header("Data source")
    source = st.radio("Analyse", ["Synthetic network", "Real nmap scan"],
                      label_visibility="collapsed")
    if source == "Synthetic network":
        seed = st.number_input("Random seed", 0, 10_000, 7)
        workstations = st.slider("Workstations", 10, 150, 30)
        vuln_rate = st.slider("Chance a service is vulnerable", 0.05, 0.8, 0.35, 0.05)
        upload = None
    else:
        st.caption("Upload `nmap -sV --script vulners -oX out.xml` output, one file per "
                   "scan position. **Only scan networks you own.**")
        upload = st.file_uploader("nmap XML", type=["xml"], accept_multiple_files=True)
        zone_text = st.text_area(
            "Zone map (one CIDR=zone per line)",
            "192.168.56.0/24=dmz\n192.168.57.0/24=servers\n192.168.58.0/24=data",
            help="nmap cannot see your segmentation. Without this, every subnet becomes "
                 "its own zone and reachability between them is assumed open.")
        vantage = st.text_input("Scans were run from zone (default)", "internet")
        vantage_text = st.text_area(
            "Per-file scan position (file.xml=zone)", "",
            help="For a scan taken from inside the network, e.g. scan-b-internal.xml=dmz. "
                 "Two or more files give measured reachability instead of assumed.")
    k = st.slider("Paths kept per crown jewel", 5, 100, 50)
    min_crit = st.slider("Crown-jewel threshold (criticality)", 1, 10, 8)


@st.cache_resource(show_spinner="Building network and attack graph...")
def build_synthetic(seed: int, workstations: int, vuln_rate: float):
    return generate_network(seed, workstations, vuln_rate=vuln_rate), []


def _pairs(text: str) -> dict[str, str]:
    return dict(line.strip().split("=", 1) for line in text.splitlines() if "=" in line)


@st.cache_resource(show_spinner="Parsing scans and building attack graph...")
def build_from_scan(files: tuple[tuple[str, bytes], ...], zone_text: str, vantage: str,
                    vantage_text: str):
    return network_from_files(list(files), _pairs(zone_text), _pairs(vantage_text),
                              default_vantage=vantage, known_cves=set(VULNS))


if source == "Real nmap scan":
    if not upload:
        st.info("Upload an nmap XML file in the sidebar to analyse a real network. "
                "`tests/fixtures/lab_scan.xml` in this repo is a ready-made example.")
        st.stop()
    try:
        net, warnings = build_from_scan(tuple((f.name, f.getvalue()) for f in upload),
                                        zone_text, vantage, vantage_text)
    except (ValueError, KeyError) as e:
        st.error(f"Could not import that scan: {e}")
        st.stop()
else:
    net, warnings = build_synthetic(seed, workstations, vuln_rate)


@st.cache_resource(show_spinner="Deriving attack graph...")
def analyse(_net, k: int, min_crit: int, key: str):
    A = derive_attack_graph(_net)
    G = build_infrastructure_graph(_net)
    return A, G, paths_to_all(A, INTERNET, _net.crown_jewels(min_crit), k)


A, G, by_jewel = analyse(net, k, min_crit,
                         key=f"{source}{k}{min_crit}{len(net.hosts)}{id(net)}")
baseline = [p for ps in by_jewel.values() for p in ps]

if warnings:
    with st.expander(f":material/report: {len(warnings)} modelling assumption(s) - "
                     "read these before quoting any number", expanded=True):
        for w in warnings:
            st.write(f"- {w}")

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Hosts", len(net.hosts))
c2.metric("Knowledge-graph edges", G.number_of_edges())
c3.metric("Attack-graph edges", A.number_of_edges())
c4.metric("Crown jewels", len(net.crown_jewels(min_crit)))
c5.metric("Attack paths kept", len(baseline))

if not baseline:
    st.warning("No attack path from the internet reaches any crown jewel. For a synthetic "
               "network, try another seed or raise the vulnerability chance. For a scan, "
               "check the scan found CVEs (use `--script vulners`) and that a host is "
               "above the crown-jewel threshold.")
    st.stop()


def render_graph(jewel: str, highlight: list[str], shown: list,
                 marked: set[str] = frozenset()) -> None:
    nodes = {n for p in shown for n in p.nodes}
    edges = {(u, v) for p in shown for u, v in zip(p.nodes, p.nodes[1:])}
    hl_edges = set(zip(highlight, highlight[1:]))
    g = PyvisNetwork(height="520px", width="100%", directed=True, cdn_resources="in_line",
                     bgcolor="#0e1117", font_color="#e6edf3")
    for n in nodes:
        d = A.nodes[n]
        zone = d.get("zone", "")
        g.add_node(n, label=n, color=ZONE_COLOR.get(zone, FALLBACK_COLOR),
                   level=ZONE_LEVEL.get(zone, FALLBACK_LEVEL),
                   size=32 if n == jewel else 22, font={"size": 18, "color": "#e6edf3"},
                   title=f"{n} ({zone}) criticality {d.get('criticality', 0)}",
                   borderWidth=6 if n in marked else 4 if n in highlight else 1,
                   shape="diamond" if n in marked else "dot")
    for u, v in edges:
        hot = (u, v) in hl_edges
        g.add_edge(u, v, color="#ff4b4b" if hot else "#6e7681", width=4 if hot else 1,
                   title=f"p={A[u][v]['p']:.2f}")
    g.set_options(json.dumps({"layout": {"hierarchical": {"enabled": True, "direction": "LR",
                                                          "levelSeparation": 220,
                                                          "nodeSpacing": 90}},
                              "physics": {"enabled": False}}))
    html = g.generate_html()
    if hasattr(st, "iframe"):                 # newer Streamlit: components.html is deprecated
        st.iframe(html, height=540)
    else:
        import streamlit.components.v1 as components
        components.html(html, height=540)


tab_paths, tab_bottle, tab_fix, tab_patch, tab_kg, tab_data = st.tabs(
    ["Attack paths", "Bottlenecks (how fixes are chosen)", "Fix plan and script", "Strategy comparison",
     "Knowledge graph", "Vulnerability data"])

with tab_paths:
    jewel = st.selectbox("Crown jewel", list(by_jewel),
                         format_func=lambda j: f"{j}  (criticality {net.hosts[j].criticality})")
    paths = by_jewel[jewel]
    if not paths:
        st.info(f"{jewel} is not reachable from the internet in this network.")
    else:
        df = pd.DataFrame([{"rank": i + 1, "probability": round(p.probability, 3),
                            "risk": round(p.risk, 2), "hops": len(p.nodes) - 1,
                            "route": " -> ".join(p.nodes)} for i, p in enumerate(paths)])
        left, right = st.columns([3, 2])
        with left:
            rank = st.slider("Highlight path rank", 1, len(paths), 1)
            render_graph(jewel, paths[rank - 1].nodes, paths[:10])
            st.caption("Graph shows the 10 most probable paths; the selected path is in red. "
                       "Colours: orange DMZ, blue corporate, purple servers, red data tier.")
        with right:
            sel = paths[rank - 1]
            st.subheader(f"Path {rank}: p = {sel.probability:.2f}, risk = {sel.risk:.2f}")
            for i, s in enumerate(sel.steps, 1):
                st.write(f"{i}. {s}")
            st.dataframe(df, hide_index=True, height=300)

@st.cache_resource(show_spinner="Computing bottlenecks (dominators, minimum cut)...")
def bottlenecks(_A, jewels: tuple[str, ...], budget: int | None, weighted: bool,
                creds: bool, key: str):
    cost = availability_cost(_A) if weighted else (lambda c: 1)
    return plan_hardening(_A, list(jewels), budget, cost=cost, cred_cost=1 if creds else None)


with tab_bottle:
    jewels = tuple(net.crown_jewels(min_crit))
    st.write("A network rarely has one bottleneck, so SEVER uses three standard definitions "
             "and computes each one exactly on the attack graph. No path list is involved: "
             "the minimum cut reasons about **every** route at once.")
    o1, o2, o3 = st.columns([2, 2, 1])
    weighted = o1.radio("Cost of a fix", ["Every fix costs 1",
                                          "Downtime by host criticality (1 / 2 / 4)"],
                        help="Availability matters too: patching a critical server needs a "
                             "maintenance window. Weighted, the cut prefers upstream fixes on "
                             "low-criticality hosts.") != "Every fix costs 1"
    creds = o2.checkbox("Also allow removing reusable admin sessions",
                        help="A non-patch control: stop an admin leaving a reusable session "
                             "on a host. Cost 1.")
    full = bottlenecks(A, jewels, None, weighted, creds, key=f"{id(net)}{min_crit}")
    bn = full.bottlenecks
    cost = availability_cost(A) if weighted else (lambda c: 1)

    m1, m2, m3 = st.columns(3)
    m1.metric("Single fixes that cut every crown jewel off", len(bn.single_fix_all))
    m2.metric("Minimum cut: fixes needed to cut every route", len(full.min_cut),
              help=f"Total cost {full.min_cut_size:g}")
    reach = nx.descendants(A, INTERNET) if INTERNET in A else set()
    m3.metric("Crown jewels reachable now", f"{sum(j in reach for j in jewels)}/{len(jewels)}")

    st.subheader("1 · Single points of failure (dominators)")
    st.caption("A fix or host that lies on every route to a crown jewel. If one exists, "
               "fixing it alone cuts that jewel off.")
    st.dataframe(pd.DataFrame([{
        "crown jewel": j,
        "hosts every route passes through": ", ".join(bn.chokepoint_hosts.get(j, [])) or "none",
        "single fixes that cut it off": "; ".join(describe(c) for c in bn.single_fix_by_jewel.get(j, []))
                                        or "none: needs a combination"} for j in jewels]),
        hide_index=True)

    st.subheader("2 · Minimum cut: the fewest fixes that cut every route (exact)")
    st.caption("Max-flow min-cut on a network where every fix is a node. Exact because one "
               "working exploit is enough for each step (OR-semantics). Ordered so each "
               "step removes the most remaining risk.")
    if not full.steps:
        st.info("No crown jewel is reachable, so nothing needs cutting.")
    else:
        st.dataframe(pd.DataFrame([{
            "step": i + 1, "fix": describe(s_.control), "host criticality":
                net.hosts[s_.control[0]].criticality if len(s_.control) == 2 else "-",
            "cost": cost(s_.control), "CVSS": s_.cvss,
            "risk left %": round(100 * s_.risk_after / full.baseline_risk, 1),
            "crown jewels reachable": f"{s_.jewels_reachable}/{len(jewels)}"}
            for i, s_ in enumerate(full.steps)]), hide_index=True)
        budget = st.slider("Patch budget", 1, max(5, len(full.min_cut)), min(3, len(full.min_cut)))
        plan = bottlenecks(A, jewels, budget, weighted, creds, key=f"{id(net)}{min_crit}")
        if plan.mode == "exact":
            st.success(f"A budget of {budget} covers the minimum cut: every crown jewel is "
                       "cut off, and no cheaper plan exists.")
        else:
            st.warning(f"A budget of {budget} is below the minimum cut, so no plan can cut "
                       "every route. Choosing the best few fixes is NP-hard in general; SEVER "
                       "keeps the best of three fast candidates "
                       f"(chosen: {plan.strategy}).")
            st.dataframe(pd.DataFrame([{
                "step": i + 1, "fix": describe(s_.control),
                "risk left %": round(100 * s_.risk_after / plan.baseline_risk, 1),
                "crown jewels reachable": f"{s_.jewels_reachable}/{len(jewels)}"}
                for i, s_ in enumerate(plan.steps)]), hide_index=True)
        target = max(jewels, key=lambda j: net.hosts[j].criticality)
        if by_jewel.get(target):
            render_graph(target, [], by_jewel[target][:10],
                         marked={c[0] for c in full.min_cut if len(c) == 2})
            st.caption(f"Most probable routes to {target}. Diamonds are hosts where the "
                       "minimum cut applies a fix.")

    st.subheader("3 · Risk participation (explanation only)")
    st.caption("How much modelled risk flows through each host, over the retained paths. "
               "Useful for explaining a plan; not used to choose it.")
    rows = path_participation(baseline)[:10]
    if rows:
        st.dataframe(pd.DataFrame(rows, columns=["host", "summed path risk",
                                                 "paths through it"]), hide_index=True)
    else:
        st.info("Every path is a single hop from the internet, so there are no "
                "intermediate hosts to act as chokepoints.")
    st.caption("Cost: relevance pruning O(V+E); dominators near-linear; minimum cut "
               "O(F·E′) for F fixes; each risk evaluation is one Dijkstra. See docs/ALGORITHM.md.")


@st.cache_resource(show_spinner="Solving for the cheapest plan (exact)...")
def fix_plans(_net, _needs, jewels: tuple[str, ...], downtime: bool, zone_rule: int, key: str):
    cost = downtime_cost(_net, zone_rule=zone_rule) if downtime else (
        lambda a: zone_rule if a[0] == "rule" and a[2].startswith("zone:") else unit_cost(a))
    return {name: exact_plan(_net, jewels, _needs, kinds, cost) for name, kinds in FAMILIES.items()}


def _flows(text: str) -> tuple[list[tuple[str, str, int]], list[str]]:
    good, bad = [], []
    for line in filter(None, map(str.strip, text.splitlines())):
        parts = [x.strip() for x in line.split(":")]
        if len(parts) == 3 and parts[1] in net.hosts and parts[2].isdigit():
            good.append((parts[0], parts[1], int(parts[2])))
        else:
            bad.append(line)
    return good, bad


with tab_fix:
    st.write("The cheapest set of changes that closes **every** attack path, when a change may be "
             "a service upgrade, a firewall rule, or ending a reusable admin session. Solved "
             "exactly as an integer program. A firewall rule here always means: allow only the "
             "traffic the business needs from that zone, block the rest.")
    f1, f2 = st.columns(2)
    by_downtime = f1.radio("Minimise", ["Number of changes", "Downtime cost"]) == "Downtime cost"
    zone_rule = f2.number_input(
        "Cost of one rule protecting a whole zone", 1, 10, 1,
        help="The plan depends on this number. At 1, a zone-wide rule counts as one change. If it "
             "takes your team more work, raise it and see whether the plan stays the same.")
    if source == "Synthetic network":
        needs, zone_default = generator_needs(net), ""
        st.caption("Needed traffic: the generator's own business flows (for example, web servers "
                   "to their application servers).")
    else:
        flow_text = st.text_area("Needed traffic, never blocked (one zone:host:port per line)", "",
                                 placeholder="internet:192.168.56.102:80")
        flows, bad = _flows(flow_text)
        zone_default = zone_text
        if bad:
            st.error(f"Not understood, so ignored: {', '.join(bad)}. Use zone:host:port with a scanned host.")
        if not flows:
            st.warning("No needed traffic given, so the plan may block everything. List what the "
                       "business depends on before trusting it.")
        needs = declared_needs(flows)
    plans = fix_plans(net, needs, tuple(net.crown_jewels(min_crit)), by_downtime, int(zone_rule),
                      key=f"{id(net)}{min_crit}{'' if source == 'Synthetic network' else flow_text}")
    st.dataframe(pd.DataFrame([{
        "kinds of fix allowed": name, "cost": f"{p.cost:g}" if p.status == "optimal" else "impossible",
        "changes": len(p.actions) if p.status == "optimal" else None,
        "plan": "; ".join(describe_action(a) for a in p.actions) if p.status == "optimal"
                else "some needed or fixed step stays open"} for name, p in plans.items()]),
        hide_index=True)

    st.subheader("Remediation script")
    possible = [n for n, p in plans.items() if p.status == "optimal"]
    if not possible:
        st.info("No combination of these fixes closes every path, so there is no script to write.")
    else:
        chosen = st.selectbox("Plan to script", possible, index=len(possible) - 1)
        cidr_text = st.text_area(
            "Addresses of each zone (one CIDR=zone per line)", zone_default,
            help="The script needs real addresses. A machine that forwards traffic can show up at "
                 "the target with a different address: add that one too.")
        cidrs: dict[str, list[str]] = {}
        for c, z in _pairs(cidr_text).items():
            cidrs.setdefault(z.strip(), []).append(c.strip())
        try:
            actions = plans[chosen].actions
            playbook = ansible_playbook(net, actions, needs, cidrs)
            scripts = shell_scripts(net, actions, needs, cidrs)
        except ValueError as e:
            st.info(f"Fill in the addresses first: {e}.")
        else:
            st.download_button("Ansible playbook", playbook, "sever-playbook.yml", "text/yaml")
            for h, text in scripts.items():
                if h != "MANUAL_STEPS":
                    st.download_button(f"Shell script for {h}", text, f"fix-{safe_name(h)}.sh", "text/plain")
            by_hand = manual_steps(net, actions)
            if by_hand:
                st.write("The shell scripts leave these to you:\n" + "\n".join(f"- {m}" for m in by_hand))
            with st.expander("Show the playbook"):
                st.code(playbook, language="yaml")
            st.caption("Written from fixed templates, not by a language model. Nothing is applied "
                       "from here: review it, run it with --check, apply it, then scan again to "
                       "confirm that the path is gone. IPv4 only.")


with tab_patch:
    base = baseline_risk(A, baseline)
    st.write("Which patches remove the most attack risk? Residual risk is measured over "
             f"the {len(baseline)} baseline paths, as a percentage of the unpatched total.")
    singles = rank_single_patches(A, baseline)[:8]
    st.subheader("Best single patches")
    st.dataframe(pd.DataFrame([{"CVE": s.patch[1], "host": s.patch[0], "CVSS": s.cvss,
                                "KEV": "yes" if VULNS[s.patch[1]].kev else "no",
                                "paths broken": f"{s.paths_broken}/{len(baseline)}",
                                "risk removed %": round(100 * (1 - s.residual_risk / base), 1)}
                               for s in singles]), hide_index=True)
    n = st.slider("Patch budget (number of patches)", 1, 10, 5)
    g, c = greedy_plan(A, baseline, n), cvss_plan(net, A, baseline, n)
    chart = pd.DataFrame(
        {"patches applied": range(1, n + 1),
         "graph-aware plan": [100 * (g[min(i, len(g) - 1)].residual_risk / base)
                              for i in range(n)],
         "highest CVSS first": [100 * (c[min(i, len(c) - 1)].residual_risk / base)
                                for i in range(n)]}).set_index("patches applied")
    st.subheader("Residual risk (% of baseline) vs patch budget")
    st.line_chart(chart)
    st.caption("Caveat to state in any demo: the graph-aware plan directly optimises this "
               "metric on this model, so it is expected to win. The honest claim is that "
               "reachability-aware ordering beats severity-only ordering, not that this "
               "particular margin generalises. M4 validation needs real scan data and "
               "stronger baselines (CVSS+KEV, EPSS, internet-facing first).")
    st.subheader("Graph-aware patch order")
    st.dataframe(pd.DataFrame([{"step": i + 1, "patch CVE": s.patch[1], "on host": s.patch[0],
                                "CVSS": s.cvss,
                                "residual risk %": round(100 * s.residual_risk / base, 1)}
                               for i, s in enumerate(g)]), hide_index=True)

with tab_kg:
    st.write("The infrastructure knowledge graph (Host, User, CVE, Subnet nodes) that "
             "loads into Neo4j. Export it with `python -m scripts.export_graph`.")
    labels = pd.Series([d["label"] for _, d in G.nodes(data=True)]).value_counts().rename("nodes")
    types = pd.Series([d["type"] for _, _, d in G.edges(data=True)]).value_counts().rename("edges")
    a, b = st.columns(2)
    a.dataframe(labels)
    b.dataframe(types)

with tab_data:
    st.write("Every CVE below comes from the NVD feed. The **our score** column is computed "
             "by `apg/cvss.py` from the vector string; **NVD score** is what NVD published. "
             "They must agree - that is what `tests/test_cvss.py` checks.")
    present = sorted({c for h in net.hosts.values() for s in h.services for c in s.cve_ids})
    show_all = st.checkbox("Show the whole catalog, not just what is on this network")
    ids = sorted(VULNS) if show_all else present
    rows = []
    for cid in ids:
        v = VULNS[cid]
        ours = cvss.score(v.vector).base
        rows.append({"CVE": cid, "title": v.title[:70],
                     "our score": ours, "NVD score": v.nvd_base,
                     "agrees": "yes" if v.nvd_base is None or ours == v.nvd_base else "NO",
                     "KEV": "yes" if v.kev else "-",
                     "ransomware": "yes" if v.ransomware else "-",
                     "published": v.published, "vector": v.vector})
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, height=480)
        mismatches = sum(r["agrees"] == "NO" for r in rows)
        st.metric("CVEs where our calculator disagrees with NVD", mismatches)
    else:
        st.info("No CVEs are present on this network.")
