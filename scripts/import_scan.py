"""Run the full attack-path analysis against a real nmap scan.

    # 1. scan a lab network YOU OWN (a VM on a host-only adapter is ideal)
    nmap -sV --script vulners -oX scans/lab.xml 192.168.56.0/24

    # 2. analyse it
    python -m scripts.import_scan scans/lab.xml

    # with zones, so segmentation is modelled instead of assumed
    python -m scripts.import_scan scans/lab.xml \
        --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=servers \
        --zone 192.168.58.0/24=data --vantage internet

    # several vantage points: reachability becomes measured, not assumed
    python -m scripts.import_scan scans/outside.xml=internet scans/dmz.xml=dmz \
        --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=servers

NEVER scan a network you do not own or have written authorisation to test. Port
scanning third-party infrastructure is unlawful in most jurisdictions, including under
Pakistan's Prevention of Electronic Crimes Act 2016.
"""
from __future__ import annotations

import argparse
import sys

import networkx as nx

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import FEED_META, VULNS
from apg.chokepoints import path_participation
from apg.hardening import by_service, describe, is_patch, min_cut
from apg.nmap_import import merge_scans, network_from_scan, parse_nmap_xml
from apg.paths import paths_to_all
from apg.remediation import (
    baseline_risk,
    cvss_plan,
    epss_plan,
    greedy_plan,
    rank_single_patches,
)


def kv(pairs: list[str], what: str, cast=str) -> dict:
    out = {}

    for p in pairs or []:
        if "=" not in p:
            sys.exit(
                f"--{what} expects KEY=VALUE, got {p!r}"
            )

        k, v = p.split("=", 1)
        out[k] = cast(v)

    return out


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    ap.add_argument(
        "scans",
        nargs="+",
        help="nmap XML file(s). Use FILE=ZONE to say where the scan ran from.",
    )

    ap.add_argument(
        "--vantage",
        default="internet",
        help="zone a scan ran from when not given as FILE=ZONE (default: internet)",
    )

    ap.add_argument(
        "--zone",
        action="append",
        metavar="CIDR=NAME",
        help="map a subnet to a zone, e.g. 192.168.56.0/24=dmz (repeatable)",
    )

    ap.add_argument(
        "--role",
        action="append",
        metavar="HOST=ROLE",
        help="override the inferred role for a host id or IP (repeatable)",
    )

    ap.add_argument(
        "--criticality",
        action="append",
        metavar="HOST=1-10",
        help="override business criticality for a host id or IP (repeatable)",
    )

    ap.add_argument(
        "--min-criticality",
        type=int,
        default=8,
        help="crown-jewel threshold (default 8)",
    )

    ap.add_argument(
        "-k",
        type=int,
        default=25,
        help="paths kept per crown jewel",
    )

    ap.add_argument(
        "--patches",
        type=int,
        default=5,
    )

    ap.add_argument(
        "--bloodhound",
        nargs="+",
        default=None,
        metavar="JSON_OR_ZIP",
        help="SharpHound/BloodHound JSON files (or the collector's zip): adds real logon "
             "sessions and admin rights, so credential-reuse steps appear (O12)",
    )

    a = ap.parse_args()

    zone_map = kv(
        a.zone,
        "zone",
    )

    roles = kv(
        a.role,
        "role",
    )

    crit = kv(
        a.criticality,
        "criticality",
        int,
    )

    scans = []

    for spec in a.scans:
        path, _, vantage = spec.partition("=")

        scans.append(
            parse_nmap_xml(
                path,
                vantage or a.vantage,
            )
        )

    for s in scans:
        print(
            f"Parsed {s.source}: "
            f"{len(s.hosts)} hosts up, "
            f"vantage '{s.vantage}'\n"
            f"        nmap args: {s.args}"
        )

    print(
        f"Catalog: {FEED_META.summary()}"
    )

    build = (
        merge_scans
        if len(scans) > 1
        else (
            lambda ss, **kw:
            network_from_scan(
                ss[0],
                **kw,
            )
        )
    )

    net, warnings = build(
        scans,
        zone_map=zone_map,
        roles=roles,
        criticality=crit,
        known_cves=set(VULNS),
    )

    print(
        "\n== Imported network"
    )

    for h in sorted(
        net.hosts.values(),
        key=lambda h: (
            h.zone,
            h.id,
        ),
    ):
        cves = sorted(
            {
                c
                for s in h.services
                for c in s.cve_ids
            }
        )

        print(
            f"  {h.id:<18} "
            f"zone={h.zone:<16} "
            f"role={h.role:<12} "
            f"crit={h.criticality:<2} "
            f"ports={sorted(s.port for s in h.services)}"
        )

        if cves:
            print(
                f"  {'':<18} "
                f"CVEs: {', '.join(cves)}"
            )

            for cve in cves:
                vuln = VULNS[cve]

                epss_text = (
                    f"{vuln.epss:.4f}"
                    if vuln.epss is not None
                    else "N/A"
                )

                percentile_text = (
                    f"{vuln.epss_percentile:.4f}"
                    if vuln.epss_percentile is not None
                    else "N/A"
                )

                print(
                    f"  {'':<18} "
                    f"{cve}: "
                    f"EPSS={epss_text}, "
                    f"percentile={percentile_text}"
                )

    print(
        "\n== Assumptions and gaps "
        "(say these out loud in a demo)"
    )

    for w in warnings:
        print(
            f"  ! {w}"
        )

    if a.bloodhound:
        from apg.bloodhound import apply_identity, load_bloodhound
        net, rep = apply_identity(net, load_bloodhound(a.bloodhound))
        print(f"\n== Identity data (BloodHound): {len(rep.matched)} computers matched to scanned "
              f"hosts, {rep.sessions} logon sessions, {rep.admin_rights} admin rights")
        if rep.unmatched_computers:
            print(f"  ! not in the scan, ignored: {', '.join(rep.unmatched_computers[:10])}"
                  + (" ..." if len(rep.unmatched_computers) > 10 else ""))

    A = derive_attack_graph(
        net
    )

    jewels = net.crown_jewels(
        a.min_criticality
    )

    print(
        f"\n== Attack graph: "
        f"{A.number_of_nodes()} nodes, "
        f"{A.number_of_edges()} edges | "
        f"crown jewels "
        f"(criticality >= {a.min_criticality}): "
        f"{', '.join(jewels) or 'none'}"
    )

    if not jewels:
        sys.exit(
            "No crown jewels to target. "
            "Set one with --criticality HOST=10."
        )

    by_jewel = paths_to_all(
        A,
        INTERNET,
        jewels,
        a.k,
    )

    baseline = [
        p
        for ps in by_jewel.values()
        for p in ps
    ]

    if not baseline:
        print(
            "\nNo attack path from the internet "
            "to any crown jewel. "
            "That is a GOOD result for the network, "
            "and a boring one for a demo: "
            "either the scan found no exploitable "
            "service on the way in, "
            "or segmentation blocks it."
        )

        return

    for j, ps in by_jewel.items():
        print(
            f"\n== {j}: "
            f"{len(ps)} path(s)"
        )

        for p in ps[:3]:
            print(
                f"  p={p.probability:.3f} "
                f"risk={p.risk:.2f}  "
                + " -> ".join(p.nodes)
            )

            for step, prov in zip(
                p.steps,
                p.provenance,
            ):
                print(
                    f"      - {step}"
                )

                print(
                    f"        status: "
                    f"{prov['status'].upper()}"
                )

                if prov["evidence"]:
                    print(
                        "        evidence:"
                    )

                    for item in prov["evidence"]:
                        print(
                            f"          * {item}"
                        )

    chokes = path_participation(
        baseline
    )

    if chokes:
        print(
            "\n== Chokepoints "
            "(risk-weighted path participation)"
        )

        for host, risk, n in chokes[:5]:
            print(
                f"  {host:<18} "
                f"risk={risk:7.2f} "
                f"paths={n}"
            )

    base = baseline_risk(
        A,
        baseline,
    )

    print(
        f"\n== Best single patches "
        f"(baseline residual risk {base:.2f})"
    )

    for s in rank_single_patches(
        A,
        baseline,
    )[:5]:
        print(
            f"  patch {s.patch[1]:<16} "
            f"on {s.patch[0]:<18} "
            f"-> residual "
            f"{s.residual_risk:7.2f}, "
            f"paths broken "
            f"{s.paths_broken}/"
            f"{len(baseline)}"
        )

    g = greedy_plan(
        A,
        baseline,
        a.patches,
    )

    c = cvss_plan(
        net,
        A,
        baseline,
        a.patches,
    )

    e = epss_plan(
        net,
        A,
        baseline,
        a.patches,
    )

    print(
        "\n== Remediation comparison: "
        "graph-aware vs CVSS-first vs EPSS-first "
        "(residual risk as % of baseline)"
    )

    rows = min(
        len(g),
        len(c),
        len(e),
    )

    for i in range(rows):
        graph_pct = (
            100
            * g[i].residual_risk
            / base
        )

        cvss_pct = (
            100
            * c[i].residual_risk
            / base
        )

        epss_pct = (
            100
            * e[i].residual_risk
            / base
        )

        print(
            f"  n={i + 1}  "
            f"graph-aware: "
            f"{graph_pct:5.1f}% "
            f"/ broke "
            f"{g[i].paths_broken:3d}   "
            f"cvss-first: "
            f"{cvss_pct:5.1f}% "
            f"/ broke "
            f"{c[i].paths_broken:3d}   "
            f"epss-first: "
            f"{epss_pct:5.1f}% "
            f"/ broke "
            f"{e[i].paths_broken:3d}"
        )

    print_cut(net, A, jewels)


def print_cut(net, A, jewels) -> None:
    """SEVER-Cut: the smallest set of fixes that closes every path, and the check that it does."""
    cred = 1 if a_has_credentials(A) else None
    _, cut = min_cut(A, jewels, cred_cost=cred)
    print("\n== SEVER-Cut: what closes every path to the crown jewels")
    if not cut:
        print("  No set of patches does it: some step cannot be patched away.")
        return
    patches = [c for c in cut if is_patch(c)]
    services = by_service(net, patches)
    hosts = sorted({c[0] for c in patches})
    print(f"  minimum cut: {len(cut)} fix(es), of which {len(patches)} CVE patches on "
          f"{', '.join(hosts) or 'no host'}")
    if services:
        print(f"  as service upgrades: {len(services)}")
        for h, port, product, n in services:
            print(f"    {h}:{port:<5} {product:<40} {n:4d} CVE fix(es)")
    for c in cut:
        if not is_patch(c):
            print(f"    {describe(c)}")
    left = derive_attack_graph(net, frozenset(cut))
    still = [j for j in jewels if j in left and INTERNET in left
             and nx.has_path(left, INTERNET, j)]
    print(f"  check, graph rebuilt with these fixes: {len(still)} of {len(jewels)} "
          f"crown jewel(s) still reachable")
    blind = [(h, s.port, s.product or s.name) for h in hosts for s in net.hosts[h].services
             if not s.cve_ids]
    if blind:
        print(f"  ! {len(blind)} open service(s) on these hosts have no CVE in the scan and are NOT "
              "covered (weak passwords, backdoors, unknown versions):")
        print("    " + ", ".join(f"{port} {name}" for _, port, name in blind))


def a_has_credentials(A) -> bool:
    return any(o.kind == "cred" for _, _, d in A.edges(data=True) for o in d["options"])


if __name__ == "__main__":
    main()