"""Cheapest way to close every path in a scanned network: upgrades, firewall rules, or both.

    python -m scripts.plan_fixes evidence/lab2/scan-a-dmz.xml=internet evidence/lab2/scan-b-internal.xml=dmz \\
        --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=internal --role 192.168.56.102=web \\
        --criticality 192.168.56.102=4 --criticality 192.168.57.103=9 \\
        --needs internet:192.168.56.102:80 --needs dmz:192.168.57.103:3306 --write fixes

--needs ZONE:HOST:PORT names traffic the business depends on; the plan never blocks it. Without any,
"block everything" is allowed, so think about it first. --write saves an Ansible playbook and shell
scripts. Nothing is ever applied by this tool.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import networkx as nx

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.mixed import (FAMILIES, apply_actions, declared_needs, describe_action, downtime_cost,
                       exact_plan, unit_cost)
from apg.nmap_import import merge_scans, network_from_scan, parse_nmap_xml
from apg.playbook import ansible_playbook, manual_steps, safe_name, shell_scripts
from scripts.import_scan import kv


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scans", nargs="+", help="nmap XML, as FILE=ZONE the scan ran from")
    ap.add_argument("--zone", action="append", metavar="CIDR=NAME")
    ap.add_argument("--role", action="append", metavar="HOST=ROLE")
    ap.add_argument("--criticality", action="append", metavar="HOST=1-10")
    ap.add_argument("--min-criticality", type=int, default=8)
    ap.add_argument("--needs", action="append", default=[], metavar="ZONE:HOST:PORT")
    ap.add_argument("--fixes", choices=FAMILIES, default="all three", help="kinds of fix for --write")
    ap.add_argument("--downtime", action="store_true", help="minimise downtime instead of the number of changes")
    ap.add_argument("--seen-as", action="append", metavar="ZONE=CIDR",
                    help="extra addresses a zone appears as at the target, for example VM1's inside address")
    ap.add_argument("--write", type=Path, metavar="DIR")
    a = ap.parse_args()

    scans = [parse_nmap_xml(p, v or "internet") for p, _, v in (s.partition("=") for s in a.scans)]
    zones = kv(a.zone, "zone")
    build = merge_scans if len(scans) > 1 else lambda ss, **k: network_from_scan(ss[0], **k)
    net, warnings = build(scans, zone_map=zones, roles=kv(a.role, "role"),
                          criticality=kv(a.criticality, "criticality", int), known_cves=set(VULNS))
    flows = []
    for n in a.needs:
        z, h, port = (n.split(":") + ["", ""])[:3]
        if h not in net.hosts or not port.isdigit():
            sys.exit(f"--needs {n!r}: expected ZONE:HOST:PORT with a scanned host "
                     f"({', '.join(net.hosts)})")
        flows.append((z, h, int(port)))
    need, jewels = declared_needs(flows), net.crown_jewels(a.min_criticality)
    print(f"Hosts: {', '.join(sorted(net.hosts))} | crown jewels: {', '.join(jewels) or 'none'}")
    for w in warnings:
        print(f"  ! {w}")
    if not jewels:
        sys.exit("No crown jewel: set one with --criticality HOST=10.")
    print("Needed traffic, never blocked: " + (", ".join(f"{z} -> {h}:{p}" for z, h, p in flows) or
                                               "none given, so every flow may be blocked"))
    cost = downtime_cost(net) if a.downtime else unit_cost
    unit = "downtime cost" if a.downtime else "changes"
    print(f"\n== Cheapest plan that closes every path, by the kinds of fix allowed ({unit})")
    plans = {}
    for f, kinds in FAMILIES.items():
        p = plans[f] = exact_plan(net, jewels, need, kinds, cost)
        if p.status == "nothing-to-cut":
            print("  No path from the internet to a crown jewel: nothing to fix.")
            return
        note = "impossible: some needed or fixed step stays open" if p.status == "impossible" else f"{p.cost:g}"
        print(f"  {f:17} {note}")
        if p.status == "optimal":
            A = derive_attack_graph(apply_actions(net, p.actions, need))
            left = [j for j in jewels if nx.has_path(A, INTERNET, j)]
            assert not left, f"check failed: {left} still reachable"
            for x in p.actions:
                print(f"      - {describe_action(x)}")
    print("  check: the attack graph was rebuilt with each plan and no crown jewel is reachable")

    if a.write:
        plan = plans[a.fixes]
        if plan.status != "optimal":
            sys.exit(f"Nothing written: no plan with '{a.fixes}'.")
        cidrs: dict[str, list[str]] = {}
        for cidr, z in zones.items():
            cidrs.setdefault(z, []).append(cidr)
        for item in a.seen_as or []:
            z, _, c = item.partition("=")
            cidrs.setdefault(z, []).append(c)
        a.write.mkdir(parents=True, exist_ok=True)
        (a.write / "playbook.yml").write_text(ansible_playbook(net, plan.actions, need, cidrs), encoding="utf-8", newline="\n")
        for h, text in shell_scripts(net, plan.actions, need, cidrs).items():
            (a.write / (h + ".txt" if h == "MANUAL_STEPS" else f"fix-{safe_name(h)}.sh")).write_text(text, encoding="utf-8", newline="\n")
        print(f"\nWrote {', '.join(sorted(p.name for p in a.write.iterdir()))} to {a.write}. Review before use.")
        for m in manual_steps(net, plan.actions):
            print(f"  by hand: {m}")


if __name__ == "__main__":
    main()
