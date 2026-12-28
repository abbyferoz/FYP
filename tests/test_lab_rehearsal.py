"""Rehearsal of the two-subnet lab (O10, docs/LAB.md) before it is run for real.

Scan A is the real October scan (Kali -> Metasploitable 2 on 192.168.56.0/24). Scan B is
a REHEARSAL fixture: the same host moved to 192.168.57.0/24, standing in for the cloned
second VM scanned through the VM1 pivot. These tests fix what the real lab must show,
and what goes wrong when the import is set up badly. They are not lab evidence.
"""
from __future__ import annotations

from pathlib import Path

import networkx as nx

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.chokepoints import path_participation
from apg.nmap_import import merge_scans, parse_nmap_xml
from apg.paths import paths_to_all

ROOT = Path(__file__).resolve().parent.parent
SCAN_A = ROOT / "evidence/real_scan/metasploitable-vulners.xml"
SCAN_B = ROOT / "tests/fixtures/lab2_rehearsal_scan_b.xml"
ZONES = {"192.168.56.0/24": "dmz", "192.168.57.0/24": "internal"}
VM1, VM2 = "192.168.56.102", "192.168.57.103"
OCTOBER = {ln for ln in (ROOT / "tests/fixtures/october_catalog.txt").read_text().splitlines()
           if ln.startswith("CVE-")}


def build(scans, **kw):
    kw = {"zone_map": ZONES, "roles": {VM1: "web"},
          "criticality": {VM1: 4, VM2: 9}, "known_cves": OCTOBER, **kw}
    net, warnings = merge_scans(scans, **kw)
    return net, warnings, derive_attack_graph(net)


def both(vantage_b="dmz"):
    return [parse_nmap_xml(SCAN_A, "internet"), parse_nmap_xml(SCAN_B, vantage_b)]


def test_fixture_is_marked_as_rehearsal():
    assert "REHEARSAL FIXTURE, NOT LAB EVIDENCE" in SCAN_B.read_text()


def test_two_scans_give_a_two_step_path_to_the_internal_host():
    net, _, A = build(both())
    assert net.crown_jewels() == [VM2]
    paths = paths_to_all(A, INTERNET, [VM2], 5)[VM2]
    assert [p.nodes for p in paths] == [[INTERNET, VM1, VM2]]
    assert paths[0].probability > 0.9


def test_internal_host_is_not_directly_reachable_from_the_internet():
    _, _, A = build(both())
    assert A.has_edge(INTERNET, VM1)
    assert not A.has_edge(INTERNET, VM2)


def test_reachability_comes_from_the_two_vantage_points_only():
    net, warnings, _ = build(both())
    assert set(net.firewall) == {("internet", "dmz"), ("dmz", "internal")}
    assert warnings[0].startswith("Reachability measured from 2 vantage point(s)")


def test_vm1_is_the_chokepoint():
    _, _, A = build(both())
    paths = paths_to_all(A, INTERNET, [VM2], 5)[VM2]
    assert path_participation(paths)[0][0] == VM1
    patched = derive_attack_graph(build(both())[0], frozenset({(VM1, "CVE-2011-2523")}))
    assert not nx.has_path(patched, INTERNET, VM2)


def test_a_single_scan_from_outside_cannot_see_the_internal_subnet():
    net, _, A = build([parse_nmap_xml(SCAN_A, "internet")])
    assert VM2 not in net.hosts and VM2 not in A


def test_a_mismatched_vantage_name_is_flagged_and_creates_no_pivot_step():
    net, warnings, A = build(both(vantage_b="DMZ"))
    assert any("ran from zone 'DMZ'" in w for w in warnings)
    assert not A.has_edge(VM1, VM2)


def test_dashboard_loader_merges_uploaded_files_with_their_vantages():
    from apg.nmap_import import network_from_files
    files = [("scan-a-dmz.xml", SCAN_A.read_bytes()), ("scan-b-internal.xml", SCAN_B.read_bytes())]
    net, warnings = network_from_files(files, ZONES, {"scan-b-internal.xml": "dmz"},
                                       roles={VM1: "web"}, criticality={VM1: 4, VM2: 9},
                                       known_cves=OCTOBER)
    assert set(net.firewall) == {("internet", "dmz"), ("dmz", "internal")}
    assert derive_attack_graph(net).has_edge(VM1, VM2)
    single, w1 = network_from_files(files[:1], ZONES, known_cves=OCTOBER)
    assert any(w.startswith("Firewall policy was not supplied") for w in w1)
