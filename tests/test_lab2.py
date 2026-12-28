"""The real two-machine lab of 29 December 2026 (O10, evidence/lab2)."""
from __future__ import annotations

from pathlib import Path

import networkx as nx
import pytest

from apg.attackgraph import INTERNET, derive_attack_graph
from apg.catalog import VULNS
from apg.hardening import by_service, min_cut
from apg.nmap_import import merge_scans, parse_nmap_xml

LAB = Path(__file__).resolve().parent.parent / "evidence/lab2"
VM1, VM2 = "192.168.56.102", "192.168.57.103"

pytestmark = pytest.mark.skipif(not (LAB / "scan-b-internal.xml").exists(),
                                reason="lab evidence not present")


@pytest.fixture(scope="module")
def lab():
    scans = [parse_nmap_xml(LAB / "scan-a-dmz.xml", "internet"),
             parse_nmap_xml(LAB / "scan-b-internal.xml", "dmz")]
    net, _ = merge_scans(scans, zone_map={"192.168.56.0/24": "dmz", "192.168.57.0/24": "internal"},
                         roles={VM1: "web"}, criticality={VM1: 4, VM2: 9}, known_cves=set(VULNS))
    return scans, net, derive_attack_graph(net)


def test_each_scan_found_exactly_one_machine(lab):
    assert [[h.address for h in s.hosts] for s in lab[0]] == [[VM1], [VM2]]


def test_attacker_could_not_see_vm2_directly():
    assert "100% packet loss" in (LAB / "seg-check-ping.txt").read_text()
    assert '<hosts up="0"' in (LAB / "seg-check-from-kali.xml").read_text()


def test_the_only_route_to_vm2_is_through_vm1(lab):
    A = lab[2]
    assert list(nx.all_simple_paths(A, INTERNET, VM2)) == [[INTERNET, VM1, VM2]]


def test_the_cut_is_on_vm1_closes_the_path_and_no_single_patch_does(lab):
    _, net, A = lab
    _, cut = min_cut(A, [VM2])
    assert len(cut) > 1 and {c[0] for c in cut} == {VM1}
    left = derive_attack_graph(net, frozenset(cut))
    assert not (VM2 in left and INTERNET in left and nx.has_path(left, INTERNET, VM2))
    one_less = derive_attack_graph(net, frozenset(cut[1:]))
    assert nx.has_path(one_less, INTERNET, VM2)
    assert {p for _, p, _, _ in by_service(net, cut)} == {21, 22, 53, 80, 2121, 3306, 5432}
