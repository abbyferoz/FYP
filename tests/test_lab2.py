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


def test_rescan_after_the_firewall_fix_shows_a_closed_path_not_a_missing_host():
    """The fixture is a real nmap scan of a simulated VM2 (network namespaces) after the generated
    firewall rule: the machine is up and all 1000 ports are filtered."""
    fixture = Path(__file__).resolve().parent / "fixtures/rescan_all_ports_blocked.xml"
    scans = [parse_nmap_xml(LAB / "scan-a-dmz.xml", "internet"), parse_nmap_xml(fixture, "dmz")]
    zones = {"192.168.56.0/24": "dmz", "192.168.57.0/24": "internal"}
    crit = {"192.168.56.102": 4, "192.168.57.103": 9}
    net, warnings = merge_scans(scans, zone_map=zones, criticality=crit, known_cves=set(VULNS))
    assert net.crown_jewels() == ["192.168.57.103"]
    assert any("no open port was seen: 192.168.57.103" in w for w in warnings)
    A = derive_attack_graph(net)
    assert not (A.has_node("192.168.57.103") and nx.has_path(A, INTERNET, "192.168.57.103"))

    net, warnings = merge_scans(scans[:1], zone_map=zones, criticality=crit, known_cves=set(VULNS))
    assert net.crown_jewels() == []
    assert any("in no scan: 192.168.57.103" in w for w in warnings)


# ---- 29 December, second session: SEVER's rule applied on VM2, then scanned again

def rescan(name):
    scans = [parse_nmap_xml(LAB / "scan-a-dmz.xml", "internet"), parse_nmap_xml(LAB / name, "dmz")]
    net, _ = merge_scans(scans, zone_map={"192.168.56.0/24": "dmz", "192.168.57.0/24": "internal"},
                         criticality={VM1: 4, VM2: 9}, known_cves=set(VULNS))
    A = derive_attack_graph(net)
    return net, VM2 in A and nx.has_path(A, INTERNET, VM2)


@pytest.mark.parametrize("name, ports, path", [("scan-c0-before.xml", 23, True),
                                               ("scan-c1-blocked.xml", 0, False),
                                               ("scan-c2-mysql.xml", 1, True)])
def test_closed_loop_on_the_real_machines(name, ports, path):
    net, open_path = rescan(name)
    assert len(net.hosts[VM2].services) == ports
    assert open_path is path


def test_with_mysql_kept_open_a_rule_cannot_finish_the_job():
    from apg.mixed import declared_needs, exact_plan
    net, _ = rescan("scan-c2-mysql.xml")
    need = declared_needs([("internet", VM1, 80), ("dmz", VM2, 3306)])
    assert exact_plan(net, [VM2], need, ("rule",)).status == "impossible"
    assert exact_plan(net, [VM2], need).actions == [("upgrade", VM2, 3306, "mysql")]
