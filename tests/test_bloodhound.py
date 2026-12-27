"""BloodHound-format identity import (O12): sessions and admin rights for a scanned network."""
from __future__ import annotations

import json
import zipfile

import pytest

from apg.attackgraph import derive_attack_graph
from apg.bloodhound import apply_identity, export_bloodhound, load_bloodhound
from apg.generator import generate_network
from apg.lateral import scan_view, true_cred_edges


@pytest.mark.parametrize("seed", range(4))
def test_round_trip_restores_every_credential_step(tmp_path, seed):
    net = generate_network(seed)
    files = export_bloodhound(net, tmp_path)
    restored, rep = apply_identity(scan_view(net), load_bloodhound(files))
    assert sorted(restored.sessions) == sorted(set(net.sessions))
    assert sorted(restored.admin_of) == sorted(set(net.admin_of))
    assert {u: x.privilege for u, x in restored.users.items()} == {u: x.privilege for u, x in net.users.items()}
    assert true_cred_edges(restored) == true_cred_edges(net)
    assert sorted(derive_attack_graph(restored).edges) == sorted(derive_attack_graph(net).edges)
    assert not rep.unmatched_computers and rep.sessions == len(set(net.sessions))


def test_reads_the_collector_zip_and_reports_unknown_computers(tmp_path):
    net = generate_network(1)
    files = export_bloodhound(net, tmp_path / "bh")
    comp = json.loads(files[0].read_text())
    comp["data"].append({"ObjectIdentifier": "S-1-5-21-9-9-9-4242", "Properties": {"name": "LAPTOP-99.CORP.LOCAL"},
                         "Sessions": {"Results": []}, "LocalAdmins": {"Results": []}})
    files[0].write_text(json.dumps(comp))
    z = tmp_path / "20261227_BloodHound.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for f in files:
            zf.write(f, f"20261227_{f.name}")
    _, rep = apply_identity(scan_view(net), load_bloodhound([z]))
    assert rep.unmatched_computers == ["LAPTOP-99.CORP.LOCAL"]


def test_nested_groups_and_host_map(tmp_path):
    from apg.model import Host, Network, Service
    net = Network(hosts={"10.0.0.5": Host("10.0.0.5", "workstation", "corp", 2, [Service("smb", 445, "smb")]),
                         "srv": Host("srv", "fileserver", "corp", 6, [Service("smb", 445, "smb")])},
                  users={}, sessions=[], admin_of=[],
                  firewall={("corp", "corp"): frozenset({445})})
    d = lambda kind, data: {"meta": {"type": kind}, "data": data}
    (tmp_path / "c.json").write_text(json.dumps(d("computers", [
        {"ObjectIdentifier": "C1", "Properties": {"name": "PC-7.LAB.LOCAL"},
         "Sessions": {"Results": [{"UserSID": "U1", "ComputerSID": "C1"}]}, "LocalAdmins": {"Results": []}},
        {"ObjectIdentifier": "C2", "Properties": {"name": "SRV.LAB.LOCAL"}, "Sessions": {"Results": []},
         "LocalAdmins": {"Results": [{"ObjectIdentifier": "G-OUTER", "ObjectType": "Group"}]}}])))
    (tmp_path / "u.json").write_text(json.dumps(d("users", [{"ObjectIdentifier": "U1", "Properties": {"name": "BOB@LAB.LOCAL"}}])))
    (tmp_path / "g.json").write_text(json.dumps(d("groups", [
        {"ObjectIdentifier": "G-OUTER", "Properties": {"name": "SRV ADMINS@LAB.LOCAL"},
         "Members": [{"ObjectIdentifier": "G-INNER", "ObjectType": "Group"}]},
        {"ObjectIdentifier": "G-INNER", "Properties": {"name": "HELPDESK@LAB.LOCAL"},
         "Members": [{"ObjectIdentifier": "U1", "ObjectType": "User"},
                     {"ObjectIdentifier": "G-OUTER", "ObjectType": "Group"}]}])))      # a cycle
    out, rep = apply_identity(net, load_bloodhound(sorted(tmp_path.glob("*.json"))),
                              host_map={"PC-7.LAB.LOCAL": "10.0.0.5"})
    assert out.sessions == [("bob", "10.0.0.5")] and out.admin_of == [("bob", "srv")]
    assert true_cred_edges(out) == {("10.0.0.5", "srv")}
