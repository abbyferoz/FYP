"""Fix scripts (apg/playbook.py): right rules, right order, nothing dangerous slips in."""
from __future__ import annotations

import shutil
import subprocess

import pytest
import yaml

from apg.generator import generate_network, loosen_firewall
from apg.mixed import FAMILIES, declared_needs, exact_plan, generator_needs
from apg.model import Host, Network, Service
from apg.playbook import CHAIN, ansible_playbook, firewall_specs, manual_steps, shell_scripts

CIDRS = {"dmz": ["10.0.1.0/24"], "corp": ["10.0.2.0/24"], "servers": ["10.0.3.0/24"], "data": ["10.0.4.0/24"]}


def lab(host="db", zone="data"):
    ports = frozenset({22, 80, 3306})
    web = Host("web", "web", "dmz", 4, [Service("http", 80, "Apache httpd 2.2.8", ("CVE-2021-41773",))])
    db = Host(host, "db", zone, 9, [Service("mysql", 3306, "MySQL 5.0")])
    return Network(hosts={"web": web, host: db}, users={}, sessions=[], admin_of=[],
                   firewall={("internet", "dmz"): ports, ("dmz", zone): ports})


def tasks(text, host):
    return next(p for p in yaml.safe_load(text) if p["hosts"] == host)["tasks"]


def rule_lines(script):
    return [ln.split("#")[0].split() for ln in script.splitlines() if ln.strip().startswith(f"iptables -A {CHAIN}")]


def test_needed_port_is_kept_and_the_drop_comes_last():
    net, need = lab(), declared_needs([("dmz", "db", 3306)])
    script = shell_scripts(net, [("rule", "dmz", "db")], need, CIDRS)["db"]
    rules = rule_lines(script)
    assert rules[-1][-1] == "DROP" and "10.0.1.0/24" in rules[-1]
    keep = [r for r in rules if "--dport" in r]
    assert [r[r.index("--dport") + 1] for r in keep] == ["3306"]
    assert sum(r[-1] == "DROP" for r in rules) == 1


def test_internet_rule_never_blocks_inside_traffic():
    net, need = lab(), declared_needs([("internet", "web", 80)])
    rules = rule_lines(shell_scripts(net, [("rule", "internet", "web")], need, CIDRS)["web"])
    drop = next(i for i, r in enumerate(rules) if r[-1] == "DROP")
    for cs in CIDRS.values():
        assert any(cs[0] in r and r[-1] == "RETURN" for r in rules[:drop])


def test_shell_and_ansible_contain_the_same_rules():
    net, need = lab(), declared_needs([("dmz", "db", 3306)])
    a = [("rule", "dmz", "db"), ("rule", "internet", "web")]
    scripts, book = shell_scripts(net, a, need, CIDRS), ansible_playbook(net, a, need, CIDRS)
    for host in ("db", "web"):
        chain = [t["ansible.builtin.iptables"] for t in tasks(book, host) if "ansible.builtin.iptables" in t]
        chain = [t for t in chain if t["chain"] == CHAIN and "jump" in t]
        mine = rule_lines(scripts[host])
        assert len(chain) == len(mine)
        for t, r in zip(chain, mine):
            assert t["jump"] == r[-1]
            assert t.get("source") == (r[r.index("-s") + 1] if "-s" in r else None)
            assert t.get("destination_port") == (r[r.index("--dport") + 1] if "--dport" in r else None)


def test_missing_zone_address_is_an_error_not_a_silent_gap():
    with pytest.raises(ValueError, match="dmz"):
        shell_scripts(lab(), [("rule", "dmz", "db")], declared_needs(), {})


def test_bad_address_is_refused():
    with pytest.raises(ValueError):
        shell_scripts(lab(), [("rule", "dmz", "db")], declared_needs(), {"dmz": ["10.0.0.0/24; reboot"]})


def test_hostile_host_name_cannot_add_a_command(tmp_path):
    evil = "db\ntouch PWNED #`touch PWNED`$(touch PWNED)"
    script = shell_scripts(lab(evil), [("rule", "dmz", evil)], declared_needs(), CIDRS)[evil]
    assert not any(ln.strip().startswith("touch") for ln in script.splitlines())
    subprocess.run(["sh", "-c", script, "x", "nothing"], cwd=tmp_path, capture_output=True)
    assert not (tmp_path / "PWNED").exists()


def test_upgrade_is_automatic_only_for_known_packages():
    net = lab()
    a = [("upgrade", "web", 80, "http"), ("cred", "admin", "db")]
    book = ansible_playbook(net, a, declared_needs(), CIDRS)
    assert tasks(book, "web")[0]["ansible.builtin.apt"]["name"] == "apache2"
    assert "MANUAL" in tasks(book, "db")[0]["name"]
    assert len(manual_steps(net, a)) == 2


@pytest.mark.parametrize("seed", range(8))
def test_every_generated_plan_gives_valid_scripts(seed, tmp_path):
    net = loosen_firewall(generate_network(seed, vuln_rate=0.5), 0.5, seed)
    need = generator_needs(net)
    plan = exact_plan(net, net.crown_jewels(), need, FAMILIES["all three"])
    if plan.status != "optimal":
        pytest.skip(plan.status)
    book = yaml.safe_load(ansible_playbook(net, plan.actions, need, CIDRS))
    ruled = set(firewall_specs(net, plan.actions, need, CIDRS))
    assert ruled <= {p["hosts"] for p in book}
    for host, text in shell_scripts(net, plan.actions, need, CIDRS).items():
        if host == "MANUAL_STEPS":
            continue
        f = tmp_path / "fix.sh"
        f.write_text(text, newline="\n")
        if shutil.which("sh"):
            assert subprocess.run(["sh", "-n", str(f)]).returncode == 0
