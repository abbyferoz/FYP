"""Turn a fix plan (apg/mixed.py) into scripts an administrator can review and run.

Template first: every line comes from a fixed, tested template filled with values from the plan.
No language model writes code here. (Hassan et al., Findings of ACL 2026: an 8-billion-parameter
model got 2.2% of Ansible tasks right at the first try.) Two outputs:

    ansible_playbook(...)   for managed hosts, Ansible YAML
    shell_scripts(...)      one POSIX shell script per host, for machines too old for Ansible
                            (Metasploitable 2 in the lab)

What the templates do
    rule      host firewall on the target: keep replies, allow the needed ports from the source,
              drop everything else from it. Kept in its own chain, SEVER, so it can be removed whole.
    upgrade   install the newest package the host's repositories offer, IF the service is in PACKAGES;
              otherwise a manual step. Whether that version closes the CVEs is only known after a
              new scan, and both outputs say so.
    cred      always a manual step: it is an Active Directory change, not a command on one host.

Nothing is applied by this module.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from collections import defaultdict

import yaml

from apg.mixed import Action, Needs, describe_action
from apg.model import Network

CHAIN = "SEVER"

# service name as nmap reports it, first word of the product -> Debian/Ubuntu package
PACKAGES = {("ssh", "openssh"): "openssh-server", ("http", "apache"): "apache2",
            ("mysql", "mysql"): "mysql-server", ("postgresql", "postgresql"): "postgresql",
            ("domain", "isc"): "bind9", ("ftp", "vsftpd"): "vsftpd", ("ftp", "proftpd"): "proftpd-basic"}


def package_for(net: Network, host: str, port: int, name: str) -> str | None:
    for s in net.hosts[host].services:
        if (s.port, s.name) == (port, name):
            return PACKAGES.get((name.lower(), (s.product.split() or [""])[0].lower()))
    return None


def firewall_specs(net: Network, actions, needs: Needs, cidrs: dict[str, list[str]]) -> dict[str, list[dict]]:
    """Per target host: which sources are restricted and which ports they keep. `cidrs` maps each
    zone to the addresses it is seen as; "internet" needs none and means everything else."""
    out: dict[str, dict[str, dict]] = defaultdict(dict)
    for a in sorted((a for a in actions if a[0] == "rule"), key=repr):
        _, zone, target = a
        hosts = ([h.id for h in net.hosts.values() if h.zone == target[5:]]
                 if target.startswith("zone:") else [target])
        if zone != "internet" and not cidrs.get(zone):
            raise ValueError(f"no address range given for zone {zone!r}")
        for h in hosts:
            allowed = net.firewall.get((zone, net.hosts[h].zone), frozenset())
            out[h][zone] = {"zone": zone, "keep": sorted(p for p in allowed if needs(zone, h, p)),
                            "sources": [str(ipaddress.ip_network(c)) for c in cidrs.get(zone, [])]}
    # inside sources first: the rule for "internet" is "whoever is left"
    return {h: sorted(z.values(), key=lambda s: (s["zone"] == "internet", s["zone"]))
            for h, z in sorted(out.items())}


def _plain(text: str) -> str:
    """Names come from scan files, so they never reach a script raw: a line break in a host name
    would otherwise start a new shell command."""
    return re.sub(r"[^A-Za-z0-9 ._:/>,()-]", "_", str(text))


def _rules(specs: list[dict], internal: list[str]) -> list[dict]:
    """The SEVER chain in order. A packet no line matches returns to the host's own firewall."""
    lines = [{"in_interface": "lo", "jump": "RETURN", "why": "the machine talking to itself"},
             {"ctstate": "ESTABLISHED,RELATED", "jump": "RETURN", "why": "replies"}]
    for s in specs:
        if s["zone"] == "internet":
            lines += [{"source": c, "jump": "RETURN", "why": "inside traffic is not internet traffic"}
                      for c in internal]
        for src in s["sources"] or [None]:
            lines += [{"source": src, "port": p, "jump": "RETURN", "why": _plain(f"needed from {s['zone']}")}
                      for p in s["keep"]]
            lines.append({"source": src, "jump": "DROP", "why": _plain(f"rest from {s['zone']}")})
    return lines


def _internal(cidrs) -> list[str]:
    return sorted({str(ipaddress.ip_network(c)) for z, cs in cidrs.items() if z != "internet" for c in cs})


def shell_scripts(net: Network, actions, needs: Needs, cidrs) -> dict[str, str]:
    """{host: script}. Each script takes `apply` or `undo`."""
    out = {}
    manual = manual_steps(net, actions)
    for host, specs in firewall_specs(net, actions, needs, cidrs).items():
        body = []
        for r in _rules(specs, _internal(cidrs)):
            m = ["-i", r["in_interface"]] if "in_interface" in r else []
            if "ctstate" in r:
                m += ["-m", "state", "--state", r["ctstate"]]
            if r.get("source"):
                m += ["-s", r["source"]]
            if "port" in r:
                m += ["-p", "tcp", "--dport", str(r["port"])]
            body.append(f"  iptables -A {CHAIN} {shlex.join(m)} -j {r['jump']}".replace("  -j", " -j")
                        + f"    # {r['why']}")
        out[host] = "\n".join([
            "#!/bin/sh", f"# SEVER fix for {_plain(host)}. Review before running. Usage: sh FILE apply | undo",
            "# Lives in its own iptables chain and is lost at reboot, so a mistake is easy to undo.",
            "set -e", "undo() {", f"  iptables -D INPUT -j {CHAIN} 2>/dev/null || true",
            f"  iptables -F {CHAIN} 2>/dev/null || true", f"  iptables -X {CHAIN} 2>/dev/null || true", "}",
            'case "$1" in', "apply)", "  undo", f"  iptables -N {CHAIN}", *body,
            f"  iptables -I INPUT 1 -j {CHAIN}", f"  iptables -L {CHAIN} -n ;;", "undo)", "  undo ;;",
            '*) echo "usage: $0 apply | undo"; exit 1 ;;', "esac", ""])
    if manual:
        out["MANUAL_STEPS"] = "\n".join(f"- {m}" for m in manual) + "\n"
    return out


def manual_steps(net: Network, actions) -> list[str]:
    """Everything the shell scripts do not do: upgrades and session changes."""
    out = []
    for a in sorted((a for a in actions if a[0] != "rule"), key=repr):
        extra = ""
        if a[0] == "upgrade":
            pkg = package_for(net, *a[1:])
            extra = f" (package {pkg})" if pkg else " (package not known)"
            extra += "; scan again afterwards, the newest package may still be vulnerable"
        out.append(_plain(describe_action(a)) + extra)
    return out


def ansible_playbook(net: Network, actions, needs: Needs, cidrs) -> str:
    """One play per host. Run with --check first."""
    tasks: dict[str, list[dict]] = defaultdict(list)
    for host, specs in firewall_specs(net, actions, needs, cidrs).items():
        ipt = "ansible.builtin.iptables"
        tasks[host] += [
            {"name": f"Create the {CHAIN} chain", ipt: {"chain": CHAIN, "chain_management": True}},
            {"name": f"Empty the {CHAIN} chain", ipt: {"chain": CHAIN, "flush": True}}]
        for r in _rules(specs, _internal(cidrs)):
            args = {"chain": CHAIN, "jump": r["jump"]}
            if "in_interface" in r:
                args["in_interface"] = r["in_interface"]
            if "ctstate" in r:
                args["ctstate"] = r["ctstate"].split(",")
            if r.get("source"):
                args["source"] = r["source"]
            if "port" in r:
                args |= {"protocol": "tcp", "destination_port": str(r["port"])}
            tasks[host].append({"name": f"{r['jump'].capitalize()} {r.get('source') or 'anyone'}"
                                        f"{' port ' + str(r['port']) if 'port' in r else ''}: {r['why']}", ipt: args})
        tasks[host].append({"name": f"Send incoming traffic through {CHAIN}",
                            ipt: {"chain": "INPUT", "action": "insert", "rule_num": 1, "jump": CHAIN}})
    for a in sorted((a for a in actions if a[0] == "upgrade"), key=repr):
        pkg = package_for(net, *a[1:])
        if pkg:
            tasks[a[1]].append({"name": f"{describe_action(a).capitalize()}, then scan again",
                                "ansible.builtin.apt": {"name": pkg, "state": "latest", "update_cache": True},
                                # "latest" is the point of this task, so its lint rule is switched off here
                                "tags": ["skip_ansible_lint"]})
        else:
            tasks[a[1]].append({"name": f"MANUAL {describe_action(a)}",
                                "ansible.builtin.debug": {"msg": f"No package known for this service: {describe_action(a)}"}})
    for a in sorted((a for a in actions if a[0] == "cred"), key=repr):
        tasks[a[2]].append({"name": f"MANUAL {describe_action(a)}",
                            "ansible.builtin.debug": {"msg": "Active Directory change: " + describe_action(a)}})
    plays = [{"name": f"SEVER fixes for {h}", "hosts": h, "become": True, "tasks": t}
             for h, t in sorted(tasks.items())]
    head = ("# Generated by SEVER from fixed templates. Review it, then run with --check before applying.\n"
            "# After applying: scan again and import the new scan to confirm that the path is gone.\n")
    return head + yaml.dump(plays, Dumper=_Dumper, sort_keys=False, width=110)


class _Dumper(yaml.SafeDumper):
    """Indents lists inside mappings, the style Ansible's linter asks for."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def safe_name(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", host)
