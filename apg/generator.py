"""Seeded synthetic enterprise network generator.

Produces a small but realistic segmented network: internet -> DMZ web tier ->
application/file/domain servers -> data tier, plus a corporate workstation zone with
helpdesk, DBA and domain-admin accounts whose logon sessions can be harvested.
The same seed always yields the same network (needed for reproducible experiments).
"""
from __future__ import annotations

import random

from apg.catalog import GUARANTEED_ENTRY, SERVICE_TEMPLATES
from apg.model import Host, Network, Service, User

FIREWALL: dict[tuple[str, str], frozenset[int]] = {
    ("internet", "dmz"): frozenset({80, 443}),
    ("dmz", "servers"): frozenset({8080}),
    ("corp", "dmz"): frozenset({80, 443}),
    ("corp", "corp"): frozenset({445, 3389}),
    ("corp", "servers"): frozenset({445, 3389, 8080, 135}),
    ("servers", "servers"): frozenset({445, 3389, 8080, 135, 1433}),
    ("servers", "corp"): frozenset({445, 3389}),
    ("servers", "data"): frozenset({1433, 445}),
}

_CRITICALITY = {"web": 3, "app": 5, "fileserver": 6, "dc": 9, "workstation": 2}
_ZONE = {"web": "dmz", "app": "servers", "fileserver": "servers", "dc": "servers",
         "db": "data", "workstation": "corp"}


# Scan-visible clue of an administrator's presence (O12 study). Real hosts where admins work
# often expose remote-management services; here: WinRM on 5985. Not an admin port in the
# attack model and never vulnerable, so it changes what a scan sees, not the attack graph.
ADMIN_CLUE = ("winrm", 5985, "Windows Remote Management (admin clue)")
ADMIN_ACCOUNTS = ("helpdesk1", "helpdesk2", "dba", "domadmin")


def generate_network(seed: int = 7, workstations: int = 30, web: int = 3, app: int = 4,
                     fileservers: int = 2, dbs: int = 2, vuln_rate: float = 0.35,
                     admin_signal: float = 0.0, admin_noise: float = 0.0) -> Network:
    """admin_signal: chance that a host holding an admin's logon session shows the clue.
    admin_noise: chance that any other non-DMZ host shows it anyway. Both 0 by default,
    which leaves every network exactly as before (a separate random stream is used)."""
    rng = random.Random(seed)
    hosts: dict[str, Host] = {}

    def add(role: str, n: int) -> list[str]:
        ids = []
        for i in range(1, n + 1):
            hid = f"{'ws' if role == 'workstation' else role}-{i:02d}"
            crit = _CRITICALITY.get(role, 2)
            if role == "db":
                crit = 10 if i == 1 else 8
            services = []
            for name, port, product, candidates in SERVICE_TEMPLATES[role]:
                # Roll once per service, then pick one of the CVEs that service could
                # plausibly have. Two hosts of the same role therefore end up with
                # different weaknesses, which is what makes chokepoint analysis and
                # patch prioritisation a real problem rather than a lookup.
                present = bool(candidates) and rng.random() < vuln_rate
                chosen = (rng.choice(candidates),) if present else ()
                services.append(Service(name, port, product, chosen))
            hosts[hid] = Host(hid, role, _ZONE[role], crit, services)
            ids.append(hid)
        return ids

    web_ids = add("web", web)
    app_ids = add("app", app)
    fs_ids = add("fileserver", fileservers)
    dc_ids = add("dc", 1)
    db_ids = add("db", dbs)
    ws_ids = add("workstation", workstations)

    # Guarantee an internet-reachable foothold: web-01's public HTTPS app is always
    # vulnerable to the entry CVE (Log4Shell). Without this, a low vuln_rate can produce
    # a network with no way in at all, and experiments across seeds stop being comparable.
    for svc in hosts[web_ids[0]].services:
        if svc.name == "https-app":
            svc.cve_ids = (GUARANTEED_ENTRY,)

    users: dict[str, User] = {}
    sessions: list[tuple[str, str]] = []
    admin_of: list[tuple[str, str]] = []

    for i, ws in enumerate(ws_ids, 1):
        uid = f"user{i:02d}"
        users[uid] = User(uid, "user")
        sessions.append((uid, ws))

    for name in ("helpdesk1", "helpdesk2"):           # helpdesk log into a few workstations
        users[name] = User(name, "admin")
        for ws in rng.sample(ws_ids, k=min(2, len(ws_ids))):
            sessions.append((name, ws))
        admin_of += [(name, h) for h in ws_ids + fs_ids]

    users["dba"] = User("dba", "admin")               # DBA leaves a session on an app server
    sessions.append(("dba", rng.choice(app_ids)))
    admin_of += [("dba", d) for d in db_ids]

    users["domadmin"] = User("domadmin", "domain_admin")   # domain admin: DC + a file server
    sessions.append(("domadmin", dc_ids[0]))
    sessions.append(("domadmin", rng.choice(fs_ids)))
    admin_of += [("domadmin", h) for h in hosts if _ZONE[hosts[h].role] != "dmz"]

    if admin_signal or admin_noise:
        clue_rng = random.Random(f"admin-clue:{seed}")
        admin_hosts = {h for u, h in sessions if u in ADMIN_ACCOUNTS}
        for hid in sorted(hosts):
            h = hosts[hid]
            if h.zone == "dmz":
                continue
            rate = admin_signal if hid in admin_hosts else admin_noise
            if clue_rng.random() < rate:
                h.services.append(Service(*ADMIN_CLUE, ()))

    return Network(hosts=hosts, users=users, sessions=sessions, admin_of=admin_of,
                   firewall=dict(FIREWALL))


def loosen_firewall(net: Network, looseness: float, seed: int) -> Network:
    """The same network with a more permissive internal firewall (E8). Every internal flow the policy
    does not allow (source zone, target zone, port some host in the target zone listens on) is opened
    with probability `looseness`: 0 leaves the network as it is, 1 makes the inside flat. What the
    internet can reach never changes. The same seed opens nested sets as looseness grows."""
    rng = random.Random(f"loose:{seed}")
    ports: dict[str, set[int]] = {}
    for h in net.hosts.values():
        ports.setdefault(h.zone, set()).update(s.port for s in h.services)
    fw = dict(net.firewall)
    for src in sorted(ports):
        for dst in sorted(ports):
            for port in sorted(ports[dst]):
                if rng.random() < looseness:
                    fw[src, dst] = fw.get((src, dst), frozenset()) | {port}
    return Network(net.hosts, net.users, net.sessions, net.admin_of, fw)
