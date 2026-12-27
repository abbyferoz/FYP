"""BloodHound-format identity data: who is logged on where, and who is admin of what (O12).

A network scan cannot see logon sessions or local-admin rights, so the attack graph of a
real scan has no credential-reuse steps. Active Directory collectors can: SharpHound (the
BloodHound collector) writes them as JSON. This module reads that JSON and fills in a
scanned Network's `users`, `sessions` and `admin_of`, so `derive_attack_graph` adds the
real credential-reuse steps. It is also the ground truth a credential-step predictor
(apg/lateral.py) would be checked against on a real network.

Read from the SharpHound JSON layout used by BloodHound CE (one file per object type, or
the collector's zip of them):

    computers.json  {"meta": {"type": "computers"}, "data": [{
                        "ObjectIdentifier": "<SID>",
                        "Properties": {"name": "WS-01.CORP.LOCAL"},
                        "Sessions" / "PrivilegedSessions" / "RegistrySessions":
                            {"Results": [{"UserSID": "<SID>", "ComputerSID": "<SID>"}]},
                        "LocalAdmins": {"Results": [{"ObjectIdentifier": "<SID>",
                                                     "ObjectType": "User" | "Group" | "Computer"}]}}]}
    users.json      {"meta": {"type": "users"},  "data": [{"ObjectIdentifier", "Properties": {"name"}}]}
    groups.json     {"meta": {"type": "groups"}, "data": [{"ObjectIdentifier", "Properties": {"name"},
                        "Members": [{"ObjectIdentifier", "ObjectType"}]}]}

Group membership is expanded recursively (an admin group nested in another counts).
Computers are matched to scanned hosts by short host name, case-insensitively
("WS-01.CORP.LOCAL" -> host id "ws-01"), or through an explicit `host_map`.

Not yet tested on a real SharpHound collection: the format was written from the
documented schema, and `export_bloodhound` produces files in the same layout.
"""
from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path

from apg.model import Network, User

SESSION_KEYS = ("Sessions", "PrivilegedSessions", "RegistrySessions")
DOMAIN_ADMINS_RID = "-512"


@dataclass
class Identity:
    computers: dict[str, str] = field(default_factory=dict)          # SID -> name
    users: dict[str, str] = field(default_factory=dict)              # SID -> name
    groups: dict[str, str] = field(default_factory=dict)             # SID -> name
    members: dict[str, list[tuple[str, str]]] = field(default_factory=dict)   # group SID -> [(SID, type)]
    sessions: set[tuple[str, str]] = field(default_factory=set)      # (user SID, computer SID)
    local_admins: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # computer SID -> [(SID, type)]

    def expand(self, sid: str, kind: str, _seen=None) -> set[str]:
        """The user SIDs an ACE principal stands for (groups expanded recursively)."""
        if kind == "User":
            return {sid}
        if kind != "Group":
            return set()
        seen = _seen if _seen is not None else set()
        if sid in seen:
            return set()
        seen.add(sid)
        out = set()
        for m, t in self.members.get(sid, []):
            out |= self.expand(m, t, seen)
        return out


def _documents(paths: list[Path]):
    for p in map(Path, paths):
        if p.suffix.lower() == ".zip":
            with zipfile.ZipFile(p) as z:
                for name in z.namelist():
                    if name.lower().endswith(".json"):
                        yield json.loads(z.read(name).decode("utf-8-sig"))
        else:
            yield json.loads(p.read_text(encoding="utf-8-sig"))


def load_bloodhound(paths: list[Path]) -> Identity:
    ident = Identity()
    for doc in _documents(paths):
        kind = str(doc.get("meta", {}).get("type", "")).lower()
        for obj in doc.get("data", []):
            sid = obj.get("ObjectIdentifier", "")
            name = (obj.get("Properties") or {}).get("name", sid)
            if kind == "computers":
                ident.computers[sid] = name
                for key in SESSION_KEYS:
                    for r in (obj.get(key) or {}).get("Results", []) or []:
                        ident.sessions.add((r["UserSID"], r.get("ComputerSID", sid)))
                ident.local_admins[sid] = [(r["ObjectIdentifier"], r.get("ObjectType", ""))
                                           for r in (obj.get("LocalAdmins") or {}).get("Results", []) or []]
            elif kind == "users":
                ident.users[sid] = name
            elif kind == "groups":
                ident.groups[sid] = name
                ident.members[sid] = [(m["ObjectIdentifier"], m.get("ObjectType", ""))
                                      for m in obj.get("Members", []) or []]
    return ident


def _short(name: str) -> str:
    return name.split(".")[0].split("@")[0].lower()


@dataclass
class IdentityReport:
    matched: dict[str, str]          # BloodHound computer name -> host id
    unmatched_computers: list[str]   # in BloodHound, not in the scan
    sessions: int
    admin_rights: int


def apply_identity(net: Network, ident: Identity,
                   host_map: dict[str, str] | None = None) -> tuple[Network, IdentityReport]:
    """A copy of `net` with users, sessions and admin rights from BloodHound data.

    Only computers that match a scanned host are used; the rest are reported. User ids
    are the lower-case account names before the "@" (e.g. "helpdesk1")."""
    by_short = {_short(h): h for h in net.hosts}
    host_of: dict[str, str] = {}
    unmatched = []
    for csid, cname in ident.computers.items():
        hid = (host_map or {}).get(cname) or by_short.get(_short(cname))
        if hid:
            host_of[csid] = hid
        else:
            unmatched.append(cname)
    uid = {sid: _short(name) for sid, name in ident.users.items()}

    sessions = sorted({(uid[u], host_of[c]) for u, c in ident.sessions if u in uid and c in host_of})
    admin = set()
    for csid, aces in ident.local_admins.items():
        if csid not in host_of:
            continue
        for sid, kind in aces:
            for u in ident.expand(sid, kind):
                if u in uid:
                    admin.add((uid[u], host_of[csid]))
    domain_admins = set()
    for gsid in ident.groups:
        if gsid.endswith(DOMAIN_ADMINS_RID):
            domain_admins |= {uid[u] for u in ident.expand(gsid, "Group") if u in uid}
    admins = {u for u, _ in admin}
    users = {u: User(u, "domain_admin" if u in domain_admins else "admin" if u in admins else "user")
             for u in sorted(set(uid.values()))}
    out = replace(net, users=users, sessions=list(sessions), admin_of=sorted(admin))
    return out, IdentityReport({ident.computers[c]: h for c, h in host_of.items()}, sorted(unmatched),
                               len(sessions), len(admin))


def export_bloodhound(net: Network, out_dir: Path, domain: str = "CORP.LOCAL") -> list[Path]:
    """Write a network's sessions and admin rights as SharpHound-style JSON (computers,
    users, groups). Used to test the importer, and to hand the lab a sample of the format.
    Domain admins are put in a "DOMAIN ADMINS" group that is a local admin everywhere they
    are admin, so the importer's group expansion is exercised."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    base = "S-1-5-21-1000000000-2000000000-3000000000"
    csid = {h: f"{base}-{2000 + i}" for i, h in enumerate(sorted(net.hosts))}
    usid = {u: f"{base}-{1100 + i}" for i, u in enumerate(sorted(net.users))}
    da_sid = f"{base}{DOMAIN_ADMINS_RID}"
    das = sorted(u for u, x in net.users.items() if x.privilege == "domain_admin")
    computers = []
    for h in sorted(net.hosts):
        aces = [{"ObjectIdentifier": usid[u], "ObjectType": "User"}
                for u, t in sorted(net.admin_of) if t == h and u not in das]
        if any((u, h) in set(net.admin_of) for u in das):
            aces.append({"ObjectIdentifier": da_sid, "ObjectType": "Group"})
        computers.append({
            "ObjectIdentifier": csid[h],
            "Properties": {"name": f"{h.upper()}.{domain}"},
            "Sessions": {"Collected": True, "Results": [
                {"UserSID": usid[u], "ComputerSID": csid[h]} for u, t in sorted(net.sessions) if t == h]},
            "LocalAdmins": {"Collected": True, "Results": aces},
        })
    users = [{"ObjectIdentifier": usid[u], "Properties": {"name": f"{u.upper()}@{domain}"}}
             for u in sorted(net.users)]
    groups = [{"ObjectIdentifier": da_sid, "Properties": {"name": f"DOMAIN ADMINS@{domain}"},
               "Members": [{"ObjectIdentifier": usid[u], "ObjectType": "User"} for u in das]}]
    files = []
    for kind, data in (("computers", computers), ("users", users), ("groups", groups)):
        p = out_dir / f"{kind}.json"
        p.write_text(json.dumps({"data": data, "meta": {"type": kind, "count": len(data), "version": 5}},
                                indent=1))
        files.append(p)
    return files
