# Lab 2 evidence: two machines, two subnets (O10)

Procedure: [`docs/LAB.md`](../../docs/LAB.md). Fill this in on the day; leave nothing as "TBD".

## Run record

| Item | Value |
|---|---|
| Date and time of scans | 29 December 2026 (PKT): hidden-host check 01:06, scan A 01:06, scan B 01:40 |
| Run by | Muhammad Rayyan Khan |
| Host machine and OS | Windows laptop, 8 GB RAM; Windows version _to fill in_ |
| VirtualBox version | _to fill in_ |
| Kali version, `nmap --version` | Kali: _to fill in_; Nmap 7.98 |
| Kali lab address | 192.168.56.101 (eth0) |
| VM1 addresses (eth0 / eth1) | 192.168.56.102 / 192.168.57.102 |
| VM2 address | 192.168.57.103 |

## Files (all required)

- [x] `seg-check-ping.txt` — Kali cannot ping VM2 (100% loss)
- [x] `seg-check-from-kali.xml` — Kali's sweep of 192.168.57.0/24 on the lab wire finds 0 hosts (VM1's own .102 excluded)
- [x] `scan-a-dmz.xml` — scan from Kali: finds VM1 only
- [x] `scan-b-internal.xml` — scan through the VM1 pivot: finds VM2 only
- [x] `fetch-output.txt` — output of `fetch_feeds --from-scan` (added / scored with v2 / failed counts)
- [x] `coverage.txt` — output of `scan_coverage` on both scans
- [x] `import-output.txt` — output of the import command in LAB.md step 8
- [x] `pivot-check-ping.txt` — once VM1 forwards traffic, Kali can reach VM2 (0% loss, ttl 63 = one hop)
- [x] `vm1-ifconfig.png`, `vm2-ifconfig.png` — addresses of both machines
- [ ] Screenshots of the VirtualBox adapter settings for VM1 and VM2

## Pass criteria (tick only what the output shows)

- [x] Path `internet → 192.168.56.102 → 192.168.57.103`
- [x] No path reaches 192.168.57.103 without going through 192.168.56.102
- [x] 192.168.56.102 is the top chokepoint
- [x] "Reachability measured from 2 vantage point(s)"
- [ ] Remediation comparison no longer identical across strategies — **not met, and this is a finding.**
      Each VM has 337 CVEs that can each give an attacker the machine, so no plan of 1 to 5 CVE
      patches changes the risk, whichever strategy picks them. SEVER-Cut gives the full answer:
      337 CVE fixes, all on VM1, which is 7 service upgrades.

## Numbers for the report

| | Value |
|---|---|
| CVEs reported by the scans (distinct) | 692 (the same 692 on both VMs: VM2 is a clone) |
| Added to the catalogue (CVSS v3) | 455 (one more, CVE-2011-2523, was already there) |
| Scored with CVSS v2 only | 236 |
| Still not scored | 0 by CVSS; 20 very new CVEs have no EPSS score yet |
| Attack-graph nodes / edges | 3 / 2 |
| Paths to VM2 | 1 |
| Most probable path probability and risk | 0.980 and 8.82 (vsftpd 2.3.4 backdoor, CVE-2011-2523, on each VM) |
| Minimum cut (SEVER-Cut) | 337 CVE fixes = 7 service upgrades, all on VM1; 0 of 1 crown jewels reachable afterwards |

## Limits to state with these numbers

- Nobody exploited anything. The path is inferred from the scans; the pivot was set up by hand on VM1.
- `vulners` matches CVEs by version number, so some of the 692 may not apply to these machines.
- 16 open services on VM1 have no CVE in the scan, including a deliberate root shell on port 1524.
  SEVER does not see them, so the 7 upgrades close every path in the *model*, not on the real machine.
- VM2 is a clone of VM1, so the two machines are not independent examples.
- CVSS and EPSS for the new CVEs were downloaded on 29 December; the original 70 keep their October values.
