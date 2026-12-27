# Lab 2 evidence: two machines, two subnets (O10)

Procedure: [`docs/LAB.md`](../../docs/LAB.md). Fill this in on the day; leave nothing as "TBD".

## Run record

| Item | Value |
|---|---|
| Date and time of scans | |
| Run by | |
| Host machine and OS | |
| VirtualBox version | |
| Kali version, `nmap --version` | |
| Kali lab address | |
| VM1 addresses (eth0 / eth1) | 192.168.56.102 / 192.168.57.102 |
| VM2 address | 192.168.57.103 |

## Files (all required)

- [ ] `seg-check-ping.txt` — Kali cannot ping VM2 (100% loss)
- [ ] `seg-check-from-kali.xml` — Kali's ping sweep of 192.168.57.0/24 finds 0 hosts
- [ ] `scan-a-dmz.xml` — scan from Kali: finds VM1 only
- [ ] `scan-b-internal.xml` — scan through the VM1 pivot: finds VM2 only
- [ ] `fetch-output.txt` — output of `fetch_feeds --from-scan` (added / scored with v2 / failed counts)
- [ ] `coverage.txt` — output of `scan_coverage` on both scans
- [ ] `import-output.txt` — output of the import command in LAB.md step 8
- [ ] Screenshots: VirtualBox adapter settings for VM1 and VM2; `ifconfig` on VM1 and VM2

## Pass criteria (tick only what the output shows)

- [ ] Path `internet → 192.168.56.102 → 192.168.57.103`
- [ ] No path reaches 192.168.57.103 without going through 192.168.56.102
- [ ] 192.168.56.102 is the top chokepoint
- [ ] "Reachability measured from 2 vantage point(s)"
- [ ] Remediation comparison no longer identical across strategies

## Numbers for the report

| | Value |
|---|---|
| CVEs reported by the scans (distinct) | |
| Added to the catalogue (CVSS v3) | |
| Scored with CVSS v2 only | |
| Still not scored | |
| Attack-graph nodes / edges | |
| Paths to VM2 | |
| Most probable path probability and risk | |
