# Multi-machine lab (O10): the first real multi-step attack path

Proposal Phase 1, Nov–Dec 2026. Budget about 3 hours, most of it waiting for scans and the
catalogue fetch.

**What it proves.** An attacker outside can reach only the DMZ machine (VM1). The internal
machine (VM2) is reachable **only through VM1**. SEVER should find the path
`internet → VM1 → VM2`, with no direct `internet → VM2` step. That reachability comes from
two real scans taken from two different positions, not from the "everything is open"
assumption a single scan forces (E3).

**Before you start, run the rehearsal.** It uses your real October scan plus a stand-in
for the second scan, and shows the result the real lab should give:

```
python -m pytest -q tests/test_lab_rehearsal.py        # 7 passed
python -m scripts.import_scan \
    evidence/real_scan/metasploitable-vulners.xml=internet \
    tests/fixtures/lab2_rehearsal_scan_b.xml=dmz \
    --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=internal \
    --role 192.168.56.102=web --criticality 192.168.56.102=4 --criticality 192.168.57.103=9
```

Expected, abridged:

```
== 192.168.57.103: 1 path(s)
  p=0.980 risk=8.82  internet -> 192.168.56.102 -> 192.168.57.103
== Chokepoints (risk-weighted path participation)
  192.168.56.102     risk=   8.82 paths=1
```

---

## 1. Topology

```
            lab-dmz  192.168.56.0/24                 lab-internal  192.168.57.0/24
   ┌──────────────┐        │        ┌──────────────┐        │        ┌──────────────┐
   │ Kali         │────────┤        │ VM1  ms2-dmz │        │        │ VM2          │
   │ "internet"   │        ├────────│ eth0 .56.102 │        │        │ ms2-internal │
   │ + NAT adapter│        │        │ eth1 .57.102 │────────┼────────│ eth0 .57.103 │
   └──────────────┘        │        └──────────────┘        │        └──────────────┘
                     host .56.1                        host .57.1
```

| Machine | Adapter 1 | Adapter 2 | Role in SEVER |
|---|---|---|---|
| Kali | Host-only `lab-dmz` | NAT (internet, needed by the `vulners` script) | the attacker; scan vantage `internet` |
| VM1 `ms2-dmz` (your existing Metasploitable 2) | Host-only `lab-dmz`, 192.168.56.102 | Host-only `lab-internal`, 192.168.57.102 | web server in the DMZ, criticality 4 |
| VM2 `ms2-internal` (linked clone of VM1) | Host-only `lab-internal`, 192.168.57.103 | — | internal server, the crown jewel, criticality 9 |

Use the machine that ran the October scan. Metasploitable 2 is a 32-bit x86 image and
does not run under VirtualBox on Apple-silicon Macs.

## 2. Build it

1. **Snapshot** Kali and VM1 first (right-click → Snapshots → Take).
2. **Second host-only network.** In VirtualBox: File → Tools → Network Manager →
   Host-only Networks → Create. Set IPv4 `192.168.57.1`, mask `255.255.255.0`, and
   **turn its DHCP server off**. Your existing host-only network (192.168.56.0/24) is
   `lab-dmz`. Use whatever names VirtualBox gives them; the subnets are what matter.
3. **Clone VM1 into VM2.** Power VM1 off. Right-click → Clone → name `ms2-internal`,
   *Linked clone*, MAC policy **"Generate new MAC addresses for all network adapters"**.
4. **Adapters.** VM1: Adapter 1 = Host-only `lab-dmz`, Adapter 2 = Host-only `lab-internal`.
   VM2: Adapter 1 = Host-only `lab-internal`, every other adapter disabled.
5. **Fix interface names on VM2** (Ubuntu 8.04 pins the old MAC to `eth0`, so the clone's
   card would come up as `eth1`). Boot VM2, log in as `msfadmin` / `msfadmin`:
   ```
   sudo rm /etc/udev/rules.d/70-persistent-net.rules
   sudo reboot
   ```
6. **Static IPs.** Edit `/etc/network/interfaces` with `sudo nano`.
   On **VM1** add:
   ```
   auto eth1
   iface eth1 inet static
       address 192.168.57.102
       netmask 255.255.255.0
   ```
   On **VM2** replace the `eth0` stanza with:
   ```
   auto eth0
   iface eth0 inet static
       address 192.168.57.103
       netmask 255.255.255.0
   ```
   Then `sudo /etc/init.d/networking restart` on each and check with `ifconfig`.
   VM1 must show `eth0` 192.168.56.102 and `eth1` 192.168.57.102. VM2 must show `eth0`
   192.168.57.103. From VM1, `ping -c2 192.168.57.103` must succeed.
7. **Note Kali's lab address:** `ip -4 addr` (the 192.168.56.x one). It is `KALI` below.

## 3. Prove the segmentation (negative evidence)

From Kali, before any pivot:

```
mkdir -p ~/lab2 && cd ~/lab2
ping -c2 -W2 192.168.57.103 | tee seg-check-ping.txt          # expect 100% packet loss
sudo nmap -sn 192.168.57.0/24 -oX seg-check-from-kali.xml     # expect 0 hosts up
```

This is what makes the result meaningful: the attacker's position cannot see VM2.

## 4. Scan A: from the attacker's position

```
sudo nmap -sV --script vulners --exclude 192.168.56.1,KALI \
     -oX scan-a-dmz.xml 192.168.56.0/24
```

Expect one host, 192.168.56.102. The `--exclude` keeps the VirtualBox host (.1) and Kali
itself out of the inventory.

## 5. Scan B: through VM1 (the pivot)

An attacker who owns VM1 can reach what VM1 can reach. Route Kali's traffic for the
internal subnet through VM1, so every probe arrives at VM2 from VM1's own address.

On **VM1**:
```
sudo sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
sudo iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE
```
On **Kali**:
```
sudo ip route add 192.168.57.0/24 via 192.168.56.102
sudo nmap -sV --script vulners --exclude 192.168.57.1,192.168.57.102 \
     -oX scan-b-internal.xml 192.168.57.0/24
```

Expect one host, 192.168.57.103. Excluding .102 matters: it is VM1's own second card,
and without the exclusion it would be imported as a separate host.

**Undo the pivot** when the scan finishes:
```
sudo ip route del 192.168.57.0/24                          # on Kali
sudo iptables -t nat -F; sudo sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'   # on VM1
```

Why this counts as a scan from the DMZ: the scanner software runs on Kali, but every probe
reaches the internal subnet from VM1's address. To a firewall between the subnets this
is identical to running nmap on VM1, whose 2008-era software cannot run the `vulners` script.

## 6. Bring the files into the repository

Copy `seg-check-ping.txt`, `seg-check-from-kali.xml`, `scan-a-dmz.xml` and
`scan-b-internal.xml` into `evidence/lab2/`. Then fill in the checklist in
`evidence/lab2/README.md`.

## 7. Add every CVE the scans reported to the catalogue (O11)

Run this on the machine with the repository and internet access, not on Kali:

```
python -m scripts.fetch_feeds --from-scan evidence/lab2/scan-a-dmz.xml evidence/lab2/scan-b-internal.xml \
    --api-key YOUR_KEY | tee evidence/lab2/fetch-output.txt
```

- About 417 CVEs. With a free NVD key (nvd.nist.gov/developers/request-an-api-key) this
  takes about 6 minutes; without one, about 45.
- It only **adds** CVEs. Existing NVD and EPSS entries and the KEV snapshot are not
  refreshed, so E1–E5 stay reproducible.
- CVEs NVD scores with **CVSS v2 only** are now fetched and scored with v2 (O11, added
  27 Dec 2026); the last lines say how many. `--v3-only` restores the old behaviour.
- Then measure coverage, and record the output with the evidence:

  ```
  python -m scripts.scan_coverage evidence/lab2/scan-a-dmz.xml evidence/lab2/scan-b-internal.xml \
      | tee evidence/lab2/coverage.txt
  ```

  It splits the reported CVEs into scored with v3, scored with v2, and still missing. The
  v2 share is the measured size of the gap O11 closes.
- Run `python -m pytest -q` afterwards. The CVSS-validation test now also checks every new
  CVE against NVD's published score.

## 8. Import and record

```
python -m scripts.import_scan \
    evidence/lab2/scan-a-dmz.xml=internet evidence/lab2/scan-b-internal.xml=dmz \
    --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=internal \
    --role 192.168.56.102=web --criticality 192.168.56.102=4 --criticality 192.168.57.103=9 \
    | tee evidence/lab2/import-output.txt
```

The `=dmz` after scan B must match the `--zone ...=dmz` name exactly. If it does not,
the importer now prints a warning and the pivot step disappears.

**Pass criteria:**

| Check | Where to see it |
|---|---|
| A path `internet → 192.168.56.102 → 192.168.57.103` | `== 192.168.57.103: N path(s)` |
| No path `internet → 192.168.57.103` directly | every listed path to .103 goes through .102 |
| VM1 is the top chokepoint | `== Chokepoints`, first line |
| Reachability came from 2 vantage points | first line of `== Assumptions and gaps` |
| The patch comparison is no longer all-equal | `== Remediation comparison` |

## 9. Traps

| Symptom | Cause | Fix |
|---|---|---|
| VM2 has no network after cloning | udev pinned the old MAC to `eth0` | Step 2.5 |
| A host `192.168.56.1` or `.57.1` appears | the VirtualBox host was scanned | the `--exclude` flags |
| A host `192.168.57.102` appears | VM1's internal card was scanned | `--exclude 192.168.57.102` |
| No step from VM1 to VM2, and a warning about zone `'...'` | `FILE=ZONE` does not match `--zone` | use the same name |
| Scan B finds nothing | pivot not active, or VM1 has no `eth1` | re-check Step 5 and `ifconfig` on VM1 |
| `vulners` reports no CVEs | Kali has no internet | enable Kali's NAT adapter |
| Only CVE-2011-2523 is scored | catalogue not extended | Step 7 |

## 10. What this does not show

- Both VMs run the same Metasploitable 2 image, so the second step reuses the same
  software. A different internal image is a later improvement.
- No exploit is executed. Steps remain modelled (`INFERRED`), as in E3.
- No identity data, so there are no credential-reuse steps.
- Two machines, one path: this validates the pipeline on real multi-step reachability.
  It is not a measurement of SEVER's accuracy.
