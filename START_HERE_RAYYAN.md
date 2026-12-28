# Rayyan: start here

Written 27 December 2026. This branch, `sever-next`, holds everything done since your last
commit on `main` (27 October). `main` has not been touched.

**In one line:** run the two-machine lab, send back the evidence files, then review the new
planner. The lab matters most, because every multi-step result we have is still on generated
networks, and only you have the machine that can run it.

---

## 1. Get the branch running (15 minutes)

In Command Prompt, from your project folder:

```cmd
git fetch origin
git checkout sever-next
.venv\Scripts\activate.bat
pip install -r requirements.txt
python -m pytest -q
```

Expect `356 passed, 3 skipped`. The skipped ones need optional packages. If anything fails,
stop and send Abdullah the last 30 lines.

## 2. What we need from you

| # | Task | Time | Needed by | Send back |
|---|---|---|---|---|
| 1 | **Two-machine lab (O10)** | about 3 hours | first, before anything else | the files in section 3 |
| 2 | **Download the CVE scores** for the lab scans | about 45 min, or 6 min with a free NVD key | same day as the lab | `fetch-output.txt`, `coverage.txt`, changed files in `data/` |
| 3 | **Review SEVER-Cut** so you can explain it to the jury | 1 hour | before the next jury meeting | questions, or mistakes you find |
| 4 | **Paper decisions** | 10 minutes | before submission | answers to section 5 |

## 3. The lab, step by step

`docs/LAB.md` has the full instructions. Follow it for the build and the scans (steps 1 to 5,
typed on Kali and the VMs). Use the machine you ran the October scan on: Metasploitable 2 does
not run on Abdullah's Mac.

What it should show: from Kali you can reach only VM1, and VM2 can be reached only through VM1.
SEVER should then find `internet -> VM1 -> VM2` from two real scans.

**First, rehearse it** (2 minutes, no VMs needed), so you know what a good result looks like:

```cmd
python -m scripts.import_scan evidence/real_scan/metasploitable-vulners.xml=internet tests/fixtures/lab2_rehearsal_scan_b.xml=dmz --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=internal --role 192.168.56.102=web --criticality 192.168.56.102=4 --criticality 192.168.57.103=9
```

**After the scans**, copy the four files from Kali into `evidence\lab2\` (LAB.md step 6 shows how) and run these on
Windows. They replace the commands in LAB.md steps 7 and 8, which are written for Linux. Each
one is a single line.

```cmd
python -m scripts.fetch_feeds --from-scan evidence/lab2/scan-a-dmz.xml evidence/lab2/scan-b-internal.xml --api-key YOUR_KEY > evidence\lab2\fetch-output.txt
python -m scripts.scan_coverage evidence/lab2/scan-a-dmz.xml evidence/lab2/scan-b-internal.xml > evidence\lab2\coverage.txt
python -m scripts.import_scan evidence/lab2/scan-a-dmz.xml=internet evidence/lab2/scan-b-internal.xml=dmz --zone 192.168.56.0/24=dmz --zone 192.168.57.0/24=internal --role 192.168.56.102=web --criticality 192.168.56.102=4 --criticality 192.168.57.103=9 > evidence\lab2\import-output.txt
python -m pytest -q
```

- The free NVD key is at https://nvd.nist.gov/developers/request-an-api-key. Without one, leave
  out `--api-key YOUR_KEY`. **Never commit the key**, because this repository is public.
- Only use `fetch_feeds` with `--from-scan`. Without it, the command refreshes the saved EPSS and
  KEV data, and our published numbers stop matching.

**Files to send back**, all in `evidence\lab2\`:

- [ ] `seg-check-ping.txt` and `seg-check-from-kali.xml` (proof that Kali cannot see VM2)
- [ ] `scan-a-dmz.xml` and `scan-b-internal.xml`
- [ ] `fetch-output.txt`, `coverage.txt`, `import-output.txt`
- [ ] screenshots: adapter settings and `ifconfig` for both VMs
- [ ] `README.md` in that folder, filled in

**It worked if** `import-output.txt` shows a path `internet -> 192.168.56.102 -> 192.168.57.103`
and no path that reaches .103 without going through .102. If it does not, send the files anyway.
A result that fails is still useful, and LAB.md section 9 lists the usual causes.

Then commit on your own branch:

```cmd
git checkout -b lab-o10
git add evidence/lab2 data
git commit -m "Add two-machine lab evidence (O10)"
git push -u origin lab-o10
```

## 4. What changed since October

Read in this order. The first two are what the jury will ask about.

1. **SEVER-Cut** (`docs/ALGORITHM.md`, code in `apg/hardening.py`). The jury asked how we decide
   something is a bottleneck. Now there is an exact answer:
   *a bottleneck is a fix that lies on every route to a crown jewel. When there is no single one,
   we compute the smallest set of fixes that cuts every route, using max-flow min-cut.*
   Try it: `python -m scripts.explain_example`, then `streamlit run app.py` and open the
   Bottlenecks tab.
2. **Results** (`docs/EXPERIMENTS.md`, sections E6 and E6t). SEVER-Cut needs 1.28 fixes on
   average to protect every crown jewel. Patching by CVSS needs 4.25 or more.
3. **Lab kit and CVE coverage** (`docs/LAB.md`). Old CVEs that only have a CVSS v2 score can now
   be used.
4. **O12: login steps a scan cannot see** (`docs/O12_LATERAL.md`, section E7). A plan made from a
   scan alone misses the attacker reusing admin logins. After a breach, such plans fail in 119 of
   120 test networks.
5. **Large networks** (`apg/aggregate.py`, section E5c). Identical machines are grouped, so the
   exact answer no longer needs the full graph.
6. **Paper draft** (`paper/sever_paper.tex`). Not submitted.

`CHANGELOG.md` has the full list. On this branch `docs/DEMO.md` still works as the demo script,
with the new test count filled in.

## 5. Questions only you can answer

1. Are you happy with the author order Abdullah Feroz, Muhammad Rayyan Khan? Should our advisor
   be a co-author? (She needs to agree.)
2. Your ORCID and the email address for the paper.
3. The draft credits you with the threat model and lab environment, and shared credit for the
   concept and validation. Is that right?
4. Can you get SharpHound output from any Windows domain we are **allowed** to test, such as a
   university lab or your own test VM? It would let us check O12 on real logins.

## 6. Ground rules

- Branch from `sever-next`, not `main`. We merge into `main` once you have reviewed it.
- Scan only the two lab VMs, on the two lab networks.
- Do not quote a number unless it is in `docs/EXPERIMENTS.md`.
