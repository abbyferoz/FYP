"""How many of the CVEs a scan reports can SEVER score? (O11)

python -m scripts.scan_coverage evidence/real_scan/metasploitable-vulners.xml

Counts the distinct CVEs the scans report and splits them by what the local catalogue holds:
scored with CVSS v3.x, scored with CVSS v2, or not in the catalogue (run
`python -m scripts.fetch_feeds --from-scan <scan>` to fetch them; NVD access needed).
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from apg.catalog import VULNS
from scripts.fetch_feeds import scan_cves


def coverage(paths: list[Path], catalog=None) -> dict:
    catalog = VULNS if catalog is None else catalog
    found = scan_cves(paths)
    kind = Counter()
    missing = []
    for cve in found:
        v = catalog.get(cve)
        if v is None:
            kind["not in catalogue"] += 1
            missing.append(cve)
        else:
            kind["CVSS v2" if v.cvss_version.startswith("2") else "CVSS v3"] += 1
    return {"reported": len(found), "v3": kind["CVSS v3"], "v2": kind["CVSS v2"],
            "missing": kind["not in catalogue"], "missing_ids": missing}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scans", nargs="+", type=Path)
    a = ap.parse_args()
    c = coverage(a.scans)
    n = c["reported"] or 1
    print(f"{c['reported']} distinct CVEs reported by {len(a.scans)} scan file(s)")
    print(f"  scored with CVSS v3 : {c['v3']:4d} ({100 * c['v3'] / n:5.1f}%)")
    print(f"  scored with CVSS v2 : {c['v2']:4d} ({100 * c['v2'] / n:5.1f}%)")
    print(f"  not in catalogue    : {c['missing']:4d} ({100 * c['missing'] / n:5.1f}%)")
    if c["missing"]:
        print("Fetch them with: python -m scripts.fetch_feeds --from-scan " + " ".join(map(str, a.scans)))


if __name__ == "__main__":
    main()
