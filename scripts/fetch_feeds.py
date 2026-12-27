"""Download real vulnerability data: NVD CVE records + the CISA KEV catalog.

    python -m scripts.fetch_feeds                 # refresh all caches
    python -m scripts.fetch_feeds --kev-only      # refresh KEV + EPSS
    python -m scripts.fetch_feeds --nvd-only      # refresh NVD + EPSS
    python -m scripts.fetch_feeds --api-key KEY   # faster NVD fetching
    python -m scripts.fetch_feeds --from-scan evidence/lab2/scan-a.xml evidence/lab2/scan-b.xml
                                                  # add every CVE those scans reported (O11)

Why a cache instead of live calls: the engine must produce identical results every run
(reproducible experiments), the NVD rate-limits anonymous callers to 5 requests per 30
seconds, and the demonstrator has to work in a room with no internet. The caches under
data/ are committed to git and carry a `fetched_at` timestamp so the report can state
exactly which snapshot the numbers came from.

Uses only the standard library on purpose: one less thing to install before a demo.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
SEEDS = DATA / "cve_seeds.txt"

NVD_CACHE = DATA / "nvd_cves.json"
KEV_CACHE = DATA / "kev.json"
EPSS_CACHE = DATA / "epss.json"

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_API = "https://api.first.org/data/v1/epss?cve="
EPSS_BATCH = 50

UA = "attack-path-intel/1.0 (IBA FYP; academic research)"


def _get(
    url: str,
    api_key: str | None = None,
    timeout: int = 45,
) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": UA},
    )

    if api_key:
        req.add_header("apiKey", api_key)

    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def read_seeds(path: Path = SEEDS) -> list[str]:
    """CVE IDs from the seed file, ignoring comments and inline `# ...` notes."""
    ids = []

    for line in path.read_text().splitlines():
        line = line.split("#")[0].strip()

        if line.startswith("CVE-"):
            ids.append(line)

    return ids


def scan_cves(paths: list[Path]) -> dict[str, list[str]]:
    """Every CVE the scans reported, with where it was seen ("ip:port product version").

    Uses the importer's own parser, so the CVEs fetched are exactly the ones the
    importer would otherwise drop as "not in the local catalog".
    """
    from apg.nmap_import import parse_nmap_xml

    seen: dict[str, list[str]] = {}
    for path in paths:
        for h in parse_nmap_xml(path).hosts:
            for svc in h.services:
                where = f"{h.address}:{svc.port} {svc.product}".strip()
                for cve in svc.cve_ids:
                    seen.setdefault(cve, []).append(where)
    return dict(sorted(seen.items()))


def add_seeds(found: dict[str, list[str]], label: str, path: Path = SEEDS) -> list[str]:
    """Append CVEs not already seeded, under one dated header. Returns the new IDs."""
    have = set(read_seeds(path))
    new = [c for c in found if c not in have]
    if not new:
        return []
    stamp = datetime.now(timezone.utc).date().isoformat()
    lines = [f"", f"# --- Reported by scan: {label} (added {stamp}) " + "-" * 10]
    lines += [f"{c:<18}# {found[c][0]}" + (f" (+{len(found[c]) - 1} more)" if len(found[c]) > 1 else "")
              for c in new]
    with path.open("a") as f:
        f.write("\n".join(lines) + "\n")
    return new


def pick_cvss(metrics: dict, allow_v2: bool = True) -> dict | None:
    """The CVSS metric to trust, in preference order.

    NVD often carries several scorings for one CVE: its own analyst score plus scores
    submitted by the vendor (a CNA). We prefer NVD's Primary v3.1 so every CVE is scored
    on the same basis, then any v3.1, then v3.0. CVEs older than about 2016 may only have
    v2: with `allow_v2` (the default since O11) that is used, and the record says so in
    `cvss_version`; with allow_v2=False such CVEs are skipped and reported, as before.
    """

    keys = ("cvssMetricV31", "cvssMetricV30") + (("cvssMetricV2",) if allow_v2 else ())
    for key in keys:
        entries = metrics.get(key) or []

        for want_primary in (True, False):
            for e in entries:
                is_primary = (
                    e.get("source") == "nvd@nist.gov"
                    or e.get("type") == "Primary"
                )

                if is_primary == want_primary:
                    return e

    return None


def trim_cve(cve: dict, allow_v2: bool = True) -> dict | None:
    """NVD API record -> small cached record.

    Returns None if there is no usable CVSS score (no v3, and no v2 or v2 not allowed).
    """

    metric = pick_cvss(cve.get("metrics", {}), allow_v2)

    if not metric:
        return None

    d = metric["cvssData"]

    english = next(
        (
            x["value"]
            for x in cve.get("descriptions", [])
            if x["lang"] == "en"
        ),
        "",
    )

    cwes = sorted(
        {
            x["value"]
            for w in cve.get("weaknesses", [])
            for x in w.get("description", [])
            if x["value"].startswith("CWE-")
        }
    )

    return {
        "id": cve["id"],
        "published": cve.get("published", "")[:10],
        "description": " ".join(english.split())[:400],
        "vector": d["vectorString"],
        "cvss_version": d.get("version") or (d["vectorString"].split("/")[0][5:]
                                             if d["vectorString"].startswith("CVSS:") else "2.0"),
        "cvss_source": metric.get("source", ""),
        "nvd_base_score": d["baseScore"],
        "nvd_exploitability": metric.get("exploitabilityScore"),
        "nvd_impact": metric.get("impactScore"),
        "cwes": cwes,
    }


def fetch_kev(api_key: str | None = None) -> dict:
    print(f"KEV: fetching {KEV_URL}")

    raw = _get(KEV_URL)

    entries = {}

    for v in raw.get("vulnerabilities", []):
        entries[v["cveID"]] = {
            "name": v.get("vulnerabilityName", ""),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "date_added": v.get("dateAdded", ""),
            "due_date": v.get("dueDate", ""),
            "ransomware": (
                v.get("knownRansomwareCampaignUse", "") == "Known"
            ),
        }

    print(
        f"KEV: {len(entries)} known-exploited vulnerabilities "
        f"(catalog version {raw.get('catalogVersion', '?')})"
    )

    return {
        "_meta": {
            "source": KEV_URL,
            "catalog_version": raw.get("catalogVersion", ""),
            "date_released": raw.get("dateReleased", ""),
            "fetched_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "count": len(entries),
        },
        "entries": entries,
    }


def fetch_nvd(
    cve_ids: list[str],
    api_key: str | None,
    delay: float,
    existing: dict | None = None,
    allow_v2: bool = True,
) -> dict:
    """Fetch NVD records one CVE at a time."""

    out = dict((existing or {}).get("entries", {}))

    skipped: list[str] = []
    failed: list[str] = []

    for i, cve_id in enumerate(cve_ids, 1):
        try:
            data = _get(
                NVD_API + cve_id,
                api_key,
            )

            items = data.get("vulnerabilities", [])

            if not items:
                failed.append(f"{cve_id} (not found)")

            else:
                rec = trim_cve(items[0]["cve"], allow_v2)

                if rec is None:
                    skipped.append(cve_id)

                else:
                    out[cve_id] = rec

                    print(
                        f"  [{i:>3}/{len(cve_ids)}] "
                        f"{cve_id}  "
                        f"base={rec['nvd_base_score']:<4} "
                        f"{rec['vector']}"
                    )

        except urllib.error.HTTPError as e:
            failed.append(
                f"{cve_id} (HTTP {e.code})"
            )

            if e.code == 403:
                print(
                    "  rate limited - backing off 30s",
                    file=sys.stderr,
                )

                time.sleep(30)

        except Exception as e:  # noqa: BLE001
            failed.append(
                f"{cve_id} ({type(e).__name__})"
            )

        if i < len(cve_ids):
            time.sleep(delay)

    if skipped:
        print(
            ("\nNo CVSS score at all, skipped: " if allow_v2 else
             "\nNo CVSS v3 score (CVSS v2 only), skipped: ")
            + ", ".join(skipped)
        )
    v2 = sorted(c for c, r in out.items() if c in cve_ids and str(r.get("cvss_version", "")).startswith("2"))
    if v2:
        print(f"\nScored with CVSS v2 (no v3 in NVD): {len(v2)}")

    if failed:
        print(
            "Failed: " + ", ".join(failed),
            file=sys.stderr,
        )

    return {
        "_meta": {
            "source": (
                "https://services.nvd.nist.gov/"
                "rest/json/cves/2.0"
            ),
            "fetched_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "requested": len(cve_ids),
            "count": len(out),
            "skipped_no_v3": skipped,
            "failed": failed,
        },
        "entries": out,
    }


def fetch_epss(cve_ids: list[str]) -> dict:
    """Fetch FIRST EPSS scores for the project's seeded CVEs."""

    if not cve_ids:
        return {
            "_meta": {
                "source": (
                    "https://api.first.org/data/v1/epss"
                ),
                "fetched_at": datetime.now(
                    timezone.utc
                ).isoformat(timespec="seconds"),
                "count": 0,
            },
            "entries": {},
        }

    print(
        f"EPSS: fetching scores for "
        f"{len(cve_ids)} CVEs"
    )

    # The API returns at most 100 rows per call by default, so ask in batches;
    # one long request would silently drop everything past row 100.
    rows: list[dict] = []
    for i in range(0, len(cve_ids), EPSS_BATCH):
        rows += _get(EPSS_API + ",".join(cve_ids[i:i + EPSS_BATCH])).get("data", [])

    entries = {}

    for rec in rows:
        cve_id = rec.get("cve", "")

        if not cve_id:
            continue

        try:
            epss = float(rec["epss"])
            percentile = float(rec["percentile"])

        except (KeyError, TypeError, ValueError):
            continue

        entries[cve_id] = {
            "epss": epss,
            "percentile": percentile,
            "date": rec.get("date", ""),
        }

    print(
        f"EPSS: received {len(entries)} score(s)"
    )

    return {
        "_meta": {
            "source": (
                "https://api.first.org/data/v1/epss"
            ),
            "fetched_at": datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds"),
            "count": len(entries),
        },
        "entries": entries,
    }


def extend_catalog(
    new_ids: list[str],
    api_key: str | None,
    delay: float,
    allow_v2: bool = True,
) -> dict:
    """Add CVEs to the NVD and EPSS caches WITHOUT refreshing what is already there.

    The published experiments rest on the 20/21 October snapshots; refreshing them would
    move the EPSS-first baseline. So only missing CVEs are fetched, existing entries and
    the KEV snapshot are left exactly as they are, and each extension is logged in the
    cache's `_meta.extended`. CVEs NVD scores with CVSS v2 only are remembered, so a
    re-run does not ask for them again.
    """
    nvd = json.loads(NVD_CACHE.read_text()) if NVD_CACHE.exists() else {"_meta": {}, "entries": {}}
    meta = nvd.setdefault("_meta", {})
    # With v2 allowed, CVEs earlier skipped as "v2 only" are fetched again.
    known_v2 = set(meta.get("skipped_no_v3", [])) if not allow_v2 else set()
    todo = [c for c in new_ids if c not in nvd["entries"] and c not in known_v2]

    print(f"NVD: {len(todo)} CVE(s) to fetch, {delay}s apart, about {len(todo) * delay / 60:.1f} min"
          f"{' (using API key)' if api_key else ' (anonymous: 5 requests / 30s)'}")
    got = fetch_nvd(todo, api_key, delay, existing=None, allow_v2=allow_v2) if todo else {"_meta": {}, "entries": {}}
    added = got["entries"]
    v2_only = got["_meta"].get("skipped_no_v3", []) if not allow_v2 else []
    scored_v2 = sorted(c for c, r in added.items() if str(r.get("cvss_version", "")).startswith("2"))
    failed = got["_meta"].get("failed", [])

    nvd["entries"].update(added)
    if allow_v2:
        meta["skipped_no_v3"] = sorted(set(meta.get("skipped_no_v3", [])) - set(added))
        meta["scored_with_v2"] = sorted(set(meta.get("scored_with_v2", [])) | set(scored_v2))
    else:
        meta["skipped_no_v3"] = sorted(known_v2 | set(v2_only))
    meta["count"] = len(nvd["entries"])
    meta["requested"] = len(read_seeds())
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    meta.setdefault("extended", []).append(
        {"at": now, "added": len(added), "v2_only": len(v2_only), "scored_with_v2": len(scored_v2),
         "failed": len(failed)})
    NVD_CACHE.write_text(json.dumps(nvd, indent=1, sort_keys=True))

    epss = json.loads(EPSS_CACHE.read_text()) if EPSS_CACHE.exists() else {"_meta": {}, "entries": {}}
    need = [c for c in added if c not in epss["entries"]]
    fresh = fetch_epss(need)["entries"] if need else {}
    epss["entries"].update(fresh)
    epss["_meta"]["count"] = len(epss["entries"])
    epss["_meta"].setdefault("extended", []).append({"at": now, "added": len(fresh)})
    EPSS_CACHE.write_text(json.dumps(epss, indent=1, sort_keys=True))

    report = {"requested": len(new_ids), "already_cached": len(new_ids) - len(todo),
              "added": len(added), "v2_only": len(v2_only), "scored_with_v2": len(scored_v2),
              "failed": len(failed),
              "epss_added": len(fresh)}
    print(f"\nCatalog extended: {report['added']} added ({report['scored_with_v2']} scored with CVSS v2), "
          f"{report['v2_only']} skipped as v2 only (--v3-only), {report['failed']} failed, "
          f"{report['already_cached']} already cached. EPSS added for {report['epss_added']}.")
    print("KEV snapshot left unchanged; existing NVD and EPSS entries left unchanged.")
    return report


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    ap.add_argument(
        "--api-key",
        help=(
            "NVD API key "
            "(free from nvd.nist.gov/developers/request-an-api-key)"
        ),
    )

    ap.add_argument(
        "--delay",
        type=float,
        default=None,
        help=(
            "seconds between NVD requests "
            "(default 6.5 anonymous, 0.8 with a key)"
        ),
    )

    ap.add_argument(
        "--kev-only",
        action="store_true",
        help="refresh only the KEV catalog, plus EPSS",
    )

    ap.add_argument(
        "--nvd-only",
        action="store_true",
        help="refresh only the NVD cache, plus EPSS",
    )

    ap.add_argument(
        "--v3-only",
        action="store_true",
        help="skip CVEs that NVD scores with CVSS v2 only (the behaviour before O11)",
    )
    ap.add_argument(
        "--from-scan",
        nargs="+",
        type=Path,
        metavar="NMAP_XML",
        help=(
            "add every CVE these nmap scans reported to the seed list, then fetch only "
            "the missing ones; existing NVD/EPSS/KEV data is not refreshed"
        ),
    )

    a = ap.parse_args()

    DATA.mkdir(exist_ok=True)

    if a.from_scan:
        found = scan_cves(a.from_scan)
        new = add_seeds(found, ", ".join(p.name for p in a.from_scan))
        print(f"Scans report {len(found)} distinct CVE(s); {len(new)} were not seeded yet "
              f"and were added to {SEEDS.relative_to(DATA.parent)}.")
        delay = a.delay if a.delay is not None else (0.8 if a.api_key else 6.5)
        extend_catalog(list(found), a.api_key, delay, allow_v2=not a.v3_only)
        return

    ids = read_seeds()

    # EPSS is lightweight and refreshed whenever this script runs.
    epss_cache = fetch_epss(ids)

    EPSS_CACHE.write_text(
        json.dumps(
            epss_cache,
            indent=1,
            sort_keys=True,
        )
    )

    print(
        f"EPSS: wrote "
        f"{EPSS_CACHE.relative_to(DATA.parent)} "
        f"({EPSS_CACHE.stat().st_size // 1024} KB)\n"
    )

    if not a.nvd_only:
        KEV_CACHE.write_text(
            json.dumps(
                fetch_kev(),
                indent=1,
                sort_keys=True,
            )
        )

        print(
            f"KEV: wrote "
            f"{KEV_CACHE.relative_to(DATA.parent)} "
            f"({KEV_CACHE.stat().st_size // 1024} KB)\n"
        )

    if not a.kev_only:
        delay = (
            a.delay
            if a.delay is not None
            else (0.8 if a.api_key else 6.5)
        )

        eta = len(ids) * delay / 60

        print(
            f"NVD: {len(ids)} CVEs, "
            f"{delay}s apart, about {eta:.1f} min"
            f"{' (using API key)' if a.api_key else ' (anonymous: 5 requests / 30s)'}"
        )

        existing = (
            json.loads(NVD_CACHE.read_text())
            if NVD_CACHE.exists()
            else None
        )

        cache = fetch_nvd(
            ids,
            a.api_key,
            delay,
            existing,
        )

        NVD_CACHE.write_text(
            json.dumps(
                cache,
                indent=1,
                sort_keys=True,
            )
        )

        print(
            f"\nNVD: "
            f"{cache['_meta']['count']}/"
            f"{cache['_meta']['requested']} "
            f"cached in "
            f"{NVD_CACHE.relative_to(DATA.parent)} "
            f"({NVD_CACHE.stat().st_size // 1024} KB)"
        )


if __name__ == "__main__":
    main()