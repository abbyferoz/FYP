"""`fetch_feeds --from-scan` (O11): add every CVE a scan reports without disturbing the
snapshot the published experiments rest on. No network: `_get` is replaced."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import scripts.fetch_feeds as ff

REAL_SCAN = Path(__file__).resolve().parent.parent / "evidence/real_scan/metasploitable-vulners.xml"

V3 = {"cvssMetricV31": [{"type": "Primary", "cvssData": {
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}}]}
V2_ONLY = {"cvssMetricV2": [{"type": "Primary", "cvssData": {
    "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "baseScore": 7.5}}]}


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Point the script at temporary caches seeded like the October snapshot."""
    seeds = tmp_path / "cve_seeds.txt"
    seeds.write_text("CVE-2011-2523   # vsftpd backdoor\n")
    nvd = tmp_path / "nvd_cves.json"
    nvd.write_text(json.dumps({"_meta": {"fetched_at": "2026-10-20T19:26:34+00:00", "count": 1},
                               "entries": {"CVE-2011-2523": {"vector": "OLD", "nvd_base_score": 9.8}}}))
    epss = tmp_path / "epss.json"
    epss.write_text(json.dumps({"_meta": {"fetched_at": "2026-10-21T18:49:51+00:00", "count": 1},
                                "entries": {"CVE-2011-2523": {"epss": 0.9618, "percentile": 0.9988}}}))
    for name, path in (("SEEDS", seeds), ("NVD_CACHE", nvd), ("EPSS_CACHE", epss), ("DATA", tmp_path)):
        monkeypatch.setattr(ff, name, path)
    monkeypatch.setattr(ff.time, "sleep", lambda s: None)

    calls: list[str] = []

    def fake_get(url, api_key=None, timeout=45):
        calls.append(url)
        if url.startswith(ff.NVD_API):
            cve = url[len(ff.NVD_API):]
            metrics = V2_ONLY if cve.endswith("1") else V3
            return {"vulnerabilities": [{"cve": {
                "id": cve, "published": "2010-01-01T00:00:00", "metrics": metrics,
                "descriptions": [{"lang": "en", "value": f"desc {cve}"}]}}]}
        ids = url[len(ff.EPSS_API):].split(",")
        return {"data": [{"cve": c, "epss": "0.5", "percentile": "0.9", "date": "2026-12-02"}
                         for c in ids]}

    monkeypatch.setattr(ff, "_get", fake_get)
    return {"seeds": seeds, "nvd": nvd, "epss": epss, "calls": calls}


def test_scan_cves_reads_what_the_importer_would_drop():
    found = ff.scan_cves([REAL_SCAN])
    assert len(found) == 417
    assert found["CVE-2011-2523"] == ["192.168.56.102:21 vsftpd 2.3.4"]


def test_add_seeds_appends_only_new_ids_once(sandbox):
    found = {"CVE-2011-2523": ["a"], "CVE-2010-4220": ["b"], "CVE-2010-4222": ["c", "d"]}
    assert ff.add_seeds(found, "scan.xml", sandbox["seeds"]) == ["CVE-2010-4220", "CVE-2010-4222"]
    assert ff.add_seeds(found, "scan.xml", sandbox["seeds"]) == []
    seeded = ff.read_seeds(sandbox["seeds"])
    assert seeded == ["CVE-2011-2523", "CVE-2010-4220", "CVE-2010-4222"]
    assert "(+1 more)" in sandbox["seeds"].read_text()


def test_extend_leaves_existing_entries_and_snapshot_dates_alone(sandbox):
    report = ff.extend_catalog(["CVE-2011-2523", "CVE-2010-4220", "CVE-2010-4221"], None, 0,
                               allow_v2=False)
    nvd = json.loads(sandbox["nvd"].read_text())
    epss = json.loads(sandbox["epss"].read_text())
    assert nvd["entries"]["CVE-2011-2523"]["vector"] == "OLD"            # not refetched
    assert epss["entries"]["CVE-2011-2523"]["epss"] == 0.9618
    assert nvd["_meta"]["fetched_at"] == "2026-10-20T19:26:34+00:00"
    assert epss["_meta"]["fetched_at"] == "2026-10-21T18:49:51+00:00"
    assert "CVE-2010-4220" in nvd["entries"] and "CVE-2010-4220" in epss["entries"]
    assert nvd["_meta"]["skipped_no_v3"] == ["CVE-2010-4221"]
    assert report == {"requested": 3, "already_cached": 1, "added": 1, "v2_only": 1,
                      "scored_with_v2": 0, "failed": 0, "epss_added": 1}
    assert not any(ff.KEV_URL in c for c in sandbox["calls"])           # KEV untouched


def test_rerun_does_not_ask_nvd_again_for_known_v2_only_cves(sandbox):
    ff.extend_catalog(["CVE-2010-4221"], None, 0, allow_v2=False)
    sandbox["calls"].clear()
    ff.extend_catalog(["CVE-2010-4221"], None, 0, allow_v2=False)
    assert sandbox["calls"] == []


def test_v2_only_cves_are_scored_with_v2_by_default(sandbox):
    report = ff.extend_catalog(["CVE-2010-4220", "CVE-2010-4221"], None, 0)
    nvd = json.loads(sandbox["nvd"].read_text())
    rec = nvd["entries"]["CVE-2010-4221"]
    assert rec["vector"] == "AV:N/AC:L/Au:N/C:P/I:P/A:P" and rec["nvd_base_score"] == 7.5
    assert nvd["_meta"]["scored_with_v2"] == ["CVE-2010-4221"]
    assert report["added"] == 2 and report["scored_with_v2"] == 1 and report["v2_only"] == 0


def test_v2_on_fetches_cves_an_earlier_v3_only_run_skipped(sandbox):
    ff.extend_catalog(["CVE-2010-4221"], None, 0, allow_v2=False)
    sandbox["calls"].clear()
    ff.extend_catalog(["CVE-2010-4221"], None, 0)
    nvd = json.loads(sandbox["nvd"].read_text())
    assert "CVE-2010-4221" in nvd["entries"] and nvd["_meta"]["skipped_no_v3"] == []
    assert any(c.startswith(ff.NVD_API) for c in sandbox["calls"])


def test_v3_is_still_preferred_when_both_exist():
    both = {**V2_ONLY, **V3}
    assert ff.pick_cvss(both)["cvssData"]["vectorString"].startswith("CVSS:3.1")


def test_epss_is_requested_in_batches(sandbox):
    ids = [f"CVE-2009-{i:04d}" for i in range(2, 230, 2)]               # 114 v3 CVEs
    ff.extend_catalog(ids, None, 0)
    epss_calls = [c for c in sandbox["calls"] if c.startswith(ff.EPSS_API)]
    assert len(epss_calls) == 3                                           # 50 + 50 + 14
    assert json.loads(sandbox["epss"].read_text())["_meta"]["count"] == 1 + len(ids)


def test_scan_coverage_splits_by_cvss_version():
    from apg.model import Vuln
    from scripts.scan_coverage import coverage
    cat = {"CVE-2011-2523": Vuln("CVE-2011-2523", "t", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
           "CVE-2010-4478": Vuln("CVE-2010-4478", "t", "AV:N/AC:L/Au:N/C:P/I:P/A:P", cvss_version="2.0")}
    c = coverage([REAL_SCAN], cat)
    assert (c["reported"], c["v3"], c["v2"], c["missing"]) == (417, 1, 1, 415)
