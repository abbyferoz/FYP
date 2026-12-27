"""The worked example on the SEVER-Cut explainer page: every claim the page makes."""
from scripts.explain_example import build

SPRING, LOG4J, PULSE = "CVE-2022-22965@app-01", "CVE-2021-44228@web-01", "CVE-2019-11510@vpn-01"
D = build()


def test_four_routes_two_jewels():
    assert D["jewels"] == ["db-01", "dc-01"]
    assert len(D["routes"]) == 4
    assert sorted({r["p"] for r in D["routes"]}) == [0.49, 0.88]


def test_spring4shell_is_the_single_point_of_failure():
    assert D["dominators"]["fix_all"] == [SPRING]
    assert D["dominators"]["hosts_by_jewel"] == {"db-01": ["app-01"], "dc-01": ["app-01"]}


def test_unit_cut_is_one_fix_and_max_flow_matches():
    assert D["plans"]["unit"]["min_cut"] == [SPRING]
    assert D["maxflow"]["unit"][0] == 1


def test_downtime_costs_move_the_cut_to_the_perimeter():
    assert sorted(D["plans"]["downtime"]["min_cut"]) == sorted([LOG4J, PULSE])
    assert D["maxflow"]["downtime"][0] == 2


def test_budget_of_one_half_a_cut_does_nothing():
    p = D["plans"]["downtime_budget1"]
    assert p["mode"] == "budgeted"
    assert p["candidates"]["prefix"] == p["baseline_risk"]
    assert [s["fix"] for s in p["steps"]] == [SPRING] and p["steps"][0]["risk_after"] == 0


def test_cvss_first_picks_the_unreachable_zerologon():
    assert D["cvss_first"][0] == "CVE-2020-1472@hr-01"
