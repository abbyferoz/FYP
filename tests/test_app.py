"""Dashboard smoke test: the app runs headless and the Bottlenecks tab answers correctly."""
from __future__ import annotations

from pathlib import Path

import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = str(Path(__file__).resolve().parent.parent / "app.py")


def metric(at, label):
    return next(m.value for m in at.metric if m.label == label)


def test_bottlenecks_tab_on_the_demo_network():
    at = AppTest.from_file(APP, default_timeout=180).run()
    assert not at.exception
    assert "Bottlenecks (how fixes are chosen)" in [t.label for t in at.tabs]
    assert metric(at, "Single fixes that cut every crown jewel off") == "1"
    assert metric(at, "Minimum cut: fixes needed to cut every route") == "1"


def test_weighted_costs_credential_controls_and_budget_do_not_break_it():
    at = AppTest.from_file(APP, default_timeout=180).run()
    next(r for r in at.radio if r.label == "Cost of a fix").set_value(
        "Downtime by host criticality (1 / 2 / 4)").run()
    next(c for c in at.checkbox if c.label.startswith("Also allow")).check().run()
    at.number_input[0].set_value(1).run()
    next(s for s in at.slider if s.label.startswith("Chance")).set_value(0.5).run()
    next(s for s in at.slider if s.label == "Patch budget").set_value(1).run()
    assert not at.exception
    assert any("below the minimum cut" in w.value for w in at.warning)
