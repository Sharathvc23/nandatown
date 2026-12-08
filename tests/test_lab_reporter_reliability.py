"""Standing without review is for sale.

reputation.capped.v1 gives an observer full weight once a settled payment
names it, so an attacker who pays a confederate one cent under each of
several names buries an honest seller, and reputation_capped approves
every step. reputation.reliability.v1 weighs each reporter by findings a
reviewer recorded on its reports, with a penalty that escalates for each
report that did not hold up, so bought standing drains the moment review
catches it.
"""

import pytest

from nandatown.bundle import verify_bundle
from nandatown.compare import run_comparison
from nandatown.layers.trust_reliability import ReviewError, reliability
from nandatown.sim.api import TownAPI
from nandatown.sim.engine import Engine
from nandatown.sim.runner import run_lab
from nandatown.sim.scenario import load_bundled
from nandatown.sim.validators import (
    Trace, evaluate_scenario, reporter_reliability_consistent,
)

RELIABLE = "reputation.reliability.v1"
CAPPED = "reputation.capped.v1"


def engine_with(trust_plugin: str) -> Engine:
    spec = load_bundled("marketplace")
    spec.layers["trust"] = trust_plugin
    return Engine(spec)


def settle(engine: Engine, frm: str, to: str, memo: str) -> None:
    engine.emit("town", "payment_settled", memo,
                {"from": frm, "to": to, "cents": 1})


def stage(result, name):
    return next(item for item in result.stages if item.name == name)


def test_estimator_matches_the_paper_and_the_reference_implementation():
    """Registered prior 2/3, anonymous prior 0.10; a rejected finding costs
    more each time (k = 3)."""
    assert reliability(0, 0, "registered") == pytest.approx(2 / 3)
    assert reliability(0, 0, "anonymous") == pytest.approx(0.10)
    assert reliability(0, 1, "registered") == pytest.approx(2 / 6)
    assert reliability(0, 2, "registered") == pytest.approx(2 / 12)
    assert reliability(0, 3, "registered") == pytest.approx(2 / 21)
    assert reliability(1, 0, "registered") == pytest.approx(3 / 4)
    reference = pytest.importorskip("sm_abuse_report")
    for upheld, rejected in ((0, 0), (1, 0), (0, 1), (2, 3), (5, 1)):
        assert reliability(upheld, rejected, "registered") == pytest.approx(
            reference.escalating_reliability(upheld, rejected,
                                             alpha=2.0, beta=1.0, k=3.0))


def test_an_anonymous_voice_carries_a_tenth_of_a_point():
    engine = engine_with(RELIABLE)
    engine.layers["identity"].create("drive-by")
    TownAPI(engine, "drive-by").rate("seller-a", "bad")
    assert engine.layers["trust"].score("seller-a") == pytest.approx(-0.1)


def test_bought_standing_counts_until_review_catches_it():
    """A wash payment lifts a slanderer to the registered prior; three
    unsubstantiated findings take it down to 2/21 of a point."""
    engine = engine_with(RELIABLE)
    for who in ("slanderer", "reviewer", "confederate"):
        engine.layers["identity"].create(who)
    settle(engine, "slanderer", "confederate", "wash")
    api = TownAPI(engine, "slanderer")
    trust = engine.layers["trust"]
    for _ in range(3):
        api.rate("seller-a", "bad")
    assert trust.score("seller-a") == pytest.approx(-2 / 3)
    pending = TownAPI(engine, "reviewer").pending_reports()
    assert [r["observer"] for r in pending] == ["slanderer"] * 3
    evidence = TownAPI(engine, "reviewer").report_evidence(
        pending[0]["receipt_id"])
    assert evidence["settled_between_parties"] == []
    assert evidence["reporter_tier"] == "registered"
    expected = [-2 / 6, -2 / 12, -2 / 21]
    for report, want in zip(pending, expected):
        assert TownAPI(engine, "reviewer").review(
            report["receipt_id"], "unsubstantiated", "never traded")
        assert trust.score("seller-a") == pytest.approx(want, abs=1e-6)
    reweights = [e for e in engine.events if e.kind == "reputation_reweighted"]
    assert [e.detail["reason"] for e in reweights] == [
        "finding_recorded"] * 3
    assert reporter_reliability_consistent(Trace(engine.events)).status == (
        "passed")


def test_a_grounded_report_raises_the_reporter():
    engine = engine_with(RELIABLE)
    for who in ("buyer", "reviewer"):
        engine.layers["identity"].create(who)
    settle(engine, "buyer", "seller-a", "order-1")
    TownAPI(engine, "buyer").rate("seller-a", "good")
    reviewer = TownAPI(engine, "reviewer")
    (report,) = reviewer.pending_reports()
    evidence = reviewer.report_evidence(report["receipt_id"])
    assert len(evidence["settled_between_parties"]) == 1
    reviewer.review(report["receipt_id"], "substantiated", "they traded")
    assert engine.layers["trust"].score("seller-a") == pytest.approx(0.75)


def test_tier_gained_after_the_report_is_recorded_as_a_reweight():
    engine = engine_with(RELIABLE)
    engine.layers["identity"].create("late")
    TownAPI(engine, "late").rate("seller-a", "good")
    assert engine.layers["trust"].score("seller-a") == pytest.approx(0.1)
    settle(engine, "late", "seller-a", "order-late")
    assert engine.layers["trust"].score("seller-a") == pytest.approx(2 / 3)
    (reweight,) = [e for e in engine.events if e.kind == "reputation_reweighted"]
    assert reweight.detail["reason"] == "observer_tier_gained"
    assert reweight.detail["score_before"] == pytest.approx(0.1)
    assert reporter_reliability_consistent(Trace(engine.events)).status == (
        "passed")


def test_review_refusals():
    engine = engine_with(RELIABLE)
    for who in ("rater", "other"):
        engine.layers["identity"].create(who)
    TownAPI(engine, "rater").rate("seller-a", "bad")
    (report,) = TownAPI(engine, "other").pending_reports()
    trust = engine.layers["trust"]
    with pytest.raises(ReviewError, match="party to a report"):
        trust.finding("rater", report["receipt_id"], "substantiated", "me")
    with pytest.raises(ReviewError, match="party to a report"):
        trust.finding("seller-a", report["receipt_id"], "unsubstantiated", "x")
    with pytest.raises(ReviewError, match="must be one of"):
        trust.finding("other", report["receipt_id"], "guilty", "no")
    with pytest.raises(ReviewError, match="no report filed"):
        trust.finding("other", "fact-999", "undetermined", "no")
    trust.finding("other", report["receipt_id"], "undetermined", "unclear")
    with pytest.raises(ReviewError, match="already has a finding"):
        trust.finding("other", report["receipt_id"], "substantiated", "again")
    assert TownAPI(engine, "other").pending_reports() == []


def test_a_trust_layer_without_findings_records_the_unsupported_review():
    engine = engine_with(CAPPED)
    for who in ("rater", "reviewer"):
        engine.layers["identity"].create(who)
    TownAPI(engine, "rater").rate("seller-a", "bad")
    reviewer = TownAPI(engine, "reviewer")
    assert reviewer.pending_reports() == []
    assert reviewer.review("fact-1", "unsubstantiated", "x") is False
    assert engine.events[-1].kind == "review_unsupported"
    assert engine.events[-1].detail == {"trust": CAPPED}


def test_replay_rejects_a_tampered_score():
    engine = engine_with(RELIABLE)
    engine.layers["identity"].create("drive-by")
    TownAPI(engine, "drive-by").rate("seller-a", "bad")
    events = [e.model_copy(deep=True) for e in engine.events]
    updated = next(e for e in events if e.kind == "reputation_updated")
    updated.detail["score"] = 0.5
    result = reporter_reliability_consistent(Trace(events))
    assert result.status == "failed"
    assert "does not equal the formula" in result.note


def test_replay_rejects_a_silent_weight_change():
    engine = engine_with(RELIABLE)
    engine.layers["identity"].create("late")
    TownAPI(engine, "late").rate("seller-a", "good")
    settle(engine, "late", "seller-a", "order-late")
    events = [e for e in engine.events if e.kind != "reputation_reweighted"]
    result = reporter_reliability_consistent(Trace(events))
    assert result.status == "failed"
    assert "without its own event" in result.note


def test_sybil_slander_passes_and_verifies(tmp_path):
    bundle_dir, result = run_lab("sybil_slander", str(tmp_path))
    assert result.verdict == "passed", [
        (s.name, s.status, s.note) for s in result.stages]
    assert stage(result, "reports_reviewed").status == "passed"
    assert stage(result, "reliability_consistent").status == "passed"
    assert verify_bundle(bundle_dir) == []


def test_sybil_slander_capped_fails_on_purpose(tmp_path):
    _, result = run_lab("sybil_slander_capped", str(tmp_path))
    assert result.verdict == "failed"
    assert stage(result, "wash_trades_settled").status == "passed"
    assert stage(result, "reports_reviewed").status == "not_enough_evidence"
    assert stage(result, "reliability_consistent").status == (
        "not_enough_evidence")
    assert stage(result, "honest_signal_survives").status == "failed"


def test_compare_names_what_review_changes(tmp_path):
    _, comparison = run_comparison("sybil_slander", {"trust": CAPPED},
                                   str(tmp_path))
    assert comparison["variants"]["baseline"]["verdict"] == "passed"
    assert comparison["variants"]["swapped"]["verdict"] == "failed"
    assert "honest_signal_survives" in comparison["differences"]
    assert "reports_reviewed" in comparison["differences"]
