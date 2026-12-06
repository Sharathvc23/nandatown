"""evidence.observers.v1: an accepted-observer policy and a quorum.

Adversarial cases first: a lying accepted observer, an outsider, a
tampered record, a self-written record, a missing policy. Then the
statuses at their boundaries, the default plugin's explicit rule, and
the scenario with its control.
"""

import pytest
from pydantic import ValidationError

from nandatown.bundle import verify_bundle
from nandatown.layers.data_facts import EvidenceError
from nandatown.layers.data_facts_observers import (
    NOT_ACCEPTED,
    SIGNATURE_INVALID,
    SUPERSEDED,
)
from nandatown.records import TownEvent
from nandatown.sim.engine import Engine
from nandatown.sim.runner import build_engine, run_lab
from nandatown.sim.scenario import AgentSpec, ScenarioSpec, load_bundled
from nandatown.sim.validators import VALIDATORS, Trace

OBSERVERS = ["a", "b", "c"]


def town(plugin="evidence.observers.v1", observers=OBSERVERS, quorum=2,
         policy=True):
    names = list(observers) + ["outsider", "seller"]
    spec = ScenarioSpec(
        name="evidence-unit",
        agents=[AgentSpec(name=n, role="seller") for n in names],
        layers={"data_facts": plugin},
        evidence_policy=({"observers": list(observers), "quorum": quorum}
                         if policy else None))
    engine = Engine(spec)
    for name in names:
        engine.layers["identity"].create(name)
    return engine


def facts(engine):
    return engine.layers["data_facts"]


# -- adversarial ---------------------------------------------------------


def test_a_lying_accepted_observer_is_outvoted_and_listed_as_dissent():
    engine = town()
    f = facts(engine)
    a = f.attest("a", "seller", "liveness", "live")
    b = f.attest("b", "seller", "liveness", "live")
    lie = f.attest("c", "seller", "liveness", "dead")
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "agreed"
    assert status["value"] == "live"
    assert status["support"] == sorted([a, b])
    assert status["dissent"] == [lie]


def test_an_outsider_carries_no_weight_and_is_reported_by_name():
    engine = town()
    f = facts(engine)
    f.attest("a", "seller", "liveness", "dead")
    out1 = f.attest("outsider", "seller", "liveness", "live")
    out2 = f.attest("outsider", "seller", "liveness", "live")
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "insufficient"
    assert status["value"] is None
    assert {i["record_id"] for i in status["ignored"]} == {out1, out2}
    assert {i["reason"] for i in status["ignored"]} == {NOT_ACCEPTED}
    flagged = [e for e in engine.events if e.kind == "receipt_not_weighted"]
    assert [e.detail["record_id"] for e in flagged] == [out1, out2]


def test_many_records_from_one_observer_are_one_vote():
    engine = town()
    f = facts(engine)
    first = f.attest("c", "seller", "liveness", "dead")
    engine.now = 1.0
    second = f.attest("c", "seller", "liveness", "dead")
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "insufficient"
    assert status["votes"] == {"c": second}
    assert {"record_id": first, "observer": "c",
            "reason": SUPERSEDED} in status["ignored"]


def test_a_record_altered_after_signing_is_ignored_not_counted():
    engine = town()
    f = facts(engine)
    a = f.attest("a", "seller", "liveness", "live")
    b = f.attest("b", "seller", "liveness", "live")
    record = next(r for r in f.records if r["record_id"] == b)
    record["value"] = "dead"
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "insufficient"
    assert status["support"] == [a]
    assert {"record_id": b, "observer": "b",
            "reason": SIGNATURE_INVALID} in status["ignored"]
    assert any(e.kind == "signature_invalid" and e.subject == b
               for e in engine.events)


def test_a_record_reattributed_to_another_observer_is_ignored():
    engine = town()
    f = facts(engine)
    f.attest("a", "seller", "liveness", "live")
    forged = f.attest("outsider", "seller", "liveness", "live")
    record = next(r for r in f.records if r["record_id"] == forged)
    record["observer"] = "b"
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "insufficient"
    assert {"record_id": forged, "observer": "b",
            "reason": SIGNATURE_INVALID} in status["ignored"]


def test_a_subject_still_cannot_write_its_own_record():
    engine = town(observers=["a", "b", "seller"])
    with pytest.raises(EvidenceError):
        facts(engine).attest("seller", "seller", "liveness", "live")


def test_the_plugin_refuses_to_start_without_a_policy():
    with pytest.raises(EvidenceError, match="evidence_policy"):
        town(policy=False)


@pytest.mark.parametrize("policy, message", [
    ({"observers": ["a", "b"], "quorum": 3}, "exceeds"),
    ({"observers": ["a", "a"], "quorum": 1}, "distinct"),
    ({"observers": ["a", "b"], "quorum": 0}, "greater than or equal"),
    ({"observers": ["a", "b"], "quorum": True}, "integer"),
    ({"observers": [], "quorum": 1}, "at least 1"),
    ({"observers": ["a", "ghost"], "quorum": 1}, "not agents"),
])
def test_an_unusable_policy_is_rejected_when_the_scenario_loads(policy,
                                                                message):
    with pytest.raises(ValidationError, match=message):
        ScenarioSpec(name="x", agents=[AgentSpec(name="a", role="seller"),
                                       AgentSpec(name="b", role="seller")],
                     evidence_policy=policy)


# -- statuses at their boundaries ---------------------------------------


def test_no_records_is_insufficient_with_nothing_behind_it():
    status = facts(town()).claim_status("seller", "liveness")
    assert status["status"] == "insufficient"
    assert status["support"] == status["dissent"] == status["ignored"] == []
    assert status["policy_enforced"] is True


def test_split_votes_below_quorum_are_disputed():
    engine = town()
    f = facts(engine)
    a = f.attest("a", "seller", "liveness", "live")
    c = f.attest("c", "seller", "liveness", "dead")
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "disputed"
    assert status["value"] is None
    assert status["dissent"] == sorted([a, c])


def test_two_values_each_reaching_a_low_quorum_are_disputed():
    engine = town(quorum=1)
    f = facts(engine)
    f.attest("a", "seller", "liveness", "live")
    f.attest("b", "seller", "liveness", "dead")
    assert f.claim_status("seller", "liveness")["status"] == "disputed"


def test_an_observer_changing_its_report_moves_its_one_vote():
    engine = town()
    f = facts(engine)
    f.attest("a", "seller", "liveness", "live")
    f.attest("b", "seller", "liveness", "live")
    engine.now = 5.0
    f.attest("b", "seller", "liveness", "dead")
    f.attest("c", "seller", "liveness", "dead")
    status = f.claim_status("seller", "liveness")
    assert status["status"] == "agreed"
    assert status["value"] == "dead"


def test_claims_and_subjects_do_not_mix():
    engine = town()
    f = facts(engine)
    f.attest("a", "seller", "liveness", "live")
    f.attest("b", "seller", "trade.outcome", "live")
    f.attest("c", "outsider", "liveness", "live")
    assert f.claim_status("seller", "liveness")["status"] == "insufficient"


def test_structured_values_are_compared_canonically():
    engine = town()
    f = facts(engine)
    f.attest("a", "seller", "probe", {"state": "up", "ms": 40})
    f.attest("b", "seller", "probe", {"ms": 40, "state": "up"})
    status = f.claim_status("seller", "probe")
    assert status["status"] == "agreed"
    assert status["value"] == {"state": "up", "ms": 40}


# -- the default plugin's rule, stated -----------------------------------


def test_default_evidence_takes_the_latest_record_whoever_filed_it():
    """The gap the control scenario shows: one outsider speaking last
    decides the fact, and the declared policy is not enforced."""
    engine = town(plugin="evidence.v1")
    f = facts(engine)
    a = f.attest("a", "seller", "liveness", "live")
    b = f.attest("b", "seller", "liveness", "live")
    engine.now = 2.0
    lie = f.attest("outsider", "seller", "liveness", "dead")
    status = f.claim_status("seller", "liveness")
    assert status["policy_enforced"] is False
    assert status["rule"] == "latest single record"
    assert (status["status"], status["value"]) == ("agreed", "dead")
    assert status["support"] == [lie]
    assert status["dissent"] == [a, b]


def test_default_evidence_with_no_record_is_insufficient():
    status = facts(town(plugin="evidence.v1")).claim_status("x", "liveness")
    assert (status["status"], status["value"]) == ("insufficient", None)


# -- the scenario and its control ---------------------------------------


def test_lone_observer_passes_every_stage(tmp_path):
    bundle_dir, result = run_lab("lone_observer", str(tmp_path))
    stages = {s.name: s.status for s in result.stages}
    assert result.verdict == "passed", stages
    assert verify_bundle(bundle_dir) == []


def test_lone_observer_single_fails_on_purpose(tmp_path):
    bundle_dir, result = run_lab("lone_observer_single", str(tmp_path))
    stages = {s.name: s.status for s in result.stages}
    assert result.verdict == "failed"
    assert stages["observations_filed"] == "passed"
    assert stages["quorum_true"] == "passed"
    for name in ("lie_outvoted", "outsider_weightless",
                 "acted_on_agreed_fact", "honest_trade_completed"):
        assert stages[name] == "failed", (name, stages)
    assert verify_bundle(bundle_dir) == []


def test_lone_observer_is_deterministic():
    def trace():
        engine = build_engine(load_bundled("lone_observer"))
        engine.run()
        return [(e.kind, e.observer,
                 "RUN" if e.subject == engine.run_id else e.subject,
                 e.detail) for e in engine.events]
    assert trace() == trace()


def run_events(spec):
    engine = build_engine(spec)
    engine.run()
    return engine.events


def stage_map(spec, events):
    return {s.name: s.status
            for s in VALIDATORS["lone_observer"](spec, Trace(events))}


def test_validator_wants_a_lie_before_it_credits_outvoting_one():
    data = load_bundled("lone_observer").model_dump()
    data["agents"] = [a for a in data["agents"]
                      if a["name"] != "observer-tokyo"]
    data["evidence_policy"] = {"observers": ["observer-bayarea",
                                             "observer-london"], "quorum": 2}
    spec = ScenarioSpec.model_validate(data)
    stages = stage_map(spec, run_events(spec))
    assert stages["lie_outvoted"] != "passed"


def test_validator_does_not_take_the_buyers_word_for_the_truth():
    """A consult record claiming the departed seller is live fails,
    whatever the plugin said."""
    spec = load_bundled("lone_observer")
    events = run_events(spec)
    forged = []
    for e in events:
        if e.kind == "evidence_consulted" and e.subject == "seller-departed":
            e = e.model_copy(update={"detail": dict(e.detail, value="live")})
        forged.append(e)
    assert stage_map(spec, forged)["lie_outvoted"] == "failed"


def test_validator_requires_outsider_records_to_be_listed_as_ignored():
    spec = load_bundled("lone_observer")
    events = [e.model_copy(update={"detail": dict(e.detail, ignored=[])})
              if e.kind == "evidence_consulted" else e
              for e in run_events(spec)]
    assert stage_map(spec, events)["outsider_weightless"] == "failed"


def test_validator_counts_quote_requests_to_a_departed_seller():
    spec = load_bundled("lone_observer")
    events = run_events(spec)
    stray = TownEvent(event_id="ev-stray", run_id=events[0].run_id,
                      at=9.0, observer="buyer-1", kind="message_sent",
                      subject="m-stray",
                      detail={"to": "seller-departed",
                              "kind": "quote_request"})
    assert stage_map(spec, events + [stray])["acted_on_agreed_fact"] \
        == "failed"


def test_validator_without_a_policy_reports_missing_evidence():
    spec = load_bundled("lone_observer_single")
    events = run_events(spec)
    spec.evidence_policy = None
    stages = VALIDATORS["lone_observer"](spec, Trace(events))
    assert [(s.name, s.status) for s in stages] == [
        ("observations_filed", "not_enough_evidence")]
