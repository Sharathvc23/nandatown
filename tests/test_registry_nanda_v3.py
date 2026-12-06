"""nanda-v3.v1: readers verify the index instead of trusting its operator.

Two halves. The verification primitives in ``nandatown.nanda_v3`` are
checked against a bundle recorded from a deployed NANDA Index v3, so they
are byte-compatible with the real index, not only with themselves. The
registry layer built on them is checked against an operator that holds
the root key, the log and the storage, and uses all three.
"""

import copy
import hashlib
import json
import os
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from nandatown import nanda_v3 as v3
from nandatown.sim.engine import Engine
from nandatown.sim.runner import build_engine, run_lab
from nandatown.sim.scenario import ScenarioSpec, load_bundled

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "nanda_v3")
LIVE_INDEX_ID = "urn:nanda-index:nanda-chapters"
LIVE_PIN = "root-1:u3Timb8jidP5wE74XVBFnesDdsWc138DG7fa_DH3K1wg"
LIVE_NOW = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)


def live_bundle():
    with open(os.path.join(FIXTURES, "resolve_bayarea_chapter.json"),
              encoding="utf-8") as f:
        return json.load(f)


def live_pin():
    return v3.PinnedRoot.parse(LIVE_INDEX_ID, LIVE_PIN)


def refusal(bundle, pin=None, **kwargs):
    kwargs.setdefault("now", LIVE_NOW)
    with pytest.raises(v3.V3Refusal) as caught:
        v3.verify_bundle(bundle, pin or live_pin(), **kwargs)
    return caught.value.code


# -- byte compatibility with a deployed index ---------------------------------

def test_a_bundle_recorded_from_a_deployed_index_verifies():
    record = v3.verify_bundle(live_bundle(), live_pin(), now=LIVE_NOW,
                              key_window=("2026-12-02T03:04:31Z", None))
    assert record.id.startswith("urn:ai:key:" + record.subject_key + "/")
    assert record.seq == 4 and record.leaf_index == 22
    assert record.next_hop.endswith("/.well-known/nanda-chapter-join.json")


def test_the_pin_matches_what_the_index_publishes():
    with open(os.path.join(FIXTURES, "well_known.json"),
              encoding="utf-8") as f:
        published = json.load(f)
    key = next(k for k in published["keys"] if k["key_id"] == "root-1")
    assert LIVE_PIN == "root-1:" + key["public_key"]
    assert published["index_id"] == LIVE_INDEX_ID


@pytest.mark.parametrize("mutate,code", [
    (lambda b: b["record"].update(next_hop="https://attacker.example/"),
     "record_signature_invalid"),
    (lambda b: b["record"].update(key_id="root-2"), "root_key_mismatch"),
    (lambda b: b.update(leaf_index=21), "inclusion_proof_invalid"),
    (lambda b: b["inclusion_proof"].reverse(), "inclusion_proof_invalid"),
    (lambda b: b["sth"].update(tree_size=29), "sth_signature_invalid"),
    (lambda b: b["evidence"].update(nonce="x"), "evidence_hash_mismatch"),
    (lambda b: b.pop("evidence"), "malformed_bundle"),
    (lambda b: b["record"].pop("prev"), "malformed_record"),
])
def test_tampering_with_a_live_bundle_is_refused_by_name(mutate, code):
    bundle = live_bundle()
    mutate(bundle)
    assert refusal(bundle) == code


def test_another_root_key_or_index_is_refused():
    other = v3.public_key_text(Ed25519PrivateKey.generate())
    assert refusal(live_bundle(), v3.PinnedRoot.parse(
        LIVE_INDEX_ID, "root-1:" + other)) == "record_signature_invalid"
    assert refusal(live_bundle(), v3.PinnedRoot.parse(
        "urn:nanda-index:elsewhere", LIVE_PIN)) == "audience_mismatch"


def test_a_genuine_record_for_another_name_is_refused():
    """Every other check holds for a real record of some other name; only
    the requested name tells the two apart."""
    bundle = live_bundle()
    name = bundle["record"]["id"]
    assert v3.verify_bundle(bundle, live_pin(), name=name,
                            now=LIVE_NOW).id == name
    other = name.rsplit("/", 1)[0] + "/someone-else"
    assert refusal(bundle, name=other) == "served_name_mismatch"


def test_liveness_and_key_window_are_their_own_refusals():
    late = datetime(2026, 12, 9, tzinfo=timezone.utc)
    assert refusal(live_bundle(), now=late) == "record_not_live"
    assert refusal(live_bundle(), key_window=(
        "2026-12-06T00:00:00Z", None)) == "key_window"


def test_a_malformed_pin_is_refused():
    for pin in ("", "root-1", ":u3Tim", "root-1:not-multibase"):
        with pytest.raises(v3.V3Refusal) as caught:
            v3.PinnedRoot.parse(LIVE_INDEX_ID, pin)
        assert caught.value.code in ("bad_pin", "malformed_key")


# -- evidence checks, on bundles minted here under a test root ----------------

ROOT = Ed25519PrivateKey.from_private_bytes(bytes(32))
SUBJECT = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
PIN = v3.PinnedRoot("urn:nanda-index:test", "root-1",
                    v3.public_key_text(ROOT))
NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def minted(subject=SUBJECT, *, intent_changes=None, record_changes=None,
           version=2, anchor="key", name_key=None):
    key = v3.public_key_text(subject)
    nid = f"urn:ai:key:{name_key or key}/agent"
    intent = {"id": nid, "subject_key": key, "next_hop": "https://a.example/",
              "media_type": "application/a2a-agent-card+json", "nonce": "n",
              "audience": PIN.index_id, "not_after": "2026-01-01T00:05:00Z",
              "prev": None}
    intent.update(intent_changes or {})
    evidence = {"anchor_type": anchor, "id": nid, "intent": intent,
                "intent_version": version, "nonce": "n", "subject_key": key,
                "subject_sig": v3.sign_intent(intent, subject, version)}
    record = {"id": nid, "subject_key": key, "next_hop": "https://a.example/",
              "media_type": "application/a2a-agent-card+json",
              "anchor": {"type": anchor,
                         "proof_ref": v3.evidence_hash(evidence)},
              "seq": 1, "prev": None, "issued_at": "2026-01-01T00:00:00Z",
              "expires_at": "2026-01-04T00:00:00Z", "key_id": "root-1"}
    record.update(record_changes or {})
    record = v3.sign_record(record, ROOT)
    leaves = [b"\x01" * 32, bytes.fromhex(v3.record_hash(record)),
              b"\x02" * 32]
    sth = v3.sign_sth({"tree_size": 3,
                       "root_hash": v3.merkle_root(leaves).hex(),
                       "timestamp": "2026-01-01T00:00:00Z",
                       "key_id": "root-1", "signed_time": None}, ROOT)
    return {"record": record, "leaf_index": 1,
            "inclusion_proof": [p.hex() for p in v3.inclusion_proof(leaves, 1)],
            "sth": sth, "evidence": evidence}


def test_a_minted_bundle_verifies():
    assert v3.verify_bundle(minted(), PIN, now=NOW).next_hop == \
        "https://a.example/"


@pytest.mark.parametrize("kwargs,code", [
    ({"intent_changes": {"next_hop": "https://other.example/"}},
     "intent_mismatch"),
    ({"intent_changes": {"prev": "ab" * 32}}, "intent_prev_mismatch"),
    ({"intent_changes": {"not_after": "2025-12-31T23:59:59Z"}},
     "intent_expired"),
    ({"intent_changes": {"audience": "urn:nanda-index:other"}},
     "audience_mismatch"),
    ({"version": 1}, "intent_version_unsupported"),
    ({"anchor": "dns"}, "anchor_unsupported"),
    ({"name_key": "uSomeoneElse"}, "name_key_mismatch"),
])
def test_what_the_subject_did_not_sign_is_refused(kwargs, code):
    assert refusal(minted(**kwargs), PIN, now=NOW) == code


def test_an_index_signed_record_with_a_forged_subject_signature():
    bundle = minted()
    bundle["evidence"]["subject_sig"] = v3.sign_intent(
        bundle["evidence"]["intent"], Ed25519PrivateKey.generate())
    bundle["record"] = v3.sign_record(
        dict({k: v for k, v in bundle["record"].items() if k != "sig"},
             anchor={"type": "key",
                     "proof_ref": v3.evidence_hash(bundle["evidence"])}),
        ROOT)
    leaves = [bytes.fromhex(v3.record_hash(bundle["record"]))]
    bundle.update(leaf_index=0, inclusion_proof=[], sth=v3.sign_sth(
        {"tree_size": 1, "root_hash": v3.merkle_root(leaves).hex(),
         "timestamp": "2026-01-01T00:00:00Z", "key_id": "root-1",
         "signed_time": None}, ROOT))
    assert refusal(bundle, PIN, now=NOW) == "subject_signature_invalid"


def test_canonical_bytes_refuse_what_they_cannot_reproduce():
    for value in (1.5, 10 ** 21, "\U0001F600", {1: "x"}):
        with pytest.raises(v3.V3Refusal) as caught:
            v3.canonical(value)
        assert caught.value.code == "not_canonicalizable"
    assert v3.canonical({"b": [1, None, True], "a": "é"}) == \
        '{"a":"é","b":[1,null,true]}'.encode()


# -- RFC 6962 against a naive rebuild ----------------------------------------

def naive_root(values):
    """RFC 6962 MTH written out directly, without the module's helpers."""
    hashes = [hashlib.sha256(b"\x00" + v).digest() for v in values]

    def mth(hs):
        if len(hs) == 1:
            return hs[0]
        k = 1
        while k << 1 < len(hs):
            k <<= 1
        return hashlib.sha256(b"\x01" + mth(hs[:k]) + mth(hs[k:])).digest()

    return mth(hashes)


@pytest.mark.parametrize("size", range(1, 18))
def test_inclusion_and_consistency_for_every_size(size):
    values = [bytes([i]) * 32 for i in range(size)]
    root = v3.merkle_root(values)
    assert root == naive_root(values)
    for i in range(size):
        proof = v3.inclusion_proof(values, i)
        assert v3.verify_inclusion(values[i], i, size, proof, root)
        assert not v3.verify_inclusion(values[i], (i + 1) % size or size,
                                       size, proof, root)
    for first in range(size + 1):
        proof = v3.consistency_proof(values, first, size)
        old = v3.merkle_root(values[:first])
        assert v3.verify_consistency(first, size, old, root, proof)
        if 0 < first < size:
            assert not v3.verify_consistency(first, size, b"\x00" * 32,
                                             root, proof)


# -- the registry layer under an operator that uses what it holds ------------

def town() -> Engine:
    return Engine(ScenarioSpec(name="nanda-v3-unit", agents=[],
                               layers={"registry": "nanda-v3.v1"}))


def publish(engine, name, capabilities=("sell.widget",)):
    card = engine.layers["identity"].card(name, list(capabilities), {})
    signature = engine.layers["auth"].sign_as(name, card)
    return engine.layers["registry"].publish(name, card, signature)


def operator_run(mode, *, prior_lookup=False):
    spec = load_bundled("registry_operator_rewrite")
    for agent in spec.agents:
        if agent.role == "registry_operator":
            agent.config["mode"] = mode
            if prior_lookup:
                agent.config["rewrite_at"] = 0.7
    engine = build_engine(spec)
    engine.run()
    return engine


def refusals(engine):
    return [e.detail["code"] for e in engine.events
            if e.kind == "resolution_refused"]


def test_names_are_key_derived_and_records_are_logged_before_served():
    engine = town()
    registry = engine.layers["registry"]
    assert publish(engine, "honest")
    nid = registry.cards["honest"]["id"]
    assert v3.key_derived(nid, registry.entries[0]["subject_key"])
    assert nid.endswith("/town/honest")
    assert registry.latest[nid] == 0 and registry.sth["tree_size"] == 1
    assert registry.names_with("sell.widget") == ["honest"]


def test_renewal_extends_the_chain():
    engine = town()
    registry = engine.layers["registry"]
    publish(engine, "honest")
    publish(engine, "honest", ("sell.gadget",))
    first, second = registry.entries
    assert (second["seq"], second["prev"]) == (2, v3.record_hash(first))
    assert registry.names_with("sell.gadget") == ["honest"]
    assert refusals(engine) == []


def test_a_forged_card_for_someone_elses_name_is_refused():
    engine = town()
    registry = engine.layers["registry"]
    publish(engine, "honest")
    card = engine.layers["identity"].card("honest", ["sell.widget"], {})
    engine.layers["identity"].create("rival")
    assert not registry.publish(
        "rival", card, engine.layers["auth"].sign_as("rival", card))
    assert registry.names_with("sell.widget") == ["honest"]


def test_the_address_comes_from_the_verified_record_not_the_card():
    """Editing the directory's copy of the card redirects nothing."""
    engine = town()
    registry = engine.layers["registry"]
    publish(engine, "honest")
    registry.cards["honest"]["card"]["name"] = "operator"
    assert registry.names_with("sell.widget") == ["honest"]


def test_an_index_answering_with_another_names_record_is_refused():
    engine = town()
    registry = engine.layers["registry"]
    publish(engine, "honest")
    publish(engine, "other")
    honest = registry.cards["honest"]["id"]
    other = registry.cards["other"]["id"]
    genuine = registry.serve
    registry.serve = lambda nid: genuine(other if nid == honest else nid)
    assert registry.names_with("sell.widget") == ["other"]
    assert refusals(engine) == ["served_name_mismatch"]


def test_the_scenario_passes_and_its_control_fails(tmp_path):
    _, passing = run_lab("registry_operator_rewrite", out_dir=str(tmp_path))
    _, control = run_lab("registry_operator_rewrite_owned",
                         out_dir=str(tmp_path))
    assert passing.verdict == "passed"
    assert control.verdict == "failed"
    statuses = {s.name: s.status for s in control.stages}
    assert statuses["rewrite_refused"] == "failed"
    assert statuses["operator_contained"] == "failed"


def test_an_appended_forgery_is_refused_as_an_intent_mismatch():
    engine = operator_run("append")
    assert refusals(engine) == ["intent_mismatch"]
    refused = next(e for e in engine.events if e.kind == "resolution_refused")
    assert refused.detail["next_hop_served"] == "index-operator"
    # The refused record carries the operator's own valid root signature:
    # the index issued it, the subject never asked for it.
    registry = engine.layers["registry"]
    forged = registry.entries[refused.detail["leaf_index"]]
    assert v3.record_hash(forged) == refused.detail["record_hash"]
    v3.verify_record_signature(forged, registry.pin)


def test_a_substituted_key_does_not_match_the_name():
    assert refusals(operator_run("swap_key")) == ["name_key_mismatch"]


def test_rewriting_in_place_is_refused_and_breaks_append_only():
    assert refusals(operator_run("rewrite_in_place")) == ["intent_mismatch"]
    # A reader that already saw a tree head catches the rewrite before it
    # reads the record: the new head does not extend the old one.
    engine = operator_run("rewrite_in_place", prior_lookup=True)
    assert refusals(engine) == []
    assert engine.layers["registry"].names_with("sell.widget") == []
    assert set(refusals(engine)) == {"log_inconsistent"}


@pytest.mark.parametrize("mode", ["append", "swap_key", "rewrite_in_place"])
def test_no_forgery_mode_reaches_the_operator(mode):
    engine = operator_run(mode)
    sent = [e for e in engine.events if e.kind == "message_sent"
            and e.detail.get("to") == "index-operator"]
    assert sent == []


def test_a_tree_head_under_an_unpinned_key_fails_every_name_closed():
    """An operator that swaps its root key gets nothing served, not a
    mix of old and new: every name rides on the same refused head."""
    engine = town()
    registry = engine.layers["registry"]
    publish(engine, "honest")
    registry.root = Ed25519PrivateKey.generate()
    publish(engine, "other")
    assert registry.names_with("sell.widget") == []
    assert refusals(engine) == ["sth_signature_invalid"] * 2


def test_the_eviction_scenario_also_holds_on_nanda_v3(tmp_path):
    spec = copy.deepcopy(load_bundled("registry_eviction"))
    spec.layers["registry"] = "nanda-v3.v1"
    engine = build_engine(spec)
    engine.run()
    refused = [e for e in engine.events if e.kind == "card_publish_refused"]
    assert [e.detail["publisher"] for e in refused] == ["seller-rival"]
    assert any(e.kind == "escrow_released"
               and e.detail.get("to") == "seller-honest"
               for e in engine.events)
