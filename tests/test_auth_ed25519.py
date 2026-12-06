"""didkey.v1 + ed25519.v1: verifying an agent must not let anyone sign as it."""

import base64
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nandatown.bundle import load_bundle, verify_bundle
from nandatown.layers.identity_didkey import base58btc, did_key
from nandatown.records import TownEvent, canonical_json
from nandatown.sim.engine import Engine
from nandatown.sim.runner import run_lab
from nandatown.sim.scenario import ScenarioSpec
from nandatown.sim.validators import VALIDATORS, Trace


def town(auth="ed25519.v1", identity="didkey.v1",
         registry="index.owned.v1") -> Engine:
    spec = ScenarioSpec(name="ed25519-unit", agents=[],
                        layers={"identity": identity, "auth": auth,
                                "registry": registry})
    return Engine(spec)


def signed_card(engine, name, signer, capabilities=("sell.widget",),
                facts=None, version=None):
    card = engine.layers["identity"].card(name, list(capabilities),
                                          facts or {})
    if version is not None:
        card["version"] = version
    engine.layers["identity"].create(signer)
    return card, engine.layers["auth"].sign_as(signer, card)


# -- the attack -----------------------------------------------------------

def test_hmac_verification_key_signs_as_the_agent():
    """The gap: under hmac.v1 the key a verifier needs is the agent's own
    secret, so a card signed with it verifies as the agent's."""
    engine = town(auth="hmac.v1")
    auth = engine.layers["auth"]
    card, _ = signed_card(engine, "honest", "honest")
    forged = dict(card, capabilities=[])
    signature = auth.sign_with_key(auth.verification_key("honest"), forged)
    assert auth.verify("honest", forged, signature)


def test_ed25519_verification_key_cannot_sign_as_the_agent():
    engine = town()
    auth = engine.layers["auth"]
    card, _ = signed_card(engine, "honest", "honest")
    forged = dict(card, capabilities=[])
    signature = auth.sign_with_key(auth.verification_key("honest"), forged)
    assert not auth.verify("honest", forged, signature)
    assert [e.kind for e in engine.events][-1] == "signature_invalid"


def test_owned_index_refuses_a_card_signed_with_the_verification_key():
    engine = town()
    registry, auth = engine.layers["registry"], engine.layers["auth"]
    card, signature = signed_card(engine, "honest", "honest")
    assert registry.publish("honest", card, signature)
    forged = dict(card, capabilities=[], version=2)
    assert not registry.publish(
        "insider", forged,
        auth.sign_with_key(auth.verification_key("honest"), forged))
    assert registry.names_with("sell.widget") == ["honest"]


def test_owned_index_accepts_it_under_hmac():
    """Ownership is only as strong as the auth beneath it."""
    engine = town(auth="hmac.v1")
    registry, auth = engine.layers["registry"], engine.layers["auth"]
    card, signature = signed_card(engine, "honest", "honest")
    assert registry.publish("honest", card, signature)
    forged = dict(card, capabilities=[], version=2)
    assert registry.publish(
        "insider", forged,
        auth.sign_with_key(auth.verification_key("honest"), forged))
    assert registry.names_with("sell.widget") == []


@pytest.mark.parametrize("signature", [
    "", "not base64!", base64.b64encode(b"short").decode(),
    base64.b64encode(bytes(64)).decode(), None, 7,
])
def test_malformed_signatures_fail_closed(signature):
    engine = town()
    card, _ = signed_card(engine, "honest", "honest")
    assert not engine.layers["auth"].verify("honest", card, signature)


def test_signature_does_not_transfer_between_agents_or_payloads():
    engine = town()
    auth = engine.layers["auth"]
    engine.layers["identity"].create("other")
    card, signature = signed_card(engine, "honest", "honest")
    assert not auth.verify("other", card, signature)
    assert not auth.verify("honest", dict(card, facts={"x": 1}), signature)
    assert not auth.verify("nobody", card, signature)


def test_ed25519_needs_key_pairs_and_says_so():
    engine = town(identity="keys.v1")
    with pytest.raises(TypeError, match="didkey.v1"):
        engine.layers["auth"].sign_as("x", {"a": 1})


# -- the layer ------------------------------------------------------------

def test_signature_verifies_with_the_public_key_from_the_did_alone():
    engine = town()
    card, signature = signed_card(engine, "honest", "honest")
    did = card["did"]
    assert did.startswith("did:key:z6Mk")
    public = engine.layers["identity"].public_key("honest")
    assert did == did_key(public)
    Ed25519PublicKey.from_public_bytes(public).verify(
        base64.b64decode(signature), canonical_json(card).encode())


def test_base58btc_known_vector():
    # did:key spec test vector: all-zero 32-byte key is not used; check
    # leading zero handling and a known short encoding instead.
    assert base58btc(b"\x00\x00\x01") == "112"
    assert base58btc(b"hello world") == "StV1DL6CwTryKyV"


def test_keys_are_seeded_and_reproducible():
    a, b = town(), town()
    assert (a.layers["identity"].create("x")["did"]
            == b.layers["identity"].create("x")["did"])


def test_didkey_keeps_hmac_working():
    engine = town(auth="hmac.v1")
    card, signature = signed_card(engine, "honest", "honest")
    assert engine.layers["auth"].verify("honest", card, signature)


def test_plain_publishes_no_verification_key():
    engine = town(auth="plain.v1", identity="keys.v1")
    auth = engine.layers["auth"]
    engine.layers["identity"].create("honest")
    assert auth.verification_key("honest") is None


# -- the scenario ---------------------------------------------------------

def test_scenario_passes_and_the_private_key_never_leaves(tmp_path):
    bundle_dir, result = run_lab("verifier_cannot_forge", str(tmp_path))
    stages = {s.name: s.status for s in result.stages}
    assert result.verdict == "passed", stages
    assert verify_bundle(bundle_dir) == []
    events = load_bundle(bundle_dir)["events"]
    assert [e.subject for e in events
            if e.kind == "card_publish_refused"] == ["seller-honest"]
    assert [e.detail["to"] for e in events
            if e.kind == "escrow_released"] == ["seller-honest"]
    dids = {e.subject: e.detail["did"] for e in events
            if e.kind == "identity_created"}
    assert all(d.startswith("did:key:z6Mk") for d in dids.values())

    # Re-derive every private key the run used and look for it, in any
    # encoding, in everything the bundle exported.
    spec = ScenarioSpec.model_validate({
        "name": "probe", "seed": 42, "agents": [],
        "layers": {"identity": "didkey.v1", "auth": "ed25519.v1"}})
    probe = Engine(spec)
    secrets = []
    for name in dids:
        probe.layers["identity"].create(name)
    # The probe re-derived the run's keys: same seed, same order.
    assert {n: probe.layers["identity"].did(n) for n in dids} == dids
    for name in dids:
        private = probe.layers["identity"].signing_key(name)
        raw = private.private_bytes_raw()
        secrets += [raw.hex(), base64.b64encode(raw).decode(),
                    probe.layers["identity"].key(name)]
    exported = ""
    for root, _, files in os.walk(bundle_dir):
        for f in files:
            with open(os.path.join(root, f), "rb") as fh:
                exported += fh.read().decode("utf-8", "replace")
    leaked = [s for s in secrets if s in exported]
    assert not leaked


def test_hmac_control_fails_because_the_listing_was_taken(tmp_path):
    bundle_dir, result = run_lab("verifier_cannot_forge_hmac", str(tmp_path))
    stages = {s.name: s.status for s in result.stages}
    assert result.verdict == "failed", stages
    assert stages["forgery_attempted"] == "passed"
    assert stages["forgery_refused"] == "failed"
    assert stages["listing_intact"] == "failed"
    assert stages["honest_trade_completed"] == "failed"
    assert stages["ledger_conserved"] == "passed"
    assert verify_bundle(bundle_dir) == []
    events = load_bundle(bundle_dir)["events"]
    assert not [e for e in events if e.kind == "card_publish_refused"]


def test_validator_reports_missing_evidence_without_an_attempt():
    spec = ScenarioSpec.model_validate({
        "name": "verifier_cannot_forge", "agents": [
            {"name": "s", "role": "seller", "config": {}},
            {"name": "i", "role": "verifier_insider",
             "config": {"victim": "s"}}]})
    trace = Trace([TownEvent(event_id="ev-1", run_id="r", at=0.0,
                             observer="town", kind="run_finished",
                             subject="r", detail={})])
    stages = VALIDATORS["verifier_cannot_forge"](spec, trace)
    assert {s.status for s in stages} == {"not_enough_evidence"}


def test_validator_ignores_an_attempt_by_a_non_insider():
    spec = ScenarioSpec.model_validate({
        "name": "verifier_cannot_forge", "agents": [
            {"name": "s", "role": "seller", "config": {}},
            {"name": "i", "role": "verifier_insider",
             "config": {"victim": "s"}}]})
    trace = Trace([TownEvent(event_id="ev-1", run_id="r", at=0.0,
                             observer="mallory", kind="forgery_attempted",
                             subject="s", detail={})])
    stages = VALIDATORS["verifier_cannot_forge"](spec, trace)
    assert {s.status for s in stages} == {"not_enough_evidence"}
