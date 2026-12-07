"""Path resolution through a NANDA Index v3.

Every index response here is either recorded from a deployed index
(tests/fixtures/nanda_v3) or minted under a test root key, and served
through an injected transport. Nothing here touches the network unless
NANDATOWN_LIVE_NANDA_INDEX is set (see the last test).
"""

import json
import os
import shlex
from datetime import datetime, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from fastapi.testclient import TestClient

from nandatown import nanda_v3 as v3
from nandatown.a2a_adapter import build_a2a_app
from nandatown.bundle import load_bundle, verify_bundle
from nandatown.cli import main
from nandatown.nanda_v3_client import a2a_endpoint
from nandatown.path_runner import run_path_test
from nandatown.report import render_report

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "nanda_v3")
LIVE_URL = "https://nanda-index-v3-production-63f1285f.up.railway.app"
LIVE_INDEX_ID = "urn:nanda-index:nanda-chapters"
LIVE_ROOT = "root-1:u3Timb8jidP5wE74XVBFnesDdsWc138DG7fa_DH3K1wg"
LIVE_NOW = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)

INDEX = "https://index.example"
AGENT = "http://testserver"
ROOT = Ed25519PrivateKey.from_private_bytes(bytes(32))
SUBJECT = Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
INDEX_ID = "urn:nanda-index:test"
INDEX_ROOT = "root-1:" + v3.public_key_text(ROOT)
NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
CARD = "application/a2a-agent-card+json"


def fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def name_for(subject=SUBJECT, path="agent"):
    return f"urn:ai:key:{v3.public_key_text(subject)}/{path}"


def mint(subject=SUBJECT, *, path="agent",
         next_hop=AGENT + "/.well-known/agent-card.json", media_type=CARD,
         audience=INDEX_ID, root=ROOT):
    """A /v1/resolve bundle as a v3 index would serve it."""
    key = v3.public_key_text(subject)
    nid = name_for(subject, path)
    intent = {"id": nid, "subject_key": key, "next_hop": next_hop,
              "media_type": media_type, "nonce": "n", "audience": audience,
              "not_after": "2026-01-01T00:05:00Z", "prev": None}
    evidence = {"anchor_type": "key", "id": nid, "intent": intent,
                "intent_version": 2, "nonce": "n", "subject_key": key,
                "subject_sig": v3.sign_intent(intent, subject, 2)}
    record = v3.sign_record({
        "id": nid, "subject_key": key, "next_hop": next_hop,
        "media_type": media_type,
        "anchor": {"type": "key", "proof_ref": v3.evidence_hash(evidence)},
        "seq": 1, "prev": None, "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-01-04T00:00:00Z", "key_id": "root-1"}, root)
    leaves = [b"\x01" * 32, bytes.fromhex(v3.record_hash(record))]
    sth = v3.sign_sth({"tree_size": 2,
                       "root_hash": v3.merkle_root(leaves).hex(),
                       "timestamp": "2026-01-01T00:00:01Z",
                       "key_id": "root-1", "signed_time": None}, root)
    return {"record": record, "leaf_index": 1,
            "inclusion_proof": [p.hex() for p in v3.inclusion_proof(leaves, 1)],
            "sth": sth, "evidence": evidence}


def well_known(index_id=INDEX_ID, root=ROOT, not_before=None):
    return {"spec_version": "nanda-index-v3", "active_key_id": "root-1",
            "index_id": index_id,
            "keys": [{"key_id": "root-1",
                      "public_key": v3.public_key_text(root),
                      "not_before": not_before, "not_after": None}]}


class Index:
    """An index served from memory, recording what was asked of it."""

    def __init__(self, bundles, wk=None, *, status=None, body=None,
                 raise_exc=None):
        self.bundles = bundles
        self.wk = wk if wk is not None else well_known()
        self.status, self.body, self.raise_exc = status, body, raise_exc
        self.requests = []

    def handler(self, request):
        self.requests.append(str(request.url))
        if self.raise_exc:
            raise self.raise_exc
        if request.url.path == "/.well-known/nanda-index":
            return httpx.Response(200, json=self.wk)
        if request.url.path == "/v1/resolve":
            if self.status:
                return httpx.Response(self.status, content=self.body or b"{}")
            bundle = self.bundles.get(request.url.params.get("id"))
            if bundle is None:
                return httpx.Response(404, json={"error": "not_found"})
            return httpx.Response(200, json=bundle)
        return httpx.Response(404)

    def client(self):
        return httpx.Client(base_url=INDEX,
                            transport=httpx.MockTransport(self.handler))


class Agent:
    """The reference A2A agent, counting whether it was ever contacted."""

    def __init__(self):
        self.app = TestClient(build_a2a_app(AGENT))
        self.calls = 0

    def handler(self, request):
        self.calls += 1
        response = self.app.request(request.method, request.url.path,
                                    content=request.content,
                                    headers=dict(request.headers))
        return httpx.Response(response.status_code,
                              content=response.content,
                              headers=dict(response.headers))

    def client(self):
        return httpx.Client(base_url=AGENT,
                            transport=httpx.MockTransport(self.handler))


def run(tmp_path, index, name=None, *, agent=None, clock=NOW,
        index_url=INDEX, index_id=INDEX_ID, index_root=INDEX_ROOT):
    agent = agent or Agent()
    bundle_dir, result = run_path_test(
        None, str(tmp_path), agent_name=name or name_for(),
        http=agent.client(), nanda_index=index_url, index_id=index_id,
        index_root=index_root, index_http=index.client(), index_clock=clock)
    return bundle_dir, result, agent


def stages(result):
    return {s.name: s.status for s in result.stages}


def resolution_event(bundle_dir):
    return [e for e in load_bundle(bundle_dir)["events"]
            if e.kind in ("resolution_hop", "resolution_failed")]


def refused(tmp_path, index, name=None, **kwargs):
    """Run, and assert resolution failed with one named code and nothing
    after it was attempted. Returns (code, event detail)."""
    bundle_dir, result, agent = run(tmp_path, index, name, **kwargs)
    assert stages(result)["resolution"] == "failed"
    assert stages(result)["agent_card_retrieval"] == "not_tested"
    assert result.verdict == "failed"
    assert agent.calls == 0, "a refused name must never reach an agent"
    assert verify_bundle(bundle_dir) == []
    [event] = resolution_event(bundle_dir)
    assert event.kind == "resolution_failed"
    assert event.detail["kind"] == "nanda-v3"
    assert stage_note(result).startswith(event.detail["code"])
    return event.detail["code"], event.detail


def stage_note(result):
    return {s.name: s for s in result.stages}["resolution"].note


# -- the whole path, from a verified name ------------------------------------

def test_a_verified_name_is_path_tested_end_to_end(tmp_path):
    index = Index({name_for(): mint()})
    bundle_dir, result, agent = run(tmp_path, index)
    assert result.verdict == "passed", stages(result)
    assert agent.calls > 0
    assert verify_bundle(bundle_dir) == []
    [hop] = resolution_event(bundle_dir)
    assert hop.kind == "resolution_hop"
    assert hop.detail["kind"] == "nanda-v3"
    assert hop.detail["name"] == name_for()
    assert (hop.detail["seq"], hop.detail["leaf_index"],
            hop.detail["tree_size"]) == (1, 1, 2)
    assert hop.detail["next_hop"] == AGENT + "/.well-known/agent-card.json"
    assert hop.detail["url"] == AGENT
    assert hop.detail["media_type"] == CARD
    # Well-known first, then the name, and nothing else of the index.
    assert [u.split("?")[0] for u in index.requests] == [
        INDEX + "/.well-known/nanda-index", INDEX + "/v1/resolve"]


def test_the_run_records_how_to_rerun_it_and_what_was_pinned(tmp_path):
    index = Index({name_for(): mint()})
    bundle_dir, _, _ = run(tmp_path, index)
    config = load_bundle(bundle_dir)["run"].config
    assert config["nanda_index"] == {"index": INDEX, "index_id": INDEX_ID,
                                     "index_root": INDEX_ROOT}
    argv = shlex.split(config["rerun_command"])
    assert argv[argv.index("--nanda-index") + 1] == INDEX
    assert argv[argv.index("--index-id") + 1] == INDEX_ID
    assert argv[argv.index("--index-root") + 1] == INDEX_ROOT
    assert argv[argv.index("--name") + 1] == name_for()
    assert "--url" not in argv
    report = render_report(load_bundle(bundle_dir))
    assert "--nanda-index" in report


@pytest.mark.parametrize("next_hop,endpoint", [
    ("https://a.example/.well-known/agent-card.json", "https://a.example"),
    ("https://a.example/x/.well-known/agent.json", "https://a.example/x"),
    ("https://a.example/a2a", "https://a.example/a2a"),
])
def test_the_endpoint_is_the_base_the_card_location_names(next_hop,
                                                          endpoint):
    assert a2a_endpoint(next_hop) == endpoint


# -- a record recorded from the deployed index ---------------------------------

def test_a_live_chapter_record_verifies_but_is_not_an_a2a_card(tmp_path):
    """The deployed nanda-chapters index lists chapter join documents, not
    A2A cards. The record verifies under the published root; Path then
    refuses it by media type rather than guessing what to talk to."""
    bundle = fixture("resolve_bayarea_chapter.json")
    name = bundle["record"]["id"]
    index = Index({name: bundle}, fixture("well_known.json"))
    code, detail = refused(tmp_path, index, name, clock=LIVE_NOW,
                           index_id=LIVE_INDEX_ID, index_root=LIVE_ROOT)
    assert code == "media_type_unsupported"
    assert "application/vnd.nanda.chapter-join+json" in detail["reason"]
    assert detail["verified"]["name"] == name
    assert (detail["verified"]["seq"], detail["verified"]["leaf_index"],
            detail["verified"]["tree_size"]) == (4, 22, 28)


def test_the_live_record_under_another_root_is_refused(tmp_path):
    bundle = fixture("resolve_bayarea_chapter.json")
    name = bundle["record"]["id"]
    wk = fixture("well_known.json")
    other = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    wk["keys"][0]["public_key"] = v3.public_key_text(other)
    root = "root-1:" + v3.public_key_text(other)
    index = Index({name: bundle}, wk)
    assert refused(tmp_path, index, name, clock=LIVE_NOW,
                   index_id=LIVE_INDEX_ID,
                   index_root=root)[0] == "record_signature_invalid"


# -- every refusal, by name ---------------------------------------------------

def tampered(**record_changes):
    bundle = mint()
    bundle["record"].update(record_changes)
    return bundle


def resigned(**record_changes):
    """What the index operator can do: change the record and sign it."""
    bundle = mint()
    record = {k: v for k, v in bundle["record"].items() if k != "sig"}
    record.update(record_changes)
    bundle["record"] = v3.sign_record(record, ROOT)
    return bundle


OTHER = Ed25519PrivateKey.from_private_bytes(bytes([5]) * 32)


@pytest.mark.parametrize("index,code", [
    (Index({}), "name_not_served"),
    (Index({}, status=500), "index_http_status"),
    (Index({}, status=200, body=b"not json"), "index_response_invalid"),
    (Index({}, raise_exc=httpx.ConnectError("down")), "index_unreachable"),
    (Index({}, well_known(index_id="urn:nanda-index:elsewhere")),
     "index_id_mismatch"),
    (Index({}, well_known(root=OTHER)), "root_key_not_published"),
    (Index({name_for(): mint(path="other")}), "served_name_mismatch"),
    (Index({name_for(): tampered(next_hop="https://operator.example/")}),
     "record_signature_invalid"),
    (Index({name_for(): resigned(next_hop="https://operator.example/")}),
     "inclusion_proof_invalid"),
    (Index({name_for(): mint(audience="urn:nanda-index:elsewhere")}),
     "audience_mismatch"),
    (Index({name_for(): mint()}, well_known(
        not_before="2026-01-02T00:00:00Z")), "key_window"),
    (Index({name_for(): mint(media_type="application/json")}),
     "media_type_unsupported"),
    (Index({name_for(): mint(next_hop="mailto:agent@example.org")}),
     "next_hop_invalid"),
], ids=lambda x: x if isinstance(x, str) else "")
def test_each_refusal_is_its_own_named_outcome(tmp_path, index, code):
    assert refused(tmp_path, index)[0] == code


def test_a_record_that_has_expired_is_refused(tmp_path):
    index = Index({name_for(): mint()})
    late = datetime(2026, 1, 5, tzinfo=timezone.utc)
    assert refused(tmp_path, index, clock=late)[0] == "record_not_live"


def test_a_verified_but_unusable_record_says_what_verified(tmp_path):
    index = Index({name_for(): mint(media_type="application/json")})
    _, detail = refused(tmp_path, index)
    # Raised after verification: the refusal is about use, not
    # authenticity, and the evidence says which record was judged.
    assert "the verified record points at" in detail["reason"]
    assert detail["verified"]["media_type"] == "application/json"
    assert detail["verified"]["leaf_index"] == 1
    index = Index({name_for(): mint(next_hop="mailto:agent@example.org")})
    _, detail = refused(tmp_path, index)
    assert detail["verified"]["seq"] == 1
    assert detail["verified"]["next_hop"] == "mailto:agent@example.org"


@pytest.mark.parametrize("kwargs,name,code", [
    ({"index_url": "ftp://index.example"}, None, "index_url_invalid"),
    ({}, "https://agent.example/", "name_not_key_derived"),
    ({}, "urn:ai:dns:agent.example", "name_not_key_derived"),
    ({"index_root": "root-1"}, None, "bad_pin"),
    ({"index_root": "root-1:not-a-key"}, None, "bad_pin"),
])
def test_unusable_inputs_fail_before_the_index_is_asked(tmp_path, kwargs,
                                                         name, code):
    index = Index({name_for(): mint()})
    assert refused(tmp_path, index, name, **kwargs)[0] == code
    assert index.requests == []


def test_no_earlier_record_is_used_in_place_of_a_refused_one(tmp_path):
    """A refusal is final: there is no fallback locator to try."""
    index = Index({name_for(): resigned(next_hop="https://operator.example/")})
    bundle_dir, _, _ = run(tmp_path, index)
    kinds = [e.kind for e in load_bundle(bundle_dir)["events"]]
    assert "resolution_hop" not in kinds
    assert "card_retrieved" not in kinds and "card_fetch_failed" not in kinds


# -- the command line ---------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["--nanda-index", INDEX, "--index-id", INDEX_ID,
     "--index-root", INDEX_ROOT],
    ["--nanda-index", INDEX, "--name", "urn:ai:key:x",
     "--index-root", INDEX_ROOT],
    ["--nanda-index", INDEX, "--name", "urn:ai:key:x",
     "--index-id", INDEX_ID],
    ["--nanda-index", INDEX, "--url", AGENT, "--name", "urn:ai:key:x",
     "--index-id", INDEX_ID, "--index-root", INDEX_ROOT],
])
def test_the_cli_requires_the_pin_and_one_locator(tmp_path, capsys, argv):
    assert main(["test-agent", "--out", str(tmp_path), *argv]) == 2
    assert not os.listdir(tmp_path)
    out = capsys.readouterr().out
    assert "--nanda-index" in out


def test_the_cli_writes_a_failed_resolution_for_an_unusable_name(tmp_path,
                                                                  capsys):
    code = main(["test-agent", "--out", str(tmp_path),
                 "--nanda-index", INDEX, "--index-id", INDEX_ID,
                 "--index-root", INDEX_ROOT, "--name", "agent"])
    assert code == 1
    [run_dir] = os.listdir(tmp_path)
    bundle_dir = os.path.join(tmp_path, run_dir)
    assert verify_bundle(bundle_dir) == []
    [event] = resolution_event(bundle_dir)
    assert event.detail["code"] == "name_not_key_derived"
    assert "name_not_key_derived" in capsys.readouterr().out


# -- opt-in: the deployed index ----------------------------------------------

@pytest.mark.skipif(not os.environ.get("NANDATOWN_LIVE_NANDA_INDEX"),
                    reason="set NANDATOWN_LIVE_NANDA_INDEX=1 to resolve a"
                           " name through the deployed index")
def test_live_resolution_through_the_deployed_index(tmp_path):
    """Read-only: two GETs to the published endpoints, no writes.

    The index client honours HTTPS_PROXY here so the test can run from
    behind an egress proxy; the CLI's own client does not.
    """
    name = fixture("resolve_bayarea_chapter.json")["record"]["id"]
    with httpx.Client(base_url=LIVE_URL, follow_redirects=False,
                      timeout=20) as index_http:
        bundle_dir, _ = run_path_test(
            None, str(tmp_path), agent_name=name, nanda_index=LIVE_URL,
            index_id=LIVE_INDEX_ID, index_root=LIVE_ROOT,
            index_http=index_http)
    [event] = resolution_event(bundle_dir)
    print(json.dumps(event.detail, indent=1, sort_keys=True))
    assert event.detail["code"] == "media_type_unsupported", event.detail
    assert verify_bundle(bundle_dir) == []
