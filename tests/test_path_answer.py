"""a2a-answer@0.1: the Path for an agent that answers questions.

The order profiles send an order (a SKU, a quantity, a price) and judge
the total. An agent that answers questions declines such an order, and
the order profiles then report it as failing a test it was never meant
to take. This profile asks a question instead and judges only the shape
of the answer: one JSON object, bound to the request_id, with a
non-empty text answer within the limit. Town cannot judge whether the
answer is true, and the result says so.
"""

import json

import httpx

from nandatown.a2a_adapter import build_agent_card
from nandatown.bundle import load_bundle, verify_bundle
from nandatown.path_profiles import get_path_profile
from nandatown.path_runner import run_path_test

SUBJECT = "http://testserver"
PROFILE = "a2a-answer@0.1"


def stage(result, name):
    return next(s for s in result.stages if s.name == name)


def peer(answer_for, state="completed", outputs=1):
    """An agent at the HTTP boundary. answer_for(question, attempt) gives
    the JSON object its single text artifact carries."""
    attempts = 0

    def handle(request):
        nonlocal attempts
        if request.method == "GET":
            return httpx.Response(200, json=build_agent_card(SUBJECT))
        envelope = json.loads(request.content)
        asked = json.loads(envelope["params"]["message"]["parts"][0]["text"])
        attempts += 1
        body = answer_for(asked, attempts)
        parts = [{"kind": "text", "text": json.dumps(body)}] * outputs
        task = {"id": f"task-{attempts}", "kind": "task",
                "status": {"state": state},
                "artifacts": [{"artifactId": "a", "parts": parts}]}
        return httpx.Response(200, json={"jsonrpc": "2.0",
                                        "id": envelope["id"],
                                        "result": task})

    return httpx.Client(base_url=SUBJECT,
                        transport=httpx.MockTransport(handle))


def run(tmp_path, answer_for, **kwargs):
    with peer(answer_for, **kwargs) as http:
        _, result = run_path_test(SUBJECT, str(tmp_path),
                                  profile_ref=PROFILE, http=http)
    return result


def honest(asked, attempt):
    return {"request_id": asked["request_id"],
            "answer": "I answer questions about this chapter."}


# -- failure and adversarial paths -------------------------------------


def test_an_empty_answer_fails(tmp_path):
    result = run(tmp_path, lambda a, n: {"request_id": a["request_id"],
                                   "answer": "   "})
    assert stage(result, "semantic_result").status == "failed"
    assert "1 to 4000 characters" in stage(result, "semantic_result").note


def test_an_answer_that_is_not_text_fails(tmp_path):
    result = run(tmp_path, lambda a, n: {"request_id": a["request_id"],
                                   "answer": {"text": "hi"}})
    assert stage(result, "semantic_result").status == "failed"
    assert "expected a string" in stage(result, "semantic_result").note


def test_an_answer_bound_to_another_request_fails(tmp_path):
    result = run(tmp_path, lambda a, n: {"request_id": "someone-else",
                                   "answer": "hello"})
    assert stage(result, "semantic_result").status == "failed"
    assert "request_id" in stage(result, "semantic_result").note


def test_an_answer_over_the_limit_fails(tmp_path):
    limit = get_path_profile(PROFILE).expected["max_answer_chars"]
    result = run(tmp_path, lambda a, n: {"request_id": a["request_id"],
                                   "answer": "x" * (limit + 1)})
    assert stage(result, "semantic_result").status == "failed"


def test_an_answer_at_the_limit_passes(tmp_path):
    limit = get_path_profile(PROFILE).expected["max_answer_chars"]
    result = run(tmp_path, lambda a, n: {"request_id": a["request_id"],
                                   "answer": "x" * limit})
    assert stage(result, "semantic_result").status == "passed"


def test_a_declined_task_is_not_an_answer(tmp_path):
    result = run(tmp_path, honest, state="rejected")
    assert stage(result, "semantic_result").status != "passed"
    assert result.verdict != "passed"


def test_two_answers_in_one_task_fail(tmp_path):
    result = run(tmp_path, honest, outputs=2)
    assert stage(result, "semantic_result").status == "failed"


def test_a_retried_question_answered_differently_fails(tmp_path):
    result = run(tmp_path, lambda a, n: {"request_id": a["request_id"],
                                   "answer": f"answer number {n}"})
    assert stage(result, "semantic_result").status == "passed"
    assert stage(result, "duplicate_request").status == "failed"
    assert result.verdict != "passed"


def test_the_request_carries_no_order_terms(tmp_path):
    seen = []

    def record(asked, attempt):
        seen.append(asked)
        return honest(asked, attempt)

    run(tmp_path, record)
    assert seen and all("sku" not in a and "quantity" not in a
                        for a in seen)
    assert all(isinstance(a.get("question"), str) for a in seen)


# -- happy path last ---------------------------------------------------


def test_an_agent_that_answers_passes_and_its_bundle_verifies(tmp_path):
    with peer(honest) as http:
        bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                           profile_ref=PROFILE, http=http)
    assert result.verdict == "passed", [(s.name, s.status, s.note)
                                   for s in result.stages]
    semantic = stage(result, "semantic_result")
    assert "not whether it is true" in semantic.note
    assert stage(result, "duplicate_request").status == "passed"
    assert verify_bundle(str(bundle_dir)) == []
    assert load_bundle(str(bundle_dir))["result"].evaluator_version \
        == "path-answer-0.1"



# -- a subject behind an ingress that requires a bearer token -----------

TOKEN = "tok-0123456789abcdef-SECRET"


def gated_peer(seen):
    inner = peer(honest)

    def handle(request):
        seen.append(request.headers.get("authorization"))
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401, json={"error": "unauthorized"})
        return inner._transport.handle_request(request)

    return httpx.Client(base_url=SUBJECT,
                        transport=httpx.MockTransport(handle))


def test_a_gated_subject_without_the_token_is_not_reached(tmp_path):
    seen = []
    with gated_peer(seen) as http:
        _, result = run_path_test(SUBJECT, str(tmp_path),
                                  profile_ref=PROFILE, http=http)
    assert stage(result, "agent_card_retrieval").status == "failed"
    assert seen == [None]


def test_the_bearer_token_is_sent_and_never_recorded(tmp_path):
    seen = []
    with gated_peer(seen) as http:
        bundle_dir, result = run_path_test(
            SUBJECT, str(tmp_path), profile_ref=PROFILE, http=http,
            subject_bearer=TOKEN)
    assert result.verdict == "passed", [(s.name, s.status, s.note)
                                        for s in result.stages]
    assert seen and all(h == f"Bearer {TOKEN}" for h in seen)
    from pathlib import Path
    for f in Path(bundle_dir).iterdir():
        assert TOKEN not in f.read_text(), f.name
    events = load_bundle(str(bundle_dir))["events"]
    used = [e for e in events if e.kind == "subject_credential"]
    assert used and used[0].detail == {"scheme": "bearer",
                                       "value": "withheld"}
    assert verify_bundle(str(bundle_dir)) == []


def test_a_token_echoed_by_the_subject_is_withheld(tmp_path):
    def echo(asked, attempt):
        return {"request_id": asked["request_id"],
                "answer": f"you sent {TOKEN}"}

    inner_seen = []

    def handle(request):
        inner_seen.append(1)
        return peer(echo)._transport.handle_request(request)

    with httpx.Client(base_url=SUBJECT,
                      transport=httpx.MockTransport(handle)) as http:
        bundle_dir, _ = run_path_test(SUBJECT, str(tmp_path),
                                      profile_ref=PROFILE, http=http,
                                      subject_bearer=TOKEN)
    from pathlib import Path
    for f in Path(bundle_dir).iterdir():
        assert TOKEN not in f.read_text(), f.name


def test_a_short_token_is_refused():
    import pytest
    from nandatown.url_credentials import Scrubber
    with pytest.raises(ValueError):
        Scrubber().withhold("short", "[x]")
