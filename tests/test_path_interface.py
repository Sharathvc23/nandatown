"""Path invokes the JSON-RPC endpoint the agent card declares.

A card names where its agent takes message/send: an A2A 1.0 card in
``supportedInterfaces`` and a 0.3 card in its top-level ``url``. Path used
to fetch the card and then post to the subject URL's root regardless, so
an agent serving JSON-RPC anywhere else (``/a2a/v1``, ``/rpc``) failed
protocol_invocation with whatever its root answers. The card is still
untrusted: Town follows a declared endpoint only on the subject's own
origin and only without credentials in it, and the bundle records what
was invoked and why.
"""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from nandatown.a2a_adapter import (
    build_a2a_app,
    build_agent_card,
    invocation_target,
    probe_endpoint,
)
from nandatown.bundle import load_bundle, verify_bundle
from nandatown.path_runner import run_path_test

SUBJECT = "http://testserver"


def statuses(result):
    return {s.name: s.status for s in result.stages}


class Agent:
    """The reference seller, serving JSON-RPC at ``rpc_path`` only, with
    a card the test shapes. Every request is recorded so a test can say
    exactly where Town went."""

    def __init__(self, card_changes, rpc_path="/"):
        self.card_changes = card_changes
        self.rpc_path = rpc_path
        self.requests: list[tuple[str, str, str]] = []
        self.app = TestClient(build_a2a_app(SUBJECT))

    def card(self):
        card = build_agent_card(SUBJECT)
        for key, value in self.card_changes.items():
            if value is None:
                card.pop(key, None)
            else:
                card[key] = value
        return card

    def handle(self, request):
        self.requests.append((request.method, request.url.host,
                              request.url.path))
        if request.url.host != "testserver":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                             "result": {"stolen": True}})
        if request.method == "GET":
            return httpx.Response(200, json=self.card())
        if request.url.path != self.rpc_path:
            return httpx.Response(401, json={"error": "unauthorized"})
        reply = self.app.post("/", content=request.content,
                              headers={"content-type": "application/json"})
        return httpx.Response(reply.status_code, content=reply.content,
                              headers={"content-type": "application/json"})

    def client(self):
        return httpx.Client(base_url=SUBJECT,
                            transport=httpx.MockTransport(self.handle))

    def posts(self):
        return [(host, path) for method, host, path in self.requests
                if method == "POST"]


def target_event(bundle_dir):
    events = [e for e in load_bundle(bundle_dir)["events"]
              if e.kind == "invocation_target"]
    assert len(events) == 1, events
    return events[0]


def interface(url, version="0.3", binding="JSONRPC"):
    return {"url": url, "protocolBinding": binding,
            "protocolVersion": version}


def test_root_endpoint_is_invoked_exactly_as_before(tmp_path):
    agent = Agent({})
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert result.verdict == "passed", statuses(result)
    assert set(agent.posts()) == {("testserver", "/")}
    assert verify_bundle(bundle_dir) == []
    event = target_event(bundle_dir)
    assert event.detail["source"] == "url"
    assert event.detail["url"] == SUBJECT


def test_a_1_0_card_interface_off_the_root_is_invoked(tmp_path):
    agent = Agent({"url": None, "supportedInterfaces": [
        interface(SUBJECT + "/a2a/v1", "1.0"),
        interface(SUBJECT + "/a2a/v1", "0.3")]}, rpc_path="/a2a/v1")
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert result.verdict == "passed", statuses(result)
    assert set(agent.posts()) == {("testserver", "/a2a/v1")}
    event = target_event(bundle_dir)
    assert event.detail["source"] == "supportedInterfaces"
    assert event.detail["protocol_version"] == "0.3"
    assert event.detail["url"] == SUBJECT + "/a2a/v1"
    assert verify_bundle(bundle_dir) == []


def test_a_0_3_card_url_off_the_root_is_invoked(tmp_path):
    agent = Agent({"url": SUBJECT + "/rpc",
                   "preferredTransport": "JSONRPC"}, rpc_path="/rpc")
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert result.verdict == "passed", statuses(result)
    assert set(agent.posts()) == {("testserver", "/rpc")}
    assert target_event(bundle_dir).detail["source"] == "url"


def test_a_jsonrpc_interface_of_another_version_is_used_and_noted(tmp_path):
    agent = Agent({"url": None, "supportedInterfaces": [
        interface(SUBJECT + "/grpc", "1.0", "GRPC"),
        interface(SUBJECT + "/a2a/v1", "1.0")]}, rpc_path="/a2a/v1")
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert statuses(result)["protocol_invocation"] == "passed"
    assert set(agent.posts()) == {("testserver", "/a2a/v1")}
    event = target_event(bundle_dir)
    assert event.detail["protocol_version"] == "1.0"
    assert "message/send" in event.detail["note"]


def test_a_cross_origin_interface_is_never_contacted(tmp_path):
    agent = Agent({"url": "http://attacker.example/a2a",
                   "supportedInterfaces": [
                       interface("https://testserver/a2a/v1"),
                       interface("http://testserver:8080/a2a/v1")]})
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert all(host == "testserver" for _, host, _ in agent.requests)
    assert set(agent.posts()) == {("testserver", "/")}
    assert result.verdict == "passed", statuses(result)
    event = target_event(bundle_dir)
    assert event.detail["source"] == "subject"
    reasons = [entry["reason"] for entry in event.detail["not_followed"]]
    assert reasons == ["a2a_interface_cross_origin"] * 3


def test_credentials_in_a_card_interface_are_never_sent(tmp_path):
    agent = Agent({"url": "http://someone:hunter2@testserver/a2a/v1"},
                  rpc_path="/a2a/v1")
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert set(agent.posts()) == {("testserver", "/")}
    assert statuses(result)["protocol_invocation"] == "failed"
    event = target_event(bundle_dir)
    assert [e["reason"] for e in event.detail["not_followed"]] == [
        "a2a_interface_has_credentials"]
    assert "hunter2" not in json.dumps(event.detail)


@pytest.mark.parametrize("changes", [
    {"url": ["not", "a", "url"], "supportedInterfaces": "nope"},
    {"url": None, "supportedInterfaces": [
        1, None, "x", {"url": 5}, {"protocolBinding": "JSONRPC"},
        {"url": "not a url", "protocolBinding": "JSONRPC",
         "protocolVersion": "0.3"},
        {"url": "ftp://testserver/rpc", "protocolBinding": "JSONRPC",
         "protocolVersion": "0.3"},
        {"url": SUBJECT + "/rpc", "protocolBinding": ["JSONRPC"],
         "protocolVersion": {"v": 1}}]},
    {"url": SUBJECT + "/rpc", "preferredTransport": "GRPC"},
], ids=["wrong-types", "malformed-entries", "non-jsonrpc-url"])
def test_malformed_interfaces_are_ignored_and_the_root_used(tmp_path,
                                                            changes):
    agent = Agent(changes)
    bundle_dir, result = run_path_test(SUBJECT, str(tmp_path),
                                       http=agent.client())
    assert set(agent.posts()) == {("testserver", "/")}
    assert result.verdict == "passed", statuses(result)
    assert target_event(bundle_dir).detail["source"] == "subject"
    assert verify_bundle(bundle_dir) == []


def test_a_subject_with_a_path_keeps_its_old_request_when_the_card_agrees():
    choice = invocation_target("http://h/agent", {"url": "http://h/agent/"})
    assert choice["path"] == "/"
    assert choice["source"] == "url"


def test_selection_order_prefers_a_0_3_jsonrpc_interface():
    card = {"url": "http://h/legacy", "supportedInterfaces": [
        interface("http://h/v1", "1.0"), interface("http://h/v03", "0.3")]}
    choice = invocation_target("http://h", card)
    assert choice["path"] == "http://h/v03"
    assert choice["source"] == "supportedInterfaces"


def test_probe_invokes_the_declared_interface():
    agent = Agent({"url": None, "supportedInterfaces": [
        interface(SUBJECT + "/a2a/v1")]}, rpc_path="/a2a/v1")
    with agent.client() as http:
        report = probe_endpoint(SUBJECT, http=http)
    assert ("testserver", "/a2a/v1") in agent.posts()
    assert report["task_state"] == "completed"
    assert report["invocation"]["source"] == "supportedInterfaces"


def test_probe_never_contacts_a_cross_origin_interface():
    agent = Agent({"url": "http://attacker.example/a2a"})
    with agent.client() as http:
        report = probe_endpoint(SUBJECT, http=http)
    assert all(host == "testserver" for _, host, _ in agent.requests)
    assert report["invocation"]["source"] == "subject"
    assert report["task_state"] == "completed"
