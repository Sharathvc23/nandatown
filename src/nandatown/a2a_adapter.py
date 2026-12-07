"""The A2A edge: serve a town seller as an Agent2Agent agent, test any
A2A endpoint, and bridge a Track role to one.

A2A here means the real wire shape: an agent card at
/.well-known/agent-card.json, JSON-RPC 2.0 message/send returning a
task with artifacts, and tasks/get. The bridge makes an external A2A
agent a first-class participant: the town's mailbox semantics stay
canonical and the A2A hop is just how that role thinks.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from typing import Any

import httpx
from fastapi import FastAPI, Request

from . import __version__
from .path_profiles import QUOTE_INTENT_FIELDS
from .url_credentials import scrub
from .a2a_transport import (
    DEFAULT_MAX_RESPONSE_BYTES,
    HTTPStatusError,
    a2a_client,
    read_json,
    validate_response_budget,
)

CARD_PATHS = ["/.well-known/agent-card.json", "/.well-known/agent.json"]
# Town speaks the A2A 0.3 JSON-RPC method message/send.
TOWN_PROTOCOL_VERSION = "0.3"
_DEFAULT_PORTS = {"http": 80, "https": 443}


def build_agent_card(base_url: str) -> dict[str, Any]:
    return {
        "name": "nandatown-quote-seller",
        "description": "The town's reference seller as an A2A agent:"
                       " send a JSON quote request, receive a priced"
                       " quote.",
        "url": base_url,
        "version": __version__,
        "capabilities": {"streaming": False,
                         "pushNotifications": False},
        "defaultInputModes": ["text"],
        "defaultOutputModes": ["text"],
        "skills": [{
            "id": "quote",
            "name": "Quote",
            "description": "Given JSON {sku, quantity,"
                           " unit_price_cents}, returns JSON"
                           " {request_id, total_cents}. Optional item terms"
                           " {color, merchant_id, currency} request an explicit"
                           " quote echoing sku, quantity and those terms."
                           " This reference fixture performs no purchase.",
            "tags": ["quote", "commerce", "nandatown"],
        }],
    }


def build_a2a_app(base_url: str = "http://127.0.0.1:8940",
                  defect: str | None = None):
    """The reference A2A seller, optionally with one planted defect:
    wrong_total, wrong_item, duplicate_fulfillment, card_drift, or
    accept_conflicting_retry. Planted defects are how the path test's
    failure cases are demonstrated for real."""
    app = FastAPI(title="nandatown a2a seller", version=__version__)
    tasks: dict[str, dict[str, Any]] = {}
    fulfillment_counts: dict[str, int] = {}
    order_terms: dict[str, str] = {}
    card_fetches = {"n": 0}

    @app.get("/.well-known/agent-card.json")
    @app.get("/.well-known/agent.json")
    def agent_card():
        card = build_agent_card(base_url)
        if defect == "card_drift":
            card_fetches["n"] += 1
            card["revision"] = card_fetches["n"]
        return card

    def _quote(text: str) -> tuple[str, dict[str, Any]]:
        request = json.loads(text)
        total = int(request["quantity"]) * int(request["unit_price_cents"])
        request_id = request.get("request_id", "q-1")
        if isinstance(request.get("request_id"), str) \
                and defect != "accept_conflicting_retry":
            # A request_id binds to the terms it was first quoted under: an
            # identical retry is answered again, a changed one is refused.
            # Terms are compared as canonical JSON, so true and 1 differ
            # (Python's True == 1 would not) while key order does not.
            terms = json.dumps(
                {k: v for k, v in request.items() if k != "request_id"},
                sort_keys=True, separators=(",", ":"))
            if order_terms.setdefault(request_id, terms) != terms:
                return "rejected", {"request_id": request_id,
                                    "error": "request_id already quoted"
                                             " under different terms"}
        if defect == "wrong_total":
            total += 100
        if defect == "duplicate_fulfillment":
            count = fulfillment_counts.get(request_id, 0) + 1
            fulfillment_counts[request_id] = count
            if count > 1:
                return "completed", {"request_id": request_id,
                                     "total_cents": total,
                                     "fulfillment_number": count}
        quote = {"request_id": request_id, "total_cents": total}
        if any(field in request for field in ("color", "merchant_id", "currency")):
            quote.update({field: request[field] for field in QUOTE_INTENT_FIELDS
                          if field in request})
        if defect == "wrong_item":
            quote.update({"color": "red", "total_cents": 3000})
        return "completed", quote

    @app.post("/")
    async def rpc(request: Request):
        message = await request.json()
        method = message.get("method")
        message_id = message.get("id")

        def result(payload):
            return {"jsonrpc": "2.0", "id": message_id,
                    "result": payload}

        if method == "message/send":
            params = message.get("params", {})
            parts = params.get("message", {}).get("parts", [])
            text = next((p.get("text", "") for p in parts
                         if p.get("kind") == "text"), "{}")
            task_id = "task-" + uuid.uuid4().hex[:12]
            try:
                state, quote = _quote(text)
                artifacts = [{"artifactId": "a-1",
                              "name": ("quote" if state == "completed"
                                       else "error"),
                              "parts": [{"kind": "text",
                                         "text": json.dumps(quote)}]}]
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                state, artifacts = "failed", [
                    {"artifactId": "a-1", "name": "error",
                     "parts": [{"kind": "text",
                                "text": f"bad request: {exc}"}]}]
            task = {"id": task_id, "contextId": "ctx-" + task_id,
                    "status": {"state": state},
                    "artifacts": artifacts, "kind": "task"}
            tasks[task_id] = task
            return result(task)
        if method == "tasks/get":
            task_id = message.get("params", {}).get("id", "")
            task = tasks.get(task_id)
            if task is None:
                return {"jsonrpc": "2.0", "id": message_id,
                        "error": {"code": -32001,
                                  "message": "task not found"}}
            return result(task)
        return {"jsonrpc": "2.0", "id": message_id,
                "error": {"code": -32601,
                          "message": f"method {method!r} not found"}}

    return app


# -- client side -------------------------------------------------------


def fetch_card(base_url: str,
               http: httpx.Client | None = None, *,
               max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
               timeout_seconds: float = 15.0) -> dict[str, Any]:
    budget = validate_response_budget(max_response_bytes)
    with a2a_client(base_url, http, timeout_seconds) as client:
        for path in CARD_PATHS:
            try:
                return read_json(client, "GET", path,
                                 max_response_bytes=budget,
                                 timeout_seconds=timeout_seconds)
            except HTTPStatusError as exc:
                if exc.status_code not in (404, 410):
                    raise
    raise ValueError("a2a_card_missing")


def _endpoint(value: object) -> tuple[httpx.URL, tuple[str, str, int]] | None:
    """An absolute http(s) URL and its origin, or None if value is not one.

    The parts are read inside the guard: httpx decodes a punycode host only
    when asked, and a malformed one raises there."""
    if not isinstance(value, str) or any(ch.isspace() for ch in value):
        return None
    try:
        url = httpx.URL(value)
        if url.scheme not in _DEFAULT_PORTS or not url.host:
            return None
        port = url.port or _DEFAULT_PORTS[url.scheme]
        if not 1 <= port <= 65535:
            return None
        return url, (url.scheme, url.host.lower(), port)
    except (httpx.InvalidURL, UnicodeError):
        return None


def _is_jsonrpc(entry: object) -> bool:
    return (isinstance(entry, dict)
            and isinstance(entry.get("protocolBinding"), str)
            and entry["protocolBinding"].upper() == "JSONRPC")


def invocation_target(subject_url: str, card: Any) -> dict[str, Any]:
    """Where message/send goes, chosen from the card the subject served.

    A card declares its JSON-RPC endpoint: an A2A 1.0 card in
    ``supportedInterfaces``, a 0.3 card in its top-level ``url`` (JSON-RPC
    unless ``preferredTransport`` says otherwise). In order, Town takes a
    JSONRPC interface at protocol version 0.3, then the 0.3 ``url``, then a
    JSONRPC interface at another version (noted: Town still sends the 0.3
    method). Entries of the wrong shape are skipped and counted.

    The card is the subject's own, untrusted, statement. A declared
    endpoint is followed only on the subject's origin (scheme, host, port)
    and only if it carries no credentials, so a card cannot send Town to
    another host or hand it credentials to present. One that is not
    followed is listed with its reason. With nothing to follow, Town posts
    to the subject URL as it always has; an endpoint equal to the subject
    URL is posted to exactly as before too.

    Returns the record for the evidence plus ``path``: what to post to,
    either ``"/"`` (the subject URL itself) or the absolute endpoint.
    """
    subject = _endpoint(subject_url)
    choice: dict[str, Any] = {"source": "subject", "url": subject_url,
                              "protocol_version": None, "path": "/"}
    if subject is None or not isinstance(card, dict):
        return choice
    listed = card.get("supportedInterfaces")
    listed = listed if isinstance(listed, list) else []

    def version_of(entry: dict[str, Any]) -> str | None:
        value = entry.get("protocolVersion")
        return value if isinstance(value, str) else None

    candidates: list[tuple[object, str, str | None]] = [
        (entry.get("url"), "supportedInterfaces", TOWN_PROTOCOL_VERSION)
        for entry in listed
        if _is_jsonrpc(entry) and version_of(entry) == TOWN_PROTOCOL_VERSION]
    transport = card.get("preferredTransport")
    if "url" in card and (transport is None or (
            isinstance(transport, str) and transport.upper() == "JSONRPC")):
        candidates.append((card["url"], "url", TOWN_PROTOCOL_VERSION))
    candidates += [
        (entry.get("url"), "supportedInterfaces", version_of(entry))
        for entry in listed
        if _is_jsonrpc(entry) and version_of(entry) != TOWN_PROTOCOL_VERSION]

    not_followed: list[dict[str, Any]] = []
    ignored = 0
    subject_url_parsed, subject_origin = subject
    for value, source, version in candidates:
        parsed = _endpoint(value)
        if parsed is None:
            ignored += 1
            continue
        url, origin = parsed
        if url.userinfo:
            # Not echoed: the URL carries the credentials.
            not_followed.append({"source": source,
                                 "reason": "a2a_interface_has_credentials"})
            continue
        if origin != subject_origin:
            not_followed.append({"source": source, "url": value,
                                 "reason": "a2a_interface_cross_origin"})
            continue
        same_as_subject = (url.path.rstrip("/")
                           == subject_url_parsed.path.rstrip("/")
                           and url.query == subject_url_parsed.query)
        choice = {"source": source, "url": value,
                  "protocol_version": version,
                  "path": "/" if same_as_subject else value}
        if version != TOWN_PROTOCOL_VERSION:
            choice["note"] = (f"the card declares JSON-RPC version"
                              f" {version!r} here; Town sends the"
                              f" {TOWN_PROTOCOL_VERSION} method message/send")
        break
    if not_followed:
        choice["not_followed"] = not_followed
    if ignored:
        choice["ignored_entries"] = ignored
    return choice


def send_message(base_url: str, text: str,
                 http: httpx.Client | None = None, *,
                 max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
                 timeout_seconds: float = 30.0,
                 path: str = "/") -> dict[str, Any]:
    """POST message/send to ``path``: ``"/"`` is base_url itself, an
    absolute URL (from :func:`invocation_target`) is used as given."""
    budget = validate_response_budget(max_response_bytes)
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "message/send",
        "params": {"message": {
            "role": "user",
            "messageId": "m-" + uuid.uuid4().hex[:8],
            "parts": [{"kind": "text", "text": text}]}}}
    with a2a_client(base_url, http, timeout_seconds) as client:
        payload = read_json(client, "POST", path, payload=request,
                            max_response_bytes=budget,
                            timeout_seconds=timeout_seconds,
                            success_statuses=range(200, 300))
    if "error" in payload:
        raise ValueError("a2a_rpc_error")
    if not isinstance(payload.get("result"), dict):
        raise ValueError("a2a_rpc_invalid_result")
    return payload["result"]


def artifact_text(task: dict[str, Any]) -> str:
    for artifact in task.get("artifacts", []):
        for part in artifact.get("parts", []):
            if part.get("kind") == "text":
                return part.get("text", "")
    return ""


def artifact_texts(task: dict[str, Any]) -> list[Any]:
    """Return every text output without silently selecting the first one.

    The strict Path profiles count each text part as a possible fulfillment.
    Malformed artifact containers produce no text outputs; malformed text
    values are retained so the caller can report them as unparseable rather
    than mistaking them for an absent response.
    """
    artifacts = task.get("artifacts", [])
    if not isinstance(artifacts, list):
        return []
    texts: list[Any] = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        parts = artifact.get("parts", [])
        if not isinstance(parts, list):
            continue
        for part in parts:
            if isinstance(part, dict) and part.get("kind") == "text":
                texts.append(part.get("text", ""))
    return texts


def probe_endpoint(base_url: str, http: httpx.Client | None = None,
                   redact: Callable[[str], str] | None = None
                   ) -> dict[str, Any]:
    """Card validation plus one message/send round trip.

    redact, if given, is applied to the artifact text before its preview
    is cut, so a secret it removes cannot survive half cut off.
    """
    report: dict[str, Any] = {"ok": False, "problems": []}
    try:
        card = fetch_card(base_url, http=http)
    except (ValueError, httpx.InvalidURL, httpx.HTTPError) as exc:
        report["problems"].append(str(exc))
        return report
    report["card"] = {k: card.get(k) for k in ("name", "version", "url")}
    for field in ("name", "version", "url", "skills",
                  "defaultInputModes"):
        if field not in card:
            report["problems"].append(f"agent card missing {field!r}")
    if not card.get("skills"):
        report["problems"].append("agent card declares no skills")
    choice = invocation_target(base_url, card)
    report["invocation"] = {k: v for k, v in choice.items() if k != "path"}
    try:
        task = send_message(
            base_url,
            json.dumps({"request_id": "probe-1", "sku": "widget",
                        "quantity": 2, "unit_price_cents": 1995}),
            http=http, path=choice["path"])
        report["task_state"] = task.get("status", {}).get("state")
        text = artifact_text(task)
        if redact:
            text = scrub(text, redact)
        # A text part that is not text is shown as it came, cut only if
        # it can be.
        report["artifact"] = (text[:200] if isinstance(text, (str, list))
                              else text)
        if task.get("kind") != "task":
            report["problems"].append("message/send did not return a"
                                      " task")
        if report["task_state"] not in ("completed", "input-required",
                                        "working", "failed"):
            report["problems"].append(
                f"unknown task state {report['task_state']!r}")
    except (ValueError, httpx.InvalidURL, httpx.HTTPError) as exc:
        report["problems"].append(f"message/send round trip failed:"
                                  f" {exc}")
    report["ok"] = not report["problems"]
    return report


def main() -> None:
    import argparse

    import uvicorn

    parser = argparse.ArgumentParser(prog="nandatown-a2a")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8940)
    args = parser.parse_args()
    base_url = f"http://{args.host}:{args.port}"
    print(f"A2A reference seller on {base_url}")
    print(f"agent card: {base_url}/.well-known/agent-card.json")
    uvicorn.run(build_a2a_app(base_url), host=args.host, port=args.port,
                log_level="warning")


if __name__ == "__main__":
    main()
