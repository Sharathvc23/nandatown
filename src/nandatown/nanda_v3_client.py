"""Resolve a key-derived name through a deployed NANDA Index v3.

Path testing normally starts from a URL the operator typed or a local index
file they pinned. This resolves the subject the way a NANDA v3 reader does:
it fetches the record and its log proof from the index's published
endpoints and verifies both under a root key the caller pinned out of band
(:func:`nandatown.nanda_v3.verify_bundle`) before anything in the record is
used. Only then is ``next_hop`` taken as the agent's location.

What the index is trusted for, and what it is not:

* It can **deny** a name: refuse to answer, answer 404, go offline. Those
  are reported as what they are (``name_not_served``, ``index_unreachable``)
  and are not evidence that the name is unregistered.
* It cannot **redirect** a name without the reader noticing. A record it
  did not log, did not sign with the pinned key, that the subject did not
  sign, that belongs to another name, or that is not live is refused with
  the verifier's code, and nothing earlier is used in its place.
* ``/.well-known/nanda-index`` is unsigned, so it is only ever used to
  narrow acceptance: its ``index_id`` must equal the pinned one, the pinned
  key must be listed there with the same public key, and the key's published
  window is applied. A well-known document cannot widen what the pin allows.

The index is fetched under the same transport policy as the agent (no
redirects, no environment proxies, no retries, a response byte budget).
Neither the index (v3 I2) nor this module dereferences ``next_hop``. The
Path runner does, after verification, and only for a record whose media
type is the A2A agent card.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx

from . import nanda_v3 as v3
from .a2a_adapter import CARD_PATHS
from .a2a_transport import HTTPStatusError, a2a_client, read_json

WELL_KNOWN_PATH = "/.well-known/nanda-index"
RESOLVE_PATH = "/v1/resolve"
A2A_CARD_MEDIA_TYPE = "application/a2a-agent-card+json"


@dataclass(frozen=True)
class V3Resolution:
    record: v3.VerifiedRecord
    endpoint: str
    key_window: tuple[str | None, str | None]


def _get(client: httpx.Client, path: str, *, what: str,
         max_response_bytes: int, timeout_seconds: float,
         not_found_code: str | None = None) -> dict[str, Any]:
    """One bounded GET, with every way it can fail named."""
    try:
        return read_json(client, "GET", path,
                         max_response_bytes=max_response_bytes,
                         timeout_seconds=timeout_seconds)
    except HTTPStatusError as exc:
        if exc.status_code in (404, 410) and not_found_code:
            raise v3.V3Refusal(
                not_found_code,
                f"the index answered HTTP {exc.status_code} for {what};"
                " an index can deny a listing, so this is not evidence the"
                " name is unregistered") from None
        raise v3.V3Refusal("index_http_status",
                           f"{what}: HTTP {exc.status_code}") from None
    except ValueError as exc:
        reason = str(exc)
        if reason in ("a2a_timeout", "a2a_transport_error"):
            raise v3.V3Refusal("index_unreachable",
                               f"{what}: {reason}") from None
        raise v3.V3Refusal("index_response_invalid",
                           f"{what}: {reason}") from None


def _key_window(well_known: dict[str, Any], pin: v3.PinnedRoot
                ) -> tuple[str | None, str | None]:
    if well_known.get("index_id") != pin.index_id:
        raise v3.V3Refusal("index_id_mismatch",
                           "the index publishes another index_id than the"
                           " one pinned")
    keys = well_known.get("keys")
    if not isinstance(keys, list):
        raise v3.V3Refusal("index_response_invalid",
                           "well-known: keys must be a list")
    for key in keys:
        if isinstance(key, dict) and key.get("key_id") == pin.key_id:
            if key.get("public_key") != pin.public_key:
                break
            start, end = key.get("not_before"), key.get("not_after")
            for value, field in ((start, "not_before"), (end, "not_after")):
                if value is None:
                    continue
                try:
                    v3.parse_time(value, field)
                except v3.V3Refusal:
                    raise v3.V3Refusal(
                        "index_response_invalid",
                        f"well-known: {field} is not RFC 3339 UTC") from None
            return start, end
    raise v3.V3Refusal("root_key_not_published",
                       f"the index does not publish {pin.key_id} with the"
                       " pinned public key")


def a2a_endpoint(next_hop: str) -> str:
    """The A2A base URL a verified ``next_hop`` names.

    v3 describes ``application/a2a-agent-card+json`` as "next_hop serves an
    A2A agent card". Path fetches the card from a base URL's well-known
    paths, so a next_hop ending in one of them names that base; any other
    next_hop is used as the base itself, exactly as ``--url`` would be.
    """
    for path in CARD_PATHS:
        if next_hop.endswith(path):
            return next_hop[: -len(path)] or next_hop
    return next_hop


def resolve_name(index_url: str, pin: v3.PinnedRoot, name: str, *,
                 http: httpx.Client | None = None,
                 max_response_bytes: int, timeout_seconds: float,
                 now: datetime | None = None) -> V3Resolution:
    """Fetch and verify. Raises :class:`nanda_v3.V3Refusal`.

    What the verified record points at is the caller's to judge: a record
    can verify and still not be something the caller can use."""
    with a2a_client(index_url, http, timeout_seconds) as client:
        well_known = _get(client, WELL_KNOWN_PATH, what="well-known",
                          max_response_bytes=max_response_bytes,
                          timeout_seconds=timeout_seconds)
        window = _key_window(well_known, pin)
        bundle = _get(client, f"{RESOLVE_PATH}?id={quote(name, safe='')}",
                      what="resolve", not_found_code="name_not_served",
                      max_response_bytes=max_response_bytes,
                      timeout_seconds=timeout_seconds)
    record = v3.verify_bundle(bundle, pin, name=name, now=now,
                              key_window=window)
    return V3Resolution(record=record, endpoint=a2a_endpoint(record.next_hop),
                        key_window=window)
