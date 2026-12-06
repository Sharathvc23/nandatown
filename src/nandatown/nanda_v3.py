"""Offline verification of NANDA Index v3 outputs, byte-compatible with v3.

NANDA Index v3 maps an id to (subject_key, next_hop, media_type) and logs
every record in an RFC 6962 Merkle log before serving it. Its records are
signed by the index root key, which attests only that the index issued and
logged them. What makes a record the subject's own statement is the
registration intent in its evidence: the subject signs the id, key, next
hop and media type, and the record commits to that evidence by hash. For a
key-derived name (``urn:ai:key:<subject_key>[/path]``) the key is part of
the name, so "may this key speak for this name?" is a string comparison
anyone can make without trusting the index.

This module checks all of that from the published bundle against material
the caller pinned (the index's root key and its ``index_id``). Every check
that fails raises :class:`V3Refusal` with a stable, named ``code``; nothing
is skipped and nothing falls back to a weaker answer.

What matches nanda-index-v3 byte for byte (and is checked against a
recorded live bundle in tests/fixtures/nanda_v3):

* the signing contexts (``nanda-index-v3/record:``, ``/sth:``,
  ``/intent:`` for v1 and ``/intent-v2:`` for v2 intents);
* JCS canonical bytes for the objects v3 signs (strings, integers, null,
  nested objects), multibase base64url keys and standard base64 signatures;
* ``record_hash = sha256(JCS(record including sig))`` as the log leaf, and
  the RFC 6962 leaf/node hashing, inclusion and consistency proofs;
* the evidence checks of SPEC/pointer-record.md §4: proof_ref, intent
  fields, subject signature, and for v2 ``prev``, ``not_after`` and
  ``audience``.

What is deliberately narrower than a full v3 verifier:

* only the ``key`` anchor is accepted (``anchor_unsupported`` otherwise):
  it is the one anchor whose admission a third party can re-derive with no
  trust in the index. DNS, email and delegation anchors rest on something
  the index observed.
* ``canonical`` refuses floats and characters outside the Basic
  Multilingual Plane instead of implementing those parts of RFC 8785; v3
  records contain neither, and refusing is safer than a byte that differs.
* latestness is out of scope, as it is in v3 itself: inclusion proves a
  record was logged, not that no later record exists
  (SPEC/latest-at-checkpoint.md). Callers that need it keep monotonic
  state, as the Lab registry does.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

RECORD_CONTEXT = b"nanda-index-v3/record:"
STH_CONTEXT = b"nanda-index-v3/sth:"
INTENT_CONTEXTS = {1: b"nanda-index-v3/intent:",
                   2: b"nanda-index-v3/intent-v2:"}
KEY_NAME_PREFIX = "urn:ai:key:"
STH_FIELDS = ("tree_size", "root_hash", "timestamp", "key_id", "signed_time")
RECORD_FIELDS = ("id", "subject_key", "next_hop", "media_type", "anchor",
                 "seq", "prev", "issued_at", "expires_at", "key_id", "sig")
_INT_LIMIT = 10 ** 21


class V3Refusal(Exception):
    """A named reason a v3 output did not verify."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# -- canonical bytes and encodings -----------------------------------------

def canonical(obj: Any) -> bytes:
    """RFC 8785 bytes for the value shapes v3 signs.

    Python's sorted keys and JSON escapes coincide with JCS for strings in
    the Basic Multilingual Plane and for integers below 1e21; anything
    outside that is refused rather than serialized differently.
    """
    _check_canonicalizable(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _check_canonicalizable(obj: Any) -> None:
    if obj is None or isinstance(obj, bool):
        return
    if isinstance(obj, int):
        if abs(obj) >= _INT_LIMIT:
            raise V3Refusal("not_canonicalizable", "integer beyond 1e21")
        return
    if isinstance(obj, float):
        raise V3Refusal("not_canonicalizable", "floats are not supported")
    if isinstance(obj, str):
        if any(ord(ch) > 0xFFFF for ch in obj):
            raise V3Refusal("not_canonicalizable",
                            "characters outside the BMP are not supported")
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            _check_canonicalizable(item)
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise V3Refusal("not_canonicalizable", "non-string key")
            _check_canonicalizable(key)
            _check_canonicalizable(value)
        return
    raise V3Refusal("not_canonicalizable", type(obj).__name__)


def b64url_encode(raw: bytes) -> str:
    """Multibase base64url, unpadded, with the ``u`` prefix v3 uses."""
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text.startswith("u"):
        raise V3Refusal("malformed_key",
                        "expected multibase base64url with a 'u' prefix")
    body = text[1:]
    try:
        return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError) as exc:
        raise V3Refusal("malformed_key", str(exc)) from None


def public_key_text(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return b64url_encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))


def _public_key(text: str, code: str) -> Ed25519PublicKey:
    """Decode a key, refusing with ``code`` however it is malformed."""
    try:
        raw = b64url_decode(text)
    except V3Refusal as refusal:
        raise V3Refusal(code, refusal.detail) from None
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise V3Refusal(code, f"not an Ed25519 public key: {exc}") from None


def _verify(public: Ed25519PublicKey, signature: Any, message: bytes,
            code: str) -> None:
    if not isinstance(signature, str):
        raise V3Refusal(code, "signature is not a string")
    try:
        raw = base64.b64decode(signature, validate=True)
        public.verify(raw, message)
    except (binascii.Error, ValueError, InvalidSignature):
        raise V3Refusal(code) from None


def _sign(key: Ed25519PrivateKey, message: bytes) -> str:
    return base64.b64encode(key.sign(message)).decode("ascii")


# -- hashes and signing inputs ---------------------------------------------

def record_hash(record: dict[str, Any]) -> str:
    """The log leaf: sha256 over JCS of the record including ``sig``."""
    return hashlib.sha256(canonical(record)).hexdigest()


def evidence_hash(evidence: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(evidence)).hexdigest()


def record_signing_bytes(record: dict[str, Any]) -> bytes:
    return RECORD_CONTEXT + canonical(
        {k: v for k, v in record.items() if k != "sig"})


def sth_signing_bytes(sth: dict[str, Any]) -> bytes:
    return STH_CONTEXT + canonical({k: sth.get(k) for k in STH_FIELDS})


def intent_signing_bytes(intent: dict[str, Any], version: int) -> bytes:
    if version not in INTENT_CONTEXTS:
        raise V3Refusal("intent_version_unsupported", repr(version))
    return INTENT_CONTEXTS[version] + canonical(intent)


def sign_record(record: dict[str, Any], root: Ed25519PrivateKey) -> dict:
    return dict(record, sig=_sign(root, record_signing_bytes(record)))


def sign_sth(sth: dict[str, Any], root: Ed25519PrivateKey) -> dict:
    return dict(sth, sig=_sign(root, sth_signing_bytes(sth)))


def sign_intent(intent: dict[str, Any], subject: Ed25519PrivateKey,
                version: int = 2) -> str:
    return _sign(subject, intent_signing_bytes(intent, version))


# -- RFC 6962 Merkle tree ----------------------------------------------------

def leaf_hash(value: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + value).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def _mth(hashes: Sequence[bytes]) -> bytes:
    if not hashes:
        return hashlib.sha256(b"").digest()
    if len(hashes) == 1:
        return hashes[0]
    k = _split(len(hashes))
    return node_hash(_mth(hashes[:k]), _mth(hashes[k:]))


def merkle_root(values: Sequence[bytes]) -> bytes:
    return _mth([leaf_hash(v) for v in values])


def inclusion_proof(values: Sequence[bytes], index: int) -> list[bytes]:
    if not 0 <= index < len(values):
        raise IndexError("leaf index out of range")

    def walk(hashes: Sequence[bytes], m: int) -> list[bytes]:
        if len(hashes) == 1:
            return []
        k = _split(len(hashes))
        if m < k:
            return walk(hashes[:k], m) + [_mth(hashes[k:])]
        return walk(hashes[k:], m - k) + [_mth(hashes[:k])]

    return walk([leaf_hash(v) for v in values], index)


def verify_inclusion(value: bytes, index: int, size: int,
                     proof: Sequence[bytes], root: bytes) -> bool:
    if not 0 <= index < size:
        return False

    def up(lh: bytes, m: int, n: int, path: list[bytes]) -> bytes:
        if n == 1:
            if path:
                raise ValueError("proof longer than the tree is high")
            return lh
        if not path:
            raise ValueError("proof too short")
        k = _split(n)
        sibling, rest = path[-1], path[:-1]
        if m < k:
            return node_hash(up(lh, m, k, rest), sibling)
        return node_hash(sibling, up(lh, m - k, n - k, rest))

    try:
        return up(leaf_hash(value), index, size, list(proof)) == root
    except ValueError:
        return False


def consistency_proof(values: Sequence[bytes], first: int,
                      second: int) -> list[bytes]:
    if not 0 <= first <= second <= len(values):
        raise ValueError("require 0 <= first <= second <= len(values)")
    if first in (0, second):
        return []

    def sub(m: int, hashes: Sequence[bytes], whole: bool) -> list[bytes]:
        n = len(hashes)
        if m == n:
            return [] if whole else [_mth(hashes)]
        k = _split(n)
        if m <= k:
            return sub(m, hashes[:k], whole) + [_mth(hashes[k:])]
        return sub(m - k, hashes[k:], False) + [_mth(hashes[:k])]

    return sub(first, [leaf_hash(v) for v in values[:second]], True)


def verify_consistency(first: int, second: int, first_root: bytes,
                       second_root: bytes, proof: Sequence[bytes]) -> bool:
    """The standard RFC 6962 / Certificate Transparency state machine."""
    if first > second:
        return False
    if first == second:
        return first_root == second_root and not proof
    if first == 0:
        return not proof
    path = list(proof)
    node, last = first - 1, second - 1
    while node & 1:
        node >>= 1
        last >>= 1
    if node > 0:
        if not path:
            return False
        old = new = path.pop(0)
    else:
        old = new = first_root
    while node > 0:
        if node & 1:
            if not path:
                return False
            left = path.pop(0)
            old, new = node_hash(left, old), node_hash(left, new)
        elif node < last:
            if not path:
                return False
            new = node_hash(new, path.pop(0))
        node >>= 1
        last >>= 1
    while last > 0:
        if not path:
            return False
        new = node_hash(new, path.pop(0))
        last >>= 1
    return old == first_root and new == second_root and not path


# -- verifying a published resolution bundle --------------------------------

@dataclass(frozen=True)
class PinnedRoot:
    """What the caller pinned out of band: the index it meant to reach."""
    index_id: str
    key_id: str
    public_key: str  # multibase base64url

    @classmethod
    def parse(cls, index_id: str, pin: str) -> PinnedRoot:
        """``pin`` is ``<key_id>:<multibase key>``, as v3 operators publish
        it (for example ``root-1:u3Tim...``)."""
        key_id, sep, key = (pin or "").partition(":")
        if not (index_id and sep and key_id and key):
            raise V3Refusal("bad_pin", "expected <key_id>:<multibase key>"
                                       " and a non-empty index_id")
        _public_key(key, "bad_pin")
        return cls(index_id=index_id, key_id=key_id, public_key=key)


@dataclass(frozen=True)
class VerifiedRecord:
    id: str
    subject_key: str
    next_hop: str
    media_type: str
    seq: int
    record_hash: str
    leaf_index: int
    tree_size: int
    root_hash: str
    issued_at: str
    expires_at: str


def parse_time(text: Any, field: str) -> datetime:
    if not isinstance(text, str) or not text.endswith("Z"):
        raise V3Refusal("malformed_record", f"{field} is not RFC 3339 UTC")
    try:
        return datetime.fromisoformat(text[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        raise V3Refusal("malformed_record",
                        f"{field} is not RFC 3339 UTC") from None


def key_derived(name: Any, subject_key: Any) -> bool:
    """Whether ``name`` is ``urn:ai:key:<subject_key>`` or a path under it."""
    if not isinstance(name, str) or not isinstance(subject_key, str) \
            or not subject_key:
        return False
    base = KEY_NAME_PREFIX + subject_key
    return name == base or name.startswith(base + "/")


def verify_record_signature(record: dict[str, Any], pin: PinnedRoot) -> None:
    """The index root signature on a record. It proves the index issued
    and logged the record, not that the subject asked for it."""
    if record.get("key_id") != pin.key_id:
        raise V3Refusal("root_key_mismatch",
                        f"record signed by {record.get('key_id')!r},"
                        f" pinned {pin.key_id!r}")
    _verify(_public_key(pin.public_key, "bad_pin"), record.get("sig"),
            record_signing_bytes(record), "record_signature_invalid")


def verify_sth(sth: Any, pin: PinnedRoot) -> None:
    """A signed tree head, checked under the pinned root key."""
    if not isinstance(sth, dict):
        raise V3Refusal("malformed_bundle", "tree head is not an object")
    if sth.get("key_id") != pin.key_id:
        raise V3Refusal("root_key_mismatch", "tree head signed by another key")
    _verify(_public_key(pin.public_key, "bad_pin"), sth.get("sig"),
            sth_signing_bytes(sth), "sth_signature_invalid")


def verify_bundle(bundle: Any, pin: PinnedRoot, *,
                  name: str | None = None,
                  now: datetime | None = None,
                  key_window: tuple[str | None, str | None] | None = None,
                  ) -> VerifiedRecord:
    """Verify a ``/v1/resolve`` bundle (record, leaf_index, inclusion_proof,
    sth, evidence) under ``pin``. Raises :class:`V3Refusal` on the first
    check that fails, in the order a verifier must make them.

    ``name`` is the identifier the caller asked for. Every check below holds
    for a genuine record of *some* name, so an index answering one name with
    another's record passes them all; only comparing against the request
    catches that. Callers that resolve a name must pass it."""
    if not isinstance(bundle, dict):
        raise V3Refusal("malformed_bundle", "not a JSON object")
    record, sth, evidence = (bundle.get("record"), bundle.get("sth"),
                             bundle.get("evidence"))
    if not all(isinstance(x, dict) for x in (record, sth, evidence)):
        raise V3Refusal("malformed_bundle",
                        "record, sth and evidence must be objects")
    missing = [f for f in RECORD_FIELDS if f not in record]
    if missing:
        raise V3Refusal("malformed_record", "missing " + ", ".join(missing))
    for field in ("id", "subject_key", "next_hop", "media_type"):
        if not isinstance(record[field], str) or not record[field]:
            raise V3Refusal("malformed_record", f"{field} must be a string")
    seq = record["seq"]
    if type(seq) is not int or seq < 1:
        raise V3Refusal("malformed_record", "seq must be a positive integer")
    if (record["prev"] is None) != (seq == 1):
        raise V3Refusal("malformed_record", "prev must be null iff seq is 1")
    if name is not None and record["id"] != name:
        raise V3Refusal("served_name_mismatch",
                        "the index answered with another name's record")

    verify_record_signature(record, pin)
    issued = parse_time(record["issued_at"], "issued_at")
    expires = parse_time(record["expires_at"], "expires_at")
    if key_window is not None:
        start, end = key_window
        if (start and issued < parse_time(start, "not_before")) or \
                (end and issued >= parse_time(end, "not_after")):
            raise V3Refusal("key_window", "issued outside the root key's"
                                          " published window")

    verify_sth(sth, pin)
    size, index = sth.get("tree_size"), bundle.get("leaf_index")
    proof = bundle.get("inclusion_proof")
    try:
        root_hash = bytes.fromhex(sth.get("root_hash") or "")
        path = [bytes.fromhex(p) for p in proof]
    except (TypeError, ValueError):
        raise V3Refusal("inclusion_proof_invalid",
                        "proof or root is not hex") from None
    leaf = record_hash(record)
    if type(size) is not int or type(index) is not int or \
            not verify_inclusion(bytes.fromhex(leaf), index, size, path,
                                 root_hash):
        raise V3Refusal("inclusion_proof_invalid")

    anchor = record["anchor"]
    if not isinstance(anchor, dict) or anchor.get("type") != "key":
        raise V3Refusal("anchor_unsupported",
                        "only key-derived names are verified")
    if not key_derived(record["id"], record["subject_key"]):
        raise V3Refusal("name_key_mismatch",
                        "the name does not embed the subject key")
    if anchor.get("proof_ref") != evidence_hash(evidence):
        raise V3Refusal("evidence_hash_mismatch")
    intent = evidence.get("intent")
    if not isinstance(intent, dict):
        raise V3Refusal("malformed_evidence", "no intent")
    for field in ("id", "subject_key", "next_hop", "media_type"):
        if intent.get(field) != record[field]:
            raise V3Refusal("intent_mismatch",
                            f"intent {field} differs from the record")
    version = evidence.get("intent_version", 1)
    if type(version) is not int:
        raise V3Refusal("intent_version_unsupported", repr(version))
    _verify(_public_key(record["subject_key"], "subject_key_invalid"),
            evidence.get("subject_sig"), intent_signing_bytes(intent, version),
            "subject_signature_invalid")
    if version != 2:
        # v1 evidence still verifies, but without the bindings below; say so
        # rather than let a caller assume them.
        raise V3Refusal("intent_version_unsupported",
                        "v1 intents bind no audience, deadline or prev")
    if intent.get("prev") != record["prev"]:
        raise V3Refusal("intent_prev_mismatch",
                        "the subject signed for a different predecessor")
    if issued > parse_time(intent.get("not_after"), "not_after"):
        raise V3Refusal("intent_expired", "issued after the intent's deadline")
    if intent.get("audience") != pin.index_id:
        raise V3Refusal("audience_mismatch",
                        "the intent was signed for another index")
    now = now or datetime.now(timezone.utc)
    if not issued <= now < expires:
        raise V3Refusal("record_not_live",
                        "outside issued_at <= now < expires_at")
    return VerifiedRecord(
        id=record["id"], subject_key=record["subject_key"],
        next_hop=record["next_hop"], media_type=record["media_type"],
        seq=seq, record_hash=leaf, leaf_index=index, tree_size=size,
        root_hash=sth["root_hash"], issued_at=record["issued_at"],
        expires_at=record["expires_at"])
