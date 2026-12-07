"""Registry layer: the town's internal index.

Agents inside the sandbox do not belong on the main NANDA Index; the
town keeps its own separate index. Cards are published with a signature,
verification is checked at publish time, and lookups return verified
cards ranked by trust.
"""

from __future__ import annotations

import copy
from typing import Any

from . import register
from ..records import fingerprint


@register("registry", "index.v1")
class TownIndex:
    """Publish signed agent cards, look peers up by capability."""

    def __init__(self, engine):
        self.engine = engine
        self.cards: dict[str, dict[str, Any]] = {}

    def publish(self, publisher: str, card: dict[str, Any],
                signature: str) -> bool:
        auth = self.engine.layers["auth"]
        verified = auth.verify(card["name"], card, signature,
                               subject=card["name"])
        entry = {"card": card, "verified": verified, "publisher": publisher}
        self.cards[card["name"]] = entry
        if verified:
            self.engine.emit("town", "card_registered", card["name"],
                             {"capabilities": card["capabilities"],
                              "verified": True})
        else:
            self.engine.emit("town", "card_unverified", card["name"],
                             {"capabilities": card["capabilities"],
                              "publisher": publisher})
        return verified

    def lookup(self, capability: str,
               include_unverified: bool = False) -> list[dict[str, Any]]:
        trust = self.engine.layers["trust"]
        hits = []
        for entry in self.cards.values():
            if capability not in entry["card"]["capabilities"]:
                continue
            if not entry["verified"] and not include_unverified:
                continue
            hits.append(entry["card"])
        return sorted(hits, key=lambda c: (-trust.score(c["name"]), c["name"]))

    def names_with(self, capability: str) -> list[str]:
        return [c["name"] for c in self.lookup(capability)]


@register("registry", "index.owned.v1")
class OwnedIndex(TownIndex):
    """A listing belongs to its name's key: forged cards cannot replace it.

    index.v1 stores whatever card arrives under its name, even one whose
    signature fails, so anyone can erase a verified listing by publishing
    a forged card in its name. Here a card that fails verification never
    replaces a verified listing; only a card signed by the name's own key
    can update it, and only a request signed by that key can withdraw it.
    An unverified card for an unclaimed name is still stored unverified,
    as in index.v1, and does not claim the name.

    Cards are copied on the way in and on the way out, so a caller that
    keeps or edits a card dict cannot change a stored listing without a
    signed update. Each name has a generation that moves on every change
    to its verified listing; a withdrawal signs the current generation,
    so it removes that listing once and is useless afterwards.

    A card carries a version, an integer of at least 1; a card without
    one is version 1. The registry remembers the highest version it has
    accepted for each name, also after a withdrawal, and refuses any card
    at or below it. So a signed card is valid once: replaying an older
    one cannot roll an update back or bring a withdrawn listing back, and
    an owner updates or returns by publishing a higher version.
    """

    def __init__(self, engine):
        super().__init__(engine)
        self.generations: dict[str, int] = {}
        self.versions: dict[str, int] = {}

    def _changed(self, name: str) -> None:
        self.generations[name] = self.generations.get(name, 0) + 1

    def lookup(self, capability: str,
               include_unverified: bool = False) -> list[dict[str, Any]]:
        return copy.deepcopy(super().lookup(capability, include_unverified))

    def publish(self, publisher: str, card: dict[str, Any],
                signature: str) -> bool:
        card = copy.deepcopy(card)
        name = card["name"]
        version = card.get("version", 1)
        if type(version) is not int or version < 1:
            return self._refuse(card, publisher,
                                "version must be an integer of at least 1")
        highest = self.versions.get(name)
        stale = f"version {version} is not above {highest}"
        current = self.cards.get(name)
        if current is None or not current["verified"]:
            if highest is not None and version <= highest:
                return self._refuse(card, publisher, stale)
            verified = super().publish(publisher, card, signature)
            if verified:
                self._accepted(name, version)
            return verified
        auth = self.engine.layers["auth"]
        if not auth.verify(name, card, signature, subject=name):
            return self._refuse(card, publisher,
                                "not signed by the listing's key")
        if version <= highest:
            return self._refuse(card, publisher, stale)
        self.cards[name] = {"card": card, "verified": True,
                            "publisher": publisher}
        self._accepted(name, version)
        self.engine.emit("town", "card_registered", name,
                         {"capabilities": card["capabilities"],
                          "verified": True, "update": True,
                          "version": version})
        return True

    def _accepted(self, name: str, version: int) -> None:
        self.versions[name] = version
        self._changed(name)

    def _refuse(self, card: dict[str, Any], publisher: str,
                reason: str) -> bool:
        self.engine.emit("town", "card_publish_refused", card["name"],
                         {"capabilities": card["capabilities"],
                          "publisher": publisher, "reason": reason})
        return False

    def withdrawal(self, name: str, card: dict[str, Any]) -> dict[str, Any]:
        """The payload an owner signs to withdraw this exact listing once.
        It binds the card's fingerprint and the name's current generation,
        so a captured withdrawal cannot remove a later listing, even one
        identical to the card it was signed for (A, then B, then A)."""
        return {"action": "withdraw", "name": name,
                "card": fingerprint(card),
                "generation": self.generations.get(name, 0)}

    def withdraw(self, requester: str, name: str, signature: str) -> bool:
        current = self.cards.get(name)
        if current is None or not current["verified"]:
            self.engine.emit("town", "card_withdraw_refused", name,
                             {"requester": requester,
                              "reason": "no verified listing"})
            return False
        auth = self.engine.layers["auth"]
        payload = self.withdrawal(name, current["card"])
        if not auth.verify(name, payload, signature, subject=name):
            self.engine.emit("town", "card_withdraw_refused", name,
                             {"requester": requester,
                              "reason": "not signed by the listing's key"})
            return False
        del self.cards[name]
        self._changed(name)
        self.engine.emit("town", "card_withdrawn", name,
                         {"requester": requester})
        return True


@register("registry", "nanda-v3.v1")
class NandaV3Index:
    """Key-derived names, logged before served, verified by the reader.

    The town's index modelled on NANDA Index v3. A listing is published
    under a key-derived name, ``urn:ai:key:<subject key>/town/<agent>``, so
    whether a key may speak for a name is a string comparison. Publishing
    is two steps, as in v3: the registrant signs a registration intent
    (name, key, next hop, media type, audience, deadline, predecessor) with
    its own key, and the index mints a record that commits to that intent
    by hash, signs it with the index root key, and appends it to an RFC
    6962 Merkle log before it can be served. The sim runs in one process,
    so the registrant's signing step runs inside ``publish``; the operator
    attack roles never touch a subject key.

    Readers do not trust the index. ``lookup`` resolves every candidate
    name through the published bundle (record, inclusion proof, signed
    tree head, evidence) and verifies it with ``nandatown.nanda_v3`` under
    the root key and ``index_id`` pinned when the town started, and checks
    that each new tree head is an append-only extension of the last one
    it saw. A name whose served record fails any check is refused by name
    (``resolution_refused``, with the v3 refusal code) and is not
    returned: no fallback to an earlier record, so an operator that forges
    a record can deny a listing but cannot redirect its traffic, and the
    forged record, signed with its own root key, is proof of that.

    The message address comes from the verified record's ``next_hop``, not
    from the card. Capability search is the town's directory, outside what
    v3 covers: the directory maps names to cards checked by the auth layer
    at publish time, exactly as ``index.v1`` does.
    """

    INDEX_ID = "urn:nanda-index:town"
    KEY_ID = "root-1"
    MEDIA_TYPE = "application/vnd.nandatown.mailbox"
    TTL_SECONDS = 72 * 3600
    INTENT_WINDOW_SECONDS = 300
    EPOCH = (2026, 1, 1)

    def __init__(self, engine):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        from .. import nanda_v3

        self.engine = engine
        self._v3 = nanda_v3
        self._key_cls = Ed25519PrivateKey
        seed = bytes(engine.rng.getrandbits(8) for _ in range(32))
        # Operator-held: the index root key, its log and its storage.
        self.root = Ed25519PrivateKey.from_private_bytes(seed)
        self.entries: list[dict[str, Any]] = []
        self.leaves: list[bytes] = []
        self.evidence: dict[str, dict[str, Any]] = {}
        self.latest: dict[str, int] = {}
        self.directory: dict[str, dict[str, Any]] = {}
        self.cards: dict[str, dict[str, Any]] = {}
        self.sth = self._sign_head()
        # Reader-held: what was pinned out of band before the town ran.
        self.pin = nanda_v3.PinnedRoot(
            index_id=self.INDEX_ID, key_id=self.KEY_ID,
            public_key=nanda_v3.public_key_text(self.root))
        self.seen_head: tuple[int, bytes] | None = None

    # -- time ---------------------------------------------------------

    def _when(self, offset: float = 0.0):
        from datetime import datetime, timedelta, timezone

        base = datetime(*self.EPOCH, tzinfo=timezone.utc)
        return base + timedelta(seconds=int(self.engine.now + offset))

    def _stamp(self, offset: float = 0.0) -> str:
        return self._when(offset).strftime("%Y-%m-%dT%H:%M:%SZ")

    # -- the registrant's side ----------------------------------------

    def _subject_key(self, name: str):
        """The registrant's own Ed25519 key, derived from its identity
        secret. Only ``publish`` calls this, for the card's own name,
        after the auth layer verified that name's signature."""
        import hashlib

        secret = self.engine.layers["identity"].key(name)
        if secret is None:
            return None
        return self._key_cls.from_private_bytes(
            hashlib.sha256(b"nanda-v3-subject:" + secret.encode()).digest())

    def name_for(self, name: str) -> str | None:
        key = self._subject_key(name)
        if key is None:
            return None
        return (f"{self._v3.KEY_NAME_PREFIX}{self._v3.public_key_text(key)}"
                f"/town/{name}")

    # -- the index's write path ---------------------------------------

    def publish(self, publisher: str, card: dict[str, Any],
                signature: str) -> bool:
        card = copy.deepcopy(card)
        name = card["name"]
        auth = self.engine.layers["auth"]
        if not auth.verify(name, card, signature, subject=name):
            self.engine.emit("town", "card_publish_refused", name,
                             {"capabilities": card["capabilities"],
                              "publisher": publisher,
                              "reason": "not signed by the name's key"})
            return False
        subject = self._subject_key(name)
        nid = self.name_for(name)
        v3 = self._v3
        prior = self.latest.get(nid)
        prev = (v3.record_hash(self.entries[prior])
                if prior is not None else None)
        nonce = "".join(self.engine.rng.choices("0123456789abcdef", k=32))
        intent = {"id": nid, "subject_key": v3.public_key_text(subject),
                  "next_hop": name, "media_type": self.MEDIA_TYPE,
                  "nonce": nonce, "audience": self.INDEX_ID,
                  "not_after": self._stamp(self.INTENT_WINDOW_SECONDS),
                  "prev": prev}
        evidence = {"anchor_type": "key", "id": nid, "intent": intent,
                    "intent_version": 2, "nonce": nonce,
                    "subject_key": intent["subject_key"],
                    "subject_sig": v3.sign_intent(intent, subject)}
        seq = 1 if prior is None else self.entries[prior]["seq"] + 1
        record = v3.sign_record({
            "id": nid, "subject_key": intent["subject_key"],
            "next_hop": name, "media_type": self.MEDIA_TYPE,
            "anchor": {"type": "key",
                       "proof_ref": v3.evidence_hash(evidence)},
            "seq": seq, "prev": prev, "issued_at": self._stamp(),
            "expires_at": self._stamp(self.TTL_SECONDS),
            "key_id": self.KEY_ID}, self.root)
        leaf = self.append(record, evidence)
        entry = {"card": card, "verified": True, "publisher": publisher,
                 "id": nid}
        self.directory[nid] = entry
        self.cards[name] = entry
        self.engine.emit("town", "card_registered", name,
                         {"capabilities": card["capabilities"],
                          "verified": True, "nanda_id": nid, "seq": seq,
                          "leaf_index": leaf})
        return True

    def append(self, record: dict[str, Any],
               evidence: dict[str, Any]) -> int:
        """Log, then serve: the leaf and a fresh signed tree head exist
        before the record becomes the name's latest."""
        v3 = self._v3
        self.evidence[v3.evidence_hash(evidence)] = evidence
        self.entries.append(record)
        self.leaves.append(bytes.fromhex(v3.record_hash(record)))
        self.sth = self._sign_head()
        self.latest[record["id"]] = len(self.entries) - 1
        return len(self.entries) - 1

    def _sign_head(self) -> dict[str, Any]:
        return self._v3.sign_sth({
            "tree_size": len(self.leaves),
            "root_hash": self._v3.merkle_root(self.leaves).hex(),
            "timestamp": self._stamp(), "key_id": self.KEY_ID,
            "signed_time": None}, self.root)

    # -- what the index serves ------------------------------------------

    def serve(self, nid: str) -> dict[str, Any] | None:
        index = self.latest.get(nid)
        if index is None:
            return None
        record = self.entries[index]
        return {"record": copy.deepcopy(record), "leaf_index": index,
                "inclusion_proof": [p.hex() for p in self._v3.inclusion_proof(
                    self.leaves, index)],
                "sth": dict(self.sth),
                "evidence": copy.deepcopy(self.evidence.get(
                    record["anchor"].get("proof_ref"), {}))}

    def serve_consistency(self, first: int, second: int) -> list[str]:
        return [p.hex() for p in self._v3.consistency_proof(
            self.leaves, first, second)]

    # -- the reader's side ----------------------------------------------

    def resolve(self, nid: str):
        """The verified record for ``nid``, or None after a named
        refusal. Never an earlier record in place of a refused one."""
        v3 = self._v3
        bundle = self.serve(nid)
        if bundle is None:
            return None
        try:
            self._check_append_only(bundle["sth"])
            return v3.verify_bundle(bundle, self.pin, name=nid,
                                    now=self._when())
        except v3.V3Refusal as refusal:
            record = bundle["record"]
            self.engine.emit("town", "resolution_refused", nid, {
                "code": refusal.code, "detail": refusal.detail,
                "seq": record.get("seq"),
                "record_hash": v3.record_hash(record),
                "leaf_index": bundle["leaf_index"],
                "next_hop_served": record.get("next_hop")})
            return None

    def _check_append_only(self, sth: dict[str, Any]) -> None:
        v3 = self._v3
        v3.verify_sth(sth, self.pin)
        size = sth.get("tree_size")
        try:
            root = bytes.fromhex(sth.get("root_hash") or "")
        except (TypeError, ValueError):
            raise v3.V3Refusal("malformed_bundle",
                               "tree head root is not hex") from None
        if type(size) is not int:
            raise v3.V3Refusal("malformed_bundle",
                               "tree head size is not an integer")
        if self.seen_head is not None:
            old_size, old_root = self.seen_head
            proof = [bytes.fromhex(p) for p in
                     self.serve_consistency(old_size, size)] \
                if old_size <= size <= len(self.leaves) else None
            if proof is None or not v3.verify_consistency(
                    old_size, size, old_root, root, proof):
                raise v3.V3Refusal(
                    "log_inconsistent",
                    f"tree head {size} does not extend the {old_size}-leaf"
                    " head already seen")
        self.seen_head = (size, root)

    def lookup(self, capability: str,
               include_unverified: bool = False) -> list[dict[str, Any]]:
        """Verified listings for ``capability``. ``include_unverified`` is
        accepted for interface parity and changes nothing: a name whose
        record does not verify is never returned."""
        trust = self.engine.layers["trust"]
        hits = []
        for nid, entry in self.directory.items():
            if capability not in entry["card"]["capabilities"]:
                continue
            verified = self.resolve(nid)
            if verified is None:
                continue
            hits.append(dict(copy.deepcopy(entry["card"]),
                             name=verified.next_hop, nanda_id=nid))
        return sorted(hits, key=lambda c: (-trust.score(c["name"]),
                                           c["name"]))

    def names_with(self, capability: str) -> list[str]:
        return [c["name"] for c in self.lookup(capability)]
