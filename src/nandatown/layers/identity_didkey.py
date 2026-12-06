"""Identity layer: did:key identities over Ed25519 key pairs.

keys.v1 gives each agent one secret, and hmac.v1 both signs and verifies
with it, so anything that can check an agent's signature can also make
one. didkey.v1 gives each agent an Ed25519 key pair instead: the private
key stays inside the identity layer, and the card carries the public key
as a did:key (multicodec 0xed01, base58btc), so any party can verify the
agent's signatures from the card alone without being able to sign.

Keys are derived from the run's seeded rng, so a run stays reproducible.
`key()` keeps working, so hmac.v1 still runs over didkey.v1 identities.
The private key never leaves this layer: not in events, cards, or
exported bundles.
"""

from __future__ import annotations

import hashlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from . import register
from .identity import KeyIdentity

ED25519_MULTICODEC = b"\xed\x01"
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58btc(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def did_key(public_key: bytes) -> str:
    """The did:key for a raw 32-byte Ed25519 public key."""
    if len(public_key) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return "did:key:z" + base58btc(ED25519_MULTICODEC + public_key)


@register("identity", "didkey.v1")
class DidKeyIdentity(KeyIdentity):
    """Ed25519 key pairs; cards carry a did:key, private keys stay here."""

    def __init__(self, engine):
        super().__init__(engine)
        self._signing: dict[str, Ed25519PrivateKey] = {}
        self._public: dict[str, bytes] = {}

    def create(self, name: str) -> dict[str, Any]:
        if name in self.identities:
            return self.identities[name]
        self._seq += 1
        key = "".join(self.engine.rng.choices("0123456789abcdef", k=32))
        private = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(key.encode()).digest())
        public = private.public_key().public_bytes(Encoding.Raw,
                                                   PublicFormat.Raw)
        ident = {"name": name, "agent_id": f"aid-{self._seq}", "key": key,
                 "did": did_key(public)}
        self.identities[name] = ident
        self._signing[name] = private
        self._public[name] = public
        self.engine.emit("town", "identity_created", name,
                         {"agent_id": ident["agent_id"],
                          "did": ident["did"]})
        return ident

    def public_key(self, name: str) -> bytes | None:
        return self._public.get(name)

    def did(self, name: str) -> str | None:
        ident = self.identities.get(name)
        return ident["did"] if ident else None

    def signing_key(self, name: str) -> Ed25519PrivateKey | None:
        """For the auth layer only; never put this in a record."""
        return self._signing.get(name)

    def card(self, name: str, capabilities: list[str],
             facts: dict[str, Any]) -> dict[str, Any]:
        card = super().card(name, capabilities, facts)
        card["did"] = self.identities[name]["did"]
        return card
