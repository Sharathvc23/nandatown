"""Auth layer: message and card signing plus verification.

Every auth plugin also answers two questions that matter once anyone but
the signer checks a signature:

* ``verification_key(name)``: the key material a third party must hold
  to verify ``name``'s signatures (a peer index, a relay, another town).
* ``sign_with_key(material, payload)``: what that material signs when it
  is used as a signing key.

Under hmac.v1 the two are the same secret, so whoever can verify an
agent can also sign as it. Under ed25519.v1 the verification key is a
public key, and a signature made from it does not verify.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..records import canonical_json
from . import register


@register("auth", "plain.v1")
class PlainAuth:
    """Trusts any claimed sender: no signatures, no verification.

    Exists to show what the auth layer is for. Swap it into
    capability_spoofing and watch the town fail its own report.
    """

    def __init__(self, engine):
        self.engine = engine

    def sign_as(self, name: str, payload: Any) -> str:
        return "unsigned"

    def verify(self, claimed_name: str, payload: Any, signature: str,
               subject: str = "") -> bool:
        return True

    def verification_key(self, name: str) -> str | None:
        return None

    def sign_with_key(self, material: str | None, payload: Any) -> str:
        return "unsigned"


@register("auth", "hmac.v1")
class HmacAuth:
    """Signs payloads with the sender's identity key; forged senders fail."""

    def __init__(self, engine):
        self.engine = engine

    def _identity(self):
        return self.engine.layers["identity"]

    def sign_as(self, name: str, payload: Any) -> str:
        key = self._identity().key(name)
        if key is None:
            raise KeyError(f"no identity for {name}")
        return self.sign_with_key(key, payload)

    def verify(self, claimed_name: str, payload: Any, signature: str,
               subject: str = "") -> bool:
        key = self._identity().key(claimed_name)
        ok = key is not None and hmac.compare_digest(
            self.sign_with_key(key, payload), signature)
        if not ok:
            self.engine.emit("town", "signature_invalid",
                             subject or claimed_name,
                             {"claimed": claimed_name})
        return ok

    def verification_key(self, name: str) -> str | None:
        """A verifier needs the signer's own secret."""
        return self._identity().key(name)

    def sign_with_key(self, material: str, payload: Any) -> str:
        return hmac.new(material.encode(), canonical_json(payload).encode(),
                        hashlib.sha256).hexdigest()


@register("auth", "ed25519.v1")
class Ed25519Auth:
    """Ed25519 signatures; verification needs only the signer's public key.

    Signs with the private key the identity layer holds and verifies
    against the public key alone, so a party that can check an agent's
    cards cannot sign as it. Needs an identity layer with key pairs,
    such as didkey.v1.
    """

    def __init__(self, engine):
        self.engine = engine

    def _identity(self):
        identity = self.engine.layers["identity"]
        if not callable(getattr(identity, "public_key", None)):
            raise TypeError(
                "ed25519.v1 needs an identity layer with Ed25519 key"
                f" pairs, such as didkey.v1, not {identity.plugin_id}")
        return identity

    def sign_as(self, name: str, payload: Any) -> str:
        private = self._identity().signing_key(name)
        if private is None:
            raise KeyError(f"no identity for {name}")
        return self._sign(private, payload)

    @staticmethod
    def _sign(private: Ed25519PrivateKey, payload: Any) -> str:
        return base64.b64encode(
            private.sign(canonical_json(payload).encode())).decode()

    def verify(self, claimed_name: str, payload: Any, signature: str,
               subject: str = "") -> bool:
        public = self._identity().public_key(claimed_name)
        ok = False
        if public is not None and isinstance(signature, str):
            try:
                Ed25519PublicKey.from_public_bytes(public).verify(
                    base64.b64decode(signature, validate=True),
                    canonical_json(payload).encode())
                ok = True
            except (InvalidSignature, ValueError, binascii.Error):
                ok = False
        if not ok:
            self.engine.emit("town", "signature_invalid",
                             subject or claimed_name,
                             {"claimed": claimed_name})
        return ok

    def verification_key(self, name: str) -> str | None:
        """A verifier needs only the public key, hex-encoded."""
        public = self._identity().public_key(name)
        return public.hex() if public is not None else None

    def sign_with_key(self, material: str, payload: Any) -> str:
        """Use the material as an Ed25519 private key seed. Given a
        verification key this yields a signature under a different key,
        which does not verify as the agent."""
        seed = bytes.fromhex(material)
        if len(seed) != 32:
            raise ValueError("an Ed25519 seed is 32 bytes")
        return self._sign(Ed25519PrivateKey.from_private_bytes(seed),
                          payload)
