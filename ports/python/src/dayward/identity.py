"""An identity: one Ed25519 signing key, one X25519 agreement key, one ``did:key``.

    >>> alice = Identity.generate()
    >>> alice.did.startswith("did:key:z6Mk")
    True

The DID names **only** the Ed25519 signing key.  The X25519 agreement key is
advertised separately, inside a signed connect leg, and is bound to the identity
by key confirmation (:mod:`dayward.key_confirmation`) rather than by the DID —
which is precisely why that construction exists.

**Use one identity per pair.**  Nothing here enforces that, but reusing one
identity across relationships makes the ``pair_id``s and the plaintext DIDs on
the relay link a person across all of them.  Generate a fresh :class:`Identity`
per peer and the relay sees unrelated strangers.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .did_key import encode_did_key
from .jws import JWSPurpose, sign_compact

__all__ = ["Identity"]


def _raw_private(key: Ed25519PrivateKey | X25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=Encoding.Raw, format=PrivateFormat.Raw, encryption_algorithm=NoEncryption()
    )


@dataclass(frozen=True, slots=True)
class Identity:
    """A signing key and an agreement key that belong to the same party."""

    signing_key: Ed25519PrivateKey
    agreement_key: X25519PrivateKey

    @classmethod
    def generate(cls) -> "Identity":
        return cls(signing_key=Ed25519PrivateKey.generate(), agreement_key=X25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, *, signing: bytes, agreement: bytes) -> "Identity":
        """Rebuild from two 32-byte private keys — the shape you persist."""
        return cls(
            signing_key=Ed25519PrivateKey.from_private_bytes(signing),
            agreement_key=X25519PrivateKey.from_private_bytes(agreement),
        )

    @property
    def signing_public_key(self) -> bytes:
        return self.signing_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def agreement_public_key(self) -> bytes:
        return self.agreement_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def agreement_private_bytes(self) -> bytes:
        """The raw 32 bytes the envelope and key-confirmation functions take."""
        return _raw_private(self.agreement_key)

    @property
    def signing_private_bytes(self) -> bytes:
        return _raw_private(self.signing_key)

    @property
    def did(self) -> str:
        """``did:key:z…`` over the **signing** key."""
        return encode_did_key(self.signing_public_key)

    def sign(self, payload: bytes, purpose: JWSPurpose) -> str:
        """Compact JWS over ``payload`` under one of the five pinned purposes."""
        return sign_compact(payload, purpose, self.signing_key)
