"""An identity: Ed25519 + X25519 + ML-DSA-65 + X-Wing keys, one ``did:key``.

    >>> alice = Identity.generate()
    >>> alice.did.startswith("did:key:z6Mk")
    True

The DID names **only** the Ed25519 signing key.  The X25519 agreement key is
advertised separately, inside a signed connect leg, and is bound to the identity
by key confirmation (:mod:`dayward.key_confirmation`) rather than by the DID —
which is precisely why that construction exists.

Since wire 0.2 an identity holds two more keys (PROTOCOL.md §3.6): an ML-DSA-65
key, the second half of every composite signature, advertised in a
composite-signed message and pinned per pair; and an X-Wing key, used once per
pairing when this identity is the responder.  Both persist as 32-byte seeds.

**Use one identity per pair.**  Nothing here enforces that, but reusing one
identity across relationships makes the ``pair_id``s and the plaintext DIDs on
the relay link a person across all of them.  Generate a fresh :class:`Identity`
per peer and the relay sees unrelated strangers.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .did_key import encode_did_key
from .jws import JWSPurpose, sign_compact
from .pq import (
    CompositeSigningKey,
    CompositeVerifyingKey,
    XWingPrivateKey,
    mldsa65_private_key_from_seed,
    pq_signing_key_commitment,
)

__all__ = ["Identity"]


def _raw_private(key: Ed25519PrivateKey | X25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=Encoding.Raw, format=PrivateFormat.Raw, encryption_algorithm=NoEncryption()
    )


@dataclass(frozen=True, slots=True)
class Identity:
    """The four keys of one party in one pair."""

    signing_key: Ed25519PrivateKey
    agreement_key: X25519PrivateKey
    pq_signing_key: MLDSA65PrivateKey
    kem_key: XWingPrivateKey

    @classmethod
    def generate(cls) -> "Identity":
        return cls(
            signing_key=Ed25519PrivateKey.generate(),
            agreement_key=X25519PrivateKey.generate(),
            pq_signing_key=MLDSA65PrivateKey.generate(),
            kem_key=XWingPrivateKey.generate(),
        )

    @classmethod
    def from_private_bytes(
        cls, *, signing: bytes, agreement: bytes, pq_signing_seed: bytes, kem_seed: bytes
    ) -> "Identity":
        """Rebuild from four 32-byte values — the shape you persist."""
        return cls(
            signing_key=Ed25519PrivateKey.from_private_bytes(signing),
            agreement_key=X25519PrivateKey.from_private_bytes(agreement),
            pq_signing_key=mldsa65_private_key_from_seed(pq_signing_seed),
            kem_key=XWingPrivateKey(kem_seed),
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
    def pq_signing_seed(self) -> bytes:
        """The 32-byte ML-DSA-65 seed ξ (the persisted form)."""
        return self.pq_signing_key.private_bytes_raw()

    @property
    def pq_signing_public_key(self) -> bytes:
        """The 1952-byte ML-DSA-65 public key."""
        return self.pq_signing_key.public_key().public_bytes_raw()

    @property
    def pq_signing_key_commitment(self) -> bytes:
        """SHA-256 of :attr:`pq_signing_public_key` — what leg 1 and the QR carry."""
        return pq_signing_key_commitment(self.pq_signing_public_key)

    @property
    def kem_public_key(self) -> bytes:
        """The 1216-byte X-Wing public key."""
        return self.kem_key.public_key

    @property
    def composite_signing_key(self) -> CompositeSigningKey:
        return CompositeSigningKey(self.signing_key, self.pq_signing_key)

    @property
    def composite_verifying_key(self) -> CompositeVerifyingKey:
        return CompositeVerifyingKey(self.signing_public_key, self.pq_signing_public_key)

    @property
    def did(self) -> str:
        """``did:key:z…`` over the **signing** key."""
        return encode_did_key(self.signing_public_key)

    def sign(self, payload: bytes, purpose: JWSPurpose) -> str:
        """Compact JWS over ``payload``: composite or EdDSA, as the purpose requires."""
        if purpose.is_composite:
            return sign_compact(payload, purpose, self.composite_signing_key)
        return sign_compact(payload, purpose, self.signing_key)
