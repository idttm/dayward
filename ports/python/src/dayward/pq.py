"""The post-quantum primitives of wire 0.2 (PROTOCOL.md §3.6, §5.1, §8.9).

* **ML-DSA-65** (FIPS 204), from ``cryptography``'s OpenSSL backend: a 32-byte
  seed ξ is the persisted private form, the public key is 1952 bytes, a signature
  3309 bytes.  Signing is hedged (FIPS 204 §3.4), so signatures do not repeat.
* **X-Wing** (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-09).  No
  library offers X-Wing, so the combiner is written here, strictly per the
  draft's Appendix B: ``expanded = SHAKE256(seed, 96)``; ML-KEM-768 is keyed
  from ``expanded[0:64]`` (FIPS 203 ``d ‖ z``) and X25519 from
  ``expanded[64:96]``; ``ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\\./" "/^\\")``.
  ML-KEM-768 and X25519 themselves come from ``cryptography``; nothing here
  re-implements either.
* **The composite signature** ``DW-MLDSA65-Ed25519-v1`` — Dayward's own
  construction, NOT the IETF JOSE composite: both halves sign the same
  ``M' = LP32(["dayward-composite-v1", ed25519_pk, mldsa65_pk, signing_input])``,
  the ML-DSA half with the FIPS 204 context ``dayward-composite-v1``, and a
  verifier requires both.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .errors import PQError, PQReason

__all__ = [
    "MLDSA65_SEED_LENGTH",
    "MLDSA65_PUBLIC_KEY_LENGTH",
    "MLDSA65_SIGNATURE_LENGTH",
    "ED25519_SIGNATURE_LENGTH",
    "COMPOSITE_SIGNATURE_LENGTH",
    "COMPOSITE_LABEL",
    "XWING_SEED_LENGTH",
    "XWING_PUBLIC_KEY_LENGTH",
    "XWING_CIPHERTEXT_LENGTH",
    "XWING_SHARED_SECRET_LENGTH",
    "XWING_LABEL",
    "PQ_SIGNING_KEY_COMMITMENT_LENGTH",
    "mldsa65_private_key_from_seed",
    "mldsa65_public_key_from_seed",
    "pq_signing_key_commitment",
    "XWingPrivateKey",
    "xwing_encapsulate",
    "xwing_combiner",
    "composite_message",
    "CompositeSigningKey",
    "CompositeVerifyingKey",
    "length_prefixed",
]

MLDSA65_SEED_LENGTH = 32
MLDSA65_PUBLIC_KEY_LENGTH = 1952
MLDSA65_SIGNATURE_LENGTH = 3309
ED25519_SIGNATURE_LENGTH = 64
COMPOSITE_SIGNATURE_LENGTH = MLDSA65_SIGNATURE_LENGTH + ED25519_SIGNATURE_LENGTH  # 3373

#: The domain label in ``M'`` AND the FIPS 204 context string of the ML-DSA half.
COMPOSITE_LABEL = b"dayward-composite-v1"

XWING_SEED_LENGTH = 32
XWING_PUBLIC_KEY_LENGTH = 1216  # ML-KEM-768 pk (1184) ‖ X25519 pk (32)
XWING_CIPHERTEXT_LENGTH = 1120  # ML-KEM-768 ct (1088) ‖ X25519 ephemeral pk (32)
XWING_SHARED_SECRET_LENGTH = 32
#: draft-connolly-cfrg-xwing-kem-09 §5.3: the six ASCII bytes ``\./`` ``/^\``.
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")

PQ_SIGNING_KEY_COMMITMENT_LENGTH = 32

_MLKEM768_PUBLIC_KEY_LENGTH = 1184
_MLKEM768_CIPHERTEXT_LENGTH = 1088


def length_prefixed(*fields: bytes) -> bytes:
    """``LP32``: ``U32BE(len) ‖ bytes`` per field, no separator (PROTOCOL.md §8.5.3)."""
    out = bytearray()
    for field in fields:
        out += len(field).to_bytes(4, "big")
        out += field
    return bytes(out)


# --------------------------------------------------------------------------- ML-DSA-65


def mldsa65_private_key_from_seed(seed: bytes) -> MLDSA65PrivateKey:
    """FIPS 204 ``ML-DSA.KeyGen_internal`` from the 32-byte seed ξ."""
    if len(seed) != MLDSA65_SEED_LENGTH:
        raise PQError(PQReason.INVALID_SEED)
    return MLDSA65PrivateKey.from_seed_bytes(bytes(seed))


def mldsa65_public_key_from_seed(seed: bytes) -> bytes:
    return mldsa65_private_key_from_seed(seed).public_key().public_bytes_raw()


def _mldsa65_public_key(public_key: bytes) -> MLDSA65PublicKey:
    if len(public_key) != MLDSA65_PUBLIC_KEY_LENGTH:
        raise PQError(PQReason.INVALID_PQ_SIGNING_KEY)
    try:
        return MLDSA65PublicKey.from_public_bytes(bytes(public_key))
    except ValueError as exc:  # pragma: no cover - every 1952-byte string decodes
        raise PQError(PQReason.INVALID_PQ_SIGNING_KEY) from exc


def pq_signing_key_commitment(public_key: bytes) -> bytes:
    """``SHA-256`` of an ML-DSA-65 public key: what leg 1 and the one-scan QR carry."""
    if len(public_key) != MLDSA65_PUBLIC_KEY_LENGTH:
        raise PQError(PQReason.INVALID_PQ_SIGNING_KEY)
    return hashlib.sha256(bytes(public_key)).digest()


# --------------------------------------------------------------------------- X-Wing


def xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    """``SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)`` — draft-09, Appendix B."""
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def _x25519(private: bytes, public: bytes) -> bytes:
    try:
        return X25519PrivateKey.from_private_bytes(private).exchange(
            X25519PublicKey.from_public_bytes(public)
        )
    except ValueError as exc:
        # ``cryptography`` refuses a low-order point (an all-zero output).  The
        # draft's reference X25519 would return zeros instead; refusing is the
        # stricter outcome and only an attacker-chosen ``ct_X`` reaches it.
        raise PQError(PQReason.DECAPSULATION_FAILED) from exc


@dataclass(frozen=True, slots=True)
class XWingPrivateKey:
    """An X-Wing decapsulation key, held as its 32-byte seed (the persisted form)."""

    seed: bytes

    def __post_init__(self) -> None:
        if len(self.seed) != XWING_SEED_LENGTH:
            raise PQError(PQReason.INVALID_SEED)
        object.__setattr__(self, "seed", bytes(self.seed))

    @classmethod
    def generate(cls) -> "XWingPrivateKey":
        return cls(os.urandom(XWING_SEED_LENGTH))

    def _expand(self) -> tuple[MLKEM768PrivateKey, bytes, bytes, bytes]:
        expanded = hashlib.shake_256(self.seed).digest(96)
        sk_m = MLKEM768PrivateKey.from_seed_bytes(expanded[0:64])
        sk_x = expanded[64:96]
        pk_x = X25519PrivateKey.from_private_bytes(sk_x).public_key().public_bytes_raw()
        pk_m = sk_m.public_key().public_bytes_raw()
        return sk_m, sk_x, pk_m, pk_x

    @property
    def public_key(self) -> bytes:
        """``pk_M ‖ pk_X``, 1216 bytes."""
        _, _, pk_m, pk_x = self._expand()
        return pk_m + pk_x

    def decapsulate(self, ciphertext: bytes) -> bytes:
        """The 32-byte shared secret.  A well-formed wrong ``ct_M`` does not fail:
        ML-KEM's implicit rejection returns a pseudorandom secret, and the
        key-confirmation tag is what catches it.
        """
        if len(ciphertext) != XWING_CIPHERTEXT_LENGTH:
            raise PQError(PQReason.INVALID_KEM_CIPHERTEXT)
        ct_m = bytes(ciphertext[:_MLKEM768_CIPHERTEXT_LENGTH])
        ct_x = bytes(ciphertext[_MLKEM768_CIPHERTEXT_LENGTH:])
        sk_m, sk_x, _, pk_x = self._expand()
        try:
            ss_m = sk_m.decapsulate(ct_m)
        except ValueError as exc:  # pragma: no cover - length already checked
            raise PQError(PQReason.DECAPSULATION_FAILED) from exc
        ss_x = _x25519(sk_x, ct_x)
        return xwing_combiner(ss_m, ss_x, ct_x, pk_x)


def xwing_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to an X-Wing public key.  Returns ``(ciphertext, shared_secret)``.

    Randomized (fresh ML-KEM message and a fresh X25519 ephemeral key), so a
    ciphertext never repeats.
    """
    if len(public_key) != XWING_PUBLIC_KEY_LENGTH:
        raise PQError(PQReason.INVALID_KEM_PUBLIC_KEY)
    pk_m = bytes(public_key[:_MLKEM768_PUBLIC_KEY_LENGTH])
    pk_x = bytes(public_key[_MLKEM768_PUBLIC_KEY_LENGTH:])
    try:
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    except ValueError as exc:
        # FIPS 203 §7.2 encapsulation-key check (a coefficient ≥ q).
        raise PQError(PQReason.INVALID_KEM_PUBLIC_KEY) from exc
    ephemeral = X25519PrivateKey.generate()
    ct_x = ephemeral.public_key().public_bytes_raw()
    try:
        ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk_x))
    except ValueError as exc:
        raise PQError(PQReason.INVALID_KEM_PUBLIC_KEY) from exc
    return ct_m + ct_x, xwing_combiner(ss_m, ss_x, ct_x, pk_x)


# --------------------------------------------------------------------------- composite signature


def composite_message(
    ed25519_public_key: bytes, mldsa65_public_key: bytes, signing_input: bytes
) -> bytes:
    """``M'`` (PROTOCOL.md §5.1): binds both public keys and the JWS signing input."""
    return length_prefixed(
        COMPOSITE_LABEL, bytes(ed25519_public_key), bytes(mldsa65_public_key), bytes(signing_input)
    )


@dataclass(frozen=True, slots=True)
class CompositeVerifyingKey:
    """The DID's Ed25519 key and the PINNED ML-DSA-65 key, verified together."""

    ed25519_public_key: bytes
    mldsa65_public_key: bytes

    def __post_init__(self) -> None:
        if len(self.ed25519_public_key) != 32:
            raise PQError(PQReason.INVALID_PQ_SIGNING_KEY)
        _mldsa65_public_key(self.mldsa65_public_key)
        object.__setattr__(self, "ed25519_public_key", bytes(self.ed25519_public_key))
        object.__setattr__(self, "mldsa65_public_key", bytes(self.mldsa65_public_key))

    def verify(self, signature: bytes, signing_input: bytes) -> bool:
        """Both halves must verify.  Length is the caller's check (``invalid_signature_length``)."""
        if len(signature) != COMPOSITE_SIGNATURE_LENGTH:
            return False
        message = composite_message(
            self.ed25519_public_key, self.mldsa65_public_key, signing_input
        )
        mldsa_half = bytes(signature[:MLDSA65_SIGNATURE_LENGTH])
        ed_half = bytes(signature[MLDSA65_SIGNATURE_LENGTH:])
        # Evaluate both halves; never short-circuit on the first.
        mldsa_ok = True
        ed_ok = True
        try:
            _mldsa65_public_key(self.mldsa65_public_key).verify(
                mldsa_half, message, COMPOSITE_LABEL
            )
        except InvalidSignature:
            mldsa_ok = False
        try:
            Ed25519PublicKey.from_public_bytes(self.ed25519_public_key).verify(ed_half, message)
        except (InvalidSignature, ValueError):
            ed_ok = False
        return mldsa_ok and ed_ok


@dataclass(frozen=True, slots=True)
class CompositeSigningKey:
    """An Ed25519 key and an ML-DSA-65 key that sign as one."""

    ed25519_private_key: Ed25519PrivateKey
    mldsa65_private_key: MLDSA65PrivateKey

    @property
    def verifying_key(self) -> CompositeVerifyingKey:
        return CompositeVerifyingKey(
            self.ed25519_private_key.public_key().public_bytes_raw(),
            self.mldsa65_private_key.public_key().public_bytes_raw(),
        )

    def sign(self, signing_input: bytes) -> bytes:
        """``ML-DSA-65.Sign(M', ctx) (3309) ‖ Ed25519.Sign(M') (64)``."""
        verifying = self.verifying_key
        message = composite_message(
            verifying.ed25519_public_key, verifying.mldsa65_public_key, signing_input
        )
        mldsa_half = self.mldsa65_private_key.sign(message, COMPOSITE_LABEL)
        ed_half = self.ed25519_private_key.sign(message)
        signature = mldsa_half + ed_half
        assert len(signature) == COMPOSITE_SIGNATURE_LENGTH
        return signature
