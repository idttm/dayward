"""The sealed envelope (PROTOCOL.md §7, wire 0.2).

Two key sources, never both:

* **An active pair** — the message key comes from the pair's ``PairSecret``::

      K = HKDF-SHA256(IKM = PairSecret, salt = "dayward-v2",
                      info = LP32(["dayward/envelope/v2", pair_id]), L = 32)

* **Bootstrap** (one-scan first contact only, before a PairSecret exists) —
  classical X25519::

      K = HKDF-SHA256(IKM = X25519(mine, theirs), salt = "rendezvous-v1",
                      info = UTF8(pair_id), L = 32)

Both use the same AAD and AEAD::

    AAD = U32BE(len(sender_did))‖sender_did ‖ U32BE(len(recipient_did))‖recipient_did
    sealed = nonce(12) ‖ ciphertext ‖ tag(16)

* ``pair_id`` is deliberately **not** in the AAD; it is bound through ``info``.
* The AAD has **no separator byte**; lengths are UTF-8 *byte* counts.

Encrypt-then-sign: the canonical bytes of the sealed envelope are signed under
:attr:`JWSPurpose.ENVELOPE` — since wire 0.2 the composite
``DW-MLDSA65-Ed25519-v1`` signature.  Opening verifies against the peer's DID key
AND its pinned ML-DSA-65 key, then re-derives the signer's ``did:key`` and
requires it to equal ``sender_did`` (§7.5 step 2): without that check anyone can
strip the signature and re-sign the identical bytes with their own key.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .did_key import encode_did_key
from .errors import EnvelopeError, EnvelopeReason, JWSError
from .jws import JWSPurpose, peek_payload, sign_compact, verify_compact
from .pair_secret import PairSecret, derive_v2_key
from .pq import CompositeSigningKey, CompositeVerifyingKey, length_prefixed
from .wire import SealedEnvelope, SignedEnvelope

__all__ = [
    "HKDF_SALT",
    "BOOTSTRAP_HKDF_SALT",
    "ENVELOPE_INFO_LABEL",
    "NONCE_LENGTH",
    "TAG_LENGTH",
    "derive_envelope_key",
    "derive_bootstrap_envelope_key",
    "envelope_aad",
    "seal_envelope",
    "open_envelope",
    "seal_signed_envelope",
    "open_signed_envelope",
    "seal_bootstrap_envelope",
    "open_bootstrap_envelope",
    "seal_signed_bootstrap_envelope",
    "open_signed_bootstrap_envelope",
    "peek_sealed_envelope",
]

#: The wire 0.2 salt of every PairSecret-keyed derivation (§7.2, §8.9).
HKDF_SALT = b"dayward-v2"
#: The one-scan bootstrap key keeps the classical X25519 derivation and its salt.
BOOTSTRAP_HKDF_SALT = b"rendezvous-v1"
#: ``info = LP32(["dayward/envelope/v2", pair_id])``.
ENVELOPE_INFO_LABEL = b"dayward/envelope/v2"
NONCE_LENGTH = 12
TAG_LENGTH = 16


def _length_prefixed(*fields: bytes) -> bytes:
    """``U32BE(len) ‖ bytes`` for each field, concatenated.  No separator, ever."""
    out = bytearray()
    for field in fields:
        out += len(field).to_bytes(4, "big")
        out += field
    return bytes(out)


def envelope_aad(sender_did: str, recipient_did: str) -> bytes:
    """The additional authenticated data (§7.3).  Sender first, always."""
    return _length_prefixed(sender_did.encode("utf-8"), recipient_did.encode("utf-8"))


def derive_envelope_key(*, pair_secret: PairSecret | bytes, pair_id: str) -> bytes:
    """An active pair's 32-byte message key, from its ``PairSecret`` (§7.2)."""
    return derive_v2_key(
        pair_secret, length_prefixed(ENVELOPE_INFO_LABEL, pair_id.encode("utf-8"))
    )


def derive_bootstrap_envelope_key(
    *, private_key: bytes, peer_public_key: bytes, pair_id: str
) -> bytes:
    """The one-scan first-contact key: X25519 → HKDF, classical only.

    Fails closed on a degenerate peer key: ``cryptography`` raises for low-order
    inputs, and the all-zero shared secret is checked explicitly anyway, because
    other backends (BoringSSL-derived ones in particular) accept the
    contributory case and hand back zeros.
    """
    if len(peer_public_key) != 32 or len(private_key) != 32:
        raise EnvelopeError(EnvelopeReason.AEAD_AUTHENTICATION_FAILED)
    try:
        shared = X25519PrivateKey.from_private_bytes(private_key).exchange(
            X25519PublicKey.from_public_bytes(peer_public_key)
        )
    except (ValueError, TypeError) as exc:
        raise EnvelopeError(EnvelopeReason.AEAD_AUTHENTICATION_FAILED) from exc
    if shared == bytes(32):
        raise EnvelopeError(EnvelopeReason.AEAD_AUTHENTICATION_FAILED)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=BOOTSTRAP_HKDF_SALT,
        info=pair_id.encode("utf-8"),
    ).derive(shared)


def _seal_with_key(
    plaintext: bytes, *, key: bytes, sender_did: str, recipient_did: str, pair_id: str
) -> SealedEnvelope:
    nonce = os.urandom(NONCE_LENGTH)
    aad = envelope_aad(sender_did, recipient_did)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return SealedEnvelope(
        sealed=nonce + ciphertext,
        sender_did=sender_did,
        recipient_did=recipient_did,
        pair_id=pair_id,
    )


def _precheck(envelope: SealedEnvelope, pair_id: str, expected_recipient_did: str | None) -> None:
    if envelope.pair_id != pair_id:
        raise EnvelopeError(EnvelopeReason.PAIR_ID_MISMATCH)
    if expected_recipient_did is not None and envelope.recipient_did != expected_recipient_did:
        raise EnvelopeError(EnvelopeReason.RECIPIENT_MISMATCH)
    if len(envelope.sealed) < NONCE_LENGTH + TAG_LENGTH:
        raise EnvelopeError(EnvelopeReason.MALFORMED_SEALED_BYTES)


def _open_with_key(envelope: SealedEnvelope, key: bytes) -> bytes:
    nonce, ciphertext = envelope.sealed[:NONCE_LENGTH], envelope.sealed[NONCE_LENGTH:]
    aad = envelope_aad(envelope.sender_did, envelope.recipient_did)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        # One failure for every cause.  Never tell a peer which check failed.
        raise EnvelopeError(EnvelopeReason.AEAD_AUTHENTICATION_FAILED) from exc


def seal_envelope(
    plaintext: bytes,
    *,
    pair_secret: PairSecret | bytes,
    sender_did: str,
    recipient_did: str,
    pair_id: str,
) -> SealedEnvelope:
    """Encrypt ``plaintext`` on an active pair.  The nonce is drawn fresh, every time."""
    key = derive_envelope_key(pair_secret=pair_secret, pair_id=pair_id)
    return _seal_with_key(
        plaintext, key=key, sender_did=sender_did, recipient_did=recipient_did, pair_id=pair_id
    )


def open_envelope(
    envelope: SealedEnvelope,
    *,
    pair_secret: PairSecret | bytes,
    pair_id: str,
    expected_recipient_did: str | None = None,
) -> bytes:
    """Decrypt an active pair's envelope, in the order §7.5 requires.

    ``pair_secret`` is the one on your own record of the pair.
    ``expected_recipient_did`` is the §7.6 check; pass it whenever you know your
    own DID for this pair (it is optional only so the vectors can be run).
    """
    _precheck(envelope, pair_id, expected_recipient_did)
    return _open_with_key(envelope, derive_envelope_key(pair_secret=pair_secret, pair_id=pair_id))


def seal_bootstrap_envelope(
    plaintext: bytes,
    *,
    sender_agreement_private_key: bytes,
    recipient_agreement_public_key: bytes,
    sender_did: str,
    recipient_did: str,
    pair_id: str,
) -> SealedEnvelope:
    """One-scan first contact only (``pair_id`` = ``mid``): the X25519 bootstrap key."""
    key = derive_bootstrap_envelope_key(
        private_key=sender_agreement_private_key,
        peer_public_key=recipient_agreement_public_key,
        pair_id=pair_id,
    )
    return _seal_with_key(
        plaintext, key=key, sender_did=sender_did, recipient_did=recipient_did, pair_id=pair_id
    )


def open_bootstrap_envelope(
    envelope: SealedEnvelope,
    *,
    recipient_agreement_private_key: bytes,
    sender_agreement_public_key: bytes,
    pair_id: str,
    expected_recipient_did: str | None = None,
) -> bytes:
    """Open a bootstrap envelope.  ``sender_agreement_public_key`` must come from
    your own record (the QR, or the signed deposit), never from ``sender_did``.
    """
    _precheck(envelope, pair_id, expected_recipient_did)
    key = derive_bootstrap_envelope_key(
        private_key=recipient_agreement_private_key,
        peer_public_key=sender_agreement_public_key,
        pair_id=pair_id,
    )
    return _open_with_key(envelope, key)


def _sign(sealed: SealedEnvelope, signing_key: CompositeSigningKey) -> SignedEnvelope:
    return SignedEnvelope(
        jws=sign_compact(sealed.to_canonical_bytes(), JWSPurpose.ENVELOPE, signing_key)
    )


def _verify(
    signed: SignedEnvelope, peer_verifying_key: CompositeVerifyingKey
) -> SealedEnvelope:
    payload = verify_compact(
        signed.jws,
        JWSPurpose.ENVELOPE,
        peer_verifying_key.ed25519_public_key,
        peer_verifying_key.mldsa65_public_key,
    )
    envelope = SealedEnvelope.from_canonical_bytes(payload)
    if encode_did_key(peer_verifying_key.ed25519_public_key) != envelope.sender_did:
        raise EnvelopeError(EnvelopeReason.SENDER_BINDING_MISMATCH)
    return envelope


def seal_signed_envelope(
    plaintext: bytes,
    *,
    signing_key: CompositeSigningKey,
    pair_secret: PairSecret | bytes,
    sender_did: str,
    recipient_did: str,
    pair_id: str,
) -> SignedEnvelope:
    """Encrypt-then-sign on an active pair.  Relay body: ``signed.to_canonical_bytes()``."""
    return _sign(
        seal_envelope(
            plaintext,
            pair_secret=pair_secret,
            sender_did=sender_did,
            recipient_did=recipient_did,
            pair_id=pair_id,
        ),
        signing_key,
    )


def open_signed_envelope(
    signed: SignedEnvelope,
    *,
    peer_verifying_key: CompositeVerifyingKey,
    pair_secret: PairSecret | bytes,
    pair_id: str,
    expected_recipient_did: str | None = None,
) -> tuple[SealedEnvelope, bytes]:
    """Verify (both halves), bind the sender, then decrypt.  Returns ``(envelope, plaintext)``.

    ``peer_verifying_key`` is the DID key and the PINNED ML-DSA-65 key **you have
    on record** for this pair — never anything read out of the message.
    """
    envelope = _verify(signed, peer_verifying_key)
    plaintext = open_envelope(
        envelope,
        pair_secret=pair_secret,
        pair_id=pair_id,
        expected_recipient_did=expected_recipient_did,
    )
    return envelope, plaintext


def seal_signed_bootstrap_envelope(
    plaintext: bytes,
    *,
    signing_key: CompositeSigningKey,
    sender_agreement_private_key: bytes,
    recipient_agreement_public_key: bytes,
    sender_did: str,
    recipient_did: str,
    pair_id: str,
) -> SignedEnvelope:
    """One-scan first contact: bootstrap X25519 key, composite signature."""
    return _sign(
        seal_bootstrap_envelope(
            plaintext,
            sender_agreement_private_key=sender_agreement_private_key,
            recipient_agreement_public_key=recipient_agreement_public_key,
            sender_did=sender_did,
            recipient_did=recipient_did,
            pair_id=pair_id,
        ),
        signing_key,
    )


def open_signed_bootstrap_envelope(
    signed: SignedEnvelope,
    *,
    peer_verifying_key: CompositeVerifyingKey,
    recipient_agreement_private_key: bytes,
    sender_agreement_public_key: bytes,
    pair_id: str,
    expected_recipient_did: str | None = None,
) -> tuple[SealedEnvelope, bytes]:
    envelope = _verify(signed, peer_verifying_key)
    plaintext = open_bootstrap_envelope(
        envelope,
        recipient_agreement_private_key=recipient_agreement_private_key,
        sender_agreement_public_key=sender_agreement_public_key,
        pair_id=pair_id,
        expected_recipient_did=expected_recipient_did,
    )
    return envelope, plaintext


def peek_sealed_envelope(signed: SignedEnvelope) -> SealedEnvelope:
    """Read the routing metadata **without** verifying anything.

    Useful for a receiver that must look up which pair a relay message belongs to
    before it knows which signing key to verify under.  Everything this returns
    is unauthenticated; discard it if :func:`open_signed_envelope` then fails.
    """
    try:
        payload = peek_payload(signed.jws, JWSPurpose.ENVELOPE)
    except JWSError:
        raise
    return SealedEnvelope.from_canonical_bytes(payload)


__all__.append("peek_sealed_envelope")
