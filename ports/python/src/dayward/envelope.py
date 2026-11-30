"""The sealed envelope: X25519 → HKDF-SHA256 → ChaCha20-Poly1305 (PROTOCOL.md §7).

    K   = HKDF-SHA256(IKM = X25519(mine, theirs),
                      salt = UTF8("rendezvous-v1"),
                      info = UTF8(pair_id),
                      L = 32)
    AAD = U32BE(len(sender_did))‖sender_did ‖ U32BE(len(recipient_did))‖recipient_did
    sealed = nonce(12) ‖ ciphertext ‖ tag(16)

Three details that are easy to get wrong and impossible to notice:

* ``info`` is the ``pair_id`` bytes **with no framing** — no length prefix, no
  separator.  It is the only thing binding a ciphertext to one relationship.
* ``pair_id`` is deliberately **not** in the AAD.  It is already bound through
  ``info``; adding it changes the tag and breaks every peer.
* The AAD has **no separator byte** between the two length-prefixed DIDs, and
  the lengths are UTF-8 *byte* counts.

Encrypt-then-sign: :func:`seal_signed_envelope` seals, then signs the canonical
bytes of the sealed envelope under :attr:`JWSPurpose.ENVELOPE`.  Opening runs the
other way and — this is the part a port must not skip — re-derives the signer's
``did:key`` from the verifying key and requires it to equal ``sender_did``
(§7.5 step 2).  Without that check anyone can strip the signature, re-sign the
identical bytes with their own key, and pass the envelope on with ``sender_did``
still naming the original sender.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .did_key import decode_did_key, encode_did_key
from .errors import EnvelopeError, EnvelopeReason, JWSError
from .jws import JWSPurpose, peek_payload, sign_compact, verify_compact
from .wire import SealedEnvelope, SignedEnvelope

__all__ = [
    "HKDF_SALT",
    "NONCE_LENGTH",
    "TAG_LENGTH",
    "derive_envelope_key",
    "envelope_aad",
    "seal_envelope",
    "open_envelope",
    "seal_signed_envelope",
    "open_signed_envelope",
]

#: Pinned forever (§7.2).  Not the same salt as key confirmation's, on purpose.
HKDF_SALT = b"rendezvous-v1"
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


def derive_envelope_key(*, private_key: bytes, peer_public_key: bytes, pair_id: str) -> bytes:
    """The 32-byte message key for one direction of one pair.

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
        salt=HKDF_SALT,
        info=pair_id.encode("utf-8"),
    ).derive(shared)


def seal_envelope(
    plaintext: bytes,
    *,
    sender_agreement_private_key: bytes,
    recipient_agreement_public_key: bytes,
    sender_did: str,
    recipient_did: str,
    pair_id: str,
) -> SealedEnvelope:
    """Encrypt ``plaintext`` for one peer.  The nonce is drawn fresh, every time."""
    key = derive_envelope_key(
        private_key=sender_agreement_private_key,
        peer_public_key=recipient_agreement_public_key,
        pair_id=pair_id,
    )
    nonce = os.urandom(NONCE_LENGTH)
    aad = envelope_aad(sender_did, recipient_did)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return SealedEnvelope(
        sealed=nonce + ciphertext,
        sender_did=sender_did,
        recipient_did=recipient_did,
        pair_id=pair_id,
    )


def open_envelope(
    envelope: SealedEnvelope,
    *,
    recipient_agreement_private_key: bytes,
    sender_agreement_public_key: bytes,
    pair_id: str,
    expected_recipient_did: str | None = None,
) -> bytes:
    """Decrypt, in the order §7.5 requires.

    ``sender_agreement_public_key`` **must** come from your own verified record
    for this pair — never resolved from the envelope's own ``sender_did``, which
    is unauthenticated plaintext at this layer.

    ``expected_recipient_did`` is the §7.6 check.  Pass it whenever you know your
    own DID for this pair.  It is optional only so the vectors that omit it can
    be run.
    """
    if envelope.pair_id != pair_id:
        raise EnvelopeError(EnvelopeReason.PAIR_ID_MISMATCH)
    if expected_recipient_did is not None and envelope.recipient_did != expected_recipient_did:
        raise EnvelopeError(EnvelopeReason.RECIPIENT_MISMATCH)
    if len(envelope.sealed) < NONCE_LENGTH + TAG_LENGTH:
        raise EnvelopeError(EnvelopeReason.MALFORMED_SEALED_BYTES)
    key = derive_envelope_key(
        private_key=recipient_agreement_private_key,
        peer_public_key=sender_agreement_public_key,
        pair_id=pair_id,
    )
    nonce, ciphertext = envelope.sealed[:NONCE_LENGTH], envelope.sealed[NONCE_LENGTH:]
    aad = envelope_aad(envelope.sender_did, envelope.recipient_did)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        # One failure for every cause.  Never tell a peer which check failed.
        raise EnvelopeError(EnvelopeReason.AEAD_AUTHENTICATION_FAILED) from exc


def seal_signed_envelope(
    plaintext: bytes,
    *,
    signing_private_key: Ed25519PrivateKey,
    sender_agreement_private_key: bytes,
    recipient_agreement_public_key: bytes,
    sender_did: str,
    recipient_did: str,
    pair_id: str,
) -> SignedEnvelope:
    """Encrypt-then-sign.

    The relay message body is the canonical JSON of the result,
    ``signed.to_canonical_bytes()``: ``{"jws":"…"}``.
    """
    sealed = seal_envelope(
        plaintext,
        sender_agreement_private_key=sender_agreement_private_key,
        recipient_agreement_public_key=recipient_agreement_public_key,
        sender_did=sender_did,
        recipient_did=recipient_did,
        pair_id=pair_id,
    )
    compact = sign_compact(
        sealed.to_canonical_bytes(), JWSPurpose.ENVELOPE, signing_private_key
    )
    return SignedEnvelope(jws=compact)


def open_signed_envelope(
    signed: SignedEnvelope,
    *,
    peer_signing_public_key: bytes,
    recipient_agreement_private_key: bytes,
    sender_agreement_public_key: bytes,
    pair_id: str,
    expected_recipient_did: str | None = None,
) -> tuple[SealedEnvelope, bytes]:
    """Verify, bind the sender, then decrypt.  Returns ``(envelope, plaintext)``.

    ``peer_signing_public_key`` is the key **you have on record** for this pair.
    Step 2 of §7.5 — re-deriving the DID from that key and requiring it to equal
    ``sender_did`` — is what closes strip-and-re-sign, and it is the single check
    most likely to be left out of a port.
    """
    payload = verify_compact(signed.jws, JWSPurpose.ENVELOPE, peer_signing_public_key)
    envelope = SealedEnvelope.from_canonical_bytes(payload)
    if encode_did_key(peer_signing_public_key) != envelope.sender_did:
        raise EnvelopeError(EnvelopeReason.SENDER_BINDING_MISMATCH)
    plaintext = open_envelope(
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
