"""Key confirmation (PROTOCOL.md §8.5) — the role-slot construction.

Wire 0.2 has two key sources, and every leg uses exactly one:

* ``.ack`` (connect leg 3) and ``.one_scan_claim`` are keyed from the pair's
  ``PairSecret`` (``dayward/kc/v2``), so a valid tag also proves the sender
  derived the same hybrid KEM secret::

    K_conf = HKDF-SHA256(IKM = PairSecret, salt = UTF8("dayward-v2"),
                         info = LP32(["dayward/kc/v2", session_id]), L = 32)

* every other leg (``.accept``, the one-scan deposit, check code, decline and
  lock receipt) runs before a PairSecret exists and stays ``rdv-kc-v1``::

    K_conf = HKDF-SHA256(IKM  = X25519(mine, peer-advertised),
                         salt = UTF8("rendezvous-connect-confirm-v1"),
                         info = LP32(["rdv-kc-v1", session_id]),
                         L    = 32)
    transcript = LP32([label, session_id, binding_hash,
                       initiator_did, initiator_key,
                       responder_did, responder_key])
    tag = HMAC-SHA256(K_conf, transcript)

THE ROLE-SLOT RULE
------------------

**Slots 4–7 are keyed by ROLE — initiator and responder — never by sender and
receiver.**  ``initiator_*`` is whoever sent leg 1 and ``responder_*`` is whoever
sent leg 2, no matter which device is building the transcript.  That is what
makes both sides' transcripts identical so the MAC can be checked at all.

Why a port cannot discover this from its own tests: in an honest two-party test
the party that *sends* leg 2 is also the *responder*, so a sender-keyed
implementation builds exactly the transcript an honest responder builds and every
test passes.  The bug only shows on the other side — the initiator verifying that
same tag has no "the sender" slot to put itself in.  This is why
:class:`RoleSlots` has no ``mine``/``theirs`` fields and no notion of direction:
there is nowhere in this API to put "who sent it", so the mistake is not
expressible.

The second half of the rule, which this module cannot enforce for you: **fill
your own role's slots from your own local identity, and your peer's role's slots
from what you PERSISTED for that peer** — never from the message currently in
hand.  If ``responder_did`` is echoed out of the accept being verified rather
than taken from your record, a relaying Mallory's transcript and yours agree and
the unknown-key-share is back.  ``binding_hash`` on a verify path likewise comes
from the stored row.
"""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .did_key import is_canonical_x25519_public_key
from .errors import KeyConfirmationError, KeyConfirmationReason
from .pair_secret import PairSecret, derive_v2_key
from .wire import RDV_TRIM_CHARS, _has_disallowed_control

__all__ = [
    "HKDF_SALT",
    "HKDF_INFO_LABEL",
    "PAIR_SECRET_INFO_LABEL",
    "MAX_SESSION_ID_SCALARS",
    "ConfirmationLeg",
    "RoleSlots",
    "length_prefixed",
    "confirmation_transcript",
    "confirmation_key",
    "confirmation_tag",
    "verify_confirmation_tag",
    "pair_secret_confirmation_key",
    "pair_secret_confirmation_info",
]

#: Pinned forever (§8.5.2).  Deliberately different from the envelope's salt.
HKDF_SALT = b"rendezvous-connect-confirm-v1"
HKDF_INFO_LABEL = b"rdv-kc-v1"
#: The PairSecret-keyed legs' info label (salt ``dayward-v2``).
PAIR_SECRET_INFO_LABEL = b"dayward/kc/v2"
MAX_SESSION_ID_SCALARS = 256

_LOWERCASE_HEX_64 = re.compile(r"[0-9a-f]{64}")


def length_prefixed(*fields: bytes) -> bytes:
    """``U32BE(len) ‖ bytes`` per field.  No separator anywhere, including in ``info``.

    ``session_id`` is allowed to contain ``|``, so a ``"label|session"`` join
    would be genuinely ambiguous rather than ambiguous on principle.
    """
    out = bytearray()
    for field in fields:
        out += len(field).to_bytes(4, "big")
        out += field
    return bytes(out)


class ConfirmationLeg(Enum):
    """Which leg's tag this is.  The label differs in content *and* in length."""

    ACCEPT = "accept"
    ACK = "ack"
    ONE_SCAN_DEPOSIT = "one_scan_deposit"
    ONE_SCAN_CLAIM = "one_scan_claim"
    CHECK_CODE = "check_code"
    ONE_SCAN_DECLINE = "one_scan_decline"
    ONE_SCAN_RECEIPT = "one_scan_receipt"

    @property
    def label(self) -> str:
        return {
            ConfirmationLeg.ACCEPT: "rdv-kc-accept-v1",
            ConfirmationLeg.ACK: "rdv-kc-ack-v1",
            ConfirmationLeg.ONE_SCAN_DEPOSIT: "rdv-kc-osdep-v1",
            ConfirmationLeg.ONE_SCAN_CLAIM: "rdv-kc-osclaim-v1",
            ConfirmationLeg.CHECK_CODE: "rdv-checkcode-v1",
            ConfirmationLeg.ONE_SCAN_DECLINE: "rdv-kc-osdecline-v1",
            ConfirmationLeg.ONE_SCAN_RECEIPT: "rdv-kc-oslockreceipt-v1",
        }[self]

    @property
    def uses_pair_secret(self) -> bool:
        """``True`` for ``.ack`` and ``.one_scan_claim``; ``False`` for every other leg."""
        return self in (ConfirmationLeg.ACK, ConfirmationLeg.ONE_SCAN_CLAIM)

    @property
    def binding_hash_reason(self) -> KeyConfirmationReason:
        """Leg 2 binds the accept's ``request_hash``; leg 3 binds the ack's ``accept_hash``."""
        return (
            KeyConfirmationReason.INVALID_REQUEST_HASH
            if self is ConfirmationLeg.ACCEPT
            else KeyConfirmationReason.INVALID_ACCEPT_HASH
        )


def _validate_agreement_key(key: bytes) -> bytes:
    if len(key) != 32:
        raise KeyConfirmationError(KeyConfirmationReason.MALFORMED_AGREEMENT_KEY)
    # X25519, so bit 255 is NOT masked before the comparison — see did_key.py.
    # A key with that bit flipped yields a byte-identical shared secret, so
    # accepting it would let a tag prove possession of an equivalence class of
    # byte strings instead of the exact bytes the peer advertised.
    if not is_canonical_x25519_public_key(key):
        raise KeyConfirmationError(KeyConfirmationReason.NON_CANONICAL_AGREEMENT_KEY)
    return bytes(key)


@dataclass(frozen=True, slots=True)
class RoleSlots:
    """Transcript slots 4–7.  Keyed by role; there is no place to put "the sender"."""

    initiator_did: str
    initiator_agreement_public_key: bytes
    responder_did: str
    responder_agreement_public_key: bytes

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "initiator_agreement_public_key",
            _validate_agreement_key(self.initiator_agreement_public_key),
        )
        object.__setattr__(
            self,
            "responder_agreement_public_key",
            _validate_agreement_key(self.responder_agreement_public_key),
        )


def _validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not session_id.strip(RDV_TRIM_CHARS):
        raise KeyConfirmationError(KeyConfirmationReason.INVALID_SESSION_ID)
    if _has_disallowed_control(session_id):
        raise KeyConfirmationError(KeyConfirmationReason.INVALID_SESSION_ID)
    if len(session_id) > MAX_SESSION_ID_SCALARS:  # inclusive cap
        raise KeyConfirmationError(KeyConfirmationReason.INVALID_SESSION_ID)
    return session_id


def _validate_binding_hash(binding_hash: str, leg: ConfirmationLeg) -> str:
    if not isinstance(binding_hash, str) or not _LOWERCASE_HEX_64.fullmatch(binding_hash):
        raise KeyConfirmationError(leg.binding_hash_reason)
    return binding_hash


def confirmation_transcript(
    *,
    leg: ConfirmationLeg,
    session_id: str,
    binding_hash: str,
    slots: RoleSlots,
) -> bytes:
    """The exact bytes the tag is computed over.  Begins with a length prefix, not a label."""
    _validate_session_id(session_id)
    _validate_binding_hash(binding_hash, leg)
    return length_prefixed(
        leg.label.encode("utf-8"),
        session_id.encode("utf-8"),
        binding_hash.encode("utf-8"),
        slots.initiator_did.encode("utf-8"),
        slots.initiator_agreement_public_key,
        slots.responder_did.encode("utf-8"),
        slots.responder_agreement_public_key,
    )


def confirmation_key(
    *,
    my_agreement_private_key: bytes,
    peer_agreement_public_key: bytes,
    session_id: str,
) -> bytes:
    """``K_conf``.  Fails closed on a degenerate peer key *and* on an all-zero secret.

    Both conditions map to one error.  The two are separate on purpose: this
    binding raises for low-order inputs, but that behaviour is not universal —
    BoringSSL-derived backends return the contributory all-zero secret instead,
    and a test that only feeds a low-order point never exercises the zero branch.
    """
    _validate_session_id(session_id)
    if len(my_agreement_private_key) != 32:
        raise KeyConfirmationError(KeyConfirmationReason.MALFORMED_AGREEMENT_KEY)
    if len(peer_agreement_public_key) != 32:
        raise KeyConfirmationError(KeyConfirmationReason.MALFORMED_AGREEMENT_KEY)
    try:
        shared = X25519PrivateKey.from_private_bytes(my_agreement_private_key).exchange(
            X25519PublicKey.from_public_bytes(peer_agreement_public_key)
        )
    except (ValueError, TypeError) as exc:
        raise KeyConfirmationError(KeyConfirmationReason.DEGENERATE_AGREEMENT_KEY) from exc
    if shared == bytes(32):
        raise KeyConfirmationError(KeyConfirmationReason.DEGENERATE_AGREEMENT_KEY)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=length_prefixed(HKDF_INFO_LABEL, session_id.encode("utf-8")),
    ).derive(shared)


def pair_secret_confirmation_key(*, pair_secret: PairSecret | bytes, session_id: str) -> bytes:
    """``K_conf`` of a PairSecret-keyed leg (``dayward/kc/v2``)."""
    _validate_session_id(session_id)
    return derive_v2_key(
        pair_secret, length_prefixed(PAIR_SECRET_INFO_LABEL, session_id.encode("utf-8"))
    )


def pair_secret_confirmation_info(session_id: str) -> bytes:
    """The HKDF ``info`` of :func:`pair_secret_confirmation_key` (pinned by the vectors)."""
    return length_prefixed(PAIR_SECRET_INFO_LABEL, session_id.encode("utf-8"))


def _leg_key(
    leg: ConfirmationLeg,
    session_id: str,
    my_agreement_private_key: bytes | None,
    peer_agreement_public_key: bytes | None,
    pair_secret: PairSecret | bytes | None,
) -> bytes:
    if leg.uses_pair_secret:
        if pair_secret is None or my_agreement_private_key is not None:
            raise KeyConfirmationError(KeyConfirmationReason.LEG_REQUIRES_PAIR_SECRET)
        return pair_secret_confirmation_key(pair_secret=pair_secret, session_id=session_id)
    if pair_secret is not None or my_agreement_private_key is None or peer_agreement_public_key is None:
        raise KeyConfirmationError(KeyConfirmationReason.LEG_REQUIRES_AGREEMENT_KEYS)
    return confirmation_key(
        my_agreement_private_key=my_agreement_private_key,
        peer_agreement_public_key=peer_agreement_public_key,
        session_id=session_id,
    )


def confirmation_tag(
    *,
    leg: ConfirmationLeg,
    session_id: str,
    binding_hash: str,
    slots: RoleSlots,
    my_agreement_private_key: bytes | None = None,
    peer_agreement_public_key: bytes | None = None,
    pair_secret: PairSecret | bytes | None = None,
) -> bytes:
    """The 32-byte tag carried in ``key_confirmation``.

    Pass ``pair_secret`` for ``.ack`` / ``.one_scan_claim`` and the two agreement
    keys for every other leg; the wrong key source is refused
    (``leg_requires_pair_secret`` / ``leg_requires_agreement_keys``), never
    silently tolerated.
    """
    transcript = confirmation_transcript(
        leg=leg, session_id=session_id, binding_hash=binding_hash, slots=slots
    )
    key = _leg_key(leg, session_id, my_agreement_private_key, peer_agreement_public_key, pair_secret)
    return hmac.new(key, transcript, sha256).digest()


def verify_confirmation_tag(
    tag: bytes,
    *,
    leg: ConfirmationLeg,
    session_id: str,
    binding_hash: str,
    slots: RoleSlots,
    my_agreement_private_key: bytes | None = None,
    peer_agreement_public_key: bytes | None = None,
    pair_secret: PairSecret | bytes | None = None,
) -> None:
    """Recompute and compare in constant time.  Raises on any mismatch."""
    expected = confirmation_tag(
        leg=leg,
        session_id=session_id,
        binding_hash=binding_hash,
        slots=slots,
        my_agreement_private_key=my_agreement_private_key,
        peer_agreement_public_key=peer_agreement_public_key,
        pair_secret=pair_secret,
    )
    if not hmac.compare_digest(expected, bytes(tag)):
        # §8.11: the receipt leg's refusal keeps its historical name.
        raise KeyConfirmationError(
            KeyConfirmationReason.KEY_CONFIRMATION_MISMATCH
            if leg is ConfirmationLeg.ONE_SCAN_RECEIPT
            else KeyConfirmationReason.TAG_MISMATCH
        )
