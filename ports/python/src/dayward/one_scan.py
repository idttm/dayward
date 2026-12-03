"""One-scan wire primitives (TRANSPORT §13.10, SECURITY §15.4).

These helpers do not persist consent or claim a mailbox. Applications must lock
one deposit atomically, verify its lock receipt before displaying the check code,
and persist human approval separately before activation. Hash scanned raw bytes,
not a re-encoding. A deposit binding hashes the signed JWS, never its wrapper.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any, ClassVar, Self, TypeVar

from ._base64 import B64Error, b64_encode, b64url_decode, b64url_encode
from .canonical import decode_json, encode_canonical, floor_to_second
from .connect import jws_digest
from .did_key import decode_did_key
from .envelope import (
    open_signed_bootstrap_envelope,
    peek_sealed_envelope,
    seal_signed_bootstrap_envelope,
)
from .errors import (
    ConnectError,
    ConnectReason,
    KeyConfirmationError,
    KeyConfirmationReason,
    OneScanError,
    OneScanReason,
    WireFormatError,
    WireReason,
)
from .identity import Identity
from .key_confirmation import (
    ConfirmationLeg,
    RoleSlots,
    confirmation_tag,
    verify_confirmation_tag,
)
from .pair_secret import (
    EstablishedPair,
    PairSecretParties,
    decapsulate_pair_secret,
    encapsulate_pair_secret,
)
from .pq import CompositeVerifyingKey, xwing_public_key_passes_modulus_check
from .wire import (
    SignedEnvelope,
    _agreement_key,
    _as_object,
    _binary,
    _required,
    _timestamp,
    _validate_did,
    validate_lowercase_hex,
    truncate_display_name,
    validate_display_name,
    validate_text,
)


MID_LABEL = b"rdv-mbox-v1"
_PQ = _MLDSA65_PUBLIC_KEY_LENGTH = 1952
_XWING_PK = 1216
_XWING_CT = 1120


def derive_mailbox(capability: bytes) -> str:
    """``mid = HEX(SHA256("rdv-mbox-v1" ‖ cap))`` — the bootstrap mailbox (§13.10.1)."""
    if len(capability) != 16:
        raise WireFormatError(WireReason.INVALID_CAPABILITY)
    return sha256(MID_LABEL + bytes(capability)).hexdigest()


#: field name -> (decoded length, reason).  Agreement keys also get the canonical X25519 check.
_BINARY_SPECS: dict[str, tuple[int, WireReason]] = {
    "key_confirmation": (32, WireReason.INVALID_KEY_CONFIRMATION),
    "initiator_agreement_public_key": (32, WireReason.INVALID_AGREEMENT_KEY),
    "responder_agreement_public_key": (32, WireReason.INVALID_AGREEMENT_KEY),
    "initiator_pq_signing_key_commitment": (32, WireReason.INVALID_PQ_SIGNING_KEY_COMMITMENT),
    "responder_pq_signing_public_key": (_PQ, WireReason.INVALID_PQ_SIGNING_KEY),
    "responder_kem_public_key": (_XWING_PK, WireReason.INVALID_KEM_PUBLIC_KEY),
    "kem_ciphertext": (_XWING_CT, WireReason.INVALID_KEM_CIPHERTEXT),
}


def _check_binary(name: str, value: Any) -> bytes:
    length, reason = _BINARY_SPECS[name]
    if not isinstance(value, (bytes, bytearray, memoryview)) or len(value) != length:
        raise WireFormatError(reason, f"{name}: expected {length} bytes")
    value = bytes(value)
    if name.endswith("agreement_public_key"):
        _agreement_key(b64_encode(value))
    if name == "responder_kem_public_key" and not xwing_public_key_passes_modulus_check(value):
        # PROTOCOL.md §3.6: the FIPS 203 modulus check at decode, explicit.
        raise WireFormatError(reason, f"{name}: fails the FIPS 203 modulus check")
    return value


def _decode_binary(name: str, value: Any) -> bytes:
    length, reason = _BINARY_SPECS[name]
    if name.endswith("agreement_public_key"):
        return _agreement_key(value)
    return _binary(value, reason=reason, expected_length=length)


@dataclass(frozen=True)
class _Message:
    session_id: str
    # Centralize decode/encode validation so construction and decoding agree.
    _binary_fields: ClassVar[tuple[str, ...]] = ()
    _hash_fields: ClassVar[tuple[str, ...]] = ()
    _party: ClassVar[str | None] = None

    def __post_init__(self) -> None:
        validate_text(self.session_id, reason=WireReason.INVALID_SESSION_ID, max_scalars=256)
        for name in self._hash_fields:
            reason = (
                WireReason.INVALID_QR_PAYLOAD_HASH
                if name == "qr_payload_hash"
                else WireReason.INVALID_DEPOSIT_HASH
            )
            validate_lowercase_hex(getattr(self, name), reason=reason, length=64)
        for name in self._binary_fields:
            object.__setattr__(self, name, _check_binary(name, getattr(self, name)))
        if self._party:
            validate_display_name(getattr(self, self._party + "_display_name"))
            _validate_did(getattr(self, self._party + "_did"), reason=WireReason.INVALID_SENDER_DID)

    def to_wire(self) -> dict[str, Any]:
        obj = {f.name: getattr(self, f.name) for f in fields(self)}
        for name in self._binary_fields:
            obj[name] = b64_encode(obj[name])
        return obj

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> Self:
        obj = _as_object(value)
        args = {f.name: _required(obj, f.name) for f in fields(cls)}
        for name in cls._binary_fields:
            args[name] = _decode_binary(name, args[name])
        if "expires_at" in args:
            args["expires_at"] = _timestamp(args["expires_at"])
        return cls(**args)

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> Self:
        return cls.from_wire(decode_json(data))


@dataclass(frozen=True)
class OneScanInvite(_Message):
    """The QR payload.  Unsigned.  Since 0.7 its only PQ material is the commitment."""

    initiator_display_name: str
    capability: str
    initiator_did: str
    initiator_agreement_public_key: bytes
    session_id: str
    expires_at: datetime
    initiator_pq_signing_key_commitment: bytes
    _party = "initiator"
    _binary_fields = ("initiator_agreement_public_key", "initiator_pq_signing_key_commitment")

    def __post_init__(self) -> None:
        super().__post_init__()
        validate_lowercase_hex(self.capability, reason=WireReason.INVALID_CAPABILITY, length=32)
        object.__setattr__(self, "expires_at", floor_to_second(self.expires_at))

    @property
    def mailbox_id(self) -> str:
        return derive_mailbox(bytes.fromhex(self.capability))


@dataclass(frozen=True)
class OneScanDeposit(_Message):
    responder_display_name: str
    session_id: str
    qr_payload_hash: str
    responder_did: str
    responder_agreement_public_key: bytes
    key_confirmation: bytes
    responder_pq_signing_public_key: bytes
    responder_kem_public_key: bytes
    _party = "responder"
    _binary_fields = (
        "responder_agreement_public_key",
        "key_confirmation",
        "responder_pq_signing_public_key",
        "responder_kem_public_key",
    )
    _hash_fields = ("qr_payload_hash",)


@dataclass(frozen=True)
class OneScanConfirm(_Message):
    session_id: str
    deposit_hash: str
    key_confirmation: bytes
    kem_ciphertext: bytes
    _binary_fields = ("key_confirmation", "kem_ciphertext")
    _hash_fields = ("deposit_hash",)


@dataclass(frozen=True)
class OneScanDecline(_Message):
    session_id: str
    declined_deposit_hash: str
    key_confirmation: bytes
    _binary_fields = ("key_confirmation",)
    _hash_fields = ("declined_deposit_hash",)


@dataclass(frozen=True)
class OneScanLockReceipt(_Message):
    session_id: str
    accepted_deposit_hash: str
    key_confirmation: bytes
    _binary_fields = ("key_confirmation",)
    _hash_fields = ("accepted_deposit_hash",)


_LEGACY_INVITE_KEYS = frozenset(
    {
        "capability",
        "expires_at",
        "initiator_agreement_public_key",
        "initiator_did",
        "initiator_display_name",
        "session_id",
    }
)


_M = TypeVar("_M", bound=_Message)


def encode_qr(invite: OneScanInvite) -> str:
    text = "rdv1p:" + b64url_encode(invite.to_canonical_bytes())
    if len(text) > 8192:
        raise WireFormatError(WireReason.PAYLOAD_TOO_LARGE)
    return text


def decode_qr(text: str) -> tuple[OneScanInvite, bytes]:
    if not text.startswith("rdv1p:"):
        raise WireFormatError(WireReason.INVALID_SCHEME)
    if len(text) > 8192:
        raise WireFormatError(WireReason.PAYLOAD_TOO_LARGE)
    try:
        raw = b64url_decode(text[6:])
    except B64Error as exc:
        raise WireFormatError(WireReason.MALFORMED_PAYLOAD) from exc
    obj = decode_json(raw)
    if (
        isinstance(obj, dict)
        and "initiator_pq_signing_key_commitment" not in obj
        and _LEGACY_INVITE_KEYS <= obj.keys()
    ):
        # A Dayward 0.6 QR: every 0.6 field, no commitment.  A refusal with its
        # own reason (never a fallback) so the app can say "update the other phone".
        raise WireFormatError(WireReason.LEGACY_PROTOCOL)
    return OneScanInvite.from_wire(obj), raw


def check_invite_freshness(expires_at: datetime, *, now: datetime) -> None:
    if now > expires_at:
        raise ConnectError(ConnectReason.EXPIRED)


def effective_deadline(expires_at: datetime, *, now: datetime, max_lifetime: timedelta) -> datetime:
    if max_lifetime <= timedelta(0):
        raise ValueError("max_lifetime must be positive")
    return min(expires_at, now + max_lifetime)


def render_check_code(material: bytes) -> str:
    if len(material) != 32:
        raise WireFormatError(WireReason.INVALID_KEY_CONFIRMATION)
    return f"{int.from_bytes(material, 'big') % 1_000_000:06d}"


def compute_check_code(
    *,
    session_id: str,
    qr_payload_hash: str,
    slots: RoleSlots,
    my_agreement_private_key: bytes,
    peer_agreement_public_key: bytes,
) -> str:
    """Only display after the application's durable lock/receipt checks succeed."""
    return render_check_code(
        confirmation_tag(
            leg=ConfirmationLeg.CHECK_CODE,
            session_id=session_id,
            binding_hash=qr_payload_hash,
            slots=slots,
            my_agreement_private_key=my_agreement_private_key,
            peer_agreement_public_key=peer_agreement_public_key,
        )
    )


@dataclass(frozen=True)
class OneScanFirstContactMessage:
    """The wrapper of every one-scan relay body (TRANSPORT.md §13.10.3).

    ``sender_agreement_public_key`` and ``sender_pq_signing_public_key`` are
    UNSIGNED.  The composite signature of ``envelope`` verifies only under the
    right ML-DSA-65 key, and the opener checks the agreement key against the
    signed deposit (shower) or the QR (scanner).
    """

    sender_agreement_public_key: bytes
    envelope: SignedEnvelope
    sender_pq_signing_public_key: bytes

    def __post_init__(self) -> None:
        key = bytes(self.sender_agreement_public_key)
        _agreement_key(b64_encode(key))
        object.__setattr__(self, "sender_agreement_public_key", key)
        pq = bytes(self.sender_pq_signing_public_key)
        if len(pq) != _PQ:
            raise WireFormatError(WireReason.INVALID_PQ_SIGNING_KEY)
        object.__setattr__(self, "sender_pq_signing_public_key", pq)

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(
            {
                "envelope": self.envelope.to_wire(),
                "sender_agreement_public_key": b64_encode(self.sender_agreement_public_key),
                "sender_pq_signing_public_key": b64_encode(self.sender_pq_signing_public_key),
            }
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> Self:
        obj = _as_object(decode_json(data))
        return cls(
            _agreement_key(_required(obj, "sender_agreement_public_key")),
            SignedEnvelope.from_wire(_required(obj, "envelope")),
            _binary(
                _required(obj, "sender_pq_signing_public_key"),
                reason=WireReason.INVALID_PQ_SIGNING_KEY,
                expected_length=_PQ,
            ),
        )

    def deposit_binding_hash(self) -> str:
        """``HEX(SHA256(UTF8(envelope.jws)))`` — over the signed JWS, never the wrapper."""
        return jws_digest(self.envelope.jws)

    def _open(
        self,
        *,
        signer_did: str,
        recipient_agreement_private_key: bytes,
        sender_agreement_public_key: bytes,
        mid: str,
        expected_recipient_did: str,
    ) -> tuple[bytes, str]:
        _validate_did(expected_recipient_did, reason=WireReason.INVALID_RECIPIENT_DID)
        sealed, plaintext = open_signed_bootstrap_envelope(
            self.envelope,
            peer_verifying_key=CompositeVerifyingKey(
                decode_did_key(signer_did), self.sender_pq_signing_public_key
            ),
            recipient_agreement_private_key=recipient_agreement_private_key,
            sender_agreement_public_key=sender_agreement_public_key,
            pair_id=mid,
            expected_recipient_did=expected_recipient_did,
        )
        return plaintext, sealed.sender_did

    def open_first_contact(
        self, *, recipient_agreement_private_key: bytes, mid: str, expected_recipient_did: str
    ) -> tuple[bytes, str]:
        """The SHOWER opening the deposit: no record of this peer exists yet.

        Reads ``sender_did`` from the JWS payload, unauthenticated, only to choose
        the verifying key (the one exception to §7.5 step 1), verifies the
        composite signature under that DID and the wrapper's ML-DSA-65 key, then
        decrypts with the wrapper's agreement key.  Returns ``(plaintext,
        sender_did)``.  The caller MUST then require the signed deposit's
        ``responder_agreement_public_key`` and ``responder_pq_signing_public_key``
        to equal this wrapper's — :func:`open_deposit` does.
        """
        claimed = peek_sealed_envelope(self.envelope)
        return self._open(
            signer_did=claimed.sender_did,
            recipient_agreement_private_key=recipient_agreement_private_key,
            sender_agreement_public_key=self.sender_agreement_public_key,
            mid=mid,
            expected_recipient_did=expected_recipient_did,
        )

    def open_from_shower(
        self,
        *,
        invite: OneScanInvite,
        recipient_agreement_private_key: bytes,
        expected_recipient_did: str,
        pinned_pq_signing_public_key: bytes | None,
    ) -> bytes:
        """The SCANNER opening a shower message, keyed from the QR.

        First message (``pinned_pq_signing_public_key`` is ``None``): the
        wrapper's ML-DSA-65 key must hash to the QR's commitment, checked BEFORE
        anything is verified (``pq_signing_key_commitment_mismatch``); pin it.
        Later messages: it must equal the pinned key.
        """
        if pinned_pq_signing_public_key is None:
            if not hmac.compare_digest(
                sha256(self.sender_pq_signing_public_key).digest(),
                invite.initiator_pq_signing_key_commitment,
            ):
                raise OneScanError(OneScanReason.PQ_SIGNING_KEY_COMMITMENT_MISMATCH)
        elif self.sender_pq_signing_public_key != bytes(pinned_pq_signing_public_key):
            raise OneScanError(OneScanReason.PINNED_PQ_SIGNING_KEY_MISMATCH)
        # (2) The wrapper's agreement key is cross-checked against the QR's, never
        # trusted and never silently ignored, BEFORE the signature is verified;
        # the envelope is then opened with the QR's key (§13.10.3).
        if self.sender_agreement_public_key != invite.initiator_agreement_public_key:
            raise OneScanError(OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH)
        plaintext, _ = self._open(
            signer_did=invite.initiator_did,
            recipient_agreement_private_key=recipient_agreement_private_key,
            sender_agreement_public_key=invite.initiator_agreement_public_key,
            mid=invite.mailbox_id,
            expected_recipient_did=expected_recipient_did,
        )
        return plaintext

    @classmethod
    def seal(
        cls,
        plaintext: bytes,
        *,
        sender: Identity,
        recipient_agreement_public_key: bytes,
        recipient_did: str,
        mid: str,
    ) -> Self:
        """Bootstrap-seal (X25519) and composite-sign ``plaintext`` to the peer, under ``mid``."""
        envelope = seal_signed_bootstrap_envelope(
            plaintext,
            signing_key=sender.composite_signing_key,
            sender_agreement_private_key=sender.agreement_private_bytes,
            recipient_agreement_public_key=recipient_agreement_public_key,
            sender_did=sender.did,
            recipient_did=recipient_did,
            pair_id=mid,
        )
        return cls(sender.agreement_public_key, envelope, sender.pq_signing_public_key)


# =========================================================================== the flow
#
# These are protocol primitives, not a state machine.  The application must
# lock one deposit atomically and durably, verify the signed lock receipt
# against the exact persisted deposit before it shows a check code, keep human
# approval separate, check for a decline immediately before activating, and
# re-read the clock before every irreversible step (SECURITY.md §15.4a–d).


@dataclass(frozen=True)
class ShownInvite:
    """The shower's record of the QR it displays."""

    invite: OneScanInvite
    qr_text: str
    qr_payload_hash: str

    @property
    def mid(self) -> str:
        return self.invite.mailbox_id


@dataclass(frozen=True)
class ScannedInvite:
    """The scanner's record of the QR it decoded.  ``qr_payload_hash`` is over the RAW bytes."""

    invite: OneScanInvite
    qr_payload_hash: str

    @property
    def mid(self) -> str:
        return self.invite.mailbox_id


@dataclass(frozen=True)
class SentDeposit:
    body: OneScanFirstContactMessage
    deposit: OneScanDeposit
    deposit_binding_hash: str


@dataclass(frozen=True)
class ReceivedDeposit:
    """A deposit the shower verified.  Lock exactly one, durably, before anything else."""

    deposit: OneScanDeposit
    deposit_binding_hash: str


def make_invite(
    initiator: Identity,
    *,
    display_name: str,
    session_id: str,
    expires_at: datetime,
    capability: bytes | None = None,
) -> ShownInvite:
    """Mint the QR.  ``capability`` (16 bytes) is drawn fresh unless given."""
    cap = os.urandom(16) if capability is None else bytes(capability)
    if len(cap) != 16:
        raise WireFormatError(WireReason.INVALID_CAPABILITY)
    invite = OneScanInvite(
        # A sender truncates, never refuses, a long name (PROTOCOL.md §8.2).
        initiator_display_name=truncate_display_name(display_name),
        capability=cap.hex(),
        initiator_did=initiator.did,
        initiator_agreement_public_key=initiator.agreement_public_key,
        session_id=session_id,
        expires_at=expires_at,
        initiator_pq_signing_key_commitment=initiator.pq_signing_key_commitment,
    )
    raw = invite.to_canonical_bytes()
    return ShownInvite(invite, encode_qr(invite), sha256(raw).hexdigest())


def scan_invite(qr_text: str) -> ScannedInvite:
    """Decode a scanned QR and hash the bytes it decoded (never a re-encoding)."""
    invite, raw = decode_qr(qr_text)
    return ScannedInvite(invite, sha256(raw).hexdigest())


def _slots(invite: OneScanInvite, responder_did: str, responder_key: bytes) -> RoleSlots:
    return RoleSlots(
        initiator_did=invite.initiator_did,
        initiator_agreement_public_key=invite.initiator_agreement_public_key,
        responder_did=responder_did,
        responder_agreement_public_key=responder_key,
    )


def _verify_tag(**kwargs: Any) -> None:
    """The last gate of every one-scan leg.  §8.11: the receipt leg reports
    ``key_confirmation_mismatch``; the deposit, claim and decline legs ``tag_mismatch``.
    """
    try:
        verify_confirmation_tag(**kwargs)
    except KeyConfirmationError as exc:
        if exc.reason not in (
            KeyConfirmationReason.TAG_MISMATCH,
            KeyConfirmationReason.KEY_CONFIRMATION_MISMATCH,
        ):
            raise
        reason = (
            OneScanReason.KEY_CONFIRMATION_MISMATCH
            if kwargs.get("leg") is ConfirmationLeg.ONE_SCAN_RECEIPT
            else OneScanReason.TAG_MISMATCH
        )
        raise OneScanError(reason) from exc


def _decode(cls: type[_M], plaintext: bytes) -> _M:
    """Step (4) of §13.10.3: decode as the expected type.  A failure keeps its
    own reason — ``malformed_payload`` or the field's (§8.11).
    """
    return cls.from_canonical_bytes(plaintext)


def make_deposit(
    scanned: ScannedInvite, responder: Identity, *, display_name: str
) -> SentDeposit:
    """The scanner's deposit: its keys, the X25519-keyed ``.oneScanDeposit`` tag."""
    invite = scanned.invite
    tag = confirmation_tag(
        leg=ConfirmationLeg.ONE_SCAN_DEPOSIT,
        session_id=invite.session_id,
        binding_hash=scanned.qr_payload_hash,
        slots=_slots(invite, responder.did, responder.agreement_public_key),
        my_agreement_private_key=responder.agreement_private_bytes,
        peer_agreement_public_key=invite.initiator_agreement_public_key,
    )
    deposit = OneScanDeposit(
        responder_display_name=truncate_display_name(display_name),
        session_id=invite.session_id,
        qr_payload_hash=scanned.qr_payload_hash,
        responder_did=responder.did,
        responder_agreement_public_key=responder.agreement_public_key,
        key_confirmation=tag,
        responder_pq_signing_public_key=responder.pq_signing_public_key,
        responder_kem_public_key=responder.kem_public_key,
    )
    body = OneScanFirstContactMessage.seal(
        deposit.to_canonical_bytes(),
        sender=responder,
        recipient_agreement_public_key=invite.initiator_agreement_public_key,
        recipient_did=invite.initiator_did,
        mid=scanned.mid,
    )
    return SentDeposit(body, deposit, body.deposit_binding_hash())


def open_deposit(
    body: OneScanFirstContactMessage, *, shown: ShownInvite, initiator: Identity
) -> ReceivedDeposit:
    """The shower verifies a deposit (TRANSPORT.md §13.10.3), every rule, then the tag."""
    plaintext, sender_did = body.open_first_contact(
        recipient_agreement_private_key=initiator.agreement_private_bytes,
        mid=shown.mid,
        expected_recipient_did=initiator.did,
    )
    deposit = _decode(OneScanDeposit, plaintext)
    # Step 4 of §13.10.3: the signed deposit's key, DID and ML-DSA-65 key against
    # the wrapper (successful decryption is not that comparison).
    if deposit.responder_agreement_public_key != body.sender_agreement_public_key:
        raise OneScanError(OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH)
    if deposit.responder_did != sender_did:
        raise OneScanError(OneScanReason.RESPONDER_DID_MISMATCH)
    if deposit.responder_pq_signing_public_key != body.sender_pq_signing_public_key:
        raise OneScanError(OneScanReason.PINNED_PQ_SIGNING_KEY_MISMATCH)
    if deposit.session_id != shown.invite.session_id:
        raise OneScanError(OneScanReason.SESSION_MISMATCH)
    if deposit.qr_payload_hash != shown.qr_payload_hash:
        raise OneScanError(OneScanReason.QR_PAYLOAD_HASH_MISMATCH)
    _verify_tag(
        tag=deposit.key_confirmation,
        leg=ConfirmationLeg.ONE_SCAN_DEPOSIT,
        session_id=shown.invite.session_id,
        binding_hash=shown.qr_payload_hash,
        slots=_slots(shown.invite, deposit.responder_did, deposit.responder_agreement_public_key),
        my_agreement_private_key=initiator.agreement_private_bytes,
        peer_agreement_public_key=deposit.responder_agreement_public_key,
    )
    return ReceivedDeposit(deposit, body.deposit_binding_hash())


def _shower_seal(
    message: _Message, received: ReceivedDeposit, shown: ShownInvite, initiator: Identity
) -> OneScanFirstContactMessage:
    return OneScanFirstContactMessage.seal(
        message.to_canonical_bytes(),
        sender=initiator,
        recipient_agreement_public_key=received.deposit.responder_agreement_public_key,
        recipient_did=received.deposit.responder_did,
        mid=shown.mid,
    )


def _shower_tag(
    leg: ConfirmationLeg, received: ReceivedDeposit, shown: ShownInvite, initiator: Identity
) -> bytes:
    deposit = received.deposit
    return confirmation_tag(
        leg=leg,
        session_id=shown.invite.session_id,
        binding_hash=received.deposit_binding_hash,
        slots=_slots(shown.invite, deposit.responder_did, deposit.responder_agreement_public_key),
        my_agreement_private_key=initiator.agreement_private_bytes,
        peer_agreement_public_key=deposit.responder_agreement_public_key,
    )


def make_lock_receipt(
    received: ReceivedDeposit, *, shown: ShownInvite, initiator: Identity
) -> OneScanFirstContactMessage:
    """Sent only after the shower has durably locked THIS deposit."""
    receipt = OneScanLockReceipt(
        session_id=shown.invite.session_id,
        accepted_deposit_hash=received.deposit_binding_hash,
        key_confirmation=_shower_tag(ConfirmationLeg.ONE_SCAN_RECEIPT, received, shown, initiator),
    )
    return _shower_seal(receipt, received, shown, initiator)


def make_shower_decline(
    received: ReceivedDeposit, *, shown: ShownInvite, initiator: Identity
) -> OneScanFirstContactMessage:
    decline = OneScanDecline(
        session_id=shown.invite.session_id,
        declined_deposit_hash=received.deposit_binding_hash,
        key_confirmation=_shower_tag(ConfirmationLeg.ONE_SCAN_DECLINE, received, shown, initiator),
    )
    return _shower_seal(decline, received, shown, initiator)


def shower_check_code(received: ReceivedDeposit, *, shown: ShownInvite, initiator: Identity) -> str:
    deposit = received.deposit
    return compute_check_code(
        session_id=shown.invite.session_id,
        qr_payload_hash=shown.qr_payload_hash,
        slots=_slots(shown.invite, deposit.responder_did, deposit.responder_agreement_public_key),
        my_agreement_private_key=initiator.agreement_private_bytes,
        peer_agreement_public_key=deposit.responder_agreement_public_key,
    )


def scanner_check_code(scanned: ScannedInvite, *, responder: Identity) -> str:
    """Show it only after :func:`open_lock_receipt` verified the receipt for your deposit."""
    return compute_check_code(
        session_id=scanned.invite.session_id,
        qr_payload_hash=scanned.qr_payload_hash,
        slots=_slots(scanned.invite, responder.did, responder.agreement_public_key),
        my_agreement_private_key=responder.agreement_private_bytes,
        peer_agreement_public_key=scanned.invite.initiator_agreement_public_key,
    )


def make_confirm(
    received: ReceivedDeposit, *, shown: ShownInvite, initiator: Identity
) -> tuple[OneScanFirstContactMessage, EstablishedPair]:
    """The shower's human confirmed: encapsulate to the scanner's X-Wing key and
    send the PairSecret-keyed ``.oneScanClaim`` tag.  Check for a decline and
    re-read the clock before activating on the returned pair.
    """
    deposit = received.deposit
    parties = PairSecretParties(
        initiator_did=initiator.did,
        initiator_agreement_public_key=initiator.agreement_public_key,
        initiator_pq_signing_public_key=initiator.pq_signing_public_key,
        responder_did=deposit.responder_did,
        responder_agreement_public_key=deposit.responder_agreement_public_key,
        responder_pq_signing_public_key=deposit.responder_pq_signing_public_key,
        responder_kem_public_key=deposit.responder_kem_public_key,
    )
    ciphertext, secret = encapsulate_pair_secret(
        parties, my_agreement_private_key=initiator.agreement_private_bytes
    )
    tag = confirmation_tag(
        leg=ConfirmationLeg.ONE_SCAN_CLAIM,
        session_id=shown.invite.session_id,
        binding_hash=received.deposit_binding_hash,
        slots=_slots(shown.invite, deposit.responder_did, deposit.responder_agreement_public_key),
        pair_secret=secret,
    )
    confirm = OneScanConfirm(
        session_id=shown.invite.session_id,
        deposit_hash=received.deposit_binding_hash,
        key_confirmation=tag,
        kem_ciphertext=ciphertext,
    )
    pair = EstablishedPair(
        pair_id=parties.pair_id,
        pair_secret=secret,
        session_id=shown.invite.session_id,
        i_am_initiator=True,
        my_did=initiator.did,
        peer_did=deposit.responder_did,
        peer_agreement_public_key=deposit.responder_agreement_public_key,
        peer_pq_signing_public_key=deposit.responder_pq_signing_public_key,
    )
    return _shower_seal(confirm, received, shown, initiator), pair


def _scanner_open(
    body: OneScanFirstContactMessage,
    cls: type[_M],
    *,
    scanned: ScannedInvite,
    responder: Identity,
    pinned_pq_signing_public_key: bytes | None,
) -> _M:
    plaintext = body.open_from_shower(
        invite=scanned.invite,
        recipient_agreement_private_key=responder.agreement_private_bytes,
        expected_recipient_did=responder.did,
        pinned_pq_signing_public_key=pinned_pq_signing_public_key,
    )
    message = _decode(cls, plaintext)
    if message.session_id != scanned.invite.session_id:
        raise OneScanError(OneScanReason.SESSION_MISMATCH)
    return message


def _scanner_tag_check(
    leg: ConfirmationLeg,
    tag: bytes,
    *,
    scanned: ScannedInvite,
    responder: Identity,
    sent: SentDeposit,
) -> None:
    _verify_tag(
        tag=tag,
        leg=leg,
        session_id=scanned.invite.session_id,
        binding_hash=sent.deposit_binding_hash,
        slots=_slots(scanned.invite, responder.did, responder.agreement_public_key),
        my_agreement_private_key=responder.agreement_private_bytes,
        peer_agreement_public_key=scanned.invite.initiator_agreement_public_key,
    )


def open_lock_receipt(
    body: OneScanFirstContactMessage,
    *,
    scanned: ScannedInvite,
    responder: Identity,
    sent: SentDeposit,
    pinned_pq_signing_public_key: bytes | None = None,
) -> tuple[OneScanLockReceipt, bytes]:
    """The scanner verifies the receipt for ITS deposit.  Returns ``(receipt,
    shower_pq_signing_public_key)``; pin that key and pass it to every later open.
    """
    receipt = _scanner_open(
        body,
        OneScanLockReceipt,
        scanned=scanned,
        responder=responder,
        pinned_pq_signing_public_key=pinned_pq_signing_public_key,
    )
    if receipt.accepted_deposit_hash != sent.deposit_binding_hash:
        raise OneScanError(OneScanReason.DEPOSIT_HASH_MISMATCH)
    _scanner_tag_check(
        ConfirmationLeg.ONE_SCAN_RECEIPT,
        receipt.key_confirmation,
        scanned=scanned,
        responder=responder,
        sent=sent,
    )
    return receipt, body.sender_pq_signing_public_key


def open_shower_decline(
    body: OneScanFirstContactMessage,
    *,
    scanned: ScannedInvite,
    responder: Identity,
    sent: SentDeposit,
    pinned_pq_signing_public_key: bytes | None = None,
) -> OneScanDecline:
    decline = _scanner_open(
        body,
        OneScanDecline,
        scanned=scanned,
        responder=responder,
        pinned_pq_signing_public_key=pinned_pq_signing_public_key,
    )
    if decline.declined_deposit_hash != sent.deposit_binding_hash:
        raise OneScanError(OneScanReason.DEPOSIT_HASH_MISMATCH)
    _scanner_tag_check(
        ConfirmationLeg.ONE_SCAN_DECLINE,
        decline.key_confirmation,
        scanned=scanned,
        responder=responder,
        sent=sent,
    )
    return decline


def open_confirm(
    body: OneScanFirstContactMessage,
    *,
    scanned: ScannedInvite,
    responder: Identity,
    sent: SentDeposit,
    pinned_pq_signing_public_key: bytes,
) -> EstablishedPair:
    """The scanner decapsulates, derives the PairSecret and verifies the claim tag.

    Activate only after the scanner's own human confirmed and no decline was found.
    """
    confirm = _scanner_open(
        body,
        OneScanConfirm,
        scanned=scanned,
        responder=responder,
        pinned_pq_signing_public_key=pinned_pq_signing_public_key,
    )
    if confirm.deposit_hash != sent.deposit_binding_hash:
        raise OneScanError(OneScanReason.DEPOSIT_HASH_MISMATCH)
    invite = scanned.invite
    parties = PairSecretParties(
        initiator_did=invite.initiator_did,
        initiator_agreement_public_key=invite.initiator_agreement_public_key,
        initiator_pq_signing_public_key=pinned_pq_signing_public_key,
        responder_did=responder.did,
        responder_agreement_public_key=responder.agreement_public_key,
        responder_pq_signing_public_key=responder.pq_signing_public_key,
        responder_kem_public_key=responder.kem_public_key,
    )
    secret = decapsulate_pair_secret(
        parties,
        kem_private_key=responder.kem_key,
        kem_ciphertext=confirm.kem_ciphertext,
        my_agreement_private_key=responder.agreement_private_bytes,
    )
    _verify_tag(
        tag=confirm.key_confirmation,
        leg=ConfirmationLeg.ONE_SCAN_CLAIM,
        session_id=invite.session_id,
        binding_hash=sent.deposit_binding_hash,
        slots=_slots(invite, responder.did, responder.agreement_public_key),
        pair_secret=secret,
    )
    return EstablishedPair(
        pair_id=parties.pair_id,
        pair_secret=secret,
        session_id=invite.session_id,
        i_am_initiator=False,
        my_did=responder.did,
        peer_did=invite.initiator_did,
        peer_agreement_public_key=invite.initiator_agreement_public_key,
        peer_pq_signing_public_key=bytes(pinned_pq_signing_public_key),
    )


def make_scanner_decline(
    sent: SentDeposit, *, scanned: ScannedInvite, responder: Identity
) -> OneScanFirstContactMessage:
    invite = scanned.invite
    tag = confirmation_tag(
        leg=ConfirmationLeg.ONE_SCAN_DECLINE,
        session_id=invite.session_id,
        binding_hash=sent.deposit_binding_hash,
        slots=_slots(invite, responder.did, responder.agreement_public_key),
        my_agreement_private_key=responder.agreement_private_bytes,
        peer_agreement_public_key=invite.initiator_agreement_public_key,
    )
    decline = OneScanDecline(
        session_id=invite.session_id,
        declined_deposit_hash=sent.deposit_binding_hash,
        key_confirmation=tag,
    )
    return OneScanFirstContactMessage.seal(
        decline.to_canonical_bytes(),
        sender=responder,
        recipient_agreement_public_key=invite.initiator_agreement_public_key,
        recipient_did=invite.initiator_did,
        mid=scanned.mid,
    )


def open_scanner_decline(
    body: OneScanFirstContactMessage,
    *,
    received: ReceivedDeposit,
    shown: ShownInvite,
    initiator: Identity,
) -> OneScanDecline:
    """The shower checks a decline from the scanner it is bound to (the locked deposit)."""
    deposit = received.deposit
    if body.sender_pq_signing_public_key != deposit.responder_pq_signing_public_key:
        raise OneScanError(OneScanReason.PINNED_PQ_SIGNING_KEY_MISMATCH)
    # The pinned sender's wrapper key must equal the pinned (deposit's) key.
    if body.sender_agreement_public_key != deposit.responder_agreement_public_key:
        raise OneScanError(OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH)
    plaintext, _ = body._open(
        signer_did=deposit.responder_did,
        recipient_agreement_private_key=initiator.agreement_private_bytes,
        sender_agreement_public_key=deposit.responder_agreement_public_key,
        mid=shown.mid,
        expected_recipient_did=initiator.did,
    )
    decline = _decode(OneScanDecline, plaintext)
    if decline.session_id != shown.invite.session_id:
        raise OneScanError(OneScanReason.SESSION_MISMATCH)
    if decline.declined_deposit_hash != received.deposit_binding_hash:
        raise OneScanError(OneScanReason.DEPOSIT_HASH_MISMATCH)
    _verify_tag(
        tag=decline.key_confirmation,
        leg=ConfirmationLeg.ONE_SCAN_DECLINE,
        session_id=shown.invite.session_id,
        binding_hash=received.deposit_binding_hash,
        slots=_slots(shown.invite, deposit.responder_did, deposit.responder_agreement_public_key),
        my_agreement_private_key=initiator.agreement_private_bytes,
        peer_agreement_public_key=deposit.responder_agreement_public_key,
    )
    return decline
