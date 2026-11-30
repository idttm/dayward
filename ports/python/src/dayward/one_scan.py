"""One-scan wire primitives (TRANSPORT §13.10, SECURITY §15.4).

These helpers do not persist consent or claim a mailbox. Applications must lock
one deposit atomically, verify its lock receipt before displaying the check code,
and persist human approval separately before activation. Hash scanned raw bytes,
not a re-encoding. A deposit binding hashes the signed JWS, never its wrapper.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any, ClassVar, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ._base64 import B64Error, b64_encode, b64url_decode, b64url_encode
from .canonical import decode_json, encode_canonical, floor_to_second
from .connect import jws_digest
from .did_key import decode_did_key, encode_did_key
from .envelope import open_signed_envelope, peek_sealed_envelope, seal_signed_envelope
from .errors import ConnectError, ConnectReason, WireFormatError, WireReason
from .key_confirmation import ConfirmationLeg, RoleSlots, confirmation_tag
from .wire import (
    SignedEnvelope,
    _agreement_key,
    _as_object,
    _binary,
    _required,
    _timestamp,
    _validate_did,
    validate_lowercase_hex,
    validate_text,
)


def derive_mailbox(capability: bytes) -> str:
    if len(capability) != 16:
        raise WireFormatError(WireReason.INVALID_CAPABILITY)
    return sha256(b"rdv-mbox-v1" + capability).hexdigest()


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
            value = bytes(getattr(self, name))
            if name.endswith("agreement_public_key"):
                _agreement_key(b64_encode(value))
            elif len(value) != 32:
                raise WireFormatError(WireReason.INVALID_KEY_CONFIRMATION)
            object.__setattr__(self, name, value)
        if self._party:
            validate_text(
                getattr(self, self._party + "_display_name"),
                reason=WireReason.INVALID_DISPLAY_NAME,
                max_scalars=256,
            )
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
            args[name] = (
                _agreement_key(args[name])
                if name.endswith("agreement_public_key")
                else _binary(
                    args[name], reason=WireReason.INVALID_KEY_CONFIRMATION, expected_length=32
                )
            )
        if "expires_at" in args:
            args["expires_at"] = _timestamp(args["expires_at"])
        return cls(**args)

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> Self:
        return cls.from_wire(decode_json(data))


@dataclass(frozen=True)
class OneScanInvite(_Message):
    initiator_display_name: str
    capability: str
    initiator_did: str
    initiator_agreement_public_key: bytes
    session_id: str
    expires_at: datetime
    _party = "initiator"
    _binary_fields = ("initiator_agreement_public_key",)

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
    _party = "responder"
    _binary_fields = ("responder_agreement_public_key", "key_confirmation")
    _hash_fields = ("qr_payload_hash",)


@dataclass(frozen=True)
class OneScanConfirm(_Message):
    session_id: str
    deposit_hash: str
    key_confirmation: bytes
    _binary_fields = ("key_confirmation",)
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
    return OneScanInvite.from_canonical_bytes(raw), raw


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
    sender_agreement_public_key: bytes
    envelope: SignedEnvelope

    def __post_init__(self) -> None:
        key = bytes(self.sender_agreement_public_key)
        _agreement_key(b64_encode(key))
        object.__setattr__(self, "sender_agreement_public_key", key)

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(
            {
                "sender_agreement_public_key": b64_encode(self.sender_agreement_public_key),
                "envelope": self.envelope.to_wire(),
            }
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> Self:
        obj = _as_object(decode_json(data))
        return cls(
            _agreement_key(_required(obj, "sender_agreement_public_key")),
            SignedEnvelope.from_wire(_required(obj, "envelope")),
        )

    def deposit_binding_hash(self) -> str:
        return jws_digest(self.envelope.jws)

    def open(
        self, *, recipient_agreement_private_key: bytes, pair_id: str, expected_recipient_did: str
    ) -> tuple[bytes, str]:
        """Authenticate and decrypt.  Returns ``(plaintext, sender_did)``.

        Success proves equal X25519 shared secrets, not equal key bytes: a relay
        can replace ``sender_agreement_public_key`` with a different key that
        gives the same secret.  Take the peer's agreement key from the signed
        payload inside (``OneScanDeposit.responder_agreement_public_key``), never
        from this wrapper, and reject the message when the two differ.  Reject it
        too when the deposit's ``responder_did`` is not the returned DID: only
        that DID's key signed it.
        """
        _validate_did(expected_recipient_did, reason=WireReason.INVALID_RECIPIENT_DID)
        # The peek is only a key lookup; authenticate before trusting or decrypting.
        claimed = peek_sealed_envelope(self.envelope)
        sealed, plaintext = open_signed_envelope(
            self.envelope,
            peer_signing_public_key=decode_did_key(claimed.sender_did),
            recipient_agreement_private_key=recipient_agreement_private_key,
            sender_agreement_public_key=self.sender_agreement_public_key,
            pair_id=pair_id,
            expected_recipient_did=expected_recipient_did,
        )
        return plaintext, sealed.sender_did

    @classmethod
    def seal(
        cls,
        plaintext: bytes,
        *,
        signing_private_key: Ed25519PrivateKey,
        sender_agreement_private_key: bytes,
        recipient_agreement_public_key: bytes,
        recipient_did: str,
        pair_id: str,
    ) -> Self:
        key = (
            X25519PrivateKey.from_private_bytes(sender_agreement_private_key)
            .public_key()
            .public_bytes_raw()
        )
        envelope = seal_signed_envelope(
            plaintext,
            signing_private_key=signing_private_key,
            sender_agreement_private_key=sender_agreement_private_key,
            recipient_agreement_public_key=recipient_agreement_public_key,
            sender_did=encode_did_key(signing_private_key.public_key().public_bytes_raw()),
            recipient_did=recipient_did,
            pair_id=pair_id,
        )
        return cls(key, envelope)
