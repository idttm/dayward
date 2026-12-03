"""The hybrid ``PairSecret`` (PROTOCOL.md §8.9, wire 0.2).

    Z          = X25519(my agreement private key, peer agreement public key)
    (ct, ss)   = XWing.Encapsulate(responder KEM public key)      — initiator
    ss         = XWing.Decapsulate(responder KEM private key, ct) — responder
    transcript = LP32([label, initiator_did, initiator_agreement_pk, initiator_mldsa_pk,
                       commitment, responder_did, responder_agreement_pk,
                       responder_mldsa_pk, responder_kem_pk, ct
                       (+ the two connect carriers' capability and hash)])
    PairSecret = HKDF-SHA256(IKM = Z ‖ ss, salt = "dayward-v2",
                             info = LP32(["dayward/pair-secret/v2", pairId, SHA256(transcript)]),
                             L = 32)

HKDF over ``Z ‖ ss`` is a dual-PRF combiner: the secret stays pseudorandom while
EITHER half holds.  Every slot of the transcript is keyed by ROLE, never by
sender, exactly as in key confirmation.  The envelope key, the confirmation key
of the PairSecret-keyed legs and the long-term mailbox address all derive from
the result; it is a long-term secret and never crosses the wire.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import PairSecretError, PairSecretReason, PQError
from .pair_id import derive_pair_id
from .pq import (
    MLDSA65_PUBLIC_KEY_LENGTH,
    XWING_CIPHERTEXT_LENGTH,
    XWING_PUBLIC_KEY_LENGTH,
    CompositeVerifyingKey,
    XWingPrivateKey,
    length_prefixed,
    pq_signing_key_commitment,
    xwing_encapsulate,
)

__all__ = [
    "PAIR_SECRET_LENGTH",
    "HKDF_SALT",
    "TRANSCRIPT_LABEL",
    "CONNECT_TRANSCRIPT_LABEL",
    "PAIR_SECRET_INFO_LABEL",
    "PairSecret",
    "PairSecretParties",
    "ConnectCarrierBinding",
    "pair_secret_hkdf_info",
    "pair_secret_from_parts",
    "x25519_static_secret",
    "encapsulate_pair_secret",
    "decapsulate_pair_secret",
    "derive_v2_key",
    "EstablishedPair",
]

PAIR_SECRET_LENGTH = 32
#: The salt of every wire-0.2 derivation from the PairSecret (and of the secret itself).
HKDF_SALT = b"dayward-v2"
TRANSCRIPT_LABEL = b"dayward/pair-secret-transcript/v2"
CONNECT_TRANSCRIPT_LABEL = b"dayward/pair-secret-transcript/connect/v2"
PAIR_SECRET_INFO_LABEL = b"dayward/pair-secret/v2"


@dataclass(frozen=True, slots=True, repr=False)
class PairSecret:
    """32 bytes, never all zero.  ``raw`` is the persistence boundary (keychain)."""

    raw: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.raw, (bytes, bytearray, memoryview)):
            raise PairSecretError(PairSecretReason.INVALID_PAIR_SECRET_LENGTH)
        raw = bytes(self.raw)
        if len(raw) != PAIR_SECRET_LENGTH:
            raise PairSecretError(PairSecretReason.INVALID_PAIR_SECRET_LENGTH)
        accumulator = 0
        for byte in raw:
            accumulator |= byte
        if accumulator == 0:
            raise PairSecretError(PairSecretReason.DEGENERATE_PAIR_SECRET)
        object.__setattr__(self, "raw", raw)

    def __repr__(self) -> str:  # never print a long-term secret
        return "PairSecret(<redacted>)"

    @classmethod
    def coerce(cls, value: "PairSecret | bytes") -> "PairSecret":
        return value if isinstance(value, PairSecret) else cls(value)


def derive_v2_key(pair_secret: "PairSecret | bytes", info: bytes) -> bytes:
    """``HKDF-SHA256(IKM = PairSecret, salt = "dayward-v2", info, L = 32)``."""
    secret = PairSecret.coerce(pair_secret)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=HKDF_SALT, info=info).derive(
        secret.raw
    )


@dataclass(frozen=True, slots=True)
class ConnectCarrierBinding:
    """The four values the connect transcript adds: both carriers' capability and hash."""

    accept_carrier_capability: bytes
    accept_carrier_hash: bytes
    ack_carrier_capability: bytes
    ack_carrier_hash: bytes

    def __post_init__(self) -> None:
        for name, length in (
            ("accept_carrier_capability", 16),
            ("accept_carrier_hash", 32),
            ("ack_carrier_capability", 16),
            ("ack_carrier_hash", 32),
        ):
            value = bytes(getattr(self, name))
            if len(value) != length:
                raise ValueError(f"{name} must be {length} bytes")
            object.__setattr__(self, name, value)


@dataclass(frozen=True, slots=True)
class PairSecretParties:
    """Both parties' public keys, by ROLE.  The responder is the one with the KEM key."""

    initiator_did: str
    initiator_agreement_public_key: bytes
    initiator_pq_signing_public_key: bytes
    responder_did: str
    responder_agreement_public_key: bytes
    responder_pq_signing_public_key: bytes
    responder_kem_public_key: bytes

    def __post_init__(self) -> None:
        for name, length in (
            ("initiator_agreement_public_key", 32),
            ("initiator_pq_signing_public_key", MLDSA65_PUBLIC_KEY_LENGTH),
            ("responder_agreement_public_key", 32),
            ("responder_pq_signing_public_key", MLDSA65_PUBLIC_KEY_LENGTH),
            ("responder_kem_public_key", XWING_PUBLIC_KEY_LENGTH),
        ):
            value = bytes(getattr(self, name))
            if len(value) != length:
                raise ValueError(f"{name} must be {length} bytes")
            object.__setattr__(self, name, value)

    @property
    def initiator_pq_signing_key_commitment(self) -> bytes:
        return pq_signing_key_commitment(self.initiator_pq_signing_public_key)

    @property
    def pair_id(self) -> str:
        return derive_pair_id(self.initiator_did, self.responder_did)

    def transcript(
        self, kem_ciphertext: bytes, connect_carriers: ConnectCarrierBinding | None = None
    ) -> bytes:
        """The ten-field one-scan transcript, or the fourteen-field connect one."""
        if len(kem_ciphertext) != XWING_CIPHERTEXT_LENGTH:
            raise PairSecretError(PairSecretReason.DECAPSULATION_FAILED)
        fields: list[bytes] = [
            CONNECT_TRANSCRIPT_LABEL if connect_carriers is not None else TRANSCRIPT_LABEL,
            self.initiator_did.encode("utf-8"),
            self.initiator_agreement_public_key,
            self.initiator_pq_signing_public_key,
            self.initiator_pq_signing_key_commitment,
            self.responder_did.encode("utf-8"),
            self.responder_agreement_public_key,
            self.responder_pq_signing_public_key,
            self.responder_kem_public_key,
            bytes(kem_ciphertext),
        ]
        if connect_carriers is not None:
            fields += [
                connect_carriers.accept_carrier_capability,
                connect_carriers.accept_carrier_hash,
                connect_carriers.ack_carrier_capability,
                connect_carriers.ack_carrier_hash,
            ]
        return length_prefixed(*fields)


def pair_secret_hkdf_info(pair_id: str, transcript: bytes) -> bytes:
    return length_prefixed(
        PAIR_SECRET_INFO_LABEL, pair_id.encode("utf-8"), hashlib.sha256(transcript).digest()
    )


def pair_secret_from_parts(*, z: bytes, ss: bytes, pair_id: str, transcript: bytes) -> PairSecret:
    """The key schedule alone, from given ``Z``, ``ss`` and transcript (``pair_secret.json``).

    Refuses an all-zero or wrong-length ``Z`` (``degenerate_agreement_key``)
    before HKDF — a classical half that contributes nothing is a protocol error
    even though ``ss`` alone would carry entropy — and an ``ss`` that is not 32
    bytes (``decapsulation_failed``).
    """
    z = bytes(z)
    if len(z) != 32 or not any(z):
        raise PairSecretError(PairSecretReason.DEGENERATE_AGREEMENT_KEY)
    if len(ss) != 32:
        raise PairSecretError(PairSecretReason.DECAPSULATION_FAILED)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=PAIR_SECRET_LENGTH,
        salt=HKDF_SALT,
        info=pair_secret_hkdf_info(pair_id, transcript),
    ).derive(z + bytes(ss))
    return PairSecret(derived)


def x25519_static_secret(my_agreement_private_key: bytes, peer_agreement_public_key: bytes) -> bytes:
    """``Z``.  Fails closed on a refused key AND on an all-zero output, as one error."""
    if len(my_agreement_private_key) != 32 or len(peer_agreement_public_key) != 32:
        raise PairSecretError(PairSecretReason.DEGENERATE_AGREEMENT_KEY)
    try:
        z = X25519PrivateKey.from_private_bytes(bytes(my_agreement_private_key)).exchange(
            X25519PublicKey.from_public_bytes(bytes(peer_agreement_public_key))
        )
    except (ValueError, TypeError) as exc:
        raise PairSecretError(PairSecretReason.DEGENERATE_AGREEMENT_KEY) from exc
    if not any(z):
        raise PairSecretError(PairSecretReason.DEGENERATE_AGREEMENT_KEY)
    return z


def encapsulate_pair_secret(
    parties: PairSecretParties,
    *,
    my_agreement_private_key: bytes,
    connect_carriers: ConnectCarrierBinding | None = None,
) -> tuple[bytes, PairSecret]:
    """The INITIATOR's side: encapsulate to the responder's X-Wing key.

    Returns ``(kem_ciphertext, PairSecret)``.  ``connect_carriers`` selects the
    connect transcript; leave it ``None`` for one-scan.  For the connect flow the
    ack carrier's hash depends on the ciphertext, so build the carriers first
    with :func:`dayward.pq.xwing_encapsulate` and call
    :func:`pair_secret_from_parts`; :mod:`dayward.connect` does exactly that.
    """
    z = x25519_static_secret(my_agreement_private_key, parties.responder_agreement_public_key)
    try:
        ciphertext, ss = xwing_encapsulate(parties.responder_kem_public_key)
    except PQError as exc:
        raise PairSecretError(PairSecretReason.DECAPSULATION_FAILED) from exc
    secret = pair_secret_from_parts(
        z=z,
        ss=ss,
        pair_id=parties.pair_id,
        transcript=parties.transcript(ciphertext, connect_carriers),
    )
    return ciphertext, secret


def decapsulate_pair_secret(
    parties: PairSecretParties,
    *,
    kem_private_key: XWingPrivateKey,
    kem_ciphertext: bytes,
    my_agreement_private_key: bytes,
    connect_carriers: ConnectCarrierBinding | None = None,
) -> PairSecret:
    """The RESPONDER's side.  A wrong ciphertext still yields a secret (implicit
    rejection); the key-confirmation tag that follows is what refuses it.
    """
    if kem_private_key.public_key != parties.responder_kem_public_key:
        raise PairSecretError(PairSecretReason.DECAPSULATION_FAILED)
    z = x25519_static_secret(my_agreement_private_key, parties.initiator_agreement_public_key)
    try:
        ss = kem_private_key.decapsulate(kem_ciphertext)
    except PQError as exc:
        raise PairSecretError(PairSecretReason.DECAPSULATION_FAILED) from exc
    return pair_secret_from_parts(
        z=z,
        ss=ss,
        pair_id=parties.pair_id,
        transcript=parties.transcript(kem_ciphertext, connect_carriers),
    )


@dataclass(frozen=True, slots=True)
class EstablishedPair:
    """What a device persists when its side of a pairing goes active (either flow).

    Store all of it with the pair row; ``pair_secret`` belongs in the keychain.
    ``peer_pq_signing_public_key`` is the PINNED ML-DSA-65 key: every later
    signature from ``peer_did`` is verified against it, and a different key is a
    different peer.
    """

    pair_id: str
    pair_secret: PairSecret
    session_id: str
    i_am_initiator: bool
    my_did: str
    peer_did: str
    peer_agreement_public_key: bytes
    peer_pq_signing_public_key: bytes

    @property
    def mailbox_address(self) -> str:
        """The long-term relay mailbox of this pair (TRANSPORT.md §13.11)."""
        from .mailbox_address import derive_mailbox_address

        return derive_mailbox_address(pair_secret=self.pair_secret, pair_id=self.pair_id)

    @property
    def peer_verifying_key(self) -> "CompositeVerifyingKey":
        from .did_key import decode_did_key

        return CompositeVerifyingKey(decode_did_key(self.peer_did), self.peer_pq_signing_public_key)
