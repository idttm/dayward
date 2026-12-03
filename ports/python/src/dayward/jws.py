"""Compact JWS with seven pinned purpose headers (PROTOCOL.md §5, wire 0.2).

Dayward does not use JWS generically.  There are exactly seven protected
headers in the whole protocol, each a hard-coded byte string, and a verifier
compares the *bytes* — it never parses the header as JSON and compares fields.
Two members in the other order, or one space after a colon, is a different
header and is refused.

Two algorithms, never interchangeable:

* ``DW-MLDSA65-Ed25519-v1`` — Dayward's own composite (:mod:`dayward.pq`) for
  envelope, mandate and the two connect PQ carriers: a 3373-byte signature,
  ML-DSA-65 ‖ Ed25519 over one ``M'``, both halves required.
* plain ``EdDSA`` — the three connect LINK legs, under ``-v2`` headers, so each
  link stays under 1.5 KB.  The post-quantum half rides the carriers.

**The order of checks** (§5.2, §5.3): split and alphabet; then the five Dayward
0.6 header literals are recognised and refused as ``legacy_protocol`` (never a
fallback); then the purpose header is compared byte-for-byte; then the
signature length (64 or 3373); only then the signature.  The header check runs
before the payload is decoded into any typed structure, for two reasons:

* Domain separation.  ``ConnectRequest`` and ``ConnectAccept`` share five
  fields, and JSON decoders ignore unrecognised members, so one payload can
  decode as two types.  Distinct pinned headers make a cross-purpose replay
  impossible at the cheapest available check.
* Diagnosis.  ``ConnectAccept``/``ConnectAck`` have a *required*
  ``key_confirmation``.  If the payload were decoded first, a genuine
  ``ConnectRequest`` relabelled as an accept would fail on a missing field and
  surface as "malformed payload" — indistinguishable from a peer running an
  older build.  A cross-purpose substitution is not a version mismatch and must
  not be reported as one.
"""

from __future__ import annotations

from enum import Enum
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ._base64 import B64Error, B64PaddingError, b64url_decode, b64url_encode
from .errors import JWSError, JWSReason, PQError
from .pq import (
    COMPOSITE_SIGNATURE_LENGTH,
    ED25519_SIGNATURE_LENGTH,
    CompositeSigningKey,
    CompositeVerifyingKey,
)

__all__ = [
    "COMPOSITE_ALGORITHM",
    "LEGACY_HEADERS",
    "JWSPurpose",
    "sign_compact",
    "verify_compact",
    "peek_payload",
    "split_compact",
    "check_header",
]

COMPOSITE_ALGORITHM = "DW-MLDSA65-Ed25519-v1"

#: The five exact Dayward 0.6 (wire 0.1) header literals.  Refused as
#: ``legacy_protocol`` BEFORE the purpose comparison, whatever purpose was asked.
LEGACY_HEADERS: frozenset[bytes] = frozenset(
    {
        b'{"alg":"EdDSA","typ":"rdv-env+jws"}',
        b'{"alg":"EdDSA","typ":"rdv-mnd+jws"}',
        b'{"alg":"EdDSA","typ":"rdv-connect-req+jws"}',
        b'{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}',
        b'{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}',
    }
)

SigningKey = Union[Ed25519PrivateKey, CompositeSigningKey]


class JWSPurpose(Enum):
    """The seven purposes, and the exact protected-header bytes of each."""

    ENVELOPE = b'{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}'
    MANDATE = b'{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-mnd+jws"}'
    CONNECT_REQUEST = b'{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}'
    CONNECT_ACCEPT = b'{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}'
    CONNECT_ACK = b'{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}'
    CONNECT_ACCEPT_CARRIER = b'{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}'
    CONNECT_ACK_CARRIER = b'{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}'

    @property
    def header_bytes(self) -> bytes:
        return self.value

    @property
    def is_composite(self) -> bool:
        """``True`` for the composite purposes, ``False`` for the three link legs."""
        return self not in (
            JWSPurpose.CONNECT_REQUEST,
            JWSPurpose.CONNECT_ACCEPT,
            JWSPurpose.CONNECT_ACK,
        )

    @property
    def signature_length(self) -> int:
        return COMPOSITE_SIGNATURE_LENGTH if self.is_composite else ED25519_SIGNATURE_LENGTH

    @property
    def wire_name(self) -> str:
        return self.name.lower()

    @classmethod
    def from_wire_name(cls, name: str) -> "JWSPurpose":
        return cls[name.upper()]


def split_compact(compact: str) -> tuple[str, str, str]:
    """Split a compact serialization into its three segments, validating the alphabet."""
    if not isinstance(compact, str):
        raise JWSError(JWSReason.WRONG_PART_COUNT)
    parts = compact.split(".")
    if len(parts) != 3:
        raise JWSError(JWSReason.WRONG_PART_COUNT)
    for part in parts:
        if not part:
            raise JWSError(JWSReason.WRONG_PART_COUNT)
        if "=" in part:
            raise JWSError(JWSReason.UNEXPECTED_PADDING)
        try:
            b64url_decode(part)
        except B64PaddingError as exc:  # pragma: no cover - caught above
            raise JWSError(JWSReason.UNEXPECTED_PADDING) from exc
        except B64Error as exc:
            raise JWSError(JWSReason.MALFORMED_BASE64) from exc
    header, payload, signature = parts
    return header, payload, signature


def check_header(header_segment: str, purpose: JWSPurpose) -> None:
    """Legacy literals first (``legacy_protocol``), then byte equality (``invalid_header``)."""
    header = b64url_decode(header_segment)
    if header in LEGACY_HEADERS:
        raise JWSError(JWSReason.LEGACY_PROTOCOL)
    if header != purpose.header_bytes:
        raise JWSError(JWSReason.INVALID_HEADER)


def sign_compact(payload: bytes, purpose: JWSPurpose, private_key: SigningKey) -> str:
    """Produce ``B64URL(header).B64URL(payload).B64URL(signature)``.

    A composite purpose needs a :class:`CompositeSigningKey`; a link leg needs a
    bare Ed25519 key.  Handing either the other kind is refused: there is no
    downgrade and no upgrade path.
    """
    header_segment = b64url_encode(purpose.header_bytes)
    payload_segment = b64url_encode(payload)
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    if purpose.is_composite:
        if not isinstance(private_key, CompositeSigningKey):
            raise TypeError(f"{purpose.wire_name} needs a CompositeSigningKey")
        signature = private_key.sign(signing_input)
    else:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError(f"{purpose.wire_name} needs an Ed25519 key (alg EdDSA)")
        signature = private_key.sign(signing_input)
    return f"{header_segment}.{payload_segment}.{b64url_encode(signature)}"


def peek_payload(compact: str, purpose: JWSPurpose) -> bytes:
    """Header-check, then return the payload bytes **without** verifying the signature.

    Proof of possession is inherently decode-before-verify: the verifying key is
    named *inside* the payload.  Use this only to learn ``signing_did``, then
    call :func:`verify_compact` and discard this value if verification fails.
    """
    header_segment, payload_segment, _ = split_compact(compact)
    check_header(header_segment, purpose)
    return b64url_decode(payload_segment)


def verify_compact(
    compact: str,
    purpose: JWSPurpose,
    public_key: bytes,
    pq_public_key: bytes | None = None,
) -> bytes:
    """Verify and return the payload bytes.  Raises :class:`JWSError`.

    ``public_key`` is the DID's Ed25519 key.  A composite purpose also needs
    ``pq_public_key``, the PINNED ML-DSA-65 key; both halves must verify.  The
    signing input is rebuilt from the compact string's **own** segments, exactly
    as transmitted — never from a re-encoding of the decoded bytes.
    """
    header_segment, payload_segment, signature_segment = split_compact(compact)
    check_header(header_segment, purpose)
    signature = b64url_decode(signature_segment)
    if len(signature) != purpose.signature_length:
        raise JWSError(JWSReason.INVALID_SIGNATURE_LENGTH)
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    if purpose.is_composite:
        if pq_public_key is None:
            raise JWSError(JWSReason.MISSING_PQ_SIGNING_KEY)
        try:
            verifying = CompositeVerifyingKey(public_key, pq_public_key)
        except PQError as exc:
            raise JWSError(JWSReason.SIGNATURE_VERIFICATION_FAILED) from exc
        if not verifying.verify(signature, signing_input):
            raise JWSError(JWSReason.SIGNATURE_VERIFICATION_FAILED)
    else:
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, signing_input)
        except (InvalidSignature, ValueError) as exc:
            raise JWSError(JWSReason.SIGNATURE_VERIFICATION_FAILED) from exc
    return b64url_decode(payload_segment)
