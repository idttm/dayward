"""Compact JWS restricted to EdDSA/Ed25519, with five pinned purpose headers.

Dayward does not use JWS generically.  There are exactly five protected
headers in the whole protocol, each a hard-coded byte string, and a verifier
compares the *bytes* — it never parses the header as JSON and compares fields.
Two members in the other order, or one space after a colon, is a different
header and is refused.

**The header check runs first, before the signature and before the payload is
decoded into any typed structure.**  Two reasons, and the second is the subtle
one:

* Domain separation.  ``ConnectRequest`` and ``ConnectAccept`` share five
  fields, and JSON decoders ignore unrecognised members, so one payload can
  decode as two types.  Distinct pinned headers make a cross-purpose replay
  impossible at the cheapest available check.
* Diagnosis.  ``ConnectAccept``/``ConnectAck`` have a *required*
  ``key_confirmation``.  If the payload were decoded first, a genuine
  ``ConnectRequest`` relabelled as an accept would fail on a missing field and
  surface as "malformed payload" — indistinguishable from a peer running an
  older build, which an application will reasonably answer with a friendly
  "you may be on different versions".  A cross-purpose substitution is not a
  version mismatch and must not be reported as one.
"""

from __future__ import annotations

from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ._base64 import B64Error, B64PaddingError, b64url_decode, b64url_encode
from .errors import JWSError, JWSReason

__all__ = ["JWSPurpose", "sign_compact", "verify_compact", "peek_payload", "split_compact"]

_SIGNATURE_LENGTH = 64


class JWSPurpose(Enum):
    """The five purposes, and the exact protected-header bytes of each."""

    ENVELOPE = b'{"alg":"EdDSA","typ":"rdv-env+jws"}'
    MANDATE = b'{"alg":"EdDSA","typ":"rdv-mnd+jws"}'
    CONNECT_REQUEST = b'{"alg":"EdDSA","typ":"rdv-connect-req+jws"}'
    CONNECT_ACCEPT = b'{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}'
    CONNECT_ACK = b'{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}'

    @property
    def header_bytes(self) -> bytes:
        return self.value

    @property
    def wire_name(self) -> str:
        return self.name.lower()

    @classmethod
    def from_wire_name(cls, name: str) -> "JWSPurpose":
        return cls[name.upper()]


def split_compact(compact: str) -> tuple[str, str, str]:
    """Split a compact serialization into its three segments, validating the alphabet."""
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


def _check_header(header_segment: str, purpose: JWSPurpose) -> None:
    if b64url_decode(header_segment) != purpose.header_bytes:
        raise JWSError(JWSReason.INVALID_HEADER)


def sign_compact(payload: bytes, purpose: JWSPurpose, private_key: Ed25519PrivateKey) -> str:
    """Produce ``B64URL(header).B64URL(payload).B64URL(signature)``."""
    header_segment = b64url_encode(purpose.header_bytes)
    payload_segment = b64url_encode(payload)
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature = private_key.sign(signing_input)
    return f"{header_segment}.{payload_segment}.{b64url_encode(signature)}"


def peek_payload(compact: str, purpose: JWSPurpose) -> bytes:
    """Header-check, then return the payload bytes **without** verifying the signature.

    Proof of possession is inherently decode-before-verify: the verifying key is
    named *inside* the payload.  Use this only to learn ``signing_did``, then
    call :func:`verify_compact` and discard this value if verification fails.
    """
    header_segment, payload_segment, _ = split_compact(compact)
    _check_header(header_segment, purpose)
    return b64url_decode(payload_segment)


def verify_compact(compact: str, purpose: JWSPurpose, public_key: bytes) -> bytes:
    """Verify and return the payload bytes.  Raises :class:`JWSError`.

    The signing input is rebuilt from the compact string's **own** segments,
    exactly as transmitted — never from a re-encoding of the decoded bytes.
    """
    header_segment, payload_segment, signature_segment = split_compact(compact)
    _check_header(header_segment, purpose)
    signature = b64url_decode(signature_segment)
    if len(signature) != _SIGNATURE_LENGTH:
        raise JWSError(JWSReason.INVALID_SIGNATURE_LENGTH)
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, signing_input)
    except (InvalidSignature, ValueError) as exc:
        raise JWSError(JWSReason.SIGNATURE_VERIFICATION_FAILED) from exc
    return b64url_decode(payload_segment)
