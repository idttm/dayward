"""The two base64 flavours Dayward uses, and the strictness each one needs.

The protocol deliberately uses *two different* base64 alphabets, and mixing them
up changes bytes that are signed:

* **Standard base64, WITH padding** for every binary field in the protocol wire
  format (``sealed``, ``agreement_public_key``, ``key_confirmation``).
* **base64url, WITHOUT padding** for JWS compact segments and link fragments.

Both decoders here are strict: they refuse the other alphabet, refuse wrong
padding, and refuse non-canonical trailing bits (a value whose final character
carries bits that the decoded bytes do not use).  PROTOCOL.md §5.4 makes the last
one a MUST: without it a single JWS has sixteen accepted spellings and sixteen
different SHA-256 digests, and ``request_hash``/``accept_hash`` are digests of a
JWS string.
"""

from __future__ import annotations

import base64
import binascii

__all__ = [
    "b64url_encode",
    "b64url_decode",
    "b64_encode",
    "b64_decode",
    "B64Error",
    "B64PaddingError",
]

_URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_STD_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


class B64Error(ValueError):
    """The text is not valid base64 in the requested flavour."""


class B64PaddingError(B64Error):
    """The text carries ``=`` padding where none is permitted."""


def b64url_encode(data: bytes) -> str:
    """base64url, no padding."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    """base64url, no padding, canonical trailing bits.  Raises :class:`B64Error`."""
    if "=" in text:
        raise B64PaddingError("base64url on the wire is unpadded")
    if not text:
        raise B64Error("empty segment")
    if not _URL_ALPHABET.issuperset(text):
        raise B64Error("character outside the base64url alphabet")
    if len(text) % 4 == 1:
        raise B64Error("impossible base64url length")
    try:
        decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - defensive
        raise B64Error(str(exc)) from exc
    if b64url_encode(decoded) != text:
        raise B64Error("non-canonical base64url (trailing bits are not zero)")
    return decoded


def b64_encode(data: bytes) -> str:
    """Standard base64, with ``=`` padding.  The protocol wire format's binary flavour."""
    return base64.b64encode(data).decode("ascii")


def b64_decode(text: str) -> bytes:
    """Standard padded base64, canonical.  Raises :class:`B64Error`."""
    if len(text) % 4 != 0:
        raise B64Error("standard base64 must be padded to a multiple of 4")
    body = text.rstrip("=")
    if len(text) - len(body) > 2:
        raise B64Error("too much padding")
    if not _STD_ALPHABET.issuperset(body):
        raise B64Error("character outside the standard base64 alphabet")
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise B64Error(str(exc)) from exc
    if b64_encode(decoded) != text:
        raise B64Error("non-canonical base64 (trailing bits are not zero)")
    return decoded
