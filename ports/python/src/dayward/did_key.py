"""``did:key`` for Ed25519, and the two point-validation rules that are inverses.

    >>> encode_did_key(bytes.fromhex("3b6a27bc" "ceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"))
    'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp'

THE TWO RULES, AND WHY THEY LOOK ALIKE AND ARE NOT
--------------------------------------------------

**Ed25519: mask bit 255, then compare to p.**  In RFC 8032 point encoding bit
255 is not part of ``y`` at all — it carries the low bit of ``x`` so a verifier
can pick a square root.  It is set for very close to half of all honest keys
(2040 of 4000 measured in the reference).  Comparing the raw 32 bytes against
``p`` without masking therefore rejects roughly half of all legitimate
identities, intermittently, with no pattern a user could describe.

**X25519: do NOT mask.  Just compare.**  An X25519 public key is a bare
Montgomery ``u``-coordinate; there is no sign bit to carry.  X25519 masks bit
255 internally before scalar multiplication, so a key with that bit flipped is a
*different* 32-byte string that produces a *byte-identical* shared secret.  If
we masked here too, a key-confirmation tag would prove possession of the private
half of an equivalence class of byte strings rather than of the exact bytes the
peer advertised — which is the entire property the tag exists to establish.

The two checks live in two functions and share no helper, deliberately.
"""

from __future__ import annotations

from .errors import DidKeyError, DidKeyReason

__all__ = [
    "DID_KEY_PREFIX",
    "ED25519_MULTICODEC",
    "encode_did_key",
    "decode_did_key",
    "is_valid_did_key",
    "is_canonical_ed25519_public_key",
    "is_small_order_ed25519_public_key",
    "is_canonical_x25519_public_key",
    "base58btc_encode",
    "base58btc_decode",
]

DID_KEY_PREFIX = "did:key:"
ED25519_MULTICODEC = b"\xed\x01"

#: The base58btc alphabet, in value order.  No ``0``, no ``O``, no ``I``, no ``l``.
_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ALPHABET_INDEX = {char: value for value, char in enumerate(_ALPHABET)}

#: Every Ed25519 ``did:key`` produced by this rule has exactly 47 base58
#: characters after the ``z``.  The cap is checked BEFORE decoding, because
#: base58 decoding is quadratic and the input arrives from an unauthenticated
#: link fragment.
MAX_BASE58_PAYLOAD_BYTES = 47

_P = (1 << 255) - 19

#: libsodium's ``has_small_order`` blacklist, byte for byte.  Ed25519
#: verification of ``[S]B == R + [h]A`` degenerates for these: with ``S = 0`` and
#: ``R = A`` the equation becomes ``[h+1]A == O``, which for the identity point
#: holds for *every* message.  A 64-byte "signature" of the public key's own
#: encoding followed by 32 zero bytes then verifies with no private key
#: anywhere.  Crypto libraries generally construct these keys without complaint,
#: so the check has to be ours.
SMALL_ORDER_ED25519_KEYS: frozenset[bytes] = frozenset(
    bytes.fromhex(value)
    for value in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
)


# --------------------------------------------------------------------------- base58btc


def base58btc_encode(data: bytes) -> str:
    leading_zeros = 0
    for byte in data:
        if byte:
            break
        leading_zeros += 1
    number = int.from_bytes(data, "big")
    digits: list[str] = []
    while number:
        number, remainder = divmod(number, 58)
        digits.append(_ALPHABET[remainder])
    return "1" * leading_zeros + "".join(reversed(digits))


def base58btc_decode(text: str) -> bytes:
    """Decode base58btc.  Raises :class:`ValueError` on a character outside the alphabet."""
    number = 0
    for char in text:
        try:
            number = number * 58 + _ALPHABET_INDEX[char]
        except KeyError as exc:
            raise ValueError(f"character {char!r} is not in the base58btc alphabet") from exc
    leading_zeros = 0
    for char in text:
        if char != "1":
            break
        leading_zeros += 1
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading_zeros + body


# --------------------------------------------------------------------------- point validation


def is_canonical_ed25519_public_key(key: bytes) -> bool:
    """``True`` when the 32 bytes are a legal *spelling* of a field element.

    Masks bit 255 first — it belongs to ``x``, not to ``y``.  See the module
    docstring; skipping the mask rejects about half of all real keys.
    """
    if len(key) != 32:
        return False
    y = bytearray(key)
    y[31] &= 0x7F
    return int.from_bytes(y, "little") < _P


def is_small_order_ed25519_public_key(key: bytes) -> bool:
    return bytes(key) in SMALL_ORDER_ED25519_KEYS


def is_canonical_x25519_public_key(key: bytes) -> bool:
    """``True`` when the 32 bytes are a reduced Montgomery ``u``-coordinate.

    Deliberately does NOT mask bit 255.  ``value >= p`` covers both the high-bit
    twin of an honest key and the unreduced representatives ``p``, ``p+1``,
    ``p+2``.
    """
    if len(key) != 32:
        return False
    return int.from_bytes(key, "little") < _P


# --------------------------------------------------------------------------- did:key


def encode_did_key(public_key: bytes) -> str:
    """Wrap 32 raw Ed25519 public-key bytes as ``did:key:z…``."""
    if len(public_key) != 32:
        raise DidKeyError(DidKeyReason.INVALID_KEY_LENGTH)
    return DID_KEY_PREFIX + "z" + base58btc_encode(ED25519_MULTICODEC + bytes(public_key))


def decode_did_key(did: str) -> bytes:
    """Return the 32 raw Ed25519 public-key bytes, or raise :class:`DidKeyError`.

    The nine checks of PROTOCOL.md §3.3 run in the specified order.  Order is not
    cosmetic: canonicality before small-order is what decides which of the two
    errors four of the blacklist entries report, and the length cap before the
    base58 decode is what keeps a hostile link from buying quadratic work.
    """
    if not isinstance(did, str) or not did.startswith(DID_KEY_PREFIX):
        raise DidKeyError(DidKeyReason.MISSING_PREFIX)
    method_specific_id = did[len(DID_KEY_PREFIX) :]
    if not method_specific_id.startswith("z"):
        raise DidKeyError(DidKeyReason.INVALID_MULTIBASE)
    payload = method_specific_id[1:]
    if len(payload.encode("utf-8", "surrogatepass")) > MAX_BASE58_PAYLOAD_BYTES:
        raise DidKeyError(DidKeyReason.OVERSIZED_BASE58_PAYLOAD)
    try:
        decoded = base58btc_decode(payload)
    except ValueError as exc:
        raise DidKeyError(DidKeyReason.INVALID_BASE58) from exc
    if not decoded.startswith(ED25519_MULTICODEC):
        raise DidKeyError(DidKeyReason.INVALID_MULTICODEC)
    key = decoded[len(ED25519_MULTICODEC) :]
    if len(key) != 32:
        raise DidKeyError(DidKeyReason.INVALID_KEY_LENGTH)
    if not is_canonical_ed25519_public_key(key):
        raise DidKeyError(DidKeyReason.NON_CANONICAL_PUBLIC_KEY)
    if is_small_order_ed25519_public_key(key):
        raise DidKeyError(DidKeyReason.SMALL_ORDER_PUBLIC_KEY)
    return key


def is_valid_did_key(did: str) -> bool:
    try:
        decode_did_key(did)
    except DidKeyError:
        return False
    return True
