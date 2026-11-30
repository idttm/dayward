"""``pairId`` derivation (PROTOCOL.md §4).

    pairId = HEX(SHA256(UTF8(sorted[0] ‖ "|" ‖ sorted[1])))

Sorting the two DIDs is what makes the value symmetric: both devices compute the
same string with no negotiation.  The ``|`` join is ambiguous over arbitrary
strings — ``derive("a|b", "c")`` and ``derive("a", "b|c")`` collide — and it is
frozen anyway, because ``pairId`` is an HKDF input, a dedupe key and a persisted
key.  The ambiguity is closed by *validating the inputs*: the base58btc alphabet
contains no ``|`` at all, so two well-formed ``did:key`` strings can never
produce a colliding preimage.

Use :func:`derive_pair_id`.  :func:`derive_pair_id_unchecked` exists only so the
frozen hash stays available for fixtures and migration checks.
"""

from __future__ import annotations

import hashlib

from .did_key import decode_did_key
from .errors import DidKeyError, PairIdError, PairIdReason

__all__ = ["derive_pair_id", "derive_pair_id_unchecked", "pair_id_preimage"]


def pair_id_preimage(did_a: str, did_b: str) -> bytes:
    first, second = sorted([did_a, did_b], key=lambda did: did.encode("utf-8"))
    return f"{first}|{second}".encode("utf-8")


def derive_pair_id_unchecked(did_a: str, did_b: str) -> str:
    """The frozen hash, with no input validation.  Prefer :func:`derive_pair_id`."""
    return hashlib.sha256(pair_id_preimage(did_a, did_b)).hexdigest()


def derive_pair_id(did_a: str, did_b: str) -> str:
    """Validate both DIDs, then derive.  Raises :class:`PairIdError`."""
    for did in (did_a, did_b):
        try:
            decode_did_key(did)
        except DidKeyError as exc:
            raise PairIdError(PairIdReason.INVALID_DID, cause=exc) from exc
    return derive_pair_id_unchecked(did_a, did_b)
