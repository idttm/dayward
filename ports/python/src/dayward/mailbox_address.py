"""The secret long-term mailbox address of an active pair (TRANSPORT.md §13.11).

    Z       = X25519(my agreement private key, peer agreement public key)
    address = HEX(HKDF-SHA256(IKM = Z,
                              salt = UTF8("rendezvous-v1"),
                              info = UTF8("dayward/mailbox-address/v1|" ‖ pair_id),
                              L = 32))

Why it exists: ``pair_id`` is a hash of the two *public* DIDs, so anyone who saw
both — whoever photographed a one-scan QR code, or saw both connect links — can
compute it.  A long-term mailbox addressed by ``pair_id`` can then be filled by
that onlooker until real sends are refused.  The address mixes in the X25519
shared secret, which only the two agreement private keys can produce.

Three rules a port must not soften:

* The ``pair_id`` must be exactly 64 lowercase hex characters, checked **before**
  key agreement — ``re.fullmatch``, never ``re.match`` with ``$``, which also
  matches before a trailing newline.
* An all-zero shared secret is refused, never turned into an address (HKDF over
  zeros is computable by anyone who knows the ``pair_id``).
* The address replaces ``pair_id`` **only** as the relay mailbox id of an active
  pair (and any relay route keyed by that id).  The envelope's ``pair_id`` field,
  the envelope key's HKDF info, dedupe and consent keep the ``pair_id``.  The
  one-scan deposit mailbox keeps :func:`dayward.one_scan.derive_mailbox`.

Both peers must use the same rule: a peer that still addresses the long-term
mailbox by ``pair_id`` and one that uses this address never see each other.
"""

from __future__ import annotations

import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .envelope import HKDF_SALT
from .errors import MailboxAddressError, MailboxAddressReason

__all__ = [
    "MAILBOX_ADDRESS_INFO_PREFIX",
    "derive_mailbox_address",
    "mailbox_address_from_shared_secret",
]

#: The fixed head of the HKDF info; the ``pair_id`` follows it with no framing.
MAILBOX_ADDRESS_INFO_PREFIX = "dayward/mailbox-address/v1|"

_PAIR_ID = re.compile(r"[a-f0-9]{64}")


def _check_pair_id(pair_id: str) -> None:
    if not isinstance(pair_id, str) or _PAIR_ID.fullmatch(pair_id) is None:
        raise MailboxAddressError(MailboxAddressReason.INVALID_PAIR_ID)


def mailbox_address_from_shared_secret(shared_secret: bytes, pair_id: str) -> str:
    """The address from an already-computed X25519 output.

    Raises :class:`MailboxAddressError` (``invalid_pair_id`` first, then
    ``degenerate_agreement_key`` for an empty or all-zero secret).
    """
    _check_pair_id(pair_id)
    accumulator = 0
    for byte in shared_secret:
        accumulator |= byte
    if accumulator == 0:
        raise MailboxAddressError(MailboxAddressReason.DEGENERATE_AGREEMENT_KEY)
    return (
        HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=HKDF_SALT,
            info=(MAILBOX_ADDRESS_INFO_PREFIX + pair_id).encode("utf-8"),
        )
        .derive(bytes(shared_secret))
        .hex()
    )


def derive_mailbox_address(*, private_key: bytes, peer_public_key: bytes, pair_id: str) -> str:
    """The long-term mailbox address of the pair ``pair_id``.

    ``peer_public_key`` must come from your own verified record of the pair (the
    key the handshake confirmed), never from message metadata.  Both peers get
    the same 64-character lowercase hex string.

    Raises :class:`MailboxAddressError`: ``invalid_pair_id`` before any key
    agreement, ``degenerate_agreement_key`` when key agreement refuses the peer
    key or yields an all-zero secret.
    """
    _check_pair_id(pair_id)
    if len(private_key) != 32 or len(peer_public_key) != 32:
        raise MailboxAddressError(MailboxAddressReason.DEGENERATE_AGREEMENT_KEY)
    try:
        shared = X25519PrivateKey.from_private_bytes(private_key).exchange(
            X25519PublicKey.from_public_bytes(peer_public_key)
        )
    except (ValueError, TypeError) as exc:
        # ``cryptography`` refuses a low-order peer key here rather than
        # returning zeros; other backends return zeros and reach the check below.
        raise MailboxAddressError(MailboxAddressReason.DEGENERATE_AGREEMENT_KEY) from exc
    return mailbox_address_from_shared_secret(shared, pair_id)
