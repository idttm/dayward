"""The secret long-term mailbox address of an active pair (TRANSPORT.md §13.11, wire 0.2).

    address = HEX(HKDF-SHA256(IKM  = PairSecret,
                              salt = UTF8("dayward-v2"),
                              info = UTF8("dayward/mailbox-address/v2|" ‖ pair_id),
                              L = 32))

Why it exists: ``pair_id`` is a hash of the two *public* DIDs, so anyone who saw
both — whoever photographed a one-scan QR code, or saw both connect links — can
compute it.  A long-term mailbox addressed by ``pair_id`` can then be filled by
that onlooker until real sends are refused.  The address is keyed from the
pair's hybrid ``PairSecret``, which only the two devices hold.  (Dayward 0.6
keyed it from raw X25519 with salt ``rendezvous-v1`` and a ``…/v1|`` label; that
form is retired with wire 0.1.)

Rules a port must not soften:

* The ``pair_id`` must be exactly 64 lowercase hex characters, checked **first**
  — ``re.fullmatch``, never ``re.match`` with ``$``, which also matches before a
  trailing newline.
* The secret is a :class:`dayward.pair_secret.PairSecret`: exactly 32 bytes
  (``invalid_pair_secret_length``) and never all zero.  The all-zero / low-order
  ``Z`` check now lives where the PairSecret is derived (PROTOCOL.md §8.9).
* The address replaces ``pair_id`` **only** as the relay mailbox id of an active
  pair (and any relay route keyed by that id).  The envelope's ``pair_id`` field,
  the envelope key's HKDF info, dedupe and consent keep the ``pair_id``.  The
  one-scan bootstrap mailbox keeps :func:`dayward.one_scan.derive_mailbox`.

Both peers must use the same rule: a peer that still addresses the long-term
mailbox by ``pair_id`` and one that uses this address never see each other.
"""

from __future__ import annotations

import re

from .errors import MailboxAddressError, MailboxAddressReason
from .pair_secret import PairSecret, derive_v2_key

__all__ = [
    "MAILBOX_ADDRESS_INFO_PREFIX",
    "derive_mailbox_address",
]

#: The fixed head of the HKDF info; the ``pair_id`` follows it with no framing.
MAILBOX_ADDRESS_INFO_PREFIX = "dayward/mailbox-address/v2|"

_PAIR_ID = re.compile(r"[a-f0-9]{64}")


def _check_pair_id(pair_id: str) -> None:
    if not isinstance(pair_id, str) or _PAIR_ID.fullmatch(pair_id) is None:
        raise MailboxAddressError(MailboxAddressReason.INVALID_PAIR_ID)


def derive_mailbox_address(*, pair_secret: PairSecret | bytes, pair_id: str) -> str:
    """The long-term mailbox address of the pair ``pair_id``.

    ``pair_secret`` comes from your own record of the pair.  Both peers get the
    same 64-character lowercase hex string.  Raises :class:`MailboxAddressError`
    (``invalid_pair_id``, checked first) or :class:`dayward.errors.PairSecretError`
    (``invalid_pair_secret_length``, ``degenerate_pair_secret``).
    """
    _check_pair_id(pair_id)
    secret = PairSecret.coerce(pair_secret)
    return derive_v2_key(secret, (MAILBOX_ADDRESS_INFO_PREFIX + pair_id).encode("ascii")).hex()
