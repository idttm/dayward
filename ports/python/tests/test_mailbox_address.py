"""The secret long-term mailbox address (TRANSPORT.md §13.11, wire 0.2), beyond the vectors.

Since wire 0.2 the address is keyed from the pair's hybrid ``PairSecret``:
``HEX(HKDF-SHA256(PairSecret, salt "dayward-v2", info "dayward/mailbox-address/v2|" ‖ pair_id))``.
The known answer is recomputed here with ``cryptography``'s HKDF directly, independently
of the library's own derivation.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from dayward import (
    MailboxAddressError,
    MailboxAddressReason,
    PairSecretError,
    PairSecretReason,
    RelayPreflight,
    derive_envelope_key,
    derive_mailbox_address,
)

SECRET = bytes(range(32))
PAIR_ID = "0123456789abcdef" * 4
# Spec/vectors/mailbox_address.json, accept_counting_pair_secret.
EXPECTED = "b6f966c210c6fbce1e8694b6828efea7bc19ad3ca9a0129f3c2f07050c7a0cfd"


def test_known_answer_matches_an_independent_hkdf() -> None:
    independent = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"dayward-v2",
        info=b"dayward/mailbox-address/v2|" + PAIR_ID.encode(),
    ).derive(SECRET)
    assert independent.hex() == EXPECTED
    assert derive_mailbox_address(pair_secret=SECRET, pair_id=PAIR_ID) == EXPECTED
    RelayPreflight.check_pair_id(EXPECTED)


def test_secret_and_pair_id_sensitivity_and_separation_from_the_envelope_key() -> None:
    base = derive_mailbox_address(pair_secret=SECRET, pair_id=PAIR_ID)
    assert base != derive_mailbox_address(pair_secret=bytes(range(1, 33)), pair_id=PAIR_ID)
    assert base != derive_mailbox_address(pair_secret=SECRET, pair_id="fedcba9876543210" * 4)
    assert derive_envelope_key(pair_secret=SECRET, pair_id=PAIR_ID).hex() != base


@pytest.mark.parametrize(
    "pair_id",
    ["", PAIR_ID.upper(), PAIR_ID[:-1], PAIR_ID + "0", PAIR_ID + "\n", PAIR_ID[:-1] + "g",
     PAIR_ID[:-1] + "١", "dayward/mailbox-address/v2|" + PAIR_ID],
)
def test_malformed_pair_id_is_refused_before_the_secret_is_looked_at(pair_id: str) -> None:
    with pytest.raises(MailboxAddressError) as raised:
        # A degenerate secret too: the pairId check must come first.
        derive_mailbox_address(pair_secret=bytes(32), pair_id=pair_id)
    assert raised.value.reason is MailboxAddressReason.INVALID_PAIR_ID


@pytest.mark.parametrize(
    ("secret", "reason"),
    [
        (b"", PairSecretReason.INVALID_PAIR_SECRET_LENGTH),
        (bytes(31), PairSecretReason.INVALID_PAIR_SECRET_LENGTH),
        (bytes(33), PairSecretReason.INVALID_PAIR_SECRET_LENGTH),
        (bytes(32), PairSecretReason.DEGENERATE_PAIR_SECRET),
    ],
)
def test_bad_pair_secret_is_refused(secret: bytes, reason: PairSecretReason) -> None:
    with pytest.raises(PairSecretError) as raised:
        derive_mailbox_address(pair_secret=secret, pair_id=PAIR_ID)
    assert raised.value.reason is reason
