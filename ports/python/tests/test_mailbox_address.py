"""The secret long-term mailbox address (TRANSPORT.md §13.11), beyond the vectors.

The RFC 7748 known answer is pinned here independently of
``Spec/vectors/mailbox_address.json``.
"""

from __future__ import annotations

import pytest

from dayward import (
    Identity,
    MailboxAddressError,
    MailboxAddressReason,
    RelayPreflight,
    derive_envelope_key,
    derive_mailbox_address,
    derive_pair_id,
    mailbox_address_from_shared_secret,
)

RFC_ALICE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
RFC_BOB = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
RFC_SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
PAIR_ID = "0123456789abcdef" * 4
EXPECTED = "f9210a2fb18315868350c6f8ee555e30e8253908b368ed472b36a12a49dda7f7"


def _identity(agreement: bytes) -> Identity:
    return Identity.from_private_bytes(signing=bytes([7]) * 32, agreement=agreement)


def test_rfc7748_known_answer_from_both_sides() -> None:
    alice, bob = _identity(RFC_ALICE), _identity(RFC_BOB)
    from_alice = derive_mailbox_address(
        private_key=RFC_ALICE, peer_public_key=bob.agreement_public_key, pair_id=PAIR_ID
    )
    from_bob = derive_mailbox_address(
        private_key=RFC_BOB, peer_public_key=alice.agreement_public_key, pair_id=PAIR_ID
    )
    assert from_alice == from_bob == EXPECTED
    assert mailbox_address_from_shared_secret(RFC_SHARED, PAIR_ID) == EXPECTED


def test_symmetric_and_preflight_shaped_for_fresh_keys() -> None:
    for _ in range(16):
        a, b = Identity.generate(), Identity.generate()
        pair_id = derive_pair_id(a.did, b.did)
        x = derive_mailbox_address(
            private_key=a.agreement_private_bytes, peer_public_key=b.agreement_public_key, pair_id=pair_id
        )
        y = derive_mailbox_address(
            private_key=b.agreement_private_bytes, peer_public_key=a.agreement_public_key, pair_id=pair_id
        )
        assert x == y != pair_id
        RelayPreflight.check_pair_id(x)


def test_key_and_pair_id_sensitivity_and_separation_from_the_envelope_key() -> None:
    other = Identity.generate()
    bob = _identity(RFC_BOB)
    base = derive_mailbox_address(private_key=RFC_ALICE, peer_public_key=bob.agreement_public_key, pair_id=PAIR_ID)
    assert base != derive_mailbox_address(
        private_key=RFC_ALICE, peer_public_key=other.agreement_public_key, pair_id=PAIR_ID
    )
    assert base != derive_mailbox_address(
        private_key=other.agreement_private_bytes, peer_public_key=bob.agreement_public_key, pair_id=PAIR_ID
    )
    assert base != mailbox_address_from_shared_secret(RFC_SHARED, "fedcba9876543210" * 4)
    envelope_key = derive_envelope_key(
        private_key=RFC_ALICE, peer_public_key=bob.agreement_public_key, pair_id=PAIR_ID
    )
    assert envelope_key.hex() != base


@pytest.mark.parametrize(
    "pair_id",
    ["", PAIR_ID.upper(), PAIR_ID[:-1], PAIR_ID + "0", PAIR_ID + "\n", PAIR_ID[:-1] + "g",
     PAIR_ID[:-1] + "١", "dayward/mailbox-address/v1|" + PAIR_ID],
)
def test_malformed_pair_id_is_refused_before_key_agreement(pair_id: str) -> None:
    with pytest.raises(MailboxAddressError) as raised:
        # A degenerate key too: the pairId check must come first.
        derive_mailbox_address(private_key=RFC_ALICE, peer_public_key=bytes(32), pair_id=pair_id)
    assert raised.value.reason is MailboxAddressReason.INVALID_PAIR_ID
    with pytest.raises(MailboxAddressError) as raised:
        mailbox_address_from_shared_secret(bytes(32), pair_id)
    assert raised.value.reason is MailboxAddressReason.INVALID_PAIR_ID


@pytest.mark.parametrize("secret", [bytes(32), b""])
def test_zero_or_empty_secret_is_refused(secret: bytes) -> None:
    with pytest.raises(MailboxAddressError) as raised:
        mailbox_address_from_shared_secret(secret, PAIR_ID)
    assert raised.value.reason is MailboxAddressReason.DEGENERATE_AGREEMENT_KEY


@pytest.mark.parametrize("point", [bytes(32), bytes([1]) + bytes(31)])
def test_low_order_peer_key_is_refused(point: bytes) -> None:
    with pytest.raises(MailboxAddressError) as raised:
        derive_mailbox_address(private_key=RFC_ALICE, peer_public_key=point, pair_id=PAIR_ID)
    assert raised.value.reason is MailboxAddressReason.DEGENERATE_AGREEMENT_KEY
