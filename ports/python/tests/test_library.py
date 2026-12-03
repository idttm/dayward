"""The library used the way a consumer uses it, plus the regressions the spec asks for.

The vectors are all open-only or verify-only (a fresh AEAD nonce and a hedged
Ed25519 signature are not reproducible), so nothing in ``Spec/vectors`` exercises
*sealing* or *signing* at all.  That half lives here.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from dayward import (
    BodyType,
    ConfirmationLeg,
    ConnectRequest,
    ConnectError,
    EnvelopeError,
    EnvelopeReason,
    Identity,
    Intent,
    JWSPurpose,
    KeyConfirmationError,
    KeyConfirmationReason,
    LinkKind,
    ListResponse,
    MessageHeader,
    ProtocolMessage,
    Proposal,
    RoleSlots,
    SealedEnvelope,
    SignedEnvelope,
    TimeSlot,
    build_invite_link,
    build_connect_link,
    confirmation_key,
    confirmation_tag,
    derive_envelope_key,
    derive_pair_id,
    encode_canonical,
    is_canonical_ed25519_public_key,
    is_canonical_x25519_public_key,
    open_signed_envelope,
    parse_link,
    seal_signed_envelope,
    verify_confirmation_tag,
)
from dayward.connect import check_freshness, jws_digest, role_slots_for_produce
from dayward.relay import AppendRequest


@pytest.fixture()
def pair() -> tuple[Identity, Identity, str]:
    alice, bob = Identity.generate(), Identity.generate()
    return alice, bob, derive_pair_id(alice.did, bob.did)


SECRET = bytes(range(1, 33))


# --------------------------------------------------------------------------- envelope


def test_seal_open_round_trip(pair: tuple[Identity, Identity, str]) -> None:
    alice, bob, pair_id = pair
    signed = seal_signed_envelope(
        b"hello",
        signing_key=alice.composite_signing_key,
        pair_secret=SECRET,
        sender_did=alice.did,
        recipient_did=bob.did,
        pair_id=pair_id,
    )
    envelope, plaintext = open_signed_envelope(
        SignedEnvelope.from_canonical_bytes(signed.to_canonical_bytes()),
        peer_verifying_key=alice.composite_verifying_key,
        pair_secret=SECRET,
        pair_id=pair_id,
        expected_recipient_did=bob.did,
    )
    assert plaintext == b"hello"
    assert envelope.sender_did == alice.did


def test_strip_and_re_sign_is_rejected(pair: tuple[Identity, Identity, str]) -> None:
    """§7.5 step 2: a valid signature by the wrong party must not open.

    Mallory intercepts, strips the signature, re-signs the identical SealedEnvelope
    bytes with her own composite key, and passes it on.  Without the
    sender-binding check the envelope opens and is attributed to Alice.
    """
    alice, bob, pair_id = pair
    mallory = Identity.generate()
    signed = seal_signed_envelope(
        b"hello",
        signing_key=alice.composite_signing_key,
        pair_secret=SECRET,
        sender_did=alice.did,
        recipient_did=bob.did,
        pair_id=pair_id,
    )
    from dayward.jws import peek_payload, sign_compact

    sealed_bytes = peek_payload(signed.jws, JWSPurpose.ENVELOPE)
    forged = SignedEnvelope(
        jws=sign_compact(sealed_bytes, JWSPurpose.ENVELOPE, mallory.composite_signing_key)
    )
    with pytest.raises(EnvelopeError) as caught:
        open_signed_envelope(
            forged,
            peer_verifying_key=mallory.composite_verifying_key,
            pair_secret=SECRET,
            pair_id=pair_id,
        )
    assert caught.value.reason is EnvelopeReason.SENDER_BINDING_MISMATCH


def test_envelope_key_and_confirmation_key_differ(pair: tuple[Identity, Identity, str]) -> None:
    """Independent keys: the PairSecret envelope key, the PairSecret ack key, the
    bootstrap (X25519) envelope key and the X25519 confirmation key."""
    from dayward import derive_bootstrap_envelope_key
    from dayward.key_confirmation import pair_secret_confirmation_key

    alice, bob, pair_id = pair
    keys = {
        derive_envelope_key(pair_secret=SECRET, pair_id=pair_id),
        pair_secret_confirmation_key(pair_secret=SECRET, session_id=pair_id),
        derive_bootstrap_envelope_key(
            private_key=alice.agreement_private_bytes,
            peer_public_key=bob.agreement_public_key,
            pair_id=pair_id,
        ),
        confirmation_key(
            my_agreement_private_key=alice.agreement_private_bytes,
            peer_agreement_public_key=bob.agreement_public_key,
            session_id=pair_id,
        ),
    }
    assert len(keys) == 4


# --------------------------------------------------------------------------- the two traps


def test_ed25519_masks_bit_255_and_x25519_does_not() -> None:
    """The pair of rules that look alike and are inverses.

    ``y = p - 1`` with the sign bit set is a legal Ed25519 encoding (bit 255 is
    the low bit of x) and an illegal X25519 one (there is no sign bit to carry,
    and the value must be reduced).
    """
    y = (1 << 255) - 20  # p - 1
    canonical = y.to_bytes(32, "little")
    with_sign_bit = bytearray(canonical)
    with_sign_bit[31] |= 0x80

    assert is_canonical_ed25519_public_key(canonical)
    assert is_canonical_ed25519_public_key(bytes(with_sign_bit))  # masked, then compared
    assert is_canonical_x25519_public_key(canonical)
    assert not is_canonical_x25519_public_key(bytes(with_sign_bit))  # NOT masked


def test_role_slots_reject_a_peer_did_in_your_own_slot() -> None:
    """§8.5.4 asks for exactly this regression test.

    A device that fills its own role slot from the message in hand — a peer's DID
    where its own belongs — produces a tag the honest peer will not accept.  In a
    two-party honest test sender and role coincide, so nothing else catches it.
    """
    alice, bob = Identity.generate(), Identity.generate()
    session_id = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
    binding_hash = "ab" * 32
    mallory = Identity.generate()

    honest = role_slots_for_produce(
        my_did=bob.did,
        my_agreement_public_key=bob.agreement_public_key,
        peer_did=alice.did,
        peer_agreement_public_key=alice.agreement_public_key,
        i_am_initiator=False,
    )
    tag = confirmation_tag(
        leg=ConfirmationLeg.ACCEPT,
        session_id=session_id,
        binding_hash=binding_hash,
        slots=honest,
        my_agreement_private_key=bob.agreement_private_bytes,
        peer_agreement_public_key=alice.agreement_public_key,
    )

    # Alice verifies with slot 6 sourced from a relaying attacker instead of the
    # party she is actually talking to.
    substituted = RoleSlots(
        initiator_did=alice.did,
        initiator_agreement_public_key=alice.agreement_public_key,
        responder_did=mallory.did,
        responder_agreement_public_key=bob.agreement_public_key,
    )
    with pytest.raises(KeyConfirmationError) as caught:
        verify_confirmation_tag(
            tag,
            leg=ConfirmationLeg.ACCEPT,
            session_id=session_id,
            binding_hash=binding_hash,
            slots=substituted,
            my_agreement_private_key=alice.agreement_private_bytes,
            peer_agreement_public_key=bob.agreement_public_key,
        )
    assert caught.value.reason is KeyConfirmationReason.TAG_MISMATCH


def test_both_sides_compute_the_same_tag() -> None:
    """The role-keyed transcript is identical from both directions — the whole point."""
    alice, bob = Identity.generate(), Identity.generate()
    slots = RoleSlots(
        initiator_did=alice.did,
        initiator_agreement_public_key=alice.agreement_public_key,
        responder_did=bob.did,
        responder_agreement_public_key=bob.agreement_public_key,
    )
    common = {
        "leg": ConfirmationLeg.ACCEPT,
        "session_id": "s-1",
        "binding_hash": "cd" * 32,
        "slots": slots,
    }
    from_bob = confirmation_tag(
        **common,
        my_agreement_private_key=bob.agreement_private_bytes,
        peer_agreement_public_key=alice.agreement_public_key,
    )
    from_alice = confirmation_tag(
        **common,
        my_agreement_private_key=alice.agreement_private_bytes,
        peer_agreement_public_key=bob.agreement_public_key,
    )
    assert from_bob == from_alice


# --------------------------------------------------------------------------- encoding


def test_canonical_encoder_escapes_the_solidus_and_the_relay_encoder_does_not() -> None:
    """Two encoders, two conventions.  Mixing them changes signed bytes."""
    assert encode_canonical({"a": "x/y"}) == b'{"a":"x\\/y"}'
    assert AppendRequest(message_id="m", body="x/y").to_json_bytes() == b'{"body":"x/y","messageId":"m"}'


def test_absent_optional_is_omitted_not_nulled() -> None:
    header = MessageHeader(
        context_id="ctx", message_id="m-1", sent_at=datetime(2026, 8, 2, 12, 34, 56, tzinfo=UTC)
    )
    assert b"causation_id" not in header.to_canonical_bytes()


# --------------------------------------------------------------------------- links


def test_invite_link_round_trip() -> None:
    start = datetime(2026, 8, 2, 12, 34, 56, tzinfo=UTC)
    message = ProtocolMessage(
        header=MessageHeader(context_id="ctx-1", message_id="m-1", sent_at=start),
        intent=Intent.MEET_INVITE_V1,
        body_type=BodyType.PROPOSAL,
        body=Proposal(
            proposal_id="p-1",
            slots=(TimeSlot(start=start, end=start + timedelta(hours=1)),),
            title="Coffee",
        ),
    )
    url = build_invite_link(context_id="ctx-1", payload=message.to_canonical_bytes())
    link = parse_link(url)
    assert link.kind is LinkKind.INVITE
    decoded = link.decode_payload()
    assert isinstance(decoded, ProtocolMessage)
    assert decoded.to_canonical_bytes() == message.to_canonical_bytes()


def test_invite_link_rejects_a_relabelled_path_segment() -> None:
    """§14.6: the path segment is display-only, but the two MUST NOT disagree."""
    start = datetime(2026, 8, 2, 12, 34, 56, tzinfo=UTC)
    message = ProtocolMessage(
        header=MessageHeader(context_id="ctx-1", message_id="m-1", sent_at=start),
        intent=Intent.MEET_INVITE_V1,
        body_type=BodyType.PROPOSAL,
        body=Proposal(
            proposal_id="p-1",
            slots=(TimeSlot(start=start, end=start + timedelta(hours=1)),),
            title="Coffee",
        ),
    )
    url = build_invite_link(context_id="ctx-2", payload=message.to_canonical_bytes())
    from dayward import LinkError, LinkReason

    with pytest.raises(LinkError) as caught:
        parse_link(url).decode_payload()
    assert caught.value.reason is LinkReason.CONTEXT_ID_MISMATCH


def test_duplicate_json_members_are_rejected_at_every_wire_boundary() -> None:
    from dayward.errors import CanonicalJSONError, LinkError

    duplicate_payloads = (
        b'{"a":1,"a":2}',
        b'{"a":1,"\\u0061":2}',
        b'{"outer":{"x":1,"\\u0078":2}}',
    )
    for payload in duplicate_payloads:
        with pytest.raises(CanonicalJSONError):
            ConnectRequest.from_canonical_bytes(payload)
        with pytest.raises(CanonicalJSONError):
            SealedEnvelope.from_canonical_bytes(payload)
        with pytest.raises(CanonicalJSONError):
            ProtocolMessage.from_canonical_bytes(payload)
        with pytest.raises(CanonicalJSONError):
            ListResponse.from_json(payload)

        invite = build_invite_link(context_id="ctx-1", payload=payload)
        with pytest.raises(LinkError):
            parse_link(invite).decode_payload()

        from dayward.jws import sign_compact

        connect = build_connect_link(
            kind=LinkKind.CONNECT_REQUEST,
            session_id="123e4567-e89b-12d3-a456-426614174000",
            compact_jws=sign_compact(
                payload, JWSPurpose.CONNECT_REQUEST, Identity.generate().signing_key
            ),
        )
        with pytest.raises(LinkError):
            parse_link(connect).decode_payload()


# --------------------------------------------------------------------------- connect helpers


def test_jws_digest_is_over_the_transmitted_string() -> None:
    from hashlib import sha256

    compact = "eyJhbGciOiJFZERTQSJ9.e30.AA"
    assert jws_digest(compact) == sha256(compact.encode()).hexdigest()


def test_freshness_boundaries_are_inclusive() -> None:
    now = datetime(2026, 8, 2, 12, 0, 0, tzinfo=UTC)
    check_freshness(now - timedelta(hours=72), now=now)  # exactly at max age: fine
    check_freshness(now + timedelta(minutes=5), now=now)  # exactly at tolerance: fine
    with pytest.raises(ConnectError):
        check_freshness(now - timedelta(hours=72, seconds=1), now=now)
    with pytest.raises(ConnectError):
        check_freshness(now + timedelta(minutes=5, seconds=1), now=now)


# --------------------------------------------------------------------------- pair id


def test_pair_id_is_symmetric(pair: tuple[Identity, Identity, str]) -> None:
    alice, bob, pair_id = pair
    assert derive_pair_id(bob.did, alice.did) == pair_id
    assert len(pair_id) == 64


def test_sealed_envelope_rejects_a_bad_did() -> None:
    with pytest.raises(Exception):
        SealedEnvelope(sealed=b"x" * 40, sender_did="alice", recipient_did="bob", pair_id="a" * 64)
