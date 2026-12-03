"""One-scan boundaries not covered by the original 26 vectors."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from dayward import Identity
from dayward._base64 import b64url_encode
from dayward.canonical import decode_json
from dayward.errors import DaywardError
from dayward.key_confirmation import (
    ConfirmationLeg,
    RoleSlots,
    confirmation_tag,
    verify_confirmation_tag,
)
from dayward.one_scan import (
    OneScanFirstContactMessage,
    OneScanInvite,
    OneScanLockReceipt,
    check_invite_freshness,
    decode_qr,
    effective_deadline,
    encode_qr,
)


def identities():
    return Identity.generate(), Identity.generate()


def invite(a):
    return OneScanInvite(
        initiator_display_name="Alice",
        capability="ab" * 16,
        initiator_did=a.did,
        initiator_agreement_public_key=a.agreement_public_key,
        session_id="session",
        expires_at=datetime(2026, 12, 1, tzinfo=UTC),
        initiator_pq_signing_key_commitment=a.pq_signing_key_commitment,
    )


def test_qr_retains_transmitted_bytes_and_rejects_ambiguous_json():
    a, _ = identities()
    v = invite(a)
    raw = json.dumps(decode_json(v.to_canonical_bytes()), indent=2).encode()
    parsed, scanned = decode_qr("rdv1p:" + b64url_encode(raw))
    assert parsed == v and scanned == raw and scanned != v.to_canonical_bytes()
    assert decode_qr(encode_qr(v))[0] == v
    duplicate = b'{"session_id":"evil",' + raw[1:]
    with pytest.raises(DaywardError):
        decode_qr("rdv1p:" + b64url_encode(duplicate))
    with pytest.raises(DaywardError):
        decode_qr("rdv1p:" + "A" * 8192)
    with pytest.raises(DaywardError):
        replace(v, capability=v.capability.upper())


def test_expiry_boundary_and_lifetime_clamp():
    now = datetime(2026, 11, 13, tzinfo=UTC)
    check_invite_freshness(now, now=now)
    with pytest.raises(DaywardError):
        check_invite_freshness(now, now=now + timedelta(microseconds=1))
    assert effective_deadline(
        now + timedelta(days=1), now=now, max_lifetime=timedelta(minutes=5)
    ) == now + timedelta(minutes=5)
    with pytest.raises(ValueError):
        effective_deadline(now, now=now, max_lifetime=timedelta(0))


def test_receipt_tag_cannot_be_reused_as_consent_or_for_another_deposit():
    a, b = identities()
    slots = RoleSlots(a.did, a.agreement_public_key, b.did, b.agreement_public_key)
    args = {
        "session_id": "session",
        "binding_hash": "ab" * 32,
        "slots": slots,
        "my_agreement_private_key": a.agreement_private_bytes,
        "peer_agreement_public_key": b.agreement_public_key,
    }
    receipt_tag = confirmation_tag(leg=ConfirmationLeg.ONE_SCAN_RECEIPT, **args)
    receipt = OneScanLockReceipt("session", "ab" * 32, receipt_tag)
    assert OneScanLockReceipt.from_canonical_bytes(receipt.to_canonical_bytes()) == receipt
    for leg in [
        ConfirmationLeg.ONE_SCAN_CLAIM,
        ConfirmationLeg.ONE_SCAN_DECLINE,
        ConfirmationLeg.CHECK_CODE,
    ]:
        with pytest.raises(DaywardError):
            verify_confirmation_tag(receipt_tag, leg=leg, **args)
    with pytest.raises(DaywardError):
        verify_confirmation_tag(
            receipt_tag, leg=ConfirmationLeg.ONE_SCAN_RECEIPT, **dict(args, binding_hash="cd" * 32)
        )
    for sid in ["\u200b", "session\u202e"]:
        with pytest.raises(DaywardError):
            confirmation_tag(leg=ConfirmationLeg.ONE_SCAN_RECEIPT, **dict(args, session_id=sid))


def test_first_contact_is_authenticated_and_binds_signed_bytes_only():
    a, b = identities()
    message = OneScanFirstContactMessage.seal(
        b"hello",
        sender=b,
        recipient_agreement_public_key=a.agreement_public_key,
        recipient_did=a.did,
        mid=invite(a).mailbox_id,
    )
    raw = message.to_canonical_bytes()
    rewritten = json.dumps(decode_json(raw), indent=2).encode()
    decoded = OneScanFirstContactMessage.from_canonical_bytes(rewritten)
    assert decoded.deposit_binding_hash() == message.deposit_binding_hash()
    args = {
        "recipient_agreement_private_key": a.agreement_private_bytes,
        "mid": invite(a).mailbox_id,
        "expected_recipient_did": a.did,
    }
    assert decoded.open_first_contact(**args) == (b"hello", b.did)
    with pytest.raises(DaywardError):
        decoded.open_first_contact(**dict(args, expected_recipient_did=b.did))
    with pytest.raises(DaywardError):
        replace(decoded, sender_agreement_public_key=a.agreement_public_key).open_first_contact(
            **args
        )
    # The composite signature verifies only under the sender's own ML-DSA-65 key.
    with pytest.raises(DaywardError):
        replace(decoded, sender_pq_signing_public_key=a.pq_signing_public_key).open_first_contact(
            **args
        )
