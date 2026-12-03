"""The 0.7 spec pass: flow-level rules that have no vector (port_change_list items 1–12).

PROTOCOL.md §8.2, §8.6, §8.9, §8.11; TRANSPORT.md §13.10.3, §14.3, §14.4.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from dayward import (
    CarrierPost,
    ConnectFlowError,
    ConnectFlowReason,
    Identity,
    LinkError,
    LinkKind,
    LinkReason,
    OneScanError,
    OneScanReason,
    WireFormatError,
    WireReason,
    XWingPrivateKey,
    build_connect_link,
    complete_as_responder,
    make_accept,
    make_ack,
    make_request,
    open_connect_link,
    parse_link,
)
from dayward import one_scan as os_
from dayward._grapheme import grapheme_clusters
from dayward.connect import check_freshness
from dayward.errors import ConnectError, ConnectReason, PQError, PQReason
from dayward.links import LINK_HOST, MAX_CONNECT_LINK_UTF8_BYTES
from dayward.pq import (
    check_xwing_public_key,
    xwing_ciphertext_has_low_order_x25519_part,
    xwing_encapsulate,
    xwing_public_key_passes_modulus_check,
)
from dayward.wire import MAX_DISPLAY_NAME_UTF8_BYTES, truncate_display_name, validate_display_name

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
SESSION = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
FAMILY = "\U0001F468‍\U0001F469‍\U0001F467‍\U0001F466"  # 25 UTF-8 bytes, one cluster


class Relay:
    def __init__(self) -> None:
        self.mailboxes: defaultdict[str, list[str]] = defaultdict(list)

    def post(self, post: CarrierPost) -> None:
        self.mailboxes[post.mailbox].append(post.body)

    def fetch(self, mailbox: str) -> list[str]:
        return list(self.mailboxes.get(mailbox, []))


# --------------------------------------------------------------------------- display_name (§8.2)


def test_truncation_keeps_whole_grapheme_clusters_within_256_bytes() -> None:
    name = FAMILY * 20  # 500 bytes
    cut = truncate_display_name(name)
    assert len(cut.encode()) <= MAX_DISPLAY_NAME_UTF8_BYTES
    assert cut == FAMILY * 10  # 250 bytes: an eleventh family would be 275
    # A combining mark is never cut off its letter, a flag never split.
    accented = "a" * 255 + "é"
    assert truncate_display_name(accented) == "a" * 255
    flags = "\U0001F1FA\U0001F1F8" * 40  # 8 bytes per flag
    assert truncate_display_name(flags) == "\U0001F1FA\U0001F1F8" * 32
    # Short names are untouched; the result is always a prefix.
    assert truncate_display_name("Alice") == "Alice"
    assert name.startswith(cut)
    assert list(grapheme_clusters("é\U0001F1FA\U0001F1F8\U0001F1E9")) == [
        "é", "\U0001F1FA\U0001F1F8", "\U0001F1E9"
    ]


def test_a_receiver_refuses_257_bytes_as_invalid_display_name() -> None:
    assert validate_display_name("é" * 128) == "é" * 128  # 256 bytes, 128 scalars
    with pytest.raises(WireFormatError) as caught:
        validate_display_name("é" * 128 + "a")
    assert caught.value.reason is WireReason.INVALID_DISPLAY_NAME


def test_senders_truncate_before_building_connect_and_one_scan_messages() -> None:
    alice, bob = Identity.generate(), Identity.generate()
    long_name = FAMILY * 20
    request = make_request(alice, display_name=long_name, sent_at=NOW)
    leg1 = open_connect_link(request.link, LinkKind.CONNECT_REQUEST, now=NOW)
    assert leg1.body.display_name == FAMILY * 10
    accept = make_accept(bob, leg1, display_name=long_name, sent_at=NOW)
    leg2 = open_connect_link(accept.link, LinkKind.CONNECT_ACCEPT, now=NOW)
    assert leg2.body.display_name == FAMILY * 10
    shown = os_.make_invite(alice, display_name=long_name, session_id=SESSION, expires_at=NOW + timedelta(minutes=5))
    assert shown.invite.initiator_display_name == FAMILY * 10
    sent = os_.make_deposit(os_.scan_invite(shown.qr_text), bob, display_name=long_name)
    assert sent.deposit.responder_display_name == FAMILY * 10


# --------------------------------------------------------------------------- links (§14.3, §14.4)


def _link(path: str = "/connect/", fragment: str = "#j=e30.e30.AAAA", host: str = LINK_HOST) -> str:
    return f"https://{host}{path}{SESSION}{fragment}"


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://" + LINK_HOST + "/connect/" + SESSION + "#j=e30.e30.AAAA", LinkReason.WRONG_SCHEME),
        (_link().replace("#", " #"), LinkReason.INVALID_LINK),
        (_link(host="user@" + LINK_HOST), LinkReason.INVALID_LINK),
        (_link(host=LINK_HOST + ":443"), LinkReason.INVALID_LINK),
        (_link(fragment="?x=1#j=e30.e30.AAAA"), LinkReason.INVALID_LINK),
        (_link(path="/connect/%2e/"), LinkReason.INVALID_LINK),
        (_link(path="/connect/../connect/"), LinkReason.INVALID_LINK),
        (_link(host="other.example.com"), LinkReason.WRONG_HOST),
        ("https://" + LINK_HOST + "/elsewhere/" + SESSION + "#j=e30.e30.AAAA", LinkReason.UNSUPPORTED_PATH),
        (_link(fragment="#j=e30.e30." + "A" * 1600), LinkReason.LINK_TOO_LONG),
        ("https://" + LINK_HOST + "/connect/not-a-uuid#j=e30.e30.AAAA", LinkReason.INVALID_LINK),
        (_link(fragment=""), LinkReason.MISSING_FRAGMENT),
        (_link(fragment="#"), LinkReason.MISSING_FRAGMENT),
        (_link(fragment="#p=e30"), LinkReason.LEGACY_PROTOCOL),
        (_link(path="/connect-accept/", fragment="#p=e30"), LinkReason.LEGACY_PROTOCOL),
        (_link(path="/connect-ack/", fragment="#p=e30"), LinkReason.LEGACY_PROTOCOL),
        (_link(fragment="#j="), LinkReason.INVALID_FRAGMENT_PAYLOAD),
        (_link(fragment="#j=e30.e30"), LinkReason.INVALID_FRAGMENT_PAYLOAD),
        (_link(fragment="#x=e30.e30.AAAA"), LinkReason.INVALID_FRAGMENT_PAYLOAD),
    ],
)
def test_connect_link_parse_order_and_reasons(url: str, reason: LinkReason) -> None:
    with pytest.raises(LinkError) as caught:
        parse_link(url)
    assert caught.value.reason is reason


def test_the_builder_refuses_link_too_long_and_builds_at_the_cap() -> None:
    prefix = len(build_connect_link(kind=LinkKind.CONNECT_REQUEST, session_id=SESSION, compact_jws="e30.e30.A"))
    fill = "A" * (MAX_CONNECT_LINK_UTF8_BYTES - prefix + 1)
    at_cap = build_connect_link(kind=LinkKind.CONNECT_REQUEST, session_id=SESSION, compact_jws="e30.e30." + fill)
    assert len(at_cap.encode()) == MAX_CONNECT_LINK_UTF8_BYTES
    with pytest.raises(LinkError) as caught:
        build_connect_link(kind=LinkKind.CONNECT_REQUEST, session_id=SESSION, compact_jws="e30.e30." + fill + "A")
    assert caught.value.reason is LinkReason.LINK_TOO_LONG


def test_a_bad_signature_on_a_link_leg_is_proof_of_possession_failed() -> None:
    alice = Identity.generate()
    request = make_request(alice, display_name="Alice", sent_at=NOW)
    head, payload, signature = request.link.split("#j=")[1].split(".")
    flipped = ("B" if signature[0] != "B" else "C") + signature[1:]
    tampered = request.link.split("#j=")[0] + "#j=" + ".".join((head, payload, flipped))
    with pytest.raises(LinkError) as caught:
        open_connect_link(tampered, LinkKind.CONNECT_REQUEST, now=NOW)
    assert caught.value.reason is LinkReason.PROOF_OF_POSSESSION_FAILED


# --------------------------------------------------------------------------- connect flow (§8.6, §8.11)


def _connect(relay: Relay, alice: Identity, bob: Identity):
    request = make_request(alice, display_name="Alice", sent_at=NOW)
    leg1 = open_connect_link(request.link, LinkKind.CONNECT_REQUEST, now=NOW)
    accept = make_accept(bob, leg1, display_name="Bob", sent_at=NOW)
    relay.post(accept.carrier)
    leg2 = open_connect_link(accept.link, LinkKind.CONNECT_ACCEPT, now=NOW)
    return request, accept, leg2


def test_self_connect_and_self_ack_are_peer_mismatch() -> None:
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    leg1 = open_connect_link(request.link, LinkKind.CONNECT_REQUEST, now=NOW)
    with pytest.raises(ConnectFlowError) as caught:
        make_accept(alice, leg1, display_name="Alice", sent_at=NOW)
    assert caught.value.reason is ConnectFlowReason.PEER_MISMATCH
    # Leg 2 signed by the initiator itself.
    with pytest.raises(ConnectFlowError) as caught:
        make_ack(alice, request, replace(leg2, body=replace(leg2.body, signing_did=alice.did)), fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.PEER_MISMATCH
    # Leg 3 signed by the responder itself (recorded initiator = the responder).
    ack = make_ack(alice, request, leg2, fetch_carriers=relay.fetch)
    leg3 = open_connect_link(ack.link, LinkKind.CONNECT_ACK)
    self_ack = replace(leg3, body=replace(leg3.body, signing_did=bob.did))
    awaiting = replace(accept.awaiting, request=replace(accept.awaiting.request, signing_did=bob.did))
    with pytest.raises(ConnectFlowError) as caught:
        complete_as_responder(bob, awaiting, self_ack, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.PEER_MISMATCH


def test_key_confirmation_inside_the_connect_flow_is_tag_mismatch() -> None:
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    bad_accept = replace(leg2, body=replace(leg2.body, key_confirmation=bytes(32)))
    with pytest.raises(ConnectFlowError) as caught:
        make_ack(alice, request, bad_accept, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.TAG_MISMATCH
    ack = make_ack(alice, request, leg2, fetch_carriers=relay.fetch)
    relay.post(ack.carrier)
    leg3 = open_connect_link(ack.link, LinkKind.CONNECT_ACK)
    bad_ack = replace(leg3, body=replace(leg3.body, key_confirmation=bytes(32)))
    with pytest.raises(ConnectFlowError) as caught:
        complete_as_responder(bob, accept.awaiting, bad_ack, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.TAG_MISMATCH


def test_freshness_reasons_are_expired_and_sent_in_future() -> None:
    check_freshness(NOW - timedelta(minutes=10), now=NOW, max_age=timedelta(minutes=10))
    with pytest.raises(ConnectError) as caught:
        check_freshness(NOW - timedelta(minutes=11), now=NOW, max_age=timedelta(minutes=10))
    assert caught.value.reason is ConnectReason.EXPIRED
    with pytest.raises(ConnectError) as caught:
        check_freshness(NOW + timedelta(minutes=30), now=NOW, future_tolerance=timedelta(minutes=5))
    assert caught.value.reason is ConnectReason.SENT_IN_FUTURE
    os_.check_invite_freshness(NOW, now=NOW)
    with pytest.raises(ConnectError) as caught:
        os_.check_invite_freshness(NOW, now=NOW + timedelta(seconds=1))
    assert caught.value.reason is ConnectReason.EXPIRED


# --------------------------------------------------------------------------- one-scan (§13.10.3)


def _one_scan():
    alice, bob = Identity.generate(), Identity.generate()
    shown = os_.make_invite(alice, display_name="Alice", session_id=SESSION, expires_at=NOW + timedelta(minutes=5))
    scanned = os_.scan_invite(shown.qr_text)
    sent = os_.make_deposit(scanned, bob, display_name="Bob")
    received = os_.open_deposit(sent.body, shown=shown, initiator=alice)
    return alice, bob, shown, scanned, sent, received


def _reason(call, *args, **kwargs) -> OneScanReason:
    with pytest.raises(OneScanError) as caught:
        call(*args, **kwargs)
    return caught.value.reason


def test_the_scanner_cross_checks_the_wrapper_agreement_key() -> None:
    alice, bob, shown, scanned, sent, received = _one_scan()
    receipt = os_.make_lock_receipt(received, shown=shown, initiator=alice)
    other = Identity.generate().agreement_public_key
    swapped = replace(receipt, sender_agreement_public_key=other)
    assert _reason(os_.open_lock_receipt, swapped, scanned=scanned, responder=bob, sent=sent) is (
        OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH
    )
    _, pinned = os_.open_lock_receipt(receipt, scanned=scanned, responder=bob, sent=sent)
    confirm, _ = os_.make_confirm(received, shown=shown, initiator=alice)
    assert _reason(
        os_.open_confirm,
        replace(confirm, sender_agreement_public_key=other),
        scanned=scanned,
        responder=bob,
        sent=sent,
        pinned_pq_signing_public_key=pinned,
    ) is OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH


def _deposit_body(scanned, sender: Identity, **changes) -> os_.OneScanFirstContactMessage:
    """A deposit sealed and signed by ``sender`` with some fields changed."""
    honest = os_.make_deposit(scanned, sender, display_name="Bob").deposit
    deposit = replace(honest, **changes)
    return os_.OneScanFirstContactMessage.seal(
        deposit.to_canonical_bytes(),
        sender=sender,
        recipient_agreement_public_key=scanned.invite.initiator_agreement_public_key,
        recipient_did=scanned.invite.initiator_did,
        mid=scanned.mid,
    )


def test_the_shower_deposit_checks_in_order() -> None:
    alice, bob, shown, scanned, _, _ = _one_scan()
    mallory = Identity.generate()
    open_ = lambda body: _reason(os_.open_deposit, body, shown=shown, initiator=alice)  # noqa: E731
    assert open_(
        _deposit_body(scanned, bob, responder_agreement_public_key=mallory.agreement_public_key, responder_did=mallory.did)
    ) is OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH
    assert open_(_deposit_body(scanned, bob, responder_did=mallory.did)) is OneScanReason.RESPONDER_DID_MISMATCH
    assert open_(
        _deposit_body(scanned, bob, responder_pq_signing_public_key=mallory.pq_signing_public_key)
    ) is OneScanReason.PINNED_PQ_SIGNING_KEY_MISMATCH
    # Then session, then the QR hash, both before the tag (which these leave stale).
    assert open_(_deposit_body(scanned, bob, session_id="other-session")) is OneScanReason.SESSION_MISMATCH
    assert open_(_deposit_body(scanned, bob, qr_payload_hash="0" * 64)) is OneScanReason.QR_PAYLOAD_HASH_MISMATCH
    assert open_(_deposit_body(scanned, bob, key_confirmation=bytes(32))) is OneScanReason.TAG_MISMATCH


def test_the_shower_checks_a_scanner_decline_against_the_locked_deposit() -> None:
    alice, bob, shown, scanned, sent, received = _one_scan()
    decline = os_.make_scanner_decline(sent, scanned=scanned, responder=bob)
    assert os_.open_scanner_decline(decline, received=received, shown=shown, initiator=alice).session_id == SESSION
    other = Identity.generate().agreement_public_key
    assert _reason(
        os_.open_scanner_decline,
        replace(decline, sender_agreement_public_key=other),
        received=received,
        shown=shown,
        initiator=alice,
    ) is OneScanReason.SENDER_AGREEMENT_KEY_MISMATCH


def _shower_body(received, shown, alice, message) -> os_.OneScanFirstContactMessage:
    return os_._shower_seal(message, received, shown, alice)


def test_the_scanner_gates_session_and_deposit_hash_before_the_tag() -> None:
    alice, bob, shown, scanned, sent, received = _one_scan()
    receipt = os_.OneScanLockReceipt(
        session_id=SESSION, accepted_deposit_hash=received.deposit_binding_hash, key_confirmation=bytes(32)
    )
    opened = lambda message: _reason(  # noqa: E731
        os_.open_lock_receipt, _shower_body(received, shown, alice, message), scanned=scanned, responder=bob, sent=sent
    )
    assert opened(replace(receipt, session_id="other-session")) is OneScanReason.SESSION_MISMATCH
    assert opened(replace(receipt, accepted_deposit_hash="0" * 64)) is OneScanReason.DEPOSIT_HASH_MISMATCH
    # A wrong receipt tag is the one key_confirmation_mismatch of §8.11.
    assert opened(receipt) is OneScanReason.KEY_CONFIRMATION_MISMATCH
    decline = os_.OneScanDecline(
        session_id=SESSION, declined_deposit_hash=received.deposit_binding_hash, key_confirmation=bytes(32)
    )
    assert _reason(
        os_.open_shower_decline, _shower_body(received, shown, alice, decline), scanned=scanned, responder=bob, sent=sent
    ) is OneScanReason.TAG_MISMATCH


# --------------------------------------------------------------------------- X-Wing (§3.6, §8.9)


def _with_coefficient(public_key: bytes, value: int) -> bytes:
    """Set the first 12-bit coefficient of the ML-KEM-768 part to ``value``."""
    raw = bytearray(public_key)
    raw[0] = value & 0xFF
    raw[1] = (raw[1] & 0xF0) | (value >> 8)
    return bytes(raw)


def test_the_modulus_check_refuses_a_coefficient_of_q() -> None:
    public_key = XWingPrivateKey.generate().public_key
    assert xwing_public_key_passes_modulus_check(_with_coefficient(public_key, 3328))
    bad = _with_coefficient(public_key, 3329)
    assert not xwing_public_key_passes_modulus_check(bad)
    for call in (check_xwing_public_key, xwing_encapsulate):
        with pytest.raises(PQError) as caught:
            call(bad)
        assert caught.value.reason is PQReason.INVALID_KEM_PUBLIC_KEY


@pytest.mark.parametrize("u", [0, 1, 2**255 - 19 + 1])
def test_a_low_order_x25519_ciphertext_part_is_decapsulation_failed(u: int) -> None:
    key = XWingPrivateKey.generate()
    ciphertext, _ = xwing_encapsulate(key.public_key)
    point = (u % 2**255).to_bytes(32, "little")
    if u == 2**255 - 19 + 1:
        point = point[:31] + bytes([point[31] | 0x80])  # the top bit is masked
    bad = ciphertext[:-32] + point
    assert xwing_ciphertext_has_low_order_x25519_part(bad)
    with pytest.raises(PQError) as caught:
        key.decapsulate(bad)
    assert caught.value.reason is PQReason.DECAPSULATION_FAILED
    assert key.decapsulate(ciphertext)  # the honest ciphertext still opens
