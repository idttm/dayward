"""Wire 0.2 (Dayward 0.7): the hybrid post-quantum parts, used the way a consumer uses them.

The vectors are verify-only or open-only for everything randomized (composite
signatures, X-Wing encapsulation, AEAD nonces), so signing, encapsulating and
the two whole flows live here.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest

from dayward import (
    COMPOSITE_SIGNATURE_LENGTH,
    MAX_CONNECT_LINK_UTF8_BYTES,
    CarrierPost,
    CompositeVerifyingKey,
    ConnectFlowError,
    ConnectFlowReason,
    Identity,
    JWSError,
    JWSPurpose,
    JWSReason,
    LinkError,
    LinkKind,
    LinkReason,
    LinkStage,
    OneScanError,
    OneScanReason,
    PairSecret,
    PairSecretError,
    PairSecretReason,
    WireFormatError,
    WireReason,
    XWingPrivateKey,
    b64url_decode,
    b64url_encode,
    build_connect_link,
    complete_as_responder,
    derive_mailbox_address,
    make_accept,
    make_ack,
    make_request,
    open_connect_link,
    pair_secret_from_parts,
    parse_link,
    sign_compact,
    verify_compact,
    xwing_encapsulate,
)
from dayward import one_scan as os_
from dayward.canonical import decode_json, encode_canonical

DATA = Path(__file__).parent / "data"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)

# --------------------------------------------------------------------------- X-Wing


def test_xwing_draft09_appendix_c_vectors() -> None:
    """Keygen and decapsulation against draft-connolly-cfrg-xwing-kem-09 Appendix C."""
    vectors = json.loads((DATA / "xwing_draft09.json").read_text())["vectors"]
    assert len(vectors) == 3
    for vector in vectors:
        key = XWingPrivateKey(bytes.fromhex(vector["seed"]))
        assert key.public_key.hex() == vector["pk"]
        assert key.decapsulate(bytes.fromhex(vector["ct"])).hex() == vector["ss"]


def test_xwing_round_trip_and_implicit_rejection() -> None:
    key = XWingPrivateKey.generate()
    ciphertext, shared = xwing_encapsulate(key.public_key)
    assert (len(key.public_key), len(ciphertext), len(shared)) == (1216, 1120, 32)
    assert key.decapsulate(ciphertext) == shared
    garbled = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert key.decapsulate(garbled) != shared  # ML-KEM implicit rejection, no exception


# --------------------------------------------------------------------------- composite signature


def _split(compact: str) -> tuple[str, str, bytes]:
    header, payload, signature = compact.split(".")
    return header, payload, b64url_decode(signature)


def _with_signature(compact: str, signature: bytes) -> str:
    header, payload, _ = _split(compact)
    return f"{header}.{payload}.{b64url_encode(signature)}"


def test_composite_signature_requires_both_halves() -> None:
    alice, mallory = Identity.generate(), Identity.generate()
    compact = alice.sign(b'{"x":1}', JWSPurpose.ENVELOPE)
    ed, pq = alice.signing_public_key, alice.pq_signing_public_key
    signature = _split(compact)[2]
    assert len(signature) == COMPOSITE_SIGNATURE_LENGTH == 3309 + 64
    assert verify_compact(compact, JWSPurpose.ENVELOPE, ed, pq) == b'{"x":1}'

    def reason(token: str, ed_key: bytes = ed, pq_key: bytes | None = pq) -> JWSReason:
        with pytest.raises(JWSError) as caught:
            verify_compact(token, JWSPurpose.ENVELOPE, ed_key, pq_key)
        return caught.value.reason

    flip_ml = bytes([signature[0] ^ 1]) + signature[1:]
    flip_ed = signature[:-1] + bytes([signature[-1] ^ 1])
    assert reason(_with_signature(compact, flip_ml)) is JWSReason.SIGNATURE_VERIFICATION_FAILED
    assert reason(_with_signature(compact, flip_ed)) is JWSReason.SIGNATURE_VERIFICATION_FAILED
    # Either key alone is not enough: the other half must verify too.
    assert reason(compact, pq_key=mallory.pq_signing_public_key) is (
        JWSReason.SIGNATURE_VERIFICATION_FAILED
    )
    assert reason(compact, ed_key=mallory.signing_public_key) is (
        JWSReason.SIGNATURE_VERIFICATION_FAILED
    )
    # One half alone has the wrong length.
    assert reason(_with_signature(compact, signature[3309:])) is JWSReason.INVALID_SIGNATURE_LENGTH
    assert reason(_with_signature(compact, signature[:3309])) is JWSReason.INVALID_SIGNATURE_LENGTH
    # A composite purpose without the pinned ML-DSA-65 key is a caller error, never a skip.
    assert reason(compact, pq_key=None) is JWSReason.MISSING_PQ_SIGNING_KEY
    # Both halves sign M', which binds both public keys: halves from two signers never verify.
    other = mallory.sign(b'{"x":1}', JWSPurpose.ENVELOPE)
    spliced = signature[:3309] + _split(other)[2][3309:]
    assert reason(_with_signature(compact, spliced)) is JWSReason.SIGNATURE_VERIFICATION_FAILED
    assert CompositeVerifyingKey(ed, pq).verify(signature, compact.rsplit(".", 1)[0].encode())


def test_eddsa_cannot_sign_a_composite_purpose_and_vice_versa() -> None:
    alice = Identity.generate()
    with pytest.raises(TypeError):
        sign_compact(b"{}", JWSPurpose.ENVELOPE, alice.signing_key)
    with pytest.raises(TypeError):
        sign_compact(b"{}", JWSPurpose.CONNECT_REQUEST, alice.composite_signing_key)


# --------------------------------------------------------------------------- legacy refusal


LEGACY = {
    JWSPurpose.ENVELOPE: '{"alg":"EdDSA","typ":"rdv-env+jws"}',
    JWSPurpose.MANDATE: '{"alg":"EdDSA","typ":"rdv-mnd+jws"}',
    JWSPurpose.CONNECT_REQUEST: '{"alg":"EdDSA","typ":"rdv-connect-req+jws"}',
    JWSPurpose.CONNECT_ACCEPT: '{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}',
    JWSPurpose.CONNECT_ACK: '{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}',
}


@pytest.mark.parametrize("purpose", list(LEGACY))
def test_legacy_eddsa_headers_are_refused_as_legacy(purpose: JWSPurpose) -> None:
    alice = Identity.generate()
    header = b64url_encode(LEGACY[purpose].encode())
    token = f"{header}.{b64url_encode(b'{}')}.{b64url_encode(bytes(64))}"
    # Refused as legacy under its own purpose AND under any other: before the purpose check.
    for expected in (purpose, JWSPurpose.CONNECT_ACK_CARRIER):
        with pytest.raises(JWSError) as caught:
            verify_compact(token, expected, alice.signing_public_key, alice.pq_signing_public_key)
        assert caught.value.reason is JWSReason.LEGACY_PROTOCOL


def test_a_legacy_connect_link_and_a_legacy_header_in_a_link_are_legacy_protocol() -> None:
    session = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
    header = b64url_encode(LEGACY[JWSPurpose.CONNECT_REQUEST].encode())
    token = f"{header}.{b64url_encode(b'{}')}.{b64url_encode(bytes(64))}"
    url = build_connect_link(kind=LinkKind.CONNECT_REQUEST, session_id=session, compact_jws=token)
    # A 0.6 header inside a 0.7 ``#j=`` fragment: the one JWS failure a link parser
    # does NOT collapse into proof_of_possession_failed — the JWS layer's
    # legacy_protocol passes through (TRANSPORT.md §14.3 step 11; links.json
    # reject_connect_link_with_v06_jws, rejected_at link_parse).
    with pytest.raises(LinkError) as caught:
        parse_link(url).decode_payload()
    assert (caught.value.reason, caught.value.stage) == (
        LinkReason.LEGACY_PROTOCOL,
        LinkStage.LINK_PARSE,
    )
    # Another 0.7 leg's header under this prefix still collapses.
    other = b64url_encode(b'{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}')
    wrong_leg = build_connect_link(
        kind=LinkKind.CONNECT_REQUEST,
        session_id=session,
        compact_jws=f"{other}.{b64url_encode(b'{}')}.{b64url_encode(bytes(64))}",
    )
    with pytest.raises(LinkError) as caught:
        parse_link(wrong_leg).decode_payload()
    assert caught.value.reason is LinkReason.PROOF_OF_POSSESSION_FAILED
    # The 0.6 grammar (#p=), what every 0.6 connect link carries, is refused before
    # any decode as legacy_protocol at link_parse (§14.2, §14.3 step 8).
    with pytest.raises(LinkError) as caught:
        parse_link(url.replace("#j=", "#p="))
    assert (caught.value.reason, caught.value.stage) == (
        LinkReason.LEGACY_PROTOCOL,
        LinkStage.LINK_PARSE,
    )


# --------------------------------------------------------------------------- PairSecret


RFC_Z = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
PAIR_ID = "0123456789abcdef" * 4


def test_pair_secret_known_answer() -> None:
    """RFC 7748 §6.1 Z, ss = 0x20..0x3f, a fixed transcript (PROTOCOL.md §8.9)."""
    secret = pair_secret_from_parts(
        z=RFC_Z, ss=bytes(range(0x20, 0x40)), pair_id=PAIR_ID, transcript=b"dayward-test-transcript"
    )
    assert secret.raw.hex() == "fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee"
    assert "fd86" not in repr(secret)  # the secret is never printed


@pytest.mark.parametrize(
    ("z", "ss", "reason"),
    [
        (bytes(32), bytes(32), PairSecretReason.DEGENERATE_AGREEMENT_KEY),
        (RFC_Z, bytes(31), PairSecretReason.DECAPSULATION_FAILED),
        (RFC_Z, bytes(33), PairSecretReason.DECAPSULATION_FAILED),
    ],
)
def test_pair_secret_refusals(z: bytes, ss: bytes, reason: PairSecretReason) -> None:
    with pytest.raises(PairSecretError) as caught:
        pair_secret_from_parts(z=z, ss=ss, pair_id=PAIR_ID, transcript=b"t")
    assert caught.value.reason is reason


def test_an_all_zero_pair_secret_is_degenerate() -> None:
    with pytest.raises(PairSecretError) as caught:
        PairSecret(bytes(32))
    assert caught.value.reason is PairSecretReason.DEGENERATE_PAIR_SECRET


# --------------------------------------------------------------------------- connect flow


class Relay:
    """An in-memory relay: POST appends, GET lists a mailbox."""

    def __init__(self) -> None:
        self.mailboxes: dict[str, list[str]] = defaultdict(list)

    def post(self, post: CarrierPost) -> None:
        assert post.message_id == sha256(post.body.encode()).hexdigest()
        self.mailboxes[post.mailbox].append(post.body)

    def fetch(self, mailbox: str) -> list[str]:
        return list(self.mailboxes.get(mailbox, []))


def _connect(relay: Relay, alice: Identity, bob: Identity, *, names: tuple[str, str] = ("Alice", "Bob")):
    request = make_request(alice, display_name=names[0], sent_at=NOW)
    leg1 = open_connect_link(request.link, LinkKind.CONNECT_REQUEST, now=NOW)
    accept = make_accept(bob, leg1, display_name=names[1], sent_at=NOW)
    relay.post(accept.carrier)
    leg2 = open_connect_link(accept.link, LinkKind.CONNECT_ACCEPT, now=NOW)
    return request, accept, leg2


def test_connect_flow_end_to_end_with_carriers() -> None:
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    ack = make_ack(alice, request, leg2, fetch_carriers=relay.fetch)
    relay.post(ack.carrier)
    leg3 = open_connect_link(ack.link, LinkKind.CONNECT_ACK)
    pair = complete_as_responder(bob, accept.awaiting, leg3, fetch_carriers=relay.fetch)

    assert pair.pair_secret.raw == ack.pair.pair_secret.raw
    assert pair.pair_id == ack.pair.pair_id
    assert pair.peer_pq_signing_public_key == alice.pq_signing_public_key
    assert ack.pair.peer_pq_signing_public_key == bob.pq_signing_public_key
    assert pair.mailbox_address == ack.pair.mailbox_address == derive_mailbox_address(
        pair_secret=pair.pair_secret, pair_id=pair.pair_id
    )
    # Both carriers are too big for a link and ride the relay instead.
    assert len(accept.carrier.body) > MAX_CONNECT_LINK_UTF8_BYTES < len(ack.carrier.body)


def test_appended_junk_in_a_carrier_mailbox_is_skipped() -> None:
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    relay.mailboxes[accept.carrier.mailbox].insert(0, "A" * 20_000)
    relay.mailboxes[accept.carrier.mailbox].insert(0, "not the carrier")
    make_ack(alice, request, leg2, fetch_carriers=relay.fetch)


def _ack_reason(relay: Relay, alice: Identity, request, leg2) -> ConnectFlowReason:
    with pytest.raises(ConnectFlowError) as caught:
        make_ack(alice, request, leg2, fetch_carriers=relay.fetch)
    return caught.value.reason


def test_accept_gates_and_carrier_refusals() -> None:
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    # The cheap gates, in order, before any carrier is fetched.
    other_request = make_request(alice, display_name="Alice", session_id=request.session_id)
    assert _ack_reason(Relay(), alice, other_request, leg2) is ConnectFlowReason.REQUEST_HASH_MISMATCH
    with pytest.raises(ConnectFlowError) as caught:
        make_ack(alice, request, leg2, fetch_carriers=relay.fetch, expected_peer_did=alice.did)
    assert caught.value.reason is ConnectFlowReason.PEER_MISMATCH
    with pytest.raises(ConnectFlowError) as caught:
        make_ack(bob, request, leg2, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.PEER_MISMATCH
    # The carrier: never posted, then a forged one that does not hash to the link's value.
    assert _ack_reason(Relay(), alice, request, leg2) is ConnectFlowReason.CARRIER_MISSING
    forged = Relay()
    forged.mailboxes[accept.carrier.mailbox].append(accept.carrier.body + " ")
    assert _ack_reason(forged, alice, request, leg2) is ConnectFlowReason.CARRIER_HASH_MISMATCH
    oversize = Relay()
    oversize.mailboxes[accept.carrier.mailbox].append("A" * 16_385)
    assert _ack_reason(oversize, alice, request, leg2) is ConnectFlowReason.CARRIER_TOO_LARGE


def test_self_connect_is_refused() -> None:
    alice = Identity.generate()
    request = make_request(alice, display_name="Alice", sent_at=NOW)
    leg1 = open_connect_link(request.link, LinkKind.CONNECT_REQUEST, now=NOW)
    with pytest.raises(ConnectFlowError) as caught:
        make_accept(alice, leg1, display_name="Alice")
    assert caught.value.reason is ConnectFlowReason.PEER_MISMATCH


def test_an_ack_carrier_with_another_ml_dsa_key_fails_the_leg1_commitment() -> None:
    """Mallory cannot swap the initiator's ML-DSA-65 key: leg 1 committed to it."""
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    # An identity with Alice's classical keys but another ML-DSA-65 key.
    impostor = Identity.from_private_bytes(
        signing=alice.signing_private_bytes,
        agreement=alice.agreement_private_bytes,
        pq_signing_seed=bytes(range(32)),
        kem_seed=alice.kem_key.seed,
    )
    ack = make_ack(impostor, request, leg2, fetch_carriers=relay.fetch)
    relay.post(ack.carrier)
    leg3 = open_connect_link(ack.link, LinkKind.CONNECT_ACK)
    with pytest.raises(ConnectFlowError) as caught:
        complete_as_responder(bob, accept.awaiting, leg3, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.PQ_SIGNING_KEY_COMMITMENT_MISMATCH


def test_an_ack_for_another_accept_is_refused_before_its_carrier() -> None:
    relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
    request, accept, leg2 = _connect(relay, alice, bob)
    ack = make_ack(alice, request, leg2, fetch_carriers=relay.fetch)
    leg3 = open_connect_link(ack.link, LinkKind.CONNECT_ACK)
    stale = replace(accept.awaiting, accept_hash="0" * 64)
    with pytest.raises(ConnectFlowError) as caught:
        complete_as_responder(bob, stale, leg3, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.ACCEPT_HASH_MISMATCH
    # The carrier was never posted: carrier_missing (the "ask for a new link" case).
    with pytest.raises(ConnectFlowError) as caught:
        complete_as_responder(bob, accept.awaiting, leg3, fetch_carriers=relay.fetch)
    assert caught.value.reason is ConnectFlowReason.CARRIER_MISSING


# --------------------------------------------------------------------------- link sizes


def test_connect_link_sizes_stay_under_the_cap() -> None:
    """TRANSPORT.md §14.4: every connect link ≤ 1536 UTF-8 bytes, even with 256-char names."""
    for names in (("Alice", "Bob"), ("A" * 256, "B" * 256)):
        relay, alice, bob = Relay(), Identity.generate(), Identity.generate()
        request, accept, leg2 = _connect(relay, alice, bob, names=names)
        ack = make_ack(alice, request, leg2, fetch_carriers=relay.fetch)
        sizes = [len(link.encode("utf-8")) for link in (request.link, accept.link, ack.link)]
        assert all(size <= MAX_CONNECT_LINK_UTF8_BYTES for size in sizes), sizes
        if names == ("Alice", "Bob"):
            # The spec's measured sizes are 674 / 918 / 747; base64 of the
            # hedged signatures and key bytes moves each by a few bytes at most.
            assert [abs(a - b) <= 4 for a, b in zip(sizes, (674, 918, 747))] == [True] * 3, sizes


def test_a_connect_link_over_the_cap_is_not_built() -> None:
    session = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
    with pytest.raises(LinkError) as caught:
        build_connect_link(
            kind=LinkKind.CONNECT_ACCEPT, session_id=session, compact_jws="e30.e30." + "A" * 1500
        )
    assert caught.value.reason is LinkReason.LINK_TOO_LONG


# --------------------------------------------------------------------------- one-scan


def _one_scan():
    alice, bob = Identity.generate(), Identity.generate()
    shown = os_.make_invite(
        alice,
        display_name="Alice",
        session_id="5b2c9d1e-0a34-4f7e-9c11-8b2d3e4f5a60",
        expires_at=NOW + timedelta(minutes=5),
    )
    scanned = os_.scan_invite(shown.qr_text)
    return alice, bob, shown, scanned


def test_one_scan_end_to_end_with_the_qr_commitment() -> None:
    alice, bob, shown, scanned = _one_scan()
    assert scanned.invite.initiator_pq_signing_key_commitment == sha256(
        alice.pq_signing_public_key
    ).digest()
    sent = os_.make_deposit(scanned, bob, display_name="Bob")
    received = os_.open_deposit(sent.body, shown=shown, initiator=alice)
    receipt = os_.make_lock_receipt(received, shown=shown, initiator=alice)
    _, pinned = os_.open_lock_receipt(receipt, scanned=scanned, responder=bob, sent=sent)
    assert pinned == alice.pq_signing_public_key
    assert os_.shower_check_code(received, shown=shown, initiator=alice) == os_.scanner_check_code(
        scanned, responder=bob
    )
    confirm, alice_pair = os_.make_confirm(received, shown=shown, initiator=alice)
    bob_pair = os_.open_confirm(
        confirm, scanned=scanned, responder=bob, sent=sent, pinned_pq_signing_public_key=pinned
    )
    assert alice_pair.pair_secret.raw == bob_pair.pair_secret.raw
    assert alice_pair.pair_id == bob_pair.pair_id
    assert alice_pair.peer_pq_signing_public_key == bob.pq_signing_public_key
    assert bob_pair.mailbox_address == alice_pair.mailbox_address


def test_one_scan_a_shower_key_that_misses_the_commitment_is_refused_before_verify() -> None:
    alice, bob, shown, scanned = _one_scan()
    sent = os_.make_deposit(scanned, bob, display_name="Bob")
    received = os_.open_deposit(sent.body, shown=shown, initiator=alice)
    receipt = os_.make_lock_receipt(received, shown=shown, initiator=alice)
    swapped = replace(receipt, sender_pq_signing_public_key=bob.pq_signing_public_key)
    with pytest.raises(OneScanError) as caught:
        os_.open_lock_receipt(swapped, scanned=scanned, responder=bob, sent=sent)
    assert caught.value.reason is OneScanReason.PQ_SIGNING_KEY_COMMITMENT_MISMATCH
    # A later message must carry the key pinned from the first one.
    confirm, _ = os_.make_confirm(received, shown=shown, initiator=alice)
    with pytest.raises(OneScanError) as caught:
        os_.open_confirm(
            confirm,
            scanned=scanned,
            responder=bob,
            sent=sent,
            pinned_pq_signing_public_key=bob.pq_signing_public_key,
        )
    assert caught.value.reason is OneScanReason.PINNED_PQ_SIGNING_KEY_MISMATCH


def test_one_scan_a_wrong_claim_tag_is_a_tag_mismatch() -> None:
    alice, bob, shown, scanned = _one_scan()
    sent = os_.make_deposit(scanned, bob, display_name="Bob")
    received = os_.open_deposit(sent.body, shown=shown, initiator=alice)
    receipt = os_.make_lock_receipt(received, shown=shown, initiator=alice)
    _, pinned = os_.open_lock_receipt(receipt, scanned=scanned, responder=bob, sent=sent)
    # A confirm whose ciphertext went to a different X-Wing key: the claim tag fails.
    bogus_deposit = replace(received.deposit, responder_kem_public_key=XWingPrivateKey.generate().public_key)
    confirm, _ = os_.make_confirm(replace(received, deposit=bogus_deposit), shown=shown, initiator=alice)
    with pytest.raises(OneScanError) as caught:
        os_.open_confirm(
            confirm, scanned=scanned, responder=bob, sent=sent, pinned_pq_signing_public_key=pinned
        )
    # PROTOCOL.md §8.11: the claim leg is tag_mismatch; only the receipt keeps
    # key_confirmation_mismatch.
    assert caught.value.reason is OneScanReason.TAG_MISMATCH


def test_a_dayward_0_6_qr_is_legacy_and_a_bare_invite_without_commitment_is_malformed() -> None:
    _, _, shown, _ = _one_scan()
    legacy = decode_json(shown.invite.to_canonical_bytes())
    del legacy["initiator_pq_signing_key_commitment"]
    raw = encode_canonical(legacy)
    with pytest.raises(WireFormatError) as caught:
        os_.decode_qr("rdv1p:" + b64url_encode(raw))
    assert caught.value.reason is WireReason.LEGACY_PROTOCOL
    with pytest.raises(WireFormatError) as caught:
        os_.OneScanInvite.from_canonical_bytes(raw)
    assert caught.value.reason is WireReason.MALFORMED_PAYLOAD
