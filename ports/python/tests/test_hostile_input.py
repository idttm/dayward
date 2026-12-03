"""Hostile input must be refused with this package's own errors, and accepted only
in the one spelling the protocol allows.  No shared vector covers these cases."""

from __future__ import annotations

import contextlib
import http.server
import json
import pickle
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from decimal import Decimal
from urllib.parse import parse_qs, urlsplit

import pytest

from dayward import (
    AppendResponse,
    Identity,
    LinkError,
    LinkKind,
    LinkReason,
    ListResponse,
    ProtocolMessage,
    RelayClient,
    RelayError,
    RelayErrorCode,
    RelayPreflight,
    RelayPreflightError,
    SignedEnvelope,
    WireFormatError,
    build_connect_link,
    build_invite_link,
    decode_did_key,
    decode_json,
    encode_canonical,
    format_timestamp,
    map_relay_error,
    parse_link,
    parse_timestamp,
)
from dayward.canonical import exact_integer
from dayward.errors import CanonicalJSONError, DaywardError, DidKeyError, WireReason
from dayward.links import LINK_HOST
from dayward.wire import FinalizeBody, MessageHeader, UnpairNotice, validate_lowercase_hex

MAILBOX = "a" * 64
UUID = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60"
HEADER = {
    "context_id": "c",
    "message_id": "m",
    "protocol_version": "0.2",
    "sent_at": "2026-08-02T12:34:56Z",
}

# --------------------------------------------------------------------------- anchors


def test_no_check_accepts_a_trailing_newline() -> None:
    with pytest.raises(RelayPreflightError):
        RelayPreflight.check_pair_id(MAILBOX + "\n")
    with pytest.raises(LinkError):
        build_invite_link(context_id="abc\n", payload=b"{}")
    with pytest.raises(LinkError):
        build_connect_link(
            kind=LinkKind.CONNECT_REQUEST, session_id=UUID + "\n", compact_jws="e30.e30.AA"
        )
    for segment in ("abc\n", "abc%0A"):
        with pytest.raises(LinkError):
            parse_link(f"https://{LINK_HOST}/i/{segment}#p=e30")


def test_a_digest_or_nonce_one_character_short_plus_a_newline_is_refused() -> None:
    with pytest.raises(WireFormatError):
        validate_lowercase_hex("a" * 63 + "\n", reason=WireReason.INVALID_REQUEST_HASH, length=64)
    with pytest.raises(WireFormatError):
        FinalizeBody.from_wire(
            {
                "nonce": "a" * 31 + "\n",
                "proposal_id": "p",
                "slot": {"start": "2026-08-02T12:00:00Z", "end": "2026-08-02T13:00:00Z"},
            }
        )


# --------------------------------------------------------------------------- JSON


@pytest.mark.parametrize(
    "document",
    [
        b"[" * 200_000,
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":-Infinity}',
        b'{"title":"\\ud800"}',
        b'{"title":"\\udc00\\ud800"}',
        b'{"\\ud800":1}',
        b'{"x":[["\\ud800"]]}',
        b"\xef\xbb\xbf{}",
        b'"\xff"',
        b'"\xed\xa0\x80"',
        '{"title":"\ud800"}',
    ],
)
def test_json_that_is_not_json_raises_canonical_json_error(document: bytes | str) -> None:
    with pytest.raises(CanonicalJSONError):
        decode_json(document)


def test_a_surrogate_pair_is_still_one_character() -> None:
    assert decode_json(b'"\\ud83d\\ude00"') == "\U0001f600"


def test_an_unpaired_surrogate_is_never_encoded() -> None:
    for value in ("\ud800", {"\ud800": 1}):
        with pytest.raises(CanonicalJSONError):
            encode_canonical(value)
    with pytest.raises(RelayPreflightError):
        RelayPreflight.check_message_id("\ud800")
    with pytest.raises(DaywardError):
        RelayPreflight.check_body("\ud800")
    with pytest.raises(DidKeyError):
        decode_did_key("did:key:z\ud800")
    with pytest.raises(LinkError):
        parse_link(f"https://{LINK_HOST}/i/abc#p=\ud800")


def test_a_deeply_nested_link_payload_is_a_link_error() -> None:
    link = parse_link(build_invite_link(context_id="c", payload=b"[" * 20_000))
    with pytest.raises(LinkError) as caught:
        link.decode_payload()
    assert caught.value.reason is LinkReason.MALFORMED_PAYLOAD


@pytest.mark.parametrize("field", ["context_id", "message_id", "protocol_version", "causation_id"])
def test_header_members_must_be_strings(field: str) -> None:
    with pytest.raises(WireFormatError):
        MessageHeader.from_wire({**HEADER, field: 5})


def test_unpair_notice_pair_id_must_be_a_string() -> None:
    with pytest.raises(WireFormatError):
        UnpairNotice.from_wire(
            {
                "kind": "rdv-unpair-v1",
                "pair_id": 5,
                "reason": "user_unpaired",
                "sent_at": "2026-08-02T12:34:56Z",
            }
        )


@pytest.mark.parametrize("version", ["0.1", "0.3"])
def test_an_unknown_protocol_version_has_the_shared_reason_string(version: str) -> None:
    # Wire 0.2 refuses the retired 0.1 as firmly as a future version.
    document = {
        "header": {**HEADER, "protocol_version": version},
        "intent": "thread.message.v1",
        "body_type": "tell",
        "body": {"text": "x"},
    }
    with pytest.raises(WireFormatError) as caught:
        ProtocolMessage.from_wire(document)
    assert caught.value.reason.value == "unsupported_protocol_version"


# --------------------------------------------------------------------------- integers


@pytest.mark.parametrize("token", ["1", "1.0", "1e0", "10e-1", "0.1e1", "1.000000000000000000000000"])
def test_relay_integers_accept_every_spelling_of_an_integer(token: str) -> None:
    body = '{"seq":%s,"duplicate":false}' % token
    assert AppendResponse.from_json(body).seq == 1
    page = '{"latest":%s,"messages":[{"body":"b","messageId":"m","receivedAt":%s,"seq":%s}]}'
    assert ListResponse.from_json(page % (token, token, token)).messages[0].seq == 1


@pytest.mark.parametrize(
    "token",
    [
        "1.5",
        "1.00000000000000000001",
        "9007199254740990.9999999",
        "1e-400",
        "1e600000000",
        "-1e600000000",
        "1e-600000000",
        "1e99999999999999999999",
        "1e-99999999999999999999",
        "9223372036854775808",
        "true",
        '"1"',
        "null",
    ],
)
def test_relay_integers_refuse_everything_else(token: str) -> None:
    with pytest.raises(WireFormatError):
        AppendResponse.from_json('{"seq":%s,"duplicate":false}' % token)
    with pytest.raises(WireFormatError):
        ListResponse.from_json('{"latest":%s,"messages":[]}' % token)


def test_round_is_not_rounded() -> None:
    body = (
        '{"proposal_id":"p","title":"t","round":%s,'
        '"slots":[{"start":"2026-08-02T12:00:00Z","end":"2026-08-02T13:00:00Z"}]}'
    )
    document = '{"header":%s,"intent":"meet.invite.v1","body_type":"counter","body":%s}'
    with pytest.raises(WireFormatError):
        ProtocolMessage.from_canonical_bytes(
            document % (json.dumps(HEADER), body % "1.00000000000000000001")
        )
    message = ProtocolMessage.from_canonical_bytes(document % (json.dumps(HEADER), body % "1.0"))
    assert b'"round":1,' in message.to_canonical_bytes()


def test_exact_integer_edges() -> None:
    assert exact_integer(Decimal("0e99")) == 0
    assert exact_integer(Decimal("-12.50e1")) == -125
    assert exact_integer(Decimal("9223372036854775807.0")) == 2**63 - 1
    assert exact_integer(Decimal("9223372036854775808.0")) is None
    assert exact_integer(1.0) == 1
    assert exact_integer(float("nan")) is None


def test_a_huge_exponent_in_an_unknown_member_is_ignored() -> None:
    body = b'{"seq":1,"duplicate":false,"x":1e99999999999999999999}'
    assert AppendResponse.from_json(body).seq == 1


@pytest.mark.parametrize("token", ["9" * 5000, "-" + "9" * 5000])
def test_a_huge_integer_is_ignored_in_an_unknown_member_and_refused_in_a_known_one(token: str) -> None:
    assert AppendResponse.from_json('{"seq":1,"duplicate":false,"x":%s}' % token).seq == 1
    with pytest.raises(WireFormatError):
        AppendResponse.from_json('{"seq":%s,"duplicate":false}' % token)
    body = '{"proposal_id":"p","title":"t","x":%s,"slots":[%s],"round":%s}'
    slot = '{"start":"2026-08-02T12:00:00Z","end":"2026-08-02T13:00:00Z"}'
    document = '{"header":%s,"intent":"meet.invite.v1","body_type":"counter","body":%s}'
    header = json.dumps(HEADER)
    ProtocolMessage.from_canonical_bytes(document % (header, body % (token, slot, "1")))
    with pytest.raises(WireFormatError):
        ProtocolMessage.from_canonical_bytes(document % (header, body % ("1", slot, token)))


# --------------------------------------------------------------------------- relay


@pytest.mark.parametrize(
    "row",
    [
        {"seq": 1, "body": "b", "receivedAt": 1},
        {"seq": 1, "messageId": "m", "receivedAt": 1},
        {"seq": 1, "messageId": "m", "body": {"a": 1}, "receivedAt": 1},
        {"seq": 1, "messageId": 7, "body": "b", "receivedAt": 1},
    ],
)
def test_a_malformed_row_is_refused_and_never_coerced(row: dict[str, object]) -> None:
    with pytest.raises(WireFormatError):
        ListResponse.from_json(json.dumps({"latest": 1, "messages": [row]}))


def test_a_body_with_an_unpaired_surrogate_does_not_block_the_page() -> None:
    page = (
        '{"latest":2,"messages":['
        '{"seq":1,"messageId":"a","body":"\\ud800","receivedAt":1},'
        '{"seq":2,"messageId":"b","body":"ok","receivedAt":1}]}'
    )
    first, second = ListResponse.from_json(page).messages
    assert second.body == "ok"
    with pytest.raises(DaywardError):
        SignedEnvelope.from_canonical_bytes(first.body)
    with pytest.raises(DaywardError):
        SignedEnvelope.from_canonical_bytes('{"jws":"' + first.body + '"}')


def test_a_429_with_a_deeply_nested_body_keeps_its_backoff() -> None:
    error = map_relay_error(status_code=429, body=b"[" * 200_000, retry_after_seconds=7)
    assert error.code is RelayErrorCode.RATE_LIMITED
    assert error.retry_after_seconds == 7


def test_a_body_cannot_name_one_of_the_clients_own_codes() -> None:
    for code in ("undecodable", "response_too_large"):
        body = json.dumps({"error": code}).encode()
        assert map_relay_error(status_code=500, body=body).code is RelayErrorCode.UNDECODABLE


def test_relay_error_survives_a_context_manager_and_pickling() -> None:
    @contextlib.contextmanager
    def passthrough() -> Iterator[None]:
        yield

    with pytest.raises(RelayError) as caught:
        with passthrough():
            raise RelayError(
                code=RelayErrorCode.RATE_LIMITED, status_code=429, retry_after_seconds=9
            )
    assert caught.value.retry_after_seconds == 9
    copy = pickle.loads(pickle.dumps(caught.value))
    assert (copy.code, copy.status_code, copy.retry_after_seconds) == (
        RelayErrorCode.RATE_LIMITED,
        429,
        9,
    )


def test_relay_errors_compare_and_hash_by_value() -> None:
    def error(**changes: object) -> RelayError:
        fields = {"code": RelayErrorCode.RATE_LIMITED, "status_code": 429, "retry_after_seconds": 9}
        return RelayError(**{**fields, **changes})  # type: ignore[arg-type]

    assert error() == error()
    assert hash(error()) == hash(error())
    assert len({error(), error()}) == 1
    for changes in (
        {"code": RelayErrorCode.NOT_FOUND},
        {"status_code": 503},
        {"message": "slow down"},
        {"retry_after_seconds": None},
    ):
        assert error(**changes) != error()
    assert error() != RelayErrorCode.RATE_LIMITED


ROW_BODY = "x" * 65_536


class _Mailbox(http.server.BaseHTTPRequestHandler):
    rows = 150
    chunked = False
    status = 200
    limits: list[int] = []

    def do_GET(self) -> None:  # noqa: N802
        query = parse_qs(urlsplit(self.path).query)
        since, limit = int(query["since"][0]), int(query["limit"][0])
        self.limits.append(limit)
        page = [
            {"seq": seq, "messageId": str(seq), "body": ROW_BODY, "receivedAt": 1}
            for seq in range(since + 1, min(self.rows, since + limit) + 1)
        ]
        body = json.dumps({"latest": self.rows, "messages": page}).encode()
        self.send_response(self.status)
        if not self.chunked:
            self.send_header("Content-Length", str(len(body)))
        else:
            self.send_header("Retry-After", "11")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args: object) -> None:
        pass


@contextlib.contextmanager
def _mailbox(**attributes: object) -> Iterator[tuple[str, list[int]]]:
    limits: list[int] = []
    handler = type("Handler", (_Mailbox,), {**attributes, "limits": limits})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", limits
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("chunked", [False, True])
def test_drain_pages_down_and_delivers_every_row(chunked: bool) -> None:
    with _mailbox(chunked=chunked) as (url, limits):
        rows = list(RelayClient(url).drain(MAILBOX, limit=500))
    assert [row.seq for row in rows] == list(range(1, 151))
    assert limits[0] == 500 and min(limits) < 150
    # The reduced page size is kept; it is not found again for every page.
    assert limits.count(500) == 1


def test_the_default_page_of_maximum_bodies_fits() -> None:
    with _mailbox(rows=100) as (url, limits):
        assert len(RelayClient(url).list_messages(MAILBOX).messages) == 100
    assert limits == [100]


@pytest.mark.parametrize("chunked", [False, True])
def test_one_row_over_the_ceiling_is_a_distinct_error(chunked: bool) -> None:
    with _mailbox(chunked=chunked) as (url, limits):
        client = RelayClient(url, max_response_bytes=1000)
        with pytest.raises(RelayError) as caught:
            client.list_messages(MAILBOX)
    assert caught.value.code is RelayErrorCode.RESPONSE_TOO_LARGE
    assert not caught.value.code.is_retryable
    assert limits == [100, 50, 25, 12, 6, 3, 1]


def test_a_body_exactly_at_the_ceiling_is_complete() -> None:
    page = {"latest": 0, "messages": []}
    size = len(json.dumps(page).encode())
    with _mailbox(rows=0, chunked=True) as (url, _):
        assert RelayClient(url, max_response_bytes=size).list_messages(MAILBOX).latest == 0
        with pytest.raises(RelayError):
            RelayClient(url, max_response_bytes=size - 1).list_messages(MAILBOX)


def test_an_oversized_error_body_keeps_status_and_retry_after() -> None:
    with _mailbox(status=429, chunked=True) as (url, _):
        with pytest.raises(RelayError) as caught:
            RelayClient(url, max_response_bytes=1000).list_messages(MAILBOX)
    assert caught.value.code is RelayErrorCode.RATE_LIMITED
    assert caught.value.retry_after_seconds == 11


# --------------------------------------------------------------------------- links


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        (f"https://evil@{LINK_HOST}/i/ab#p=e30", LinkReason.WRONG_HOST),
        (f"https://{LINK_HOST}:443/i/ab#p=e30", LinkReason.WRONG_HOST),
        (f"https://{LINK_HOST}:99999/i/ab#p=e30", LinkReason.WRONG_HOST),
        (f"https://{LINK_HOST}./i/ab#p=e30", LinkReason.WRONG_HOST),
        (f"https://{LINK_HOST}#p=e30", LinkReason.WRONG_HOST),
        (f" https://{LINK_HOST}/i/ab#p=e30", LinkReason.WRONG_SCHEME),
        (f"https:/{LINK_HOST}/i/ab#p=e30", LinkReason.WRONG_SCHEME),
        (f"https://{LINK_HOST}/x/../i/ab#p=e30", LinkReason.UNSUPPORTED_PATH),
        (f"https://{LINK_HOST}//i/ab#p=e30", LinkReason.UNSUPPORTED_PATH),
        (f"https://{LINK_HOST}/i/a%2Db#p=e30", LinkReason.INVALID_CONTEXT_ID),
        (f"https://{LINK_HOST}/i/%E0%A4%A#p=e30", LinkReason.INVALID_CONTEXT_ID),
        (f"https://{LINK_HOST}/i/ab?x=1#p=e30", LinkReason.INVALID_CONTEXT_ID),
        (f"https://{LINK_HOST}/i/a\tb#p=e30", LinkReason.INVALID_LINK),
        (f"https://{LINK_HOST}/i/ab#p=e30 ", LinkReason.INVALID_LINK),
        (f"https://{LINK_HOST}/connect/{UUID}?x=1#p=e30", LinkReason.INVALID_LINK),
    ],
)
def test_links_are_checked_on_the_raw_string(url: str, reason: LinkReason) -> None:
    with pytest.raises(LinkError) as caught:
        parse_link(url)
    assert caught.value.reason is reason


# --------------------------------------------------------------------------- timestamps


def test_years_below_1000_are_zero_padded() -> None:
    for text in ("0001-01-01T00:00:00Z", "0999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"):
        assert format_timestamp(parse_timestamp(text)) == text
    # Independent of the platform's strftime, which need not pad ``%Y``.
    class Unpadded(datetime):
        def strftime(self, format: str) -> str:
            return super().strftime(format).lstrip("0")

    assert format_timestamp(Unpadded(1, 1, 1, tzinfo=UTC)) == "0001-01-01T00:00:00Z"


# --------------------------------------------------------------------------- one-scan


def test_first_contact_wrapper_key_is_not_authenticated() -> None:
    """``u`` and its inverse mod p give one shared secret: the wrapper key proves nothing.

    That is why the shower must compare the wrapper's keys with the signed deposit.
    """
    from dayward import OneScanFirstContactMessage, derive_pair_id

    alice, bob = Identity.generate(), Identity.generate()
    mid = derive_pair_id(alice.did, bob.did)
    message = OneScanFirstContactMessage.seal(
        b"deposit",
        sender=alice,
        recipient_agreement_public_key=bob.agreement_public_key,
        recipient_did=bob.did,
        mid=mid,
    )
    prime = 2**255 - 19
    u = int.from_bytes(message.sender_agreement_public_key, "little")
    substituted = OneScanFirstContactMessage(
        pow(u, -1, prime).to_bytes(32, "little"),
        message.envelope,
        message.sender_pq_signing_public_key,
    )
    assert substituted.sender_agreement_public_key != message.sender_agreement_public_key
    plaintext, sender = substituted.open_first_contact(
        recipient_agreement_private_key=bob.agreement_private_bytes,
        mid=mid,
        expected_recipient_did=bob.did,
    )
    assert (plaintext, sender) == (b"deposit", alice.did)
