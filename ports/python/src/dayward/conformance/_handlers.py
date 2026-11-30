"""One handler per vector set.  Each runs a case and raises on any disagreement.

A handler is deliberately dumb: it reads only the fields the case carries, calls
the public API, and compares.  Nothing here may reach into private helpers — if a
vector can only be satisfied through a private function, the public API is
missing something and that is a finding, not a shortcut.
"""

from __future__ import annotations

import base64
from typing import Any, Callable, Mapping

from ..errors import DaywardError
from . import CaseSkipped, ConformanceFailure

# --------------------------------------------------------------------------- helpers


def _b64url(text: str) -> bytes:
    """The vectors' ``*_b64`` convention: base64url, unpadded."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64url_str(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise ConformanceFailure(message)


def _equal(actual: Any, expected: Any, what: str) -> None:
    if actual != expected:
        raise ConformanceFailure(f"{what}: got {actual!r}, vector says {expected!r}")


def _expect_reject(case: Mapping[str, Any], thunk: Callable[[], Any]) -> None:
    """Run ``thunk``; require a :class:`DaywardError` whose reason matches.

    ``reason_advisory`` (VECTOR_FORMAT.md rule 4) means two correct
    implementations may legitimately name a different reason for the same input;
    the accept/reject verdict stays normative and only the string relaxes.
    """
    try:
        thunk()
    except DaywardError as error:
        expected = case.get("reason")
        if expected is None or case.get("reason_advisory"):
            return
        actual = getattr(error, "reason", None)
        actual_value = getattr(actual, "value", actual)
        if actual_value != expected:
            raise ConformanceFailure(
                f"rejected for the wrong reason: got {actual_value!r}, vector says {expected!r}"
            ) from error
        return
    raise ConformanceFailure("accepted an input the vector says must be rejected")


def _repeat(case: Mapping[str, Any], literal_key: str, repeat_key: str) -> str:
    """``value``/``url`` literal, or the ``*_repeat`` expansion (links & relay sets)."""
    if literal_key in case and case[literal_key] is not None:
        return str(case[literal_key])
    spec = case[repeat_key]
    return str(spec.get("prefix", "")) + str(spec["unit"]) * int(spec["count"])


# --------------------------------------------------------------------------- did_key


def _did_key(case: Mapping[str, Any]) -> None:
    from ..did_key import decode_did_key, encode_did_key

    did = case["did"]
    if case["expected"] == "accept":
        public_key = _b64url(case["public_key_b64"])
        _equal(encode_did_key(public_key), did, "encode_did_key")
        _equal(_b64url_str(decode_did_key(did)), case["public_key_b64"], "decode_did_key")
        return
    _expect_reject(case, lambda: decode_did_key(did))


# --------------------------------------------------------------------------- pair_id


def _pair_id(case: Mapping[str, Any]) -> None:
    from ..pair_id import derive_pair_id, pair_id_preimage

    did_a, did_b = case["did_a"], case["did_b"]
    if case["expected"] == "accept":
        _equal(
            pair_id_preimage(did_a, did_b).decode("utf-8"),
            case["preimage_utf8"],
            "pair_id preimage",
        )
        _equal(derive_pair_id(did_a, did_b), case["pair_id_hex"], "pair_id")
        return
    _expect_reject(case, lambda: derive_pair_id(did_a, did_b))


# --------------------------------------------------------------------------- jws


def _jws(case: Mapping[str, Any]) -> None:
    from ..jws import JWSPurpose, verify_compact

    purpose = JWSPurpose.from_wire_name(case["purpose"])
    _equal(
        purpose.header_bytes.decode("utf-8"),
        case["protected_header_utf8"],
        "pinned protected header",
    )
    public_key = _b64url(case["public_key_b64"])
    compact = case["compact_jws"]
    if case["expected"] == "accept":
        payload = verify_compact(compact, purpose, public_key)
        _equal(_b64url_str(payload), case["payload_b64"], "verified payload")
        return
    _expect_reject(case, lambda: verify_compact(compact, purpose, public_key))


# --------------------------------------------------------------------------- wire_encoding


def _wire_encoding(case: Mapping[str, Any]) -> None:
    from ..canonical import decode_json
    from ..wire import ConnectAccept, ConnectRequest, MessageHeader, ProtocolMessage, SealedEnvelope

    decoders: dict[str, Callable[[Any], Any]] = {
        "message_header": MessageHeader.from_wire,
        "protocol_message": ProtocolMessage.from_wire,
        "sealed_envelope": SealedEnvelope.from_wire,
        "connect_request": ConnectRequest.from_wire,
        "connect_accept": ConnectAccept.from_wire,
    }
    kind = case["type"]
    decode = decoders.get(kind)
    if decode is None:
        raise CaseSkipped(f"no decoder for wire type {kind!r}")
    value = decode_json(case["input_json_utf8"])
    if case["expected"] == "accept":
        canonical = decode(value).to_canonical_bytes()
        _equal(canonical.decode("utf-8"), case["canonical_json_utf8"], "canonical bytes")
        return
    _expect_reject(case, lambda: decode(value))


# --------------------------------------------------------------------------- envelope


def _envelope(case: Mapping[str, Any]) -> None:
    from ..envelope import open_envelope
    from ..wire import SealedEnvelope

    envelope_json = case["sealed_envelope_json_utf8"]
    recipient_private_key = _b64url(case["recipient_agreement_private_key_b64"])
    sender_public_key = _b64url(case["sender_agreement_public_key_b64"])
    pair_id = case["pair_id"]
    expected_recipient = case.get("expected_recipient_did")

    def run() -> bytes:
        envelope = SealedEnvelope.from_canonical_bytes(envelope_json)
        return open_envelope(
            envelope,
            recipient_agreement_private_key=recipient_private_key,
            sender_agreement_public_key=sender_public_key,
            pair_id=pair_id,
            expected_recipient_did=expected_recipient,
        )

    if case["expected"] == "accept":
        _equal(_b64url_str(run()), case["plaintext_b64"], "opened plaintext")
        # The intermediates are pinned too, so a port that gets the right answer
        # by the wrong route still fails here.
        from ..envelope import derive_envelope_key, envelope_aad

        envelope = SealedEnvelope.from_canonical_bytes(envelope_json)
        _equal(
            _b64url_str(envelope_aad(envelope.sender_did, envelope.recipient_did)),
            case["aad_b64"],
            "AAD",
        )
        _equal(
            _b64url_str(
                derive_envelope_key(
                    private_key=recipient_private_key,
                    peer_public_key=sender_public_key,
                    pair_id=pair_id,
                )
            ),
            case["derived_key_b64"],
            "derived key",
        )
        return
    _expect_reject(case, run)


# --------------------------------------------------------------------------- key_confirmation


def _key_confirmation(case: Mapping[str, Any]) -> None:
    from ..key_confirmation import (
        ConfirmationLeg,
        RoleSlots,
        confirmation_key,
        confirmation_tag,
        confirmation_transcript,
        verify_confirmation_tag,
    )

    leg = ConfirmationLeg(case["leg"])
    _equal(leg.label, case["label_utf8"], "transcript label")
    session_id = case["session_id"]
    binding_hash = case["binding_hash"]
    private_key = _b64url(case["my_agreement_private_key_b64"])
    peer_public_key = _b64url(case["peer_agreement_public_key_b64"])
    tag = _b64url(case["tag_b64"])

    # Built lazily: some reject cases put the invalid value in a slot, so the
    # refusal must happen inside the thunk the runner is watching.
    def slots() -> RoleSlots:
        return RoleSlots(
            initiator_did=case["initiator_did"],
            initiator_agreement_public_key=_b64url(case["initiator_agreement_public_key_b64"]),
            responder_did=case["responder_did"],
            responder_agreement_public_key=_b64url(case["responder_agreement_public_key_b64"]),
        )

    def verify() -> None:
        verify_confirmation_tag(
            tag,
            leg=leg,
            session_id=session_id,
            binding_hash=binding_hash,
            slots=slots(),
            my_agreement_private_key=private_key,
            peer_agreement_public_key=peer_public_key,
        )

    if case["expected"] == "accept":
        _equal(
            _b64url_str(
                confirmation_transcript(
                    leg=leg, session_id=session_id, binding_hash=binding_hash, slots=slots()
                )
            ),
            case["transcript_b64"],
            "transcript",
        )
        _equal(
            _b64url_str(
                confirmation_key(
                    my_agreement_private_key=private_key,
                    peer_agreement_public_key=peer_public_key,
                    session_id=session_id,
                )
            ),
            case["confirmation_key_b64"],
            "confirmation key K_conf",
        )
        _equal(
            _b64url_str(
                confirmation_tag(
                    leg=leg,
                    session_id=session_id,
                    binding_hash=binding_hash,
                    slots=slots(),
                    my_agreement_private_key=private_key,
                    peer_agreement_public_key=peer_public_key,
                )
            ),
            case["tag_b64"],
            "confirmation tag",
        )
        verify()
        return

    _expect_reject(case, verify)


# --------------------------------------------------------------------------- links


def _links(case: Mapping[str, Any]) -> None:
    from ..links import LinkKind, build_invite_link, parse_link

    from ..errors import LinkError

    url = _repeat(case, "url", "url_repeat")

    def run() -> Any:
        # The whole pipeline: grammar, then payload, then the pinned purpose.
        # A reject case may fire at any of the three stages, and the vector says
        # which — `rejected_at` is checked, not just the reason.
        return parse_link(url).decode_payload()

    if case["expected"] == "reject":
        try:
            run()
        except LinkError as error:
            expected_stage = case.get("rejected_at")
            if expected_stage is not None:
                _equal(error.stage.value, expected_stage, "rejected_at stage")
            expected_reason = case.get("reason")
            if expected_reason is not None and not case.get("reason_advisory"):
                _equal(error.reason.value, expected_reason, "reject reason")
            return
        raise ConformanceFailure("accepted a link the vector says must be rejected")

    link = parse_link(url)
    _equal(_b64url_str(link.payload), case["payload_json_b64"], "fragment payload bytes")
    _equal(link.kind.payload_type, case["payload_type"], "payload type")
    link.decode_payload()
    if case.get("signature_reproducibility") == "full":
        # Only the /i/ case is reproducible; the connect legs embed a hedged
        # Ed25519 signature that no port can rebuild byte-for-byte.
        _equal(
            build_invite_link(context_id=link.identifier, payload=link.payload),
            url,
            "rebuilt invite link",
        )


# --------------------------------------------------------------------------- relay_http


def _relay_http(case: Mapping[str, Any]) -> None:
    from ..relay import (
        AppendRequest,
        AppendResponse,
        ListResponse,
        RelayPreflight,
        map_relay_error,
        next_cursor,
    )

    kind = case["kind"]

    if kind == "append_request_encode":
        request = AppendRequest(message_id=case["message_id"], body=case["body"])
        _equal(request.to_json_bytes().decode("utf-8"), case["json_utf8"], "append request")
        return

    if kind == "append_response_decode":
        response = AppendResponse.from_json(case["json_utf8"])
        _equal(response.seq, case["expected_seq"], "seq")
        _equal(response.duplicate, case["expected_duplicate"], "duplicate")
        return

    if kind == "cursor":
        page = ListResponse.from_json(case["json_utf8"])
        _equal(
            next_cursor(page, current=case["current_cursor"]),
            case["expected_next_cursor"],
            "next cursor",
        )
        return

    if kind == "error_mapping":
        body = case.get("body_json_utf8")
        error = map_relay_error(
            status_code=case["status_code"],
            body=None if body is None else body.encode("utf-8"),
            retry_after_seconds=case.get("retry_after_seconds"),
        )
        _equal(error.code.value, case["expected_case"], "relay error code")
        if "expected_retry_after_seconds" in case:
            _equal(
                error.retry_after_seconds,
                case["expected_retry_after_seconds"],
                "retry-after",
            )
        if "expected_undecodable_status" in case:
            _equal(error.status_code, case["expected_undecodable_status"], "carried status")
        return

    if kind == "preflight":
        value = _repeat(case, "value", "value_repeat")
        checks = {
            "pair_id": RelayPreflight.check_pair_id,
            "message_id": RelayPreflight.check_message_id,
            "body": RelayPreflight.check_body,
        }
        check = checks[case["field"]]
        if case["expected"] == "accept":
            check(value)
            return
        _expect_reject(case, lambda: check(value))
        return

    raise CaseSkipped(f"unknown relay case kind {kind!r}")


# --------------------------------------------------------------------------- registry


def _one_scan(case: Mapping[str, Any]) -> None:
    from .. import one_scan as os
    from ..key_confirmation import (
        ConfirmationLeg,
        RoleSlots,
        confirmation_tag,
        verify_confirmation_tag,
    )

    kind = case["kind"]
    decoders = {
        "invite_canonical_encoding": os.OneScanInvite,
        "deposit_canonical_encoding": os.OneScanDeposit,
        "confirm_canonical_encoding": os.OneScanConfirm,
        "decline_canonical_encoding": os.OneScanDecline,
        "receipt_canonical_encoding": os.OneScanLockReceipt,
        "first_contact_canonical_encoding": os.OneScanFirstContactMessage,
    }
    if kind in decoders:

        def decode() -> Any:
            return decoders[kind].from_canonical_bytes(_b64url(case["input_json_b64"]))

        if case["expected"] == "reject":
            _expect_reject(case, decode)
        else:
            _equal(
                _b64url_str(decode().to_canonical_bytes()), case["canonical_bytes_b64"], "canonical"
            )
    elif kind == "mailbox_derivation":
        _equal(
            os.derive_mailbox(_b64url(case["capability_b64"])), case["mailbox_id_hex"], "mailbox"
        )
    elif kind == "qr_code":
        if case["expected"] == "reject":
            _expect_reject(case, lambda: os.decode_qr(case["qr_text"]))
        else:
            invite, raw = os.decode_qr(case["qr_text"])
            _equal(_b64url_str(raw), case["canonical_bytes_b64"], "QR raw bytes")
            _equal(os.encode_qr(invite), case["qr_text"], "QR encoding")
    elif kind == "check_code_digits":
        _equal(os.render_check_code(_b64url(case["material_b64"])), case["check_code"], "digits")
    elif kind == "deposit_binding_hash":
        for name in ("wrapper_json_b64", "reserialized_wrapper_json_b64"):
            msg = os.OneScanFirstContactMessage.from_canonical_bytes(_b64url(case[name]))
            _equal(msg.deposit_binding_hash(), case["deposit_hash_hex"], "deposit hash")
    elif kind == "key_confirmation":
        args = dict(
            leg=ConfirmationLeg(case["leg"]),
            session_id=case["session_id"],
            binding_hash=case["binding_hash"],
            slots=RoleSlots(
                case["initiator_did"],
                _b64url(case["initiator_agreement_public_key_b64"]),
                case["responder_did"],
                _b64url(case["responder_agreement_public_key_b64"]),
            ),
            my_agreement_private_key=_b64url(case["my_agreement_private_key_b64"]),
            peer_agreement_public_key=_b64url(
                case.get(
                    "wrong_peer_agreement_public_key_b64", case["peer_agreement_public_key_b64"]
                )
            ),
        )
        tag = _b64url(case["tag_b64"])
        if case["expected"] == "reject":
            _expect_reject(case, lambda: verify_confirmation_tag(tag, **args))
        else:
            _equal(confirmation_tag(**args), tag, "tag")
            verify_confirmation_tag(tag, **args)
            if "check_code" in case:
                _equal(os.render_check_code(tag), case["check_code"], "digits")
    else:
        raise ConformanceFailure(f"unhandled one_scan kind: {kind}")


# --------------------------------------------------------------------------- timestamps


def _timestamps(case: Mapping[str, Any]) -> None:
    from ..canonical import timestamp_epoch_seconds

    if case["expected"] == "reject":
        _expect_reject(case, lambda: timestamp_epoch_seconds(case["input"]))
    else:
        _equal(timestamp_epoch_seconds(case["input"]), case["epoch_seconds"], "epoch seconds")


# --------------------------------------------------------------------------- mailbox_address


def _mailbox_address(case: Mapping[str, Any]) -> None:
    from ..mailbox_address import (
        MAILBOX_ADDRESS_INFO_PREFIX,
        derive_mailbox_address,
        mailbox_address_from_shared_secret,
    )

    kind = case["kind"]
    pair_id = case["pair_id"]
    if kind == "key_agreement":
        private_key = _b64url(case["my_agreement_private_key_b64"])
        peer_public_key = _b64url(case["peer_agreement_public_key_b64"])

        def run() -> str:
            return derive_mailbox_address(
                private_key=private_key, peer_public_key=peer_public_key, pair_id=pair_id
            )

    elif kind == "shared_secret":
        shared = _b64url(case["shared_secret_b64"])

        def run() -> str:
            return mailbox_address_from_shared_secret(shared, pair_id)

    else:
        raise ConformanceFailure(f"unhandled mailbox_address kind: {kind}")
    if case["expected"] == "reject":
        _expect_reject(case, run)
        return
    address = run()
    _equal(address, case["mailbox_address"], "mailbox address")
    _equal(MAILBOX_ADDRESS_INFO_PREFIX + pair_id, case["hkdf_info_utf8"], "HKDF info")
    _equal(
        mailbox_address_from_shared_secret(_b64url(case["shared_secret_b64"]), pair_id),
        address,
        "address from the stated shared secret",
    )


HANDLERS: dict[str, Callable[[Mapping[str, Any]], None]] = {
    "one_scan": _one_scan,
    # Same case kinds as one_scan (the receipt leg, the lock receipt and the
    # first-contact wrapper), so the same handler runs it.
    "one_scan_receipt": _one_scan,
    "timestamps": _timestamps,
    "mailbox_address": _mailbox_address,
    "did_key": _did_key,
    "pair_id": _pair_id,
    "jws": _jws,
    "wire_encoding": _wire_encoding,
    "envelope": _envelope,
    "key_confirmation": _key_confirmation,
    "links": _links,
    "relay_http": _relay_http,
}
