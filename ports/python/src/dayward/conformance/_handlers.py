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
    pq_text = case.get("pq_public_key_b64")
    pq_public_key = _b64url(pq_text) if pq_text else None
    compact = case["compact_jws"]

    def run() -> bytes:
        return verify_compact(compact, purpose, public_key, pq_public_key)

    if case["expected"] == "accept":
        if "alg" in case:
            _equal(
                "DW-MLDSA65-Ed25519-v1" if purpose.is_composite else "EdDSA", case["alg"], "alg"
            )
        _equal(_b64url_str(run()), case["payload_b64"], "verified payload")
        return
    _expect_reject(case, run)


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
    from ..envelope import (
        derive_bootstrap_envelope_key,
        derive_envelope_key,
        envelope_aad,
        open_bootstrap_envelope,
        open_envelope,
    )
    from ..wire import SealedEnvelope

    envelope_json = case["sealed_envelope_json_utf8"]
    pair_id = case["pair_id"]
    expected_recipient = case.get("expected_recipient_did")
    key_source = case["key_source"]

    if key_source == "pair_secret":
        pair_secret = _b64url(case["pair_secret_b64"])

        def derived_key() -> bytes:
            return derive_envelope_key(pair_secret=pair_secret, pair_id=pair_id)

        def run() -> bytes:
            return open_envelope(
                SealedEnvelope.from_canonical_bytes(envelope_json),
                pair_secret=pair_secret,
                pair_id=pair_id,
                expected_recipient_did=expected_recipient,
            )

    elif key_source == "bootstrap_x25519":
        recipient_private_key = _b64url(case["recipient_agreement_private_key_b64"])
        sender_public_key = _b64url(case["sender_agreement_public_key_b64"])

        def derived_key() -> bytes:
            return derive_bootstrap_envelope_key(
                private_key=recipient_private_key, peer_public_key=sender_public_key, pair_id=pair_id
            )

        def run() -> bytes:
            return open_bootstrap_envelope(
                SealedEnvelope.from_canonical_bytes(envelope_json),
                recipient_agreement_private_key=recipient_private_key,
                sender_agreement_public_key=sender_public_key,
                pair_id=pair_id,
                expected_recipient_did=expected_recipient,
            )

    else:
        raise ConformanceFailure(f"unhandled envelope key_source: {key_source}")

    if case["expected"] == "accept":
        _equal(_b64url_str(run()), case["plaintext_b64"], "opened plaintext")
        # The intermediates are pinned too, so a port that gets the right answer
        # by the wrong route still fails here.
        envelope = SealedEnvelope.from_canonical_bytes(envelope_json)
        _equal(
            _b64url_str(envelope_aad(envelope.sender_did, envelope.recipient_did)),
            case["aad_b64"],
            "AAD",
        )
        _equal(_b64url_str(derived_key()), case["derived_key_b64"], "derived key")
        return
    _expect_reject(case, run)


# --------------------------------------------------------------------------- key_confirmation


def _key_confirmation(case: Mapping[str, Any]) -> None:
    from ..key_confirmation import (
        PAIR_SECRET_INFO_LABEL,
        ConfirmationLeg,
        RoleSlots,
        confirmation_key,
        confirmation_tag,
        confirmation_transcript,
        pair_secret_confirmation_info,
        pair_secret_confirmation_key,
        verify_confirmation_tag,
    )
    from ..pair_secret import HKDF_SALT

    leg = ConfirmationLeg(case["leg"])
    _equal(leg.label, case["label_utf8"], "transcript label")
    session_id = case["session_id"]
    binding_hash = case["binding_hash"]
    tag = _b64url(case["tag_b64"])
    # The key source follows the case: a PairSecret (legs .ack / .one_scan_claim)
    # or the two X25519 keys (every other leg).
    keys: dict[str, bytes] = {}
    if "pair_secret_b64" in case:
        keys["pair_secret"] = _b64url(case["pair_secret_b64"])
    else:
        keys["my_agreement_private_key"] = _b64url(case["my_agreement_private_key_b64"])
        keys["peer_agreement_public_key"] = _b64url(case["peer_agreement_public_key_b64"])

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
            tag, leg=leg, session_id=session_id, binding_hash=binding_hash, slots=slots(), **keys
        )

    if case["expected"] == "reject":
        _expect_reject(case, verify)
        return

    _equal(
        _b64url_str(
            confirmation_transcript(
                leg=leg, session_id=session_id, binding_hash=binding_hash, slots=slots()
            )
        ),
        case["transcript_b64"],
        "transcript",
    )
    if "confirmation_key_b64" in case:
        if "pair_secret" not in keys:
            # Leg 2, X25519-keyed (``rdv-kc-v1``, salt ``rendezvous-connect-confirm-v1``).
            from ..key_confirmation import HKDF_INFO_LABEL, HKDF_SALT as CONFIRM_SALT

            _equal(case.get("hkdf_salt_utf8"), CONFIRM_SALT.decode(), "HKDF salt")
            _equal(
                _b64url_str(
                    len(HKDF_INFO_LABEL).to_bytes(4, "big")
                    + HKDF_INFO_LABEL
                    + len(session_id.encode()).to_bytes(4, "big")
                    + session_id.encode()
                ),
                case["hkdf_info_b64"],
                "HKDF info",
            )
        if "pair_secret" in keys:
            _equal(case.get("hkdf_salt_utf8"), HKDF_SALT.decode(), "HKDF salt")
            _equal(
                _b64url_str(pair_secret_confirmation_info(session_id)),
                case["hkdf_info_b64"],
                "HKDF info",
            )
            _check(
                pair_secret_confirmation_info(session_id).startswith(
                    len(PAIR_SECRET_INFO_LABEL).to_bytes(4, "big") + PAIR_SECRET_INFO_LABEL
                ),
                "HKDF info label",
            )
            key = pair_secret_confirmation_key(pair_secret=keys["pair_secret"], session_id=session_id)
        else:
            key = confirmation_key(session_id=session_id, **keys)
        _equal(_b64url_str(key), case["confirmation_key_b64"], "confirmation key K_conf")
    _equal(
        _b64url_str(
            confirmation_tag(
                leg=leg, session_id=session_id, binding_hash=binding_hash, slots=slots(), **keys
            )
        ),
        case["tag_b64"],
        "confirmation tag",
    )
    verify()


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
    _equal(link.kind.payload_type, case["payload_type"], "payload type")
    if link.kind is LinkKind.INVITE:
        _equal(_b64url_str(link.payload), case["payload_json_b64"], "fragment payload bytes")
        link.decode_payload()
        if case.get("signature_reproducibility") == "full":
            _equal(
                build_invite_link(context_id=link.identifier, payload=link.payload),
                url,
                "rebuilt invite link",
            )
        return
    _connect_link(case, url, link)


def _connect_link(case: Mapping[str, Any], url: str, link: Any) -> None:
    """A connect leg: exact JWS, size cap, proof of possession, and its PQ carrier."""
    from ..connect import carrier_hash, carrier_mailbox, select_carrier, verify_connect_leg
    from ..did_key import decode_did_key
    from ..jws import JWSPurpose, verify_compact
    from ..links import MAX_CONNECT_LINK_UTF8_BYTES, LinkKind, build_connect_link
    from ..wire import ConnectAcceptCarrier, ConnectAckCarrier
    from hashlib import sha256

    _equal(link.compact_jws, case["payload_jws"], "fragment compact JWS")
    size = len(url.encode("utf-8"))
    _equal(size, case["url_utf8_bytes"], "link UTF-8 bytes")
    _check(size <= MAX_CONNECT_LINK_UTF8_BYTES, "connect link over the 1536-byte cap")
    _equal(
        build_connect_link(kind=link.kind, session_id=link.identifier, compact_jws=link.compact_jws),
        url,
        "rebuilt connect link",
    )
    leg = link.decode_payload()
    verify_connect_leg(leg)
    if "carrier_b64u" not in case:
        _check(link.kind is LinkKind.CONNECT_REQUEST, "leg 2/3 vector without its carrier")
        return
    carrier = _b64url(case["carrier_b64u"])
    _equal(len(carrier), case["carrier_bytes"], "carrier bytes")
    body = leg.body
    _equal(carrier_mailbox(body.pq_carrier_capability), case["carrier_mailbox"], "carrier mailbox")
    _equal(carrier_hash(carrier).hex(), case["carrier_hash_hex"], "carrier hash")
    _equal(carrier_hash(carrier).hex(), case["carrier_message_id"], "carrier message id")
    _equal(select_carrier([carrier], body.pq_carrier_hash), carrier, "selected carrier")
    if link.kind is LinkKind.CONNECT_ACCEPT:
        purpose, decoder, previous = (
            JWSPurpose.CONNECT_ACCEPT_CARRIER,
            ConnectAcceptCarrier.from_canonical_bytes,
            "request_hash",
        )
    else:
        purpose, decoder, previous = (
            JWSPurpose.CONNECT_ACK_CARRIER,
            ConnectAckCarrier.from_canonical_bytes,
            "accept_hash",
        )
    compact = carrier.decode("ascii")
    from ..jws import peek_payload

    decoded = decoder(peek_payload(compact, purpose))
    _equal(decoded.signing_did, body.signing_did, "carrier signer")
    _equal(decoded.session_id, body.session_id, "carrier session")
    _equal(decoded.pq_carrier_capability, body.pq_carrier_capability, "carrier capability")
    if previous == "request_hash":
        _equal(decoded.request_hash, body.request_hash, "carrier request_hash")
    else:
        _equal(decoded.accept_hash, body.accept_hash, "carrier accept_hash")
    if previous == "accept_hash":
        # §8.10.3 step 6, against the case's own leg-1 commitment.
        commitment = _b64url(case["leg1_initiator_pq_signing_key_commitment_b64"])
        _equal(
            sha256(decoded.pq_signing_public_key).digest(), commitment, "leg-1 commitment"
        )
    verify_compact(
        compact, purpose, decode_did_key(body.signing_did), decoded.pq_signing_public_key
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
        )
        if "pair_secret_b64" in case:
            # .one_scan_claim is PairSecret-keyed (wire 0.2).
            args["pair_secret"] = _b64url(case["pair_secret_b64"])
        else:
            args["my_agreement_private_key"] = _b64url(case["my_agreement_private_key_b64"])
            args["peer_agreement_public_key"] = _b64url(
                case.get(
                    "wrong_peer_agreement_public_key_b64", case["peer_agreement_public_key_b64"]
                )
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
    from ..mailbox_address import MAILBOX_ADDRESS_INFO_PREFIX, derive_mailbox_address

    pair_id = case["pair_id"]
    pair_secret = _b64url(case["pair_secret_b64"])

    def run() -> str:
        return derive_mailbox_address(pair_secret=pair_secret, pair_id=pair_id)

    if case["expected"] == "reject":
        _expect_reject(case, run)
        return
    _equal(run(), case["mailbox_address"], "mailbox address")
    _equal(MAILBOX_ADDRESS_INFO_PREFIX + pair_id, case["hkdf_info_utf8"], "HKDF info")


# --------------------------------------------------------------------------- pair_secret


def _pair_secret(case: Mapping[str, Any]) -> None:
    import hashlib

    from ..pair_secret import HKDF_SALT, pair_secret_from_parts, pair_secret_hkdf_info
    from ..pq import length_prefixed

    z = bytes.fromhex(case["z_hex"])
    ss = bytes.fromhex(case["ss_hex"])
    pair_id = case["pair_id"]
    transcript = bytes.fromhex(case["transcript_hex"])

    def run() -> bytes:
        return pair_secret_from_parts(z=z, ss=ss, pair_id=pair_id, transcript=transcript).raw

    if case["expected"] == "reject":
        _expect_reject(case, run)
        return
    fields = [bytes.fromhex(field["hex"]) for field in case["transcript_fields"]]
    _equal(length_prefixed(*fields).hex(), case["transcript_hex"], "transcript from its fields")
    _equal(hashlib.sha256(transcript).hexdigest(), case["transcript_sha256_hex"], "transcript hash")
    _equal(HKDF_SALT.decode(), case["hkdf_salt_utf8"], "HKDF salt")
    _equal(pair_secret_hkdf_info(pair_id, transcript).hex(), case["hkdf_info_hex"], "HKDF info")
    _equal(run().hex(), case["pair_secret_hex"], "PairSecret")


# --------------------------------------------------------------------------- pq_carrier


def _pq_carrier(case: Mapping[str, Any]) -> None:
    from ..connect import carrier_mailbox, select_carrier

    if "capability_hex" in case:
        capability = bytes.fromhex(case["capability_hex"])
        if case["expected"] == "reject":
            _expect_reject(case, lambda: carrier_mailbox(capability))
        else:
            _equal(carrier_mailbox(capability), case["mailbox"], "carrier mailbox")
        return
    candidates = [
        bytes.fromhex(c["hex"]) if "hex" in c else (c["repeat_unit_utf8"] * int(c["repeat_count"])).encode("utf-8")
        for c in case["candidates"]
    ]
    expected_hash = bytes.fromhex(case["expected_hash_hex"])
    if case["expected"] == "reject":
        _expect_reject(case, lambda: select_carrier(candidates, expected_hash))
        return
    _equal(
        select_carrier(candidates, expected_hash),
        candidates[int(case["selected_index"])],
        "selected carrier",
    )


# --------------------------------------------------------------------------- pq_keys


def _pq_keys(case: Mapping[str, Any]) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from ..pq import (
        COMPOSITE_LABEL,
        CompositeVerifyingKey,
        XWingPrivateKey,
        check_xwing_public_key,
        composite_message,
        mldsa65_public_key_from_seed,
        xwing_encapsulate,
    )

    kind = case["kind"]
    if kind == "mldsa65_keygen":
        _equal(
            mldsa65_public_key_from_seed(bytes.fromhex(case["seed_hex"])).hex(),
            case["public_key_hex"],
            "ML-DSA-65 public key",
        )
    elif kind == "xwing_keygen":
        _equal(
            XWingPrivateKey(bytes.fromhex(case["seed_hex"])).public_key.hex(),
            case["public_key_hex"],
            "X-Wing public key",
        )
    elif kind == "xwing_decapsulate":
        key = XWingPrivateKey(bytes.fromhex(case["seed_hex"]))
        ciphertext = bytes.fromhex(case["ciphertext_hex"])
        if case["expected"] == "reject":
            # A low-order X25519 part: refused by ``decapsulate`` itself (§8.9).
            _expect_reject(case, lambda: key.decapsulate(ciphertext))
            return
        _equal(key.decapsulate(ciphertext).hex(), case["shared_secret_hex"], "X-Wing shared secret")
    elif kind == "xwing_public_key_check":
        public_key = bytes.fromhex(case["public_key_hex"])

        def check() -> None:
            # The modulus check at decode, then encapsulation, which it guards too.
            xwing_encapsulate(check_xwing_public_key(public_key))

        if case["expected"] == "reject":
            _expect_reject(case, check)
        else:
            check()
    elif kind == "composite_signature":
        ed_pk = bytes.fromhex(case["ed25519_public_key_hex"])
        ml_pk = bytes.fromhex(case["mldsa65_public_key_hex"])
        derived_ed = (
            Ed25519PrivateKey.from_private_bytes(bytes.fromhex(case["ed25519_seed_hex"]))
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        _equal(derived_ed.hex(), case["ed25519_public_key_hex"], "Ed25519 public key from seed")
        _equal(
            mldsa65_public_key_from_seed(bytes.fromhex(case["mldsa65_seed_hex"])).hex(),
            case["mldsa65_public_key_hex"],
            "ML-DSA-65 public key from seed",
        )
        _equal(COMPOSITE_LABEL.decode(), case["label_utf8"], "composite label")
        _equal(COMPOSITE_LABEL.hex(), case["mldsa65_context_hex"], "ML-DSA-65 context")
        signing_input = case["signing_input_utf8"].encode("utf-8")
        _equal(composite_message(ed_pk, ml_pk, signing_input).hex(), case["m_prime_hex"], "M'")
        _check(
            CompositeVerifyingKey(ed_pk, ml_pk).verify(bytes.fromhex(case["signature_hex"]), signing_input),
            "composite signature does not verify",
        )
    else:
        raise ConformanceFailure(f"unhandled pq_keys kind: {kind}")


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
    "pair_secret": _pair_secret,
    "pq_carrier": _pq_carrier,
    "pq_keys": _pq_keys,
}
