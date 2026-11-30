"""Every error this library raises, and the reason codes a caller can branch on.

Design rule: one exception class per protocol domain, each carrying a ``reason``
that is a ``str``-valued enum.  ``except LinkError`` catches "the link is bad";
``err.reason is LinkReason.WRONG_HOST`` tells you exactly which bad.  The reason
strings are the same strings the conformance vectors use, so a report can quote
them verbatim.
"""

from __future__ import annotations

from enum import Enum

__all__ = [
    "DaywardError",
    "Reason",
    "CanonicalJSONError",
    "MailboxAddressReason",
    "MailboxAddressError",
    "TimestampError",
    "DidKeyReason",
    "DidKeyError",
    "PairIdReason",
    "PairIdError",
    "JWSReason",
    "JWSError",
    "WireReason",
    "WireFormatError",
    "EnvelopeReason",
    "EnvelopeError",
    "KeyConfirmationReason",
    "KeyConfirmationError",
    "LinkStage",
    "LinkReason",
    "LinkError",
    "RelayPreflightReason",
    "RelayPreflightError",
    "ConnectReason",
    "ConnectError",
]


class Reason(str, Enum):
    """Base class for reason codes.  ``str`` so ``reason == "wrong_host"`` works."""

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return str(self.value)


class DaywardError(Exception):
    """Root of every error raised by this package."""


class CanonicalJSONError(DaywardError):
    """A value could not be canonically encoded, or input was not valid JSON."""


# --------------------------------------------------------------------------- did:key


class DidKeyReason(Reason):
    MISSING_PREFIX = "missing_prefix"
    INVALID_MULTIBASE = "invalid_multibase"
    OVERSIZED_BASE58_PAYLOAD = "oversized_base58_payload"
    INVALID_BASE58 = "invalid_base58"
    INVALID_MULTICODEC = "invalid_multicodec"
    INVALID_KEY_LENGTH = "invalid_key_length"
    NON_CANONICAL_PUBLIC_KEY = "non_canonical_public_key"
    SMALL_ORDER_PUBLIC_KEY = "small_order_public_key"


class DidKeyError(DaywardError):
    def __init__(self, reason: DidKeyReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- pairId


class PairIdReason(Reason):
    INVALID_DID = "invalid_did"


class PairIdError(DaywardError):
    def __init__(self, reason: PairIdReason, cause: DidKeyError | None = None) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.cause = cause


# --------------------------------------------------------------------------- JWS


class JWSReason(Reason):
    WRONG_PART_COUNT = "wrong_part_count"
    UNEXPECTED_PADDING = "unexpected_padding"
    MALFORMED_BASE64 = "malformed_base64"
    INVALID_HEADER = "invalid_header"
    INVALID_SIGNATURE_LENGTH = "invalid_signature_length"
    SIGNATURE_VERIFICATION_FAILED = "signature_verification_failed"
    MALFORMED_PAYLOAD = "malformed_payload"


class JWSError(DaywardError):
    def __init__(self, reason: JWSReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- wire types


class WireReason(Reason):
    MALFORMED_PAYLOAD = "malformed_payload"
    UNKNOWN_BODY_TYPE = "unknown_body_type"
    UNKNOWN_INTENT = "unknown_intent"
    UNSUPPORTED_PROTOCOL_VERSION = "unsupported_protocol_version"
    INVALID_SENDER_DID = "invalid_sender_did"
    INVALID_RECIPIENT_DID = "invalid_recipient_did"
    INVALID_PAIR_ID = "invalid_pair_id"
    INVALID_SESSION_ID = "invalid_session_id"
    INVALID_DISPLAY_NAME = "invalid_display_name"
    INVALID_AGREEMENT_KEY = "invalid_agreement_key"
    INVALID_REQUEST_HASH = "invalid_request_hash"
    INVALID_ACCEPT_HASH = "invalid_accept_hash"
    INVALID_QR_PAYLOAD_HASH = "invalid_qr_payload_hash"
    INVALID_DEPOSIT_HASH = "invalid_deposit_hash"
    INVALID_CAPABILITY = "invalid_capability_hex_string"
    INVALID_SCHEME = "invalid_scheme"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    INVALID_KEY_CONFIRMATION = "invalid_key_confirmation"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_SLOT = "invalid_slot"
    INVALID_TITLE = "invalid_title"
    INVALID_LOCATION = "invalid_location"
    INVALID_NOTE = "invalid_note"
    INVALID_PROPOSAL_ID = "invalid_proposal_id"
    INVALID_ROUND = "invalid_round"
    INVALID_NONCE = "invalid_nonce"
    INVALID_OUTCOME = "invalid_outcome"
    #: UnpairNotice's body kind disagrees with body_type "unpair_notice" — the
    #: two-discriminator rule, MESSAGES.md §9.7.  Pinned by name in
    #: Spec/vectors/wire_encoding.json's
    #: ``reject_unpair_notice_kind_disagrees_with_body_type`` and in
    #: MESSAGES.md §9.7 directly.  Deliberately neither UNKNOWN_BODY_TYPE (body_type
    #: "unpair_notice" *is* known) nor MALFORMED_PAYLOAD (nothing about the
    #: payload is malformed).
    UNPAIR_KIND_MISMATCH = "unpair_kind_mismatch"
    #: UnpairNotice's reason field, unrecognised.  UNLIKE UNPAIR_KIND_MISMATCH
    #: above, this string is NOT pinned by a vector: MESSAGES.md §9.7 only says
    #: an unrecognised reason MUST be rejected, not what to call the rejection.
    INVALID_REASON = "invalid_reason"
    #: ``ask.text`` / ``tell.text`` was empty, or became empty once leading and
    #: trailing whitespace was trimmed (MESSAGES.md §9.8).  PINNED by §9.8 and
    #: by two vectors (``reject_ask_empty_text``,
    #: ``reject_ask_whitespace_only_text``).
    #:
    #: FOUR STRINGS FOR TWO BODIES, NOT EIGHT.  These four are shared by ``ask``
    #: and ``tell``: which body was refused is already stated by ``body_type``,
    #: so naming it again in the reason would be saying it twice.
    THREAD_TEXT_EMPTY = "thread_text_empty"
    #: ``ask.text`` / ``tell.text`` carried an ASCII control character (``<
    #: 0x20`` or ``0x7F``) somewhere in the UNTRIMMED value.  Deliberately
    #: DISTINCT from THREAD_TEXT_EMPTY, and reported in preference to it: §9.8
    #: pins the scan order as control-character first, so ``"\t\n"`` — which
    #: fails both checks — gets this reason in every conformant port rather
    #: than one answer here and another there.
    THREAD_TEXT_CONTROL_CHARACTER = "thread_text_control_character"
    #: ``ask.text`` exceeded 2000 Unicode scalars, or ``tell.text`` exceeded
    #: 4000.  The two caps are deliberately asymmetric (§9.8) and a port must
    #: not collapse them to one number; the reason string is nonetheless the
    #: same, for the reason THREAD_TEXT_EMPTY gives above.
    THREAD_TEXT_TOO_LONG = "thread_text_too_long"
    #: ``ask.expires_at`` was present and fell outside the protocol's own sane
    #: absolute window (``2026-01-01T00:00:00Z`` … ``2100-01-01T00:00:00Z``,
    #: inclusive).  A PLAUSIBILITY check, never a freshness check: an
    #: ``expires_at`` already in the past is valid and simply expired, and
    #: nothing in this port consults a clock to decide it.
    THREAD_EXPIRES_AT_OUT_OF_RANGE = "thread_expires_at_out_of_range"


class TimestampError(CanonicalJSONError):
    """A protocol timestamp outside the rule-7 grammar (PROTOCOL.md §6.1)."""

    reason = WireReason.INVALID_TIMESTAMP


class WireFormatError(DaywardError):
    def __init__(self, reason: WireReason, detail: str | None = None) -> None:
        super().__init__(detail or reason.value)
        self.reason = reason
        self.detail = detail


# --------------------------------------------------------------------------- envelope


class EnvelopeReason(Reason):
    PAIR_ID_MISMATCH = "pair_id_mismatch"
    RECIPIENT_MISMATCH = "recipient_mismatch"
    SENDER_BINDING_MISMATCH = "sender_binding_mismatch"
    AEAD_AUTHENTICATION_FAILED = "aead_authentication_failed"
    MALFORMED_SEALED_BYTES = "malformed_sealed_bytes"


class EnvelopeError(DaywardError):
    def __init__(self, reason: EnvelopeReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- mailbox address


class MailboxAddressReason(Reason):
    INVALID_PAIR_ID = "invalid_pair_id"
    DEGENERATE_AGREEMENT_KEY = "degenerate_agreement_key"


class MailboxAddressError(DaywardError):
    def __init__(self, reason: MailboxAddressReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- key confirmation


class KeyConfirmationReason(Reason):
    INVALID_SESSION_ID = "invalid_session_id"
    INVALID_REQUEST_HASH = "invalid_request_hash"
    INVALID_ACCEPT_HASH = "invalid_accept_hash"
    NON_CANONICAL_AGREEMENT_KEY = "non_canonical_agreement_key"
    MALFORMED_AGREEMENT_KEY = "malformed_agreement_key"
    DEGENERATE_AGREEMENT_KEY = "degenerate_agreement_key"
    TAG_MISMATCH = "tag_mismatch"


class KeyConfirmationError(DaywardError):
    def __init__(self, reason: KeyConfirmationReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- links


class LinkStage(Reason):
    """Where in the pipeline a link was refused.  Mirrors the vectors' ``rejected_at``."""

    LINK_PARSE = "link_parse"
    PAYLOAD_DECODE = "payload_decode"
    JWS_PURPOSE_CHECK = "jws_purpose_check"
    #: The path segment, the payload, and the JWS purpose are all fine; only the
    #: comparison between the path's session id and the SIGNED session_id inside
    #: the verified payload refuses it (PROTOCOL.md §8.4, transcript binding).
    SESSION_ID_BINDING_CHECK = "session_id_binding_check"


class LinkReason(Reason):
    WRONG_SCHEME = "wrong_scheme"
    WRONG_HOST = "wrong_host"
    UNSUPPORTED_PATH = "unsupported_path"
    MISSING_CONTEXT_ID = "missing_context_id"
    INVALID_CONTEXT_ID = "invalid_context_id"
    MISSING_FRAGMENT = "missing_fragment"
    INVALID_FRAGMENT_PAYLOAD = "invalid_fragment_payload"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    MALFORMED_PAYLOAD = "malformed_payload"
    INVALID_LINK = "invalid_link"
    #: The SIGNED session_id (inside the verified payload) disagrees with the
    #: UNSIGNED path segment it arrived under (PROTOCOL.md §8.4).
    SESSION_MISMATCH = "session_mismatch"
    CONTEXT_ID_MISMATCH = "context_id_mismatch"
    #: A bad signature, a wrong JWS purpose and a signer mismatch are ONE reason:
    #: the only correct response to any of them is to reject the link.  The
    #: vectors' ``rejected_at`` value for the purpose case is
    #: ``jws_purpose_check``: that names the gate, not the caller-facing value.
    PROOF_OF_POSSESSION_FAILED = "proof_of_possession_failed"
    EXPIRED = "expired"
    FUTURE_DATED = "future_dated"


class LinkError(DaywardError):
    def __init__(self, reason: LinkReason, stage: LinkStage = LinkStage.LINK_PARSE) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.stage = stage


# --------------------------------------------------------------------------- relay preflight


class RelayPreflightReason(Reason):
    BAD_PAIR_ID = "bad_pair_id"
    BAD_MESSAGE_ID = "bad_message_id"
    BODY_TOO_LARGE = "body_too_large"
    INSECURE_BASE_URL = "insecure_base_url"


class RelayPreflightError(DaywardError):
    def __init__(self, reason: RelayPreflightReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


# --------------------------------------------------------------------------- connect handshake


class ConnectReason(Reason):
    UNKNOWN_SESSION = "unknown_session"
    SESSION_ID_MISMATCH = "session_id_mismatch"
    SELF_CONNECT = "self_connect"
    PEER_DID_MISMATCH = "peer_did_mismatch"
    REQUEST_HASH_MISMATCH = "request_hash_mismatch"
    ACCEPT_HASH_MISMATCH = "accept_hash_mismatch"
    KEY_CONFIRMATION_FAILED = "key_confirmation_failed"
    EXPIRED = "expired"
    FUTURE_DATED = "future_dated"
    WRONG_STATE = "wrong_state"
    SIGNER_MISMATCH = "signer_mismatch"


class ConnectError(DaywardError):
    def __init__(self, reason: ConnectReason) -> None:
        super().__init__(reason.value)
        self.reason = reason
