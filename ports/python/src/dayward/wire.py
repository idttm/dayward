"""The protocol wire types: framing, negotiation bodies, connect legs, envelopes.

Every type here round-trips through :mod:`dayward.canonical`.  Two rules hold
everywhere and are the ones ports get wrong:

* **Absent optionals are omitted, never ``null``.**  A reader accepts an explicit
  ``null`` on the way in and collapses it to omission on the way out — lenient
  read, strict write.
* **Binary fields are standard base64 WITH padding**, not base64url.  That is the
  opposite convention from JWS segments and link fragments.

Decoding is lenient about unknown members (§6.1 rule 13) and does not echo them
back.  Everything else is validated at decode, not merely at construction, so a
hand-built JSON cannot smuggle a malformed DID past a peer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Callable, Mapping, Sequence, Union

from ._base64 import B64Error, b64_decode, b64_encode
from .canonical import (
    decode_json,
    encode_canonical,
    exact_integer,
    floor_to_second,
    format_timestamp,
    parse_timestamp,
)
from .did_key import decode_did_key, is_canonical_x25519_public_key
from .errors import CanonicalJSONError, DidKeyError, WireFormatError, WireReason

__all__ = [
    "PROTOCOL_VERSION",
    "Intent",
    "BodyType",
    "OutcomeKind",
    "TaskState",
    "TimeSlot",
    "Proposal",
    "CounterProposal",
    "FinalizeBody",
    "NegotiationOutcome",
    "UnpairReason",
    "UnpairNotice",
    "Ask",
    "Tell",
    "MessageBody",
    "MessageHeader",
    "ProtocolMessage",
    "SealedEnvelope",
    "SignedEnvelope",
    "ConnectRequest",
    "ConnectAccept",
    "ConnectAck",
    "ConnectAcceptCarrier",
    "ConnectAckCarrier",
    "PQ_CARRIER_CAPABILITY_LENGTH",
    "RDV_TRIM_CHARS",
    "validate_text",
    "validate_display_name",
    "truncate_display_name",
    "MAX_DISPLAY_NAME_UTF8_BYTES",
    "validate_lowercase_hex",
]

#: Wire 0.2 (Dayward 0.7).  ``"0.1"`` was Dayward 0.6 and is refused as
#: ``unsupported_protocol_version`` (MESSAGES.md §9.6).
PROTOCOL_VERSION = "0.2"

# Always used with ``fullmatch``: ``$`` also matches before a trailing newline.
_LOWERCASE_HEX = re.compile(r"[0-9a-f]+")
_ANY_HEX = re.compile(r"[0-9a-fA-F]+")

#: Wire 0.2 caps ``display_name`` in UTF-8 BYTES (PROTOCOL.md §8.2), not scalars:
#: 256 four-byte scalars pushed the accept link past its 1536-byte ceiling.
MAX_DISPLAY_NAME_UTF8_BYTES = 256
MAX_SESSION_ID_SCALARS = 256
MAX_TITLE_SCALARS = 200
MAX_LOCATION_SCALARS = 500
MAX_NOTE_SCALARS = 2000
MAX_SLOTS = 5

# MESSAGES.md §9.8's two thread-text caps.  DELIBERATELY NOT THE SAME NUMBER,
# and a port must not collapse them: a question is a question, an answer can
# legitimately carry the information the question asked for.  Counted in
# Unicode scalars — `len()` on a `str` counts code points, which is what this
# protocol means by a scalar, unlike a UTF-16 code-unit or grapheme count.
MAX_ASK_TEXT_SCALARS = 2000
MAX_TELL_TEXT_SCALARS = 4000

# MESSAGES.md §9.8's TRIM SET: these 26 scalars and no others.  ``str.strip()``
# IS NOT THIS SET and must not be used for ANY of this protocol's emptiness
# checks — it misses U+200B ZERO WIDTH SPACE, and it strips U+001C–U+001F, which
# the set does not carry.
#
# ONE SET, EVERY FIELD.  §9.8 pins it for ``ask``/``tell`` text, PROTOCOL.md
# §8.2 pins the same 26 for ``display_name`` and ``session_id``, and MESSAGES.md
# §10.2 for ``proposal.title``.  Both of this module's emptiness checks —
# :func:`validate_text` and :func:`_validate_thread_text` — use
# ``RDV_TRIM_CHARS``.
#
# NOR IS IT UNICODE ``White_Space=Yes``: it is that property PLUS U+200B, which
# Unicode 4.0.1 removed from the property.  Copy the list; do not derive it.
# Written as code points rather than as string escapes so that it can be diffed
# line by line against §9.8's table.
#
# NOT IN THE SET, though they look like they belong: U+FEFF ZERO WIDTH NO-BREAK
# SPACE (BOM), U+180E, U+200C, U+200D, U+2060, U+2800 and U+3164.  A ``text``
# made only of one of those is CONTENT and MUST be accepted.  (U+001C–U+001F are
# outside the set too, but the control-character check runs first and owns
# them, so that one difference changes no verdict.)
#
# U+0085 NEXT LINE IS IN THE SET AND IS NOT AN ASCII CONTROL CHARACTER.  It is
# above U+007F, so :func:`_has_control_character` does not mask it, and it is
# not one of the twelve, so :func:`_has_bidi_control` does not either: a ``text``
# of one U+0085 reaches check 2, is trimmed away, and is ``thread_text_empty``,
# never ``thread_text_control_character``.
#
# THE TRIM SET AND THE TWELVE ``Bidi_Control`` SCALARS ARE DISJOINT.  A ``text``
# of one U+2069 does NOT trim away and is refused by check 1 as a control
# character (``reject_ask_directional_isolate_only_text``).  U+2028 and U+2029
# are the near-misses in the other direction: in this list, and deliberately
# NOT in check 1.
#
# THE TRIM IS VALIDATION-ONLY.  ``text`` is stored, encoded and signed
# UNTRIMMED and the scalar cap is measured on the untrimmed value.  Normalising
# ``text`` to its trimmed form would change the canonical bytes for an identical
# logical input and break every downstream signature.
_RDV_TRIM_SCALARS = (
    0x0009, 0x000A, 0x000B, 0x000C, 0x000D,  # TAB, LF, VT, FF, CR
    0x0020,                                  # SPACE
    0x0085,                                  # NEXT LINE (NEL)
    0x00A0,                                  # NO-BREAK SPACE
    0x1680,                                  # OGHAM SPACE MARK
    0x2000, 0x2001, 0x2002,                  # EN QUAD, EM QUAD, EN SPACE
    0x2003, 0x2004, 0x2005,                  # EM, THREE-PER-EM, FOUR-PER-EM SPACE
    0x2006, 0x2007, 0x2008,                  # SIX-PER-EM, FIGURE, PUNCTUATION SPACE
    0x2009, 0x200A,                          # THIN SPACE, HAIR SPACE
    0x200B,                                  # ZERO WIDTH SPACE — the one str.strip() misses
    0x2028, 0x2029,                          # LINE SEPARATOR, PARAGRAPH SEPARATOR
    0x202F,                                  # NARROW NO-BREAK SPACE
    0x205F,                                  # MEDIUM MATHEMATICAL SPACE
    0x3000,                                  # IDEOGRAPHIC SPACE
)

#: The 26 scalars above as a ``str``, ready for ``value.strip(RDV_TRIM_CHARS)``.
RDV_TRIM_CHARS = "".join(map(chr, _RDV_TRIM_SCALARS))

# The fixed absolute window `Ask.expires_at` is checked against (MESSAGES.md
# §9.8), inclusive at both ends.  The SAME window §9.7 gives for
# `unpair_notice.sent_at`, not a second one that happens to hold the same two
# instants: both ask "is this even a plausible timestamp", never "is this
# current".  The floor is the protocol's own epoch, so that `1970-01-01` — the
# value a writer emits for a timestamp field it never set — is refused rather
# than waved through.
#
# A PLAUSIBILITY CHECK, NEVER A FRESHNESS CHECK.  Nothing here reads a clock:
# an `expires_at` in the past is VALID, and the ask is simply expired, which
# is a fact about the conversation for the application to act on rather than a
# defect in the bytes.
THREAD_EXPIRES_AT_MIN = datetime(2026, 1, 1, tzinfo=UTC)
THREAD_EXPIRES_AT_MAX = datetime(2100, 1, 1, tzinfo=UTC)


# --------------------------------------------------------------------------- validation helpers


def _has_control_character(value: str) -> bool:
    """The ASCII controls: U+0000–U+001F and U+007F.

    NOT "any C0 or C1 control", and the difference is pinned.  U+0085 NEXT LINE
    is a C1 control AND a member of :data:`RDV_TRIM_CHARS`, and
    ``wire_encoding.json``'s ``reject_ask_next_line_only_text`` pins an ask of
    one U+0085 as ``thread_text_empty`` — the EMPTINESS reason, reached only
    because this predicate does not fire on it.  Widening to C1 flips that
    vector's reason string.  SECURITY.md §15.4 records it as a deliberate
    known delta.

    HALF THE SCREEN.  :func:`_has_disallowed_control` is what call sites use.
    """
    return any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)


#: The twelve scalars with the Unicode property ``Bidi_Control=Yes``, and only
#: those: U+061C ARABIC LETTER MARK; U+200E/U+200F LEFT-TO-RIGHT and
#: RIGHT-TO-LEFT MARK; U+202A–U+202E EMBEDDING/OVERRIDE/POP; U+2066–U+2069
#: ISOLATE/POP.
#:
#: SECURITY.md §15.4 (a MUST): U+202E RIGHT-TO-LEFT OVERRIDE reorders the
#: application's OWN trusted sentence on the one screen whose job is to state
#: what a human is authorising — "«name» wants to connect with you." with
#: ``display_name`` interpolated into it.  It applies to EVERY peer-supplied
#: text field, prose and identifiers alike.
#:
#: WHY A NAMED UNICODE PROPERTY AND NOT A HAND-PICKED LIST: a property can be
#: looked up and re-derived, and a list gets copied wrong.  The vectors pin the
#: members that are easiest to drop:
#: ``reject_connect_request_display_name_directional_isolate`` and
#: ``reject_tell_arabic_letter_mark_in_text``.
#:
#: DELIBERATELY NOT THE WHOLE ``Cf`` CATEGORY, and DELIBERATELY NOT
#: ``Zl``/``Zp``.  U+200D ZERO WIDTH JOINER carries multi-person emoji and
#: U+200C ZERO WIDTH NON-JOINER carries ordinary Persian, Arabic and Indic text;
#: both are ``Cf``, and the vectors pin both as ACCEPTED in a ``display_name``.
#: U+2028 LINE SEPARATOR is ``Zl`` and is pinned as accepted in a ``title``
#: (``accept_title_line_separator_not_escaped``).
#:
#: Written as code points rather than as string escapes so that it can be diffed
#: line by line against the Unicode property.  WIRE CONTRACT: PINNED.
_BIDI_CONTROL_SCALARS = frozenset(
    {
        0x061C,                                  # ARABIC LETTER MARK
        0x200E, 0x200F,                          # LEFT-TO-RIGHT, RIGHT-TO-LEFT MARK
        0x202A, 0x202B,                          # LEFT-TO-RIGHT, RIGHT-TO-LEFT EMBEDDING
        0x202C,                                  # POP DIRECTIONAL FORMATTING
        0x202D, 0x202E,                          # LEFT-TO-RIGHT, RIGHT-TO-LEFT OVERRIDE
        0x2066, 0x2067,                          # LEFT-TO-RIGHT, RIGHT-TO-LEFT ISOLATE
        0x2068,                                  # FIRST STRONG ISOLATE
        0x2069,                                  # POP DIRECTIONAL ISOLATE
    }
)


def _has_bidi_control(value: str) -> bool:
    """``True`` when ``value`` carries any of :data:`_BIDI_CONTROL_SCALARS`."""
    return any(ord(char) in _BIDI_CONTROL_SCALARS for char in value)


def _has_disallowed_control(value: str) -> bool:
    """``_has_control_character(value) or _has_bidi_control(value)``.

    The single screen every peer-supplied text field in this port applies,
    spelled once so a call site cannot pick up one half and miss the other.
    There are three call sites — :func:`validate_text`,
    :func:`_validate_thread_text` and :func:`_validate_pair_id_field`.

    Both halves report through the same reason string at every call site:
    MESSAGES.md §9.8 pins the reason as a class of rejection.

    WHAT IS SHARED IS THE SET, NOT THE ORDER.  See :func:`_validate_thread_text`.
    """
    return _has_control_character(value) or _has_bidi_control(value)


def validate_text(
    value: Any,
    *,
    reason: WireReason,
    max_scalars: int | None = None,
    max_utf8_bytes: int | None = None,
    require_non_empty: bool = True,
) -> str:
    """Reject non-strings, ASCII control characters, and over-long values.

    The cap is ``max_scalars`` Unicode scalars or, for ``display_name`` (wire
    0.2), ``max_utf8_bytes`` UTF-8 bytes.

    ``max_scalars`` counts Unicode scalars (Python code points), and the bound is
    inclusive.

    THE EMPTINESS CHECK USES :data:`RDV_TRIM_CHARS`, NOT ``str.strip()``.
    PROTOCOL.md §8.2 gives ``display_name`` and ``session_id`` — and MESSAGES.md
    §10.2 gives ``proposal.title`` — the SAME 26-scalar set §9.8 gives
    ``ask``/``tell`` text.  The built-in misses U+200B ZERO WIDTH SPACE and
    strips U+001C..U+001F, which the 26 do not carry.  Pinned by the
    ``*_zero_width_space_only`` cases in ``wire_encoding.json``.

    THE CHARACTER SCREEN IS :func:`_has_disallowed_control`, NOT
    :func:`_has_control_character`: SECURITY.md §15.4's twelve
    ``Bidi_Control=Yes`` scalars are refused at every peer-supplied field.
    U+200B, U+200C, U+200D, U+2028 and U+2029 next to real content ARE content.

    This is where §15.4 reaches ``display_name`` — the one peer-supplied string
    the protocol asks an application to interpolate into the application's OWN
    consent sentence — and ``session_id``, an opaque handle in which a bidi
    control has no legitimate reading.

    THE CHECK ORDER HERE IS CONTROL-FIRST.  It is unobservable from outside (all
    three failures share one caller-supplied ``reason``), but see
    :func:`_validate_thread_text`, where it is observable and normative.

    The trim is VALIDATION-ONLY: the UNTRIMMED value is returned and the cap is
    measured on it, because the wire and the signature cover the bytes that
    arrived.
    """
    if not isinstance(value, str):
        raise WireFormatError(reason, "expected a string")
    if _has_disallowed_control(value):
        raise WireFormatError(reason, "contains a control or bidi character")
    if require_non_empty and not value.strip(RDV_TRIM_CHARS):
        raise WireFormatError(reason, "empty after trimming")
    if max_scalars is not None and len(value) > max_scalars:
        raise WireFormatError(reason, f"longer than {max_scalars} Unicode scalars")
    if max_utf8_bytes is not None and len(value.encode("utf-8", "surrogatepass")) > max_utf8_bytes:
        raise WireFormatError(reason, f"longer than {max_utf8_bytes} UTF-8 bytes")
    return value


def validate_display_name(value: Any) -> str:
    """Every received ``display_name`` (connect legs 1–2, the one-scan invite and
    deposit): any failure is ``invalid_display_name`` — empty after the trim, a
    control or ``Bidi_Control`` scalar, or over 256 UTF-8 bytes (PROTOCOL.md §8.2,
    §8.11).  The cap is inclusive.
    """
    return validate_text(
        value, reason=WireReason.INVALID_DISPLAY_NAME, max_utf8_bytes=MAX_DISPLAY_NAME_UTF8_BYTES
    )


def truncate_display_name(value: str, *, max_utf8_bytes: int = MAX_DISPLAY_NAME_UTF8_BYTES) -> str:
    """The SENDER's side of the cap (PROTOCOL.md §8.2): never refuse a long name a
    person typed, send the longest prefix of whole extended grapheme clusters that
    fits in 256 UTF-8 bytes.  The result is a byte prefix of ``value``; the other
    checks still run on it when the message is built.
    """
    from ._grapheme import grapheme_clusters

    if len(value.encode("utf-8", "surrogatepass")) <= max_utf8_bytes:
        return value
    kept: list[str] = []
    size = 0
    for cluster in grapheme_clusters(value):
        cluster_size = len(cluster.encode("utf-8", "surrogatepass"))
        if size + cluster_size > max_utf8_bytes:
            break
        kept.append(cluster)
        size += cluster_size
    return "".join(kept)


def _validate_thread_text(value: Any, *, max_scalars: int) -> str:
    """``ask.text`` / ``tell.text``: MESSAGES.md §9.8's three checks, IN ORDER.

    Deliberately NOT :func:`validate_text`, which takes ONE ``reason`` for all
    three failures.  Each failure here has its own pinned, port-facing reason
    string, and one input must produce exactly one answer in every conformant
    implementation, so the order is normative:

    1. **control characters first**, over the UNTRIMMED value — the ASCII
       controls AND SECURITY.md §15.4's twelve ``Bidi_Control`` scalars,
       :func:`_has_disallowed_control` →
       ``thread_text_control_character``;
    2. **then emptiness**, after stripping :data:`RDV_TRIM_CHARS` — §9.8's
       enumerated 26-scalar trim set, **not** ``str.strip()``, which misses
       U+200B ZERO WIDTH SPACE → ``thread_text_empty``;
    3. **then the cap**, in Unicode scalars → ``thread_text_too_long``.

    ``"\t\n"`` fails checks 1 and 2 both, which is the whole reason §9.8 pins
    an order at all: control-character-first is the more honest report (the
    value is not blank, it is malformed), and a port that orders the two the
    other way round reports ``thread_text_empty`` where the reference reports
    ``thread_text_control_character``.

    ``max_scalars`` differs per body (2000 for ``ask``, 4000 for ``tell``) and
    the reason string does not: which body was refused is already stated by
    ``body_type``.

    THE BIDI SCALARS ARE PART OF CHECK 1, not a fourth check after emptiness.
    ``reject_ask_directional_isolate_only_text`` is a ``text`` of one U+2069 and
    nothing else: it does not trim to empty, and because the screen runs BEFORE
    the emptiness check the answer is ``thread_text_control_character`` and not
    ``thread_text_empty``.

    U+200E/U+200F do appear in ordinary bidirectional writing, and refusing them
    in free-form prose is a real cost.  §15.4 makes that judgment for every field
    rather than exempting prose.
    """
    if not isinstance(value, str):
        raise WireFormatError(WireReason.MALFORMED_PAYLOAD, "text must be a string")
    if _has_disallowed_control(value):
        raise WireFormatError(
            WireReason.THREAD_TEXT_CONTROL_CHARACTER, "contains a control or bidi character"
        )
    if not value.strip(RDV_TRIM_CHARS):
        raise WireFormatError(WireReason.THREAD_TEXT_EMPTY, "empty after trimming")
    if len(value) > max_scalars:
        raise WireFormatError(
            WireReason.THREAD_TEXT_TOO_LONG, f"longer than {max_scalars} Unicode scalars"
        )
    return value


def _validate_proposal_id(value: Any) -> str:
    """``proposal_id``: **non-empty, and nothing else about the characters.**

    Deliberately NOT :func:`validate_text`.  MESSAGES.md §9.2 says
    ``proposal_id`` is "validated for non-emptiness only, no length cap, no
    charset restriction" and §10.2's table repeats the bare word "non-empty".
    Only ``display_name``, ``session_id`` (PROTOCOL.md §8.2) and ``title``
    (§10.2) carry the 26-scalar trim; applying it here would REFUSE an id of one
    U+200B that the protocol accepts.

    Size is bounded by whatever carries the value — the relay's 65 536-byte body
    cap (TRANSPORT.md §13.5) or the link fragment's 24 576-byte decoded-payload
    cap (§14.4).
    """
    if not isinstance(value, str):
        raise WireFormatError(WireReason.INVALID_PROPOSAL_ID, "expected a string")
    if not value:
        raise WireFormatError(WireReason.INVALID_PROPOSAL_ID, "proposal_id is empty")
    return value


def validate_lowercase_hex(value: Any, *, reason: WireReason, length: int) -> str:
    if not isinstance(value, str) or len(value) != length or not _LOWERCASE_HEX.fullmatch(value):
        raise WireFormatError(reason, f"expected {length} lowercase hex characters")
    return value


def _validate_did(value: Any, *, reason: WireReason) -> str:
    if not isinstance(value, str):
        raise WireFormatError(reason, "expected a string")
    try:
        decode_did_key(value)
    except DidKeyError as exc:
        raise WireFormatError(reason, exc.reason.value) from exc
    return value


def _validate_pair_id_field(value: Any) -> str:
    """The envelope's ``pair_id``: non-empty, no control or bidi character.

    Deliberately **not** required to be 64 hex at this layer, even though every
    real value is — the relay preflight is where the ``^[a-f0-9]{64}$`` shape is
    enforced.  Which is precisely why the character screen has to be here:
    nothing else on this path would notice.

    A ``pair_id`` is a derived SHA-256 hex string that nothing renders to a
    human, so SECURITY.md §15.4's reordering attack does not reach it — the
    screen is here because a bidi control in an opaque identifier has no
    legitimate reading at all (``reject_sealed_envelope_with_bidi_control_pair_id``
    says exactly that).
    """
    if not isinstance(value, str) or not value or _has_disallowed_control(value):
        raise WireFormatError(WireReason.INVALID_PAIR_ID)
    return value


def _required(mapping: Mapping[str, Any], key: str) -> Any:
    if key not in mapping or mapping[key] is None:
        raise WireFormatError(WireReason.MALFORMED_PAYLOAD, f"missing {key!r}")
    return mapping[key]


def _required_str(mapping: Mapping[str, Any], key: str) -> str:
    value = _required(mapping, key)
    if not isinstance(value, str):
        raise WireFormatError(WireReason.MALFORMED_PAYLOAD, f"{key!r} must be a string")
    return value


def _optional_str(mapping: Mapping[str, Any], key: str) -> str | None:
    return None if _optional(mapping, key) is None else _required_str(mapping, key)


def _optional(mapping: Mapping[str, Any], key: str) -> Any | None:
    """Absent and explicit-``null`` both read as absent (lenient read)."""
    value = mapping.get(key)
    return None if value is None else value


def _as_object(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise WireFormatError(WireReason.MALFORMED_PAYLOAD, "expected a JSON object")
    return value


def _decode_canonical_int(value: Any, *, reason: WireReason) -> int:
    """Decode a canonical-format integer token per PROTOCOL.md §6.1 rule 10.

    A conformant reader MUST accept any standard JSON number token whose value
    is exactly an integer, including one carrying a decimal point or an
    exponent, provided the fractional part is exactly zero — ``1``, ``1.0``,
    ``1e0`` and ``1E0`` all denote the integer ``1`` and MUST be accepted —
    and MUST reject a nonzero fractional part or a value overflowing the
    field's integer width.

    ``reason`` is the "this token is not a canonical integer at all" reason —
    ``WireReason.MALFORMED_PAYLOAD`` for ``round`` (pinned by
    ``reject_round_nonzero_fractional_part`` and
    ``reject_round_overflows_integer_width``).  A value that DOES decode to an
    integer but fails a business rule — ``round`` outside ``{1, 2}`` — is a
    separate check the caller makes afterward with its own reason
    (``WireReason.INVALID_ROUND``; see ``reject_round_fractional_zero_out_of_range``).

    :func:`dayward.canonical.decode_json` already refuses every token RFC 8259
    forbids (a leading ``+`` or zero, hex, ``NaN``, ``Infinity``) and keeps the
    others exact, so no rounding happens before this check.
    """
    decoded = exact_integer(value)
    if decoded is None:
        raise WireFormatError(reason, "must be an exact 64-bit JSON integer")
    return decoded


def _timestamp(value: Any, *, reason: WireReason = WireReason.INVALID_TIMESTAMP) -> datetime:
    try:
        return parse_timestamp(value)
    except CanonicalJSONError as exc:
        raise WireFormatError(reason, str(exc)) from exc


def _binary(value: Any, *, reason: WireReason, expected_length: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise WireFormatError(reason, "expected a base64 string")
    try:
        decoded = b64_decode(value)
    except B64Error as exc:
        raise WireFormatError(reason, str(exc)) from exc
    if expected_length is not None and len(decoded) != expected_length:
        raise WireFormatError(reason, f"expected {expected_length} bytes")
    return decoded


def _agreement_key(value: Any) -> bytes:
    key = _binary(value, reason=WireReason.INVALID_AGREEMENT_KEY, expected_length=32)
    # X25519: compare WITHOUT masking bit 255.  See did_key.py's module docstring.
    if not is_canonical_x25519_public_key(key):
        raise WireFormatError(WireReason.INVALID_AGREEMENT_KEY, "non-canonical X25519 key")
    return key


# --------------------------------------------------------------------------- enums


class Intent(str, Enum):
    """The whole registry.  ``meet.group.v1`` and ``task.handoff.v1`` are reserved names only."""

    MEET_INVITE_V1 = "meet.invite.v1"
    #: The intent an ``UnpairNotice`` message travels under (MESSAGES.md
    #: §9.4, §9.7).  Settled: ``pair.unpair.v1`` is its own registry entry,
    #: not ``MEET_INVITE_V1``, because the notice answers nothing, is not a
    #: step of any negotiation, and can arrive for a pair that never
    #: negotiated anything — routing it under the meeting intent would hand a
    #: trust-revocation message to the meeting negotiator.
    UNPAIR_V1 = "pair.unpair.v1"
    #: The intent BOTH thread bodies travel under (MESSAGES.md §9.4, §9.8) —
    #: ONE intent carrying TWO ``body_type`` values, ``ask`` and ``tell``.  An
    #: intent does not name one body: ``meet.invite.v1`` has always carried
    #: four.  ``intent`` and ``body_type`` are two independent fields and
    #: NEITHER MAY BE INFERRED FROM THE OTHER, so a router keyed off ``intent``
    #: alone cannot decode ``thread.message.v1`` at all.  Not folded into
    #: ``meet.invite.v1`` because a free-form question is not a step of
    #: Proposal → Counter → Finalize; not split into two intents because a
    #: ``tell`` names the ``ask`` it answers in ``header.causation_id`` and
    #: shares its ``context_id`` — the two are one conversation, and splitting
    #: them would route it to two places at the intent layer for no reader.
    THREAD_MESSAGE_V1 = "thread.message.v1"


class BodyType(str, Enum):
    """The closed set of ``body_type`` discriminators.  Note: there is no ``connect_ack``."""

    PROPOSAL = "proposal"
    COUNTER = "counter"
    FINALIZE = "finalize"
    OUTCOME = "outcome"
    CONNECT_REQUEST = "connect_request"
    CONNECT_ACCEPT = "connect_accept"
    #: Carries an ``UnpairNotice``: one device telling its peer that a human
    #: unpaired locally.  Rides the pair mailbox inside the existing
    #: ``SealedEnvelope``, so it inherits the signature, the duplicate-key
    #: refusal and the size cap — nothing here re-implements any of that.
    UNPAIR_NOTICE = "unpair_notice"
    #: Carries an :class:`Ask`: a free-form QUESTION one paired device puts to
    #: the other, scoped to a thread by ``header.context_id``.  Routing is on
    #: ``body_type`` ALONE — unlike ``unpair_notice``, the body carries no
    #: discriminator of its own (§9.8).
    ASK = "ask"
    #: Carries a :class:`Tell`: the ANSWER to an ``ask``, or an unsolicited
    #: offer of information.  Same intent as ``ASK``, same absence of a
    #: body-level discriminator; whether it answers anything is said by
    #: ``header.causation_id`` and nowhere else.
    TELL = "tell"


class OutcomeKind(str, Enum):
    FINALIZED = "finalized"
    DECLINED = "declined"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class TaskState(str, Enum):
    WORKING = "working"
    INPUT_REQUIRED = "input_required"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in (TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED)

    def can_transition_to(self, other: "TaskState") -> bool:
        """A terminal state has no outgoing edges, including to itself."""
        if self.is_terminal or other is self:
            return False
        return True


# --------------------------------------------------------------------------- negotiation bodies


@dataclass(frozen=True, slots=True)
class TimeSlot:
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "start", floor_to_second(self.start))
        object.__setattr__(self, "end", floor_to_second(self.end))
        if self.end <= self.start:
            # A sub-second slot (positive duration before flooring, zero after)
            # is therefore rejected.
            raise WireFormatError(WireReason.INVALID_SLOT, "end must be strictly after start")

    def to_wire(self) -> dict[str, Any]:
        return {"end": self.end, "start": self.start}

    @classmethod
    def from_wire(cls, value: Any) -> "TimeSlot":
        obj = _as_object(value)
        return cls(
            start=_timestamp(_required(obj, "start")),
            end=_timestamp(_required(obj, "end")),
        )


def _slots_from_wire(value: Any) -> tuple[TimeSlot, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise WireFormatError(WireReason.INVALID_SLOT, "slots must be an array")
    slots = tuple(TimeSlot.from_wire(item) for item in value)
    if not 1 <= len(slots) <= MAX_SLOTS:
        raise WireFormatError(WireReason.INVALID_SLOT, f"1..{MAX_SLOTS} slots required")
    if len(set(slots)) != len(slots):
        raise WireFormatError(WireReason.INVALID_SLOT, "duplicate slot after canonicalization")
    # Array order is meaningful and is never sorted; a receiver MUST NOT reject
    # on ordering, and SHOULD re-sort defensively before display.
    return slots


@dataclass(frozen=True, slots=True)
class Proposal:
    proposal_id: str
    slots: tuple[TimeSlot, ...]
    title: str
    location: str | None = None
    note: str | None = None

    def __post_init__(self) -> None:
        _validate_proposal_id(self.proposal_id)
        validate_text(self.title, reason=WireReason.INVALID_TITLE, max_scalars=MAX_TITLE_SCALARS)
        if self.location is not None:
            validate_text(
                self.location,
                reason=WireReason.INVALID_LOCATION,
                max_scalars=MAX_LOCATION_SCALARS,
                require_non_empty=False,
            )
        if self.note is not None:
            validate_text(
                self.note,
                reason=WireReason.INVALID_NOTE,
                max_scalars=MAX_NOTE_SCALARS,
                require_non_empty=False,
            )
        if not 1 <= len(self.slots) <= MAX_SLOTS:
            raise WireFormatError(WireReason.INVALID_SLOT, f"1..{MAX_SLOTS} slots required")

    def to_wire(self) -> dict[str, Any]:
        wire: dict[str, Any] = {
            "proposal_id": self.proposal_id,
            "slots": [slot.to_wire() for slot in self.slots],
            "title": self.title,
        }
        if self.location is not None:
            wire["location"] = self.location
        if self.note is not None:
            wire["note"] = self.note
        return wire

    @classmethod
    def from_wire(cls, value: Any) -> "Proposal":
        obj = _as_object(value)
        return cls(
            proposal_id=_required(obj, "proposal_id"),
            slots=_slots_from_wire(_required(obj, "slots")),
            title=_required(obj, "title"),
            location=_optional(obj, "location"),
            note=_optional(obj, "note"),
        )


@dataclass(frozen=True, slots=True)
class CounterProposal:
    proposal_id: str
    slots: tuple[TimeSlot, ...]
    title: str
    round: int
    location: str | None = None
    note: str | None = None

    def __post_init__(self) -> None:
        Proposal(
            proposal_id=self.proposal_id,
            slots=self.slots,
            title=self.title,
            location=self.location,
            note=self.note,
        )
        if self.round not in (1, 2):
            raise WireFormatError(WireReason.INVALID_ROUND, "round must be 1 or 2")

    def to_wire(self) -> dict[str, Any]:
        wire = Proposal(
            proposal_id=self.proposal_id,
            slots=self.slots,
            title=self.title,
            location=self.location,
            note=self.note,
        ).to_wire()
        wire["round"] = self.round
        return wire

    @classmethod
    def from_wire(cls, value: Any) -> "CounterProposal":
        obj = _as_object(value)
        base = Proposal.from_wire(obj)
        round_value = _decode_canonical_int(_required(obj, "round"), reason=WireReason.MALFORMED_PAYLOAD)
        return cls(
            proposal_id=base.proposal_id,
            slots=base.slots,
            title=base.title,
            round=round_value,
            location=base.location,
            note=base.note,
        )


def _validate_nonce(value: Any) -> str:
    """32 hex characters.  Decodes case-insensitively, MUST encode lowercase."""
    if not isinstance(value, str) or len(value) != 32 or not _ANY_HEX.fullmatch(value):
        raise WireFormatError(WireReason.INVALID_NONCE, "expected 32 hex characters")
    return value.lower()


@dataclass(frozen=True, slots=True)
class FinalizeBody:
    proposal_id: str
    slot: TimeSlot
    nonce: str

    def __post_init__(self) -> None:
        _validate_proposal_id(self.proposal_id)
        object.__setattr__(self, "nonce", _validate_nonce(self.nonce))

    def to_wire(self) -> dict[str, Any]:
        return {"nonce": self.nonce, "proposal_id": self.proposal_id, "slot": self.slot.to_wire()}

    @classmethod
    def from_wire(cls, value: Any) -> "FinalizeBody":
        obj = _as_object(value)
        return cls(
            proposal_id=_required(obj, "proposal_id"),
            slot=TimeSlot.from_wire(_required(obj, "slot")),
            nonce=_required(obj, "nonce"),
        )


@dataclass(frozen=True, slots=True)
class NegotiationOutcome:
    outcome: OutcomeKind
    slot: TimeSlot | None = None
    nonce: str | None = None

    def __post_init__(self) -> None:
        if self.outcome is OutcomeKind.FINALIZED:
            if self.slot is None or self.nonce is None:
                raise WireFormatError(WireReason.INVALID_OUTCOME, "finalized needs slot and nonce")
            object.__setattr__(self, "nonce", _validate_nonce(self.nonce))
        elif self.slot is not None or self.nonce is not None:
            raise WireFormatError(WireReason.INVALID_OUTCOME, "only finalized carries slot/nonce")

    def to_wire(self) -> dict[str, Any]:
        wire: dict[str, Any] = {"outcome": self.outcome.value}
        if self.outcome is OutcomeKind.FINALIZED:
            assert self.slot is not None and self.nonce is not None
            wire["slot"] = self.slot.to_wire()
            wire["nonce"] = self.nonce
        return wire

    @classmethod
    def from_wire(cls, value: Any) -> "NegotiationOutcome":
        obj = _as_object(value)
        raw = _required(obj, "outcome")
        try:
            kind = OutcomeKind(raw)
        except ValueError as exc:
            raise WireFormatError(WireReason.INVALID_OUTCOME, str(raw)) from exc
        if kind is OutcomeKind.FINALIZED:
            return cls(
                outcome=kind,
                slot=TimeSlot.from_wire(_required(obj, "slot")),
                nonce=_required(obj, "nonce"),
            )
        # Extra members (a sender-added "reason") are ignored, never stored.
        return cls(outcome=kind)


UNPAIR_NOTICE_KIND = "rdv-unpair-v1"
"""The fixed, self-declaring discriminator every ``UnpairNotice`` carries on the wire.  Checked
AT DECODE (``UnpairNotice.from_wire``) — not deferred to a later verification step — so a body
that declares ``body_type: "unpair_notice"`` but a different ``kind`` is refused before anything
else about it is trusted.  The router (``ProtocolMessage.from_wire``) only knows ``body_type``, so
a ``kind`` mismatch has to be caught here or nowhere.
"""


class UnpairReason(str, Enum):
    """Why a pair was unpaired, as the ORIGINATING device reports it to its peer.

    Exactly one value today — start small, widen later.  An unrecognised wire string is a decode
    failure, never mapped onto ``USER_UNPAIRED``.
    """

    #: A human, on the sending device, took the explicit "unpair" action.  The only reason this
    #: version of the protocol can express.
    USER_UNPAIRED = "user_unpaired"


@dataclass(frozen=True, slots=True)
class UnpairNotice:
    """The signal one device sends its peer when a human unpairs locally: "my copy of this
    relationship is gone; yours should stop treating it as live."

    Rides the pair mailbox inside the existing ``SealedEnvelope``, so it inherits the signature,
    the duplicate-key refusal and the size cap — this type adds none of that itself.

    ``pair_id`` is structural only: required and must decode as a JSON string, nothing more.  It
    is NOT re-validated for shape here (no non-empty/no-control-character check the way the
    envelope's own ``pair_id`` gets via ``_validate_pair_id_field``) — matching ``MessageHeader``'s
    ``context_id``/``message_id``, which only have to decode as a JSON string.  A caller deciding
    whether this IS the pair it expected compares ``pair_id`` against its own independently-known
    context.
    """

    pair_id: str
    sent_at: datetime
    reason: UnpairReason
    kind: str = UNPAIR_NOTICE_KIND

    def __post_init__(self) -> None:
        # Settled here, not deferred — see UNPAIR_NOTICE_KIND's own doc.
        if self.kind != UNPAIR_NOTICE_KIND:
            raise WireFormatError(WireReason.UNPAIR_KIND_MISMATCH, self.kind)
        object.__setattr__(self, "sent_at", floor_to_second(self.sent_at))

    def to_wire(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "pair_id": self.pair_id,
            "reason": self.reason.value,
            "sent_at": self.sent_at,
        }

    @classmethod
    def from_wire(cls, value: Any) -> "UnpairNotice":
        obj = _as_object(value)
        # kind first, before anything else about the body is trusted — see
        # UNPAIR_NOTICE_KIND's own doc.
        kind = _required(obj, "kind")
        if kind != UNPAIR_NOTICE_KIND:
            raise WireFormatError(WireReason.UNPAIR_KIND_MISMATCH, str(kind))
        pair_id = _required_str(obj, "pair_id")
        sent_at = _timestamp(_required(obj, "sent_at"))
        raw_reason = _required(obj, "reason")
        try:
            reason = UnpairReason(raw_reason)
        except ValueError as exc:
            raise WireFormatError(WireReason.INVALID_REASON, str(raw_reason)) from exc
        return cls(pair_id=pair_id, sent_at=sent_at, reason=reason, kind=kind)

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "UnpairNotice":
        return cls.from_wire(decode_json(data))


# --------------------------------------------------------------------------- thread bodies


@dataclass(frozen=True, slots=True)
class Ask:
    """A free-form QUESTION one paired device puts to the other (MESSAGES.md §9.8).

    The protocol's first free-form text payload, alongside :class:`Tell`.
    Everything defined before these two is structured — slots, hashes, keys,
    closed vocabularies — which is why most of the rules here are about
    CONTAINING free text rather than parsing it.

    NO DISCRIMINATOR, NO IDENTIFIERS.  There is no ``kind``, no ``ask_id`` and
    no ``thread_id``, and a conformant implementation MUST NOT add one — the
    deliberate opposite of :class:`UnpairNotice`, whose ``kind`` is the one
    self-declaring body in this protocol.  The identities live in the header,
    where every receiver already reads them: the THREAD is ``header.context_id``, the MESSAGE is
    ``header.message_id``, and what a ``tell`` answers is
    ``header.causation_id``.

    ``text`` and ``expires_at`` are validated at DECODE as well as at
    construction, so a hand-built JSON gets exactly the checks an outgoing
    ``Ask`` gets.  Nothing here proves anything on its own: the AEAD/pair
    binding, the JWS, the duplicate-key refusal and the size cap all come from
    the ``SealedEnvelope``/``ProtocolMessage`` path this body rides inside, and
    ``text`` is unauthenticated peer-authored input until that machinery has
    run.
    """

    #: The question itself.  Non-empty after trimming, no ASCII control
    #: character anywhere in the untrimmed value, at most 2000 Unicode scalars
    #: — checked in that order, see :func:`_validate_thread_text`.
    text: str
    #: When the question stops being worth answering, if the sender said so at
    #: all.  OPTIONAL and OMITTED ENTIRELY when absent, never written as
    #: ``null`` — the rule ``MessageHeader.causation_id`` already follows.  An
    #: explicit ``null`` on the way IN is accepted and collapses to omission on
    #: the way OUT (lenient read, strict write).  Whole-second, floored at
    #: construction AND at decode, and range-checked against
    #: ``THREAD_EXPIRES_AT_MIN``/``MAX`` — a plausibility check, never a
    #: freshness check.
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        _validate_thread_text(self.text, max_scalars=MAX_ASK_TEXT_SCALARS)
        if self.expires_at is not None:
            floored = floor_to_second(self.expires_at)
            if not THREAD_EXPIRES_AT_MIN <= floored <= THREAD_EXPIRES_AT_MAX:
                raise WireFormatError(
                    WireReason.THREAD_EXPIRES_AT_OUT_OF_RANGE, format_timestamp(floored)
                )
            object.__setattr__(self, "expires_at", floored)

    def to_wire(self) -> dict[str, Any]:
        wire: dict[str, Any] = {"text": self.text}
        if self.expires_at is not None:
            wire["expires_at"] = self.expires_at
        return wire

    @classmethod
    def from_wire(cls, value: Any) -> "Ask":
        obj = _as_object(value)
        text = _required(obj, "text")
        raw_expires_at = _optional(obj, "expires_at")
        return cls(
            text=text,
            expires_at=None if raw_expires_at is None else _timestamp(raw_expires_at),
        )

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "Ask":
        return cls.from_wire(decode_json(data))


@dataclass(frozen=True, slots=True)
class Tell:
    """A free-form ANSWER, or an unsolicited OFFER of information (MESSAGES.md §9.8).

    WHETHER IT ANSWERS ANYTHING IS SAID BY THE HEADER, NOT BY THIS TYPE.  A
    ``tell`` replying to an ``ask`` sets ``header.causation_id`` to that ask's
    ``header.message_id`` and carries the same ``header.context_id``; an
    unsolicited one omits ``causation_id`` entirely.  **The body is
    byte-identical in the two cases** — which is exactly why the fact lives in
    the header, stated once where a receiver already reads it, rather than as a
    body-level copy that could contradict it.

    ``text`` follows :class:`Ask`'s three rules unchanged, against a cap of
    4000 Unicode scalars rather than 2000.  The two caps are deliberately
    asymmetric and MUST NOT be collapsed to one number.
    """

    #: The answer, or the offered information.  Validated identically to
    #: ``Ask.text`` but against ``MAX_TELL_TEXT_SCALARS``.
    text: str

    def __post_init__(self) -> None:
        _validate_thread_text(self.text, max_scalars=MAX_TELL_TEXT_SCALARS)

    def to_wire(self) -> dict[str, Any]:
        return {"text": self.text}

    @classmethod
    def from_wire(cls, value: Any) -> "Tell":
        return cls(text=_required(_as_object(value), "text"))

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "Tell":
        return cls.from_wire(decode_json(data))


# --------------------------------------------------------------------------- framing


@dataclass(frozen=True, slots=True)
class MessageHeader:
    context_id: str
    message_id: str
    sent_at: datetime
    causation_id: str | None = None
    protocol_version: str = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "sent_at", floor_to_second(self.sent_at))

    def to_wire(self) -> dict[str, Any]:
        wire: dict[str, Any] = {
            "context_id": self.context_id,
            "message_id": self.message_id,
            "protocol_version": self.protocol_version,
            "sent_at": self.sent_at,
        }
        if self.causation_id is not None:
            wire["causation_id"] = self.causation_id
        return wire

    @classmethod
    def from_wire(cls, value: Any) -> "MessageHeader":
        obj = _as_object(value)
        return cls(
            context_id=_required_str(obj, "context_id"),
            message_id=_required_str(obj, "message_id"),
            sent_at=_timestamp(_required(obj, "sent_at")),
            causation_id=_optional_str(obj, "causation_id"),
            protocol_version=_required_str(obj, "protocol_version"),
        )

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "MessageHeader":
        return cls.from_wire(decode_json(data))


#: Every shape ``ProtocolMessage.body`` can hold — ALL NINE of §9.3's closed
#: set, in the order that section lists them.
#:
#: ``ConnectRequest``/``ConnectAccept`` are forward references because both are
#: defined further down this file; ``Union`` is used rather than ``|`` for
#: exactly that reason, since ``X | "Y"`` is a runtime expression that cannot
#: name a class that does not exist yet.  Both stay in the set even though
#: no flow PRODUCES either today (§9.3: the three connect legs travel
#: as bare link payloads) — the set is closed, not sparse, and a receiver must
#: still be able to decode them.
MessageBody = Union[
    Proposal,
    CounterProposal,
    FinalizeBody,
    NegotiationOutcome,
    "ConnectRequest",
    "ConnectAccept",
    UnpairNotice,
    Ask,
    Tell,
]


@dataclass(frozen=True, slots=True)
class ProtocolMessage:
    """The plaintext inside a ``SealedEnvelope``, and the whole payload of an ``/i/`` link."""

    header: MessageHeader
    intent: Intent
    body_type: BodyType
    #: One of the nine shapes ``MessageBody`` names.
    body: MessageBody

    def to_wire(self) -> dict[str, Any]:
        return {
            "body": self.body.to_wire(),
            "body_type": self.body_type.value,
            "header": self.header.to_wire(),
            "intent": self.intent.value,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "ProtocolMessage":
        obj = _as_object(value)
        header = MessageHeader.from_wire(_required(obj, "header"))
        if header.protocol_version != PROTOCOL_VERSION:
            raise WireFormatError(WireReason.UNSUPPORTED_PROTOCOL_VERSION, header.protocol_version)
        raw_intent = _required(obj, "intent")
        try:
            intent = Intent(raw_intent)
        except ValueError as exc:
            raise WireFormatError(WireReason.UNKNOWN_INTENT, str(raw_intent)) from exc
        raw_body_type = _required(obj, "body_type")
        try:
            body_type = BodyType(raw_body_type)
        except ValueError as exc:
            # Refused BEFORE `body` is looked at, so a hostile body never reaches
            # any decoder.
            raise WireFormatError(WireReason.UNKNOWN_BODY_TYPE, str(raw_body_type)) from exc
        raw_body = _required(obj, "body")
        # One entry per BodyType, and the same nine `MessageBody` names — the
        # two are checked against each other by mypy now that `body` is typed.
        # `ask` and `tell` BOTH appear here under the one `thread.message.v1`
        # intent: `intent` was read above and `body_type` is read here, as two
        # independent fields, because neither may be inferred from the other.
        decoders: dict[BodyType, Callable[[Any], MessageBody]] = {
            BodyType.PROPOSAL: Proposal.from_wire,
            BodyType.COUNTER: CounterProposal.from_wire,
            BodyType.FINALIZE: FinalizeBody.from_wire,
            BodyType.OUTCOME: NegotiationOutcome.from_wire,
            BodyType.CONNECT_REQUEST: ConnectRequest.from_wire,
            BodyType.CONNECT_ACCEPT: ConnectAccept.from_wire,
            BodyType.UNPAIR_NOTICE: UnpairNotice.from_wire,
            BodyType.ASK: Ask.from_wire,
            BodyType.TELL: Tell.from_wire,
        }
        return cls(header=header, intent=intent, body_type=body_type, body=decoders[body_type](raw_body))

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "ProtocolMessage":
        return cls.from_wire(decode_json(data))


# --------------------------------------------------------------------------- envelope types


@dataclass(frozen=True, slots=True)
class SealedEnvelope:
    sealed: bytes
    sender_did: str
    recipient_did: str
    pair_id: str

    def __post_init__(self) -> None:
        _validate_did(self.sender_did, reason=WireReason.INVALID_SENDER_DID)
        _validate_did(self.recipient_did, reason=WireReason.INVALID_RECIPIENT_DID)
        _validate_pair_id_field(self.pair_id)

    def to_wire(self) -> dict[str, Any]:
        return {
            "pair_id": self.pair_id,
            "recipient_did": self.recipient_did,
            "sealed": b64_encode(self.sealed),
            "sender_did": self.sender_did,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "SealedEnvelope":
        obj = _as_object(value)
        return cls(
            sealed=_binary(_required(obj, "sealed"), reason=WireReason.MALFORMED_PAYLOAD),
            sender_did=_required(obj, "sender_did"),
            recipient_did=_required(obj, "recipient_did"),
            pair_id=_validate_pair_id_field(obj.get("pair_id")),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "SealedEnvelope":
        return cls.from_wire(decode_json(data))


@dataclass(frozen=True, slots=True)
class SignedEnvelope:
    """``{"jws": "<compact JWS over the canonical SealedEnvelope bytes>"}``."""

    jws: str

    def to_wire(self) -> dict[str, Any]:
        return {"jws": self.jws}

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "SignedEnvelope":
        obj = _as_object(value)
        jws = _required(obj, "jws")
        if not isinstance(jws, str):
            raise WireFormatError(WireReason.MALFORMED_PAYLOAD, "jws must be a string")
        return cls(jws=jws)

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "SignedEnvelope":
        return cls.from_wire(decode_json(data))


# --------------------------------------------------------------------------- connect legs

PQ_CARRIER_CAPABILITY_LENGTH = 16
_MLDSA65_PUBLIC_KEY_LENGTH = 1952
_XWING_PUBLIC_KEY_LENGTH = 1216
_XWING_CIPHERTEXT_LENGTH = 1120


def _check_length(value: bytes, length: int, reason: WireReason) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)) or len(value) != length:
        raise WireFormatError(reason, f"expected {length} bytes")
    return bytes(value)


def _check_kem_modulus(kem_public_key: bytes) -> None:
    """PROTOCOL.md §3.6: the FIPS 203 modulus check at decode, explicit."""
    from .pq import xwing_public_key_passes_modulus_check

    if not xwing_public_key_passes_modulus_check(kem_public_key):
        raise WireFormatError(WireReason.INVALID_KEM_PUBLIC_KEY, "fails the FIPS 203 modulus check")


def _validate_display_name(value: str) -> None:
    validate_display_name(value)


def _validate_session_id(value: str) -> None:
    validate_text(value, reason=WireReason.INVALID_SESSION_ID, max_scalars=MAX_SESSION_ID_SCALARS)


def _validate_agreement_key_bytes(value: bytes) -> bytes:
    value = _check_length(value, 32, WireReason.INVALID_AGREEMENT_KEY)
    if not is_canonical_x25519_public_key(value):
        raise WireFormatError(WireReason.INVALID_AGREEMENT_KEY)
    return value


@dataclass(frozen=True, slots=True)
class ConnectRequest:
    """Leg 1.  Signed classically under purpose ``CONNECT_REQUEST`` (EdDSA, ``-v2``).

    Carries no post-quantum key: only ``initiator_pq_signing_key_commitment``,
    the SHA-256 of the initiator's ML-DSA-65 key, which the leg-3 carrier must
    later open (PROTOCOL.md §3.6).
    """

    display_name: str
    signing_did: str
    agreement_public_key: bytes
    sent_at: datetime
    session_id: str
    initiator_pq_signing_key_commitment: bytes

    def __post_init__(self) -> None:
        _validate_display_name(self.display_name)
        _validate_did(self.signing_did, reason=WireReason.INVALID_SENDER_DID)
        object.__setattr__(
            self, "agreement_public_key", _validate_agreement_key_bytes(self.agreement_public_key)
        )
        _validate_session_id(self.session_id)
        object.__setattr__(
            self,
            "initiator_pq_signing_key_commitment",
            _check_length(
                self.initiator_pq_signing_key_commitment,
                32,
                WireReason.INVALID_PQ_SIGNING_KEY_COMMITMENT,
            ),
        )
        object.__setattr__(self, "sent_at", floor_to_second(self.sent_at))

    def to_wire(self) -> dict[str, Any]:
        return {
            "agreement_public_key": b64_encode(self.agreement_public_key),
            "display_name": self.display_name,
            "initiator_pq_signing_key_commitment": b64_encode(
                self.initiator_pq_signing_key_commitment
            ),
            "sent_at": self.sent_at,
            "session_id": self.session_id,
            "signing_did": self.signing_did,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "ConnectRequest":
        obj = _as_object(value)
        return cls(
            display_name=_required(obj, "display_name"),
            signing_did=_required(obj, "signing_did"),
            agreement_public_key=_agreement_key(_required(obj, "agreement_public_key")),
            sent_at=_timestamp(_required(obj, "sent_at")),
            session_id=_required(obj, "session_id"),
            initiator_pq_signing_key_commitment=_binary(
                _required(obj, "initiator_pq_signing_key_commitment"),
                reason=WireReason.INVALID_PQ_SIGNING_KEY_COMMITMENT,
                expected_length=32,
            ),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "ConnectRequest":
        return cls.from_wire(decode_json(data))


def _carrier_fields(capability: bytes, carrier_hash: bytes) -> tuple[bytes, bytes]:
    return (
        _check_length(
            capability, PQ_CARRIER_CAPABILITY_LENGTH, WireReason.INVALID_PQ_CARRIER_CAPABILITY
        ),
        _check_length(carrier_hash, 32, WireReason.INVALID_PQ_CARRIER_HASH),
    )


def _decode_carrier_fields(obj: Mapping[str, Any]) -> dict[str, bytes]:
    return {
        "pq_carrier_capability": _binary(
            _required(obj, "pq_carrier_capability"),
            reason=WireReason.INVALID_PQ_CARRIER_CAPABILITY,
            expected_length=PQ_CARRIER_CAPABILITY_LENGTH,
        ),
        "pq_carrier_hash": _binary(
            _required(obj, "pq_carrier_hash"),
            reason=WireReason.INVALID_PQ_CARRIER_HASH,
            expected_length=32,
        ),
    }


@dataclass(frozen=True, slots=True)
class ConnectAccept:
    """Leg 2 (EdDSA).  ``key_confirmation`` is REQUIRED and X25519-keyed (``rdv-kc-v1``).

    ``pq_carrier_capability`` names the leg-2 carrier's relay mailbox and
    ``pq_carrier_hash`` pins its exact bytes (PROTOCOL.md §8.10).
    """

    display_name: str
    signing_did: str
    agreement_public_key: bytes
    sent_at: datetime
    session_id: str
    request_hash: str
    key_confirmation: bytes
    pq_carrier_capability: bytes
    pq_carrier_hash: bytes

    def __post_init__(self) -> None:
        _validate_display_name(self.display_name)
        _validate_did(self.signing_did, reason=WireReason.INVALID_SENDER_DID)
        object.__setattr__(
            self, "agreement_public_key", _validate_agreement_key_bytes(self.agreement_public_key)
        )
        _validate_session_id(self.session_id)
        validate_lowercase_hex(
            self.request_hash, reason=WireReason.INVALID_REQUEST_HASH, length=64
        )
        object.__setattr__(
            self,
            "key_confirmation",
            _check_length(self.key_confirmation, 32, WireReason.INVALID_KEY_CONFIRMATION),
        )
        capability, carrier_hash = _carrier_fields(self.pq_carrier_capability, self.pq_carrier_hash)
        object.__setattr__(self, "pq_carrier_capability", capability)
        object.__setattr__(self, "pq_carrier_hash", carrier_hash)
        object.__setattr__(self, "sent_at", floor_to_second(self.sent_at))

    def to_wire(self) -> dict[str, Any]:
        return {
            "agreement_public_key": b64_encode(self.agreement_public_key),
            "display_name": self.display_name,
            "key_confirmation": b64_encode(self.key_confirmation),
            "pq_carrier_capability": b64_encode(self.pq_carrier_capability),
            "pq_carrier_hash": b64_encode(self.pq_carrier_hash),
            "request_hash": self.request_hash,
            "sent_at": self.sent_at,
            "session_id": self.session_id,
            "signing_did": self.signing_did,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "ConnectAccept":
        obj = _as_object(value)
        return cls(
            display_name=_required(obj, "display_name"),
            signing_did=_required(obj, "signing_did"),
            agreement_public_key=_agreement_key(_required(obj, "agreement_public_key")),
            sent_at=_timestamp(_required(obj, "sent_at")),
            session_id=_required(obj, "session_id"),
            request_hash=_required(obj, "request_hash"),
            key_confirmation=_binary(
                _required(obj, "key_confirmation"),
                reason=WireReason.INVALID_KEY_CONFIRMATION,
                expected_length=32,
            ),
            **_decode_carrier_fields(obj),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "ConnectAccept":
        return cls.from_wire(decode_json(data))


@dataclass(frozen=True, slots=True)
class ConnectAck:
    """Leg 3 (EdDSA).  A deliberately small shape: an ack conveys no new identity.

    Carries no ``sent_at`` and therefore has no freshness check, structurally.
    Its ``key_confirmation`` is PairSecret-keyed (``dayward/kc/v2``).
    """

    session_id: str
    signing_did: str
    accept_hash: str
    key_confirmation: bytes
    pq_carrier_capability: bytes
    pq_carrier_hash: bytes

    def __post_init__(self) -> None:
        _validate_session_id(self.session_id)
        _validate_did(self.signing_did, reason=WireReason.INVALID_SENDER_DID)
        validate_lowercase_hex(self.accept_hash, reason=WireReason.INVALID_ACCEPT_HASH, length=64)
        object.__setattr__(
            self,
            "key_confirmation",
            _check_length(self.key_confirmation, 32, WireReason.INVALID_KEY_CONFIRMATION),
        )
        capability, carrier_hash = _carrier_fields(self.pq_carrier_capability, self.pq_carrier_hash)
        object.__setattr__(self, "pq_carrier_capability", capability)
        object.__setattr__(self, "pq_carrier_hash", carrier_hash)

    def to_wire(self) -> dict[str, Any]:
        return {
            "accept_hash": self.accept_hash,
            "key_confirmation": b64_encode(self.key_confirmation),
            "pq_carrier_capability": b64_encode(self.pq_carrier_capability),
            "pq_carrier_hash": b64_encode(self.pq_carrier_hash),
            "session_id": self.session_id,
            "signing_did": self.signing_did,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "ConnectAck":
        obj = _as_object(value)
        return cls(
            session_id=_required(obj, "session_id"),
            signing_did=_required(obj, "signing_did"),
            accept_hash=_required(obj, "accept_hash"),
            key_confirmation=_binary(
                _required(obj, "key_confirmation"),
                reason=WireReason.INVALID_KEY_CONFIRMATION,
                expected_length=32,
            ),
            **_decode_carrier_fields(obj),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "ConnectAck":
        return cls.from_wire(decode_json(data))


# --------------------------------------------------------------------------- PQ carriers


@dataclass(frozen=True, slots=True)
class ConnectAcceptCarrier:
    """Leg 2's PQ carrier (PROTOCOL.md §8.10.1), composite-signed by the responder."""

    session_id: str
    signing_did: str
    request_hash: str
    pq_carrier_capability: bytes
    pq_signing_public_key: bytes
    kem_public_key: bytes

    def __post_init__(self) -> None:
        _validate_session_id(self.session_id)
        _validate_did(self.signing_did, reason=WireReason.INVALID_SENDER_DID)
        validate_lowercase_hex(
            self.request_hash, reason=WireReason.INVALID_REQUEST_HASH, length=64
        )
        object.__setattr__(
            self,
            "pq_carrier_capability",
            _check_length(
                self.pq_carrier_capability,
                PQ_CARRIER_CAPABILITY_LENGTH,
                WireReason.INVALID_PQ_CARRIER_CAPABILITY,
            ),
        )
        object.__setattr__(
            self,
            "pq_signing_public_key",
            _check_length(
                self.pq_signing_public_key,
                _MLDSA65_PUBLIC_KEY_LENGTH,
                WireReason.INVALID_PQ_SIGNING_KEY,
            ),
        )
        kem_public_key = _check_length(
            self.kem_public_key, _XWING_PUBLIC_KEY_LENGTH, WireReason.INVALID_KEM_PUBLIC_KEY
        )
        _check_kem_modulus(kem_public_key)
        object.__setattr__(self, "kem_public_key", kem_public_key)

    def to_wire(self) -> dict[str, Any]:
        return {
            "kem_public_key": b64_encode(self.kem_public_key),
            "pq_carrier_capability": b64_encode(self.pq_carrier_capability),
            "pq_signing_public_key": b64_encode(self.pq_signing_public_key),
            "request_hash": self.request_hash,
            "session_id": self.session_id,
            "signing_did": self.signing_did,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "ConnectAcceptCarrier":
        obj = _as_object(value)
        return cls(
            session_id=_required(obj, "session_id"),
            signing_did=_required(obj, "signing_did"),
            request_hash=_required(obj, "request_hash"),
            pq_carrier_capability=_binary(
                _required(obj, "pq_carrier_capability"),
                reason=WireReason.INVALID_PQ_CARRIER_CAPABILITY,
                expected_length=PQ_CARRIER_CAPABILITY_LENGTH,
            ),
            pq_signing_public_key=_binary(
                _required(obj, "pq_signing_public_key"),
                reason=WireReason.INVALID_PQ_SIGNING_KEY,
                expected_length=_MLDSA65_PUBLIC_KEY_LENGTH,
            ),
            kem_public_key=_binary(
                _required(obj, "kem_public_key"),
                reason=WireReason.INVALID_KEM_PUBLIC_KEY,
                expected_length=_XWING_PUBLIC_KEY_LENGTH,
            ),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "ConnectAcceptCarrier":
        return cls.from_wire(decode_json(data))


@dataclass(frozen=True, slots=True)
class ConnectAckCarrier:
    """Leg 3's PQ carrier, composite-signed by the initiator.

    ``pq_signing_public_key`` must open leg 1's commitment, checked BEFORE the
    signature (``pq_signing_key_commitment_mismatch``).
    """

    session_id: str
    signing_did: str
    accept_hash: str
    pq_carrier_capability: bytes
    pq_signing_public_key: bytes
    kem_ciphertext: bytes

    def __post_init__(self) -> None:
        _validate_session_id(self.session_id)
        _validate_did(self.signing_did, reason=WireReason.INVALID_SENDER_DID)
        validate_lowercase_hex(self.accept_hash, reason=WireReason.INVALID_ACCEPT_HASH, length=64)
        object.__setattr__(
            self,
            "pq_carrier_capability",
            _check_length(
                self.pq_carrier_capability,
                PQ_CARRIER_CAPABILITY_LENGTH,
                WireReason.INVALID_PQ_CARRIER_CAPABILITY,
            ),
        )
        object.__setattr__(
            self,
            "pq_signing_public_key",
            _check_length(
                self.pq_signing_public_key,
                _MLDSA65_PUBLIC_KEY_LENGTH,
                WireReason.INVALID_PQ_SIGNING_KEY,
            ),
        )
        object.__setattr__(
            self,
            "kem_ciphertext",
            _check_length(
                self.kem_ciphertext, _XWING_CIPHERTEXT_LENGTH, WireReason.INVALID_KEM_CIPHERTEXT
            ),
        )

    def to_wire(self) -> dict[str, Any]:
        return {
            "accept_hash": self.accept_hash,
            "kem_ciphertext": b64_encode(self.kem_ciphertext),
            "pq_carrier_capability": b64_encode(self.pq_carrier_capability),
            "pq_signing_public_key": b64_encode(self.pq_signing_public_key),
            "session_id": self.session_id,
            "signing_did": self.signing_did,
        }

    def to_canonical_bytes(self) -> bytes:
        return encode_canonical(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> "ConnectAckCarrier":
        obj = _as_object(value)
        return cls(
            session_id=_required(obj, "session_id"),
            signing_did=_required(obj, "signing_did"),
            accept_hash=_required(obj, "accept_hash"),
            pq_carrier_capability=_binary(
                _required(obj, "pq_carrier_capability"),
                reason=WireReason.INVALID_PQ_CARRIER_CAPABILITY,
                expected_length=PQ_CARRIER_CAPABILITY_LENGTH,
            ),
            pq_signing_public_key=_binary(
                _required(obj, "pq_signing_public_key"),
                reason=WireReason.INVALID_PQ_SIGNING_KEY,
                expected_length=_MLDSA65_PUBLIC_KEY_LENGTH,
            ),
            kem_ciphertext=_binary(
                _required(obj, "kem_ciphertext"),
                reason=WireReason.INVALID_KEM_CIPHERTEXT,
                expected_length=_XWING_CIPHERTEXT_LENGTH,
            ),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes | str) -> "ConnectAckCarrier":
        return cls.from_wire(decode_json(data))
