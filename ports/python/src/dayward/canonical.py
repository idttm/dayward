"""Canonical wire encoding (PROTOCOL.md §6) — written by hand, on purpose.

``json.dumps(..., sort_keys=True, separators=(",", ":"))`` gets three of the
five rules right and two wrong, and both wrong ones change signed bytes:

1. **The solidus.**  DaywardKit's encoder writes ``/`` as ``\\/``.  That
   escape is legal-but-optional JSON and almost no writer emits it; Python's
   does not.  Roughly one base64 character in 64 is a ``/``, so a port that
   emits a bare slash produces a different signature for a large fraction of all
   messages.  PROTOCOL.md §6.1 rule 12 is this rule, and it is pinned by
   ``wire_encoding.json``'s ``canonical_rules.solidus_escaping`` and by the bytes
   of ``accept_sealed_envelope_data_is_standard_base64``.
2. **Key ordering is by UTF-8 byte value.**  ``sort_keys`` sorts by Python's
   string comparison, i.e. by code point.  The two agree for every key this
   protocol defines (all ``[a-z_]``) but not in general, so we sort on the
   encoded bytes and mean it.

Everything else the spec does say: no insignificant whitespace, arrays keep
their order, absent optionals are omitted rather than nulled, integers are bare
numbers, and nothing is re-serialized in order to verify a signature over it.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, NoReturn, Sequence

from .errors import CanonicalJSONError, TimestampError

__all__ = [
    "encode_canonical",
    "decode_json",
    "parse_timestamp",
    "timestamp_epoch_seconds",
    "format_timestamp",
    "floor_to_second",
]

# --------------------------------------------------------------------------- encoding

_STRING_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "/": "\\/",  # LOAD-BEARING.  See the module docstring.
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _encode_string(value: str, out: list[str]) -> None:
    out.append('"')
    for char in value:
        escape = _STRING_ESCAPES.get(char)
        if escape is not None:
            out.append(escape)
        elif char < "\x20":
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        # Reachable only if a caller hands us an explicit null; the protocol
        # omits absent optionals instead (§6.1 rule 9).
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, str):
        _encode_string(value, out)
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, datetime):
        _encode_string(format_timestamp(value), out)
    elif isinstance(value, Mapping):
        items = sorted(value.items(), key=lambda kv: _key_bytes(kv[0]))
        out.append("{")
        for index, (key, item) in enumerate(items):
            if index:
                out.append(",")
            _encode_string(key, out)
            out.append(":")
            _encode(item, out)
        out.append("}")
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _encode(item, out)
        out.append("]")
    else:
        raise CanonicalJSONError(f"{type(value).__name__} has no canonical encoding")


def _key_bytes(key: Any) -> bytes:
    if not isinstance(key, str):
        raise CanonicalJSONError("object keys must be strings")
    try:
        return key.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalJSONError("an unpaired surrogate has no UTF-8 encoding") from exc


def encode_canonical(value: Any) -> bytes:
    """Serialize ``value`` to the exact bytes this protocol signs and hashes."""
    out: list[str] = []
    _encode(value, out)
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalJSONError("an unpaired surrogate has no UTF-8 encoding") from exc


_SURROGATE = re.compile("[\ud800-\udfff]")


def _parse_number(token: str) -> Decimal:
    """A JSON number that is not a short integer, kept exact (§6.1 rule 10).

    ``float`` would round ``1.00000000000000000001`` to ``1``.  A token whose
    exponent :class:`~decimal.Decimal` cannot represent becomes NaN, which every
    integer field refuses and every unknown member ignores.
    """
    if not token.lower().partition("e")[0].strip("-0."):
        return Decimal(0)
    try:
        return Decimal(token)
    except InvalidOperation:
        return Decimal("NaN")


# The shortest limit CPython's integer conversion can have.  A longer token would raise, or not,
# depending on the interpreter's setting; every integer field refuses it and an unknown member
# ignores it, so it stays a Decimal.
_LONGEST_INT_TOKEN = sys.int_info.str_digits_check_threshold


def _parse_integer(token: str) -> int | Decimal:
    return int(token) if len(token) <= _LONGEST_INT_TOKEN else _parse_number(token)


def _refuse_constant(name: str) -> NoReturn:
    raise CanonicalJSONError(f"{name} is not JSON")


def _reject_unpaired_surrogates(value: Any) -> None:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if _SURROGATE.search(item):
                raise CanonicalJSONError("unpaired surrogate in a JSON string")
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def exact_integer(value: Any) -> int | None:
    """The integer a decoded JSON number names exactly, or ``None``.

    Accepts ``1``, ``1.0`` and ``1e0`` alike; refuses a nonzero fraction, a
    boolean, and anything outside a signed 64-bit integer (§6.1 rule 10).  The
    magnitude is checked before the integer is built, so ``1e600000000`` costs
    nothing.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        value = Decimal(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            return None
        if value.is_zero():
            return 0
        if not 0 <= value.adjusted() <= 18:
            return None
        sign, digits, exponent = value.as_tuple()
        assert isinstance(exponent, int)
        if exponent < 0:
            digits, fraction = digits[:exponent], digits[exponent:]
            if any(fraction):
                return None
            exponent = 0
        value = int("".join(map(str, digits))) * 10**exponent
        if sign:
            value = -value
    if not isinstance(value, int) or not -(2**63) <= value <= 2**63 - 1:
        return None
    return value


def decode_json(data: bytes | str) -> Any:
    """Parse JSON, rejecting anything that is not valid UTF-8 JSON.

    Decoding is deliberately lenient about *members* (unknown keys are the
    caller's business, and §6.1 rule 13 requires ignoring them) and strict about
    everything else: a BOM, a duplicate member, ``NaN``/``Infinity``, an unpaired
    surrogate and nesting too deep to parse all raise :class:`CanonicalJSONError`.
    A number with a point or an exponent, or with hundreds of digits, decodes to
    :class:`~decimal.Decimal`.
    """
    decoded = decode_relay_json(data)
    _reject_unpaired_surrogates(decoded)
    return decoded


def decode_relay_json(data: bytes | str) -> Any:
    """:func:`decode_json` without the surrogate rule, for relay responses only.

    Anyone who can write to a mailbox can store a body holding an unpaired
    surrogate.  Refusing the page would let that one row block every other row,
    so the page decodes and the body is refused when it is decoded itself.
    """
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalJSONError("payload is not valid UTF-8") from exc
    else:
        text = data

    def reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        decoded: dict[str, Any] = {}
        for key, value in pairs:
            # object_pairs_hook receives already-decoded names, so raw and
            # escaped spellings such as `"a"` and `"\\u0061"` collide here.
            if key in decoded:
                raise CanonicalJSONError("duplicate JSON object member")
            decoded[key] = value
        return decoded

    try:
        # The hook is called for every object, including objects nested inside
        # arrays and other objects. Do this before any typed boundary can
        # interpret an authenticated value.
        return json.loads(
            text,
            object_pairs_hook=reject_duplicate_members,
            parse_float=_parse_number,
            parse_int=_parse_integer,
            parse_constant=_refuse_constant,
        )
    except CanonicalJSONError:
        raise
    except RecursionError:
        raise CanonicalJSONError("JSON is nested too deeply") from None
    except ValueError as exc:
        raise CanonicalJSONError(str(exc)) from exc


# --------------------------------------------------------------------------- timestamps

# The ONE receive grammar every implementation shares (PROTOCOL.md §6.1 rule 7):
#
#     YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)
#
# ASCII digits only (``re.ASCII``), fully anchored (``fullmatch``: no final
# newline slips past ``$``), uppercase ``T`` and ``Z`` only. Field ranges are
# checked below, and the instant is computed with integer arithmetic so the
# range rule (0001-01-01T00:00:00Z .. 9999-12-31T23:59:59Z after the offset)
# is decided here rather than by ``datetime`` overflowing. Pinned by
# ``Spec/vectors/timestamps.json``.
_TIMESTAMP_RE = re.compile(
    r"(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"T(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r"(?:\.[0-9]{1,9})?"
    r"(?P<zone>Z|[+-][0-9]{2}:[0-9]{2})",
    re.ASCII,
)
_EARLIEST_EPOCH_SECOND = -62_135_596_800  # 0001-01-01T00:00:00Z
_LATEST_EPOCH_SECOND = 253_402_300_799  # 9999-12-31T23:59:59Z
_MAX_TIMESTAMP_LENGTH = 35  # 19 + "." + 9 digits + "+HH:MM"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0
        return 29 if leap else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant)."""
    y = year - 1 if month <= 2 else year
    era = y // 400
    yoe = y - era * 400
    mp = month - 3 if month > 2 else month + 9
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146_097 + doe - 719_468


def timestamp_epoch_seconds(text: str) -> int:
    """The whole-second Unix time a protocol timestamp names (rule 7), or raise.

    The fraction is validated and dropped, never rounded (rule 6). The rejected
    value is never echoed into the error: it is peer-supplied and unbounded.
    """
    if not isinstance(text, str):
        raise TimestampError("timestamp must be a string")
    match = _TIMESTAMP_RE.fullmatch(text) if len(text) <= _MAX_TIMESTAMP_LENGTH else None
    if match is None:
        raise TimestampError("not a protocol timestamp (PROTOCOL.md §6.1 rule 7)")
    year, month, day = int(match["year"]), int(match["month"]), int(match["day"])
    hour, minute, second = int(match["hour"]), int(match["minute"]), int(match["second"])
    zone = match["zone"]
    offset = 0
    if zone != "Z":
        offset_hours, offset_minutes = int(zone[1:3]), int(zone[4:6])
        if offset_hours > 23 or offset_minutes > 59:
            raise TimestampError("timestamp zone offset out of range")
        offset = (1 if zone[0] == "+" else -1) * (offset_hours * 3600 + offset_minutes * 60)
    if not (1 <= year <= 9999 and 1 <= month <= 12):
        raise TimestampError("timestamp date out of range")
    if not 1 <= day <= _days_in_month(year, month):
        raise TimestampError("timestamp names a day that does not exist in that month")
    if hour > 23 or minute > 59 or second > 59:
        raise TimestampError("timestamp time out of range")
    epoch = _days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset
    if not _EARLIEST_EPOCH_SECOND <= epoch <= _LATEST_EPOCH_SECOND:
        raise TimestampError("timestamp instant out of range")
    return epoch


def parse_timestamp(text: str) -> datetime:
    """Decode an ISO-8601 instant and floor it to the whole second.

    Flooring happens at *decode*, not only at construction (§6.1 rule 6): a
    value that re-encodes differently from how it arrived cannot be signed over.
    """
    return _EPOCH + timedelta(seconds=timestamp_epoch_seconds(text))


def floor_to_second(moment: datetime) -> datetime:
    """Drop sub-second precision, flooring toward the past, and normalise to UTC."""
    if moment.tzinfo is None:
        raise CanonicalJSONError("naive datetimes have no canonical encoding")
    as_utc = moment.astimezone(UTC)
    if as_utc.microsecond:
        as_utc = as_utc.replace(microsecond=0)
        if as_utc > moment.astimezone(UTC):  # pragma: no cover - unreachable for aware dt
            as_utc -= timedelta(seconds=1)
    return as_utc


def format_timestamp(moment: datetime) -> str:
    """Encode as ``YYYY-MM-DDTHH:MM:SSZ`` — UTC, whole seconds, never an offset."""
    d = floor_to_second(moment)
    # Not strftime: ``%Y`` is not zero-padded below year 1000 on every platform.
    return (
        f"{d.year:04d}-{d.month:02d}-{d.day:02d}T{d.hour:02d}:{d.minute:02d}:{d.second:02d}Z"
    )
