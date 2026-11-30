"""The rule-7 timestamp grammar's edges that a vector file does not carry."""

import pytest

from dayward.canonical import parse_timestamp, timestamp_epoch_seconds
from dayward.errors import TimestampError, WireReason


def test_huge_fraction_is_refused_without_parsing() -> None:
    with pytest.raises(TimestampError):
        timestamp_epoch_seconds("2026-08-02T12:34:56." + "1" * 5000 + "Z")


def test_error_never_echoes_the_value() -> None:
    with pytest.raises(TimestampError) as caught:
        timestamp_epoch_seconds("2026-08-02T12:34:56+99:00")
    assert "+99:00" not in str(caught.value)
    assert caught.value.reason is WireReason.INVALID_TIMESTAMP


@pytest.mark.parametrize("value", [None, 1785674096, b"2026-08-02T12:34:56Z"])
def test_non_string_is_refused(value: object) -> None:
    with pytest.raises(TimestampError):
        timestamp_epoch_seconds(value)  # type: ignore[arg-type]


def test_parse_returns_floored_utc_datetime() -> None:
    moment = parse_timestamp("2026-08-02T14:34:56.999+02:00")
    assert moment.isoformat() == "2026-08-02T12:34:56+00:00"
    assert parse_timestamp("0001-01-01T00:00:00Z").year == 1
    assert parse_timestamp("9999-12-31T23:59:59Z").year == 9999
