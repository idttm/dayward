"""MESSAGES.md §9.8's trim set, pinned exhaustively over U+0000..U+10FFFF.

``str.strip()`` is 25 of the 26 scalars plus four the set does not carry, and a
test that checks a handful of scalars misses that.  This one enumerates the
entire scalar range and diffs, in both directions:

* a scalar in the port's trim but not in the spec's 26 makes this port
  **refuse** text the reference **accepts** — it silently drops real traffic,
  which is the dangerous direction (U+FEFF is the one that tempts a port here);
* a scalar in the spec's 26 but not in the port's trim makes this port
  **accept** an empty message the reference refuses (U+200B was exactly this).

BOTH EMPTINESS CHECKS ARE COVERED HERE: ``_validate_thread_text`` and
``validate_text`` (``title`` / ``display_name`` / ``session_id``).  A trim test
that covers one of two call sites measures the helper, not the port.
"""

from __future__ import annotations

import pytest

from dayward.errors import WireFormatError, WireReason
from dayward.wire import RDV_TRIM_CHARS, _validate_thread_text, validate_text

#: §9.8's table, transcribed independently of :data:`RDV_TRIM_CHARS` so that the
#: assertions below compare the port against the SPEC and not against itself.
SPEC_TRIM_SET = frozenset(
    {
        0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x0085, 0x00A0, 0x1680,
        0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
        0x2009, 0x200A, 0x200B, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
    }
)

#: The ASCII half of check 1, which runs BEFORE the trim and so owns
#: U+0009..U+000D.
ASCII_CONTROLS = frozenset(set(range(0x00, 0x20)) | {0x7F})

#: The bidi half of check 1 (SECURITY.md §15.4, always on):
#: the twelve scalars with ``Bidi_Control=Yes``.  Transcribed from the Unicode
#: property independently of :data:`dayward.wire._BIDI_CONTROL_SCALARS` so that
#: the assertions below compare the port against the PROPERTY and not against
#: itself.  If the port ever widens check 1 further — to C1, to ``Cf``, to
#: ``Zl``/``Zp`` — this list does not follow and the sweeps fail with the
#: offending scalar named.
BIDI_CONTROLS = frozenset(
    {
        0x061C,
        0x200E, 0x200F,
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2066, 0x2067, 0x2068, 0x2069,
    }
)

#: Everything check 1 refuses.  The two halves are DISJOINT from
#: :data:`SPEC_TRIM_SET`'s 26 in the bidi direction — U+2028/U+2029 are the
#: near-misses §15.4's original SHOULD would have caught — which is why widening
#: check 1 moved no input between the "control" and "empty" verdicts, and why
#: ``SPEC_TRIM_SET - CHECK_ONE_SCALARS`` is still the same 21 it was.
CHECK_ONE_SCALARS = ASCII_CONTROLS | BIDI_CONTROLS

#: The scalars §9.8 names as looking like they belong and NOT belonging.  A
#: ``text`` of nothing but one of these is CONTENT and MUST be accepted.
LOOKALIKES_THAT_ARE_CONTENT = (0xFEFF, 0x180E, 0x200C, 0x200D, 0x2060, 0x2800, 0x3164)


def _all_scalars() -> range:
    """U+0000..U+10FFFF.  Surrogates are skipped by the callers: they are not
    scalars, and a lone surrogate is not representable in UTF-8 anyway."""
    return range(0x0000, 0x110000)


def _is_surrogate(cp: int) -> bool:
    return 0xD800 <= cp <= 0xDFFF


def test_constant_is_exactly_the_twenty_six_spec_scalars() -> None:
    assert len(RDV_TRIM_CHARS) == 26
    assert {ord(c) for c in RDV_TRIM_CHARS} == SPEC_TRIM_SET


def test_constant_holds_no_duplicates() -> None:
    # `strip` would not care, but a duplicate is a sign the list was edited by
    # hand against the spec table and one line was pasted twice.
    assert len(set(RDV_TRIM_CHARS)) == len(RDV_TRIM_CHARS)


def test_trim_over_the_whole_scalar_range_matches_the_spec_set_exactly() -> None:
    """Every scalar, probed at both ends of a real string.  Diff must be empty."""
    sentinel = "x"  # not in the set, so it survives and marks the untrimmed core
    leading: set[int] = set()
    trailing: set[int] = set()
    for cp in _all_scalars():
        if _is_surrogate(cp):
            continue
        ch = chr(cp)
        if (ch + sentinel).strip(RDV_TRIM_CHARS) == sentinel:
            leading.add(cp)
        if (sentinel + ch).strip(RDV_TRIM_CHARS) == sentinel:
            trailing.add(cp)

    assert leading == trailing, "the trim must be symmetric at both ends"
    extra = sorted(leading - SPEC_TRIM_SET)
    missing = sorted(SPEC_TRIM_SET - leading)
    assert not extra, "trims scalars the spec does not: " + " ".join(
        "U+%04X" % c for c in extra
    )
    assert not missing, "fails to trim scalars the spec does: " + " ".join(
        "U+%04X" % c for c in missing
    )


def test_str_strip_is_not_this_set() -> None:
    """The defect, stated as a test so nobody reintroduces ``str.strip()``.

    Python's built-in disagrees with §9.8 in five places: it misses U+200B, and
    it strips U+001C..U+001F, which the 26 do not carry.
    """
    builtin: set[int] = set()
    for cp in _all_scalars():
        if _is_surrogate(cp):
            continue
        ch = chr(cp)
        if (ch + "x").strip() == "x":
            builtin.add(cp)
    assert builtin != SPEC_TRIM_SET
    assert SPEC_TRIM_SET - builtin == {0x200B}
    assert builtin - SPEC_TRIM_SET == {0x001C, 0x001D, 0x001E, 0x001F}


def test_single_scalar_verdicts_over_the_whole_range() -> None:
    """Which of §9.8's three checks fires, for every one-scalar ``text``.

    Pins check ORDER as well as the set: U+0009..U+000D are in the trim set and
    are still ``thread_text_control_character``, because check 1 runs first.
    The twelve bidi controls are in check 1 for the mirror-image reason — they
    are NOT in the trim set, so a lone U+2069 is a control character rather than
    empty (``reject_ask_directional_isolate_only_text``).
    """
    empty: set[int] = set()
    control: set[int] = set()
    accepted = 0
    for cp in _all_scalars():
        if _is_surrogate(cp):
            continue
        try:
            _validate_thread_text(chr(cp), max_scalars=2000)
        except WireFormatError as exc:
            if exc.reason is WireReason.THREAD_TEXT_EMPTY:
                empty.add(cp)
            elif exc.reason is WireReason.THREAD_TEXT_CONTROL_CHARACTER:
                control.add(cp)
            else:  # pragma: no cover - no other reason is reachable here
                raise AssertionError(f"U+{cp:04X} rejected as {exc.reason}") from exc
        else:
            accepted += 1

    assert control == CHECK_ONE_SCALARS
    assert empty == SPEC_TRIM_SET - CHECK_ONE_SCALARS
    assert len(empty) == 21, "widening check 1 must not have swallowed a trim-set scalar"
    assert accepted == 0x110000 - 0x0800 - len(control) - len(empty)


def test_next_line_is_empty_and_not_a_control_character() -> None:
    """U+0085 is above U+007F, so check 1 does not mask it; check 2 trims it."""
    with pytest.raises(WireFormatError) as excinfo:
        _validate_thread_text(chr(0x0085), max_scalars=2000)
    assert excinfo.value.reason is WireReason.THREAD_TEXT_EMPTY


def test_zero_width_space_only_text_is_empty() -> None:
    with pytest.raises(WireFormatError) as excinfo:
        _validate_thread_text(chr(0x200B) * 3, max_scalars=2000)
    assert excinfo.value.reason is WireReason.THREAD_TEXT_EMPTY


@pytest.mark.parametrize("cp", LOOKALIKES_THAT_ARE_CONTENT)
def test_lookalikes_are_content_and_survive_untouched(cp: int) -> None:
    """Accepting these is the whole point: refusing one drops a real message."""
    value = chr(cp)
    assert _validate_thread_text(value, max_scalars=2000) == value


# --------------------------------------------------------------------------- SECURITY.md §15.4
#
# The twelve bidi controls are part of CHECK 1, always on, at all three of this
# port's text call sites.  The sweeps above pin the SET; these pin the
# two boundaries a sweep states only implicitly — that a lone bidi control is a
# CONTROL failure and not an EMPTY one, and that the neighbouring `Cf` scalars
# the original SHOULD would have caught are still CONTENT.


@pytest.mark.parametrize("cp", sorted(BIDI_CONTROLS))
def test_bidi_controls_are_refused_by_check_one_at_both_text_call_sites(cp: int) -> None:
    """Alone AND mid-string, in thread text AND in `validate_text`'s fields.

    The reason is the CONTROL one, never `thread_text_empty`: none of the twelve
    is in the trim set, and check 1 runs first.  That is precisely what
    ``reject_ask_directional_isolate_only_text`` exists to catch — a port that
    appended the rule as a FOURTH check, after emptiness, reaches the same
    verdict with the wrong reason string.
    """
    ch = chr(cp)
    for value in (ch, f"before{ch}after"):
        with pytest.raises(WireFormatError) as thread_exc:
            _validate_thread_text(value, max_scalars=2000)
        assert thread_exc.value.reason is WireReason.THREAD_TEXT_CONTROL_CHARACTER

        with pytest.raises(WireFormatError) as text_exc:
            validate_text(value, reason=_TEXT_REASON, max_scalars=256)
        assert text_exc.value.detail == "contains a control or bidi character"


def test_the_rule_does_not_widen_to_cf_or_to_zl_zp() -> None:
    """The line the §15.4 refusals must not cross, in both directions.

    U+200C, U+200D (``Cf``) and U+2028, U+2029 (``Zl``/``Zp``) are what a wider
    "format controls" rule would add on top of the twelve, and each is pinned
    ACCEPTED by a shipped vector:
    ``accept_display_name_zero_width_joiner_emoji_sequence``,
    ``accept_display_name_zero_width_non_joiner_persian``,
    ``accept_title_line_separator_not_escaped``.  ZWJ carries every multi-person
    emoji; ZWNJ spells an ordinary Persian/Arabic/Indic word boundary.
    Over-rejection drops a legitimate name, which is the more dangerous
    direction.
    """
    for value in ("\U0001f469‍\U0001f469‍\U0001f467", "بی‌نظیر"):
        assert _validate_thread_text(value, max_scalars=2000) == value
        assert validate_text(value, reason=_TEXT_REASON, max_scalars=256) == value

    # U+2028/U+2029 are in the TRIM set, so alone they are empty — but between
    # content they are accepted, which is what the title vector actually pins.
    for cp in (0x2028, 0x2029):
        value = f"before{chr(cp)}after"
        assert _validate_thread_text(value, max_scalars=2000) == value
        assert validate_text(value, reason=_TEXT_REASON, max_scalars=256) == value


def test_reject_format_controls_is_gone() -> None:
    """No opt-in helper may offer a wider set than the always-on rule.

    Every scalar of ``Cf``+``Zl``+``Zp`` beyond the twelve is one the test above
    pins as ACCEPTED, so such a helper could only fail conformance vectors.
    """
    import dayward.wire as wire

    assert not hasattr(wire, "reject_format_controls")


def test_trim_is_validation_only_and_never_normalises() -> None:
    """The validator RETURNS the untrimmed value: the wire and the signature
    cover exactly the bytes that arrived."""
    value = chr(0x200B) + "hi" + chr(0x200B)
    assert _validate_thread_text(value, max_scalars=2000) == value
    assert _validate_thread_text(value, max_scalars=2000) is value


def test_cap_is_measured_on_the_untrimmed_value() -> None:
    """2000 content scalars plus two trimmed ones is 2002, and over the cap."""
    value = chr(0x200B) + ("a" * 2000) + chr(0x200B)
    with pytest.raises(WireFormatError) as excinfo:
        _validate_thread_text(value, max_scalars=2000)
    assert excinfo.value.reason is WireReason.THREAD_TEXT_TOO_LONG


# --------------------------------------------------------------------------- validate_text
#
# The SECOND emptiness check.  PROTOCOL.md §8.2's rows for `display_name` and
# `session_id` say "non-empty after trimming (the 26-scalar trim set ..., **not**
# a built-in `trim`)" and name `str.strip()` as one of the wrong built-ins;
# MESSAGES.md §10.2 gives `title` the same set.  Same set, same helper, so the
# same exhaustive diff runs against it.

_TEXT_REASON = WireReason.INVALID_DISPLAY_NAME


def test_validate_text_uses_the_spec_trim_set_over_the_whole_scalar_range() -> None:
    """Which single scalars are "empty" for `title`/`display_name`/`session_id`.

    The answer must be SPEC_TRIM_SET minus everything check 1 owns (exactly as
    in `_validate_thread_text`) — and in particular it must contain U+200B and
    must NOT contain U+001C..U+001F.
    """
    empty: set[int] = set()
    control: set[int] = set()
    accepted = 0
    for cp in _all_scalars():
        if _is_surrogate(cp):
            continue
        try:
            validate_text(chr(cp), reason=_TEXT_REASON, max_scalars=256)
        except WireFormatError as exc:
            if exc.detail == "empty after trimming":
                empty.add(cp)
            elif exc.detail == "contains a control or bidi character":
                control.add(cp)
            else:  # pragma: no cover - no other failure is reachable for one scalar
                raise AssertionError(f"U+{cp:04X} rejected as {exc.detail}") from exc
        else:
            accepted += 1

    assert control == CHECK_ONE_SCALARS
    assert empty == SPEC_TRIM_SET - CHECK_ONE_SCALARS
    assert len(empty) == 21, "widening check 1 must not have swallowed a trim-set scalar"
    assert accepted == 0x110000 - 0x0800 - len(control) - len(empty)


def test_validate_text_and_thread_text_agree_on_emptiness() -> None:
    """§9.8: an implementation sharing one trim helper must not end up with two
    sets.  This port did, once.  Pin the two against each other so it cannot
    happen again by editing one call site."""
    for cp in sorted(SPEC_TRIM_SET | {0x0041, 0x200C, 0xFEFF, 0x2060}):
        value = chr(cp) * 3
        thread_empty = False
        try:
            _validate_thread_text(value, max_scalars=2000)
        except WireFormatError as exc:
            thread_empty = exc.reason is WireReason.THREAD_TEXT_EMPTY
        text_empty = False
        try:
            validate_text(value, reason=_TEXT_REASON, max_scalars=256)
        except WireFormatError as exc:
            text_empty = exc.detail == "empty after trimming"
        assert thread_empty == text_empty, f"U+{cp:04X} disagrees between the two checks"


def test_validate_text_zero_width_space_only_is_empty() -> None:
    """A `title` of nothing but U+200B, which `str.strip()` would accept."""
    with pytest.raises(WireFormatError) as excinfo:
        validate_text(chr(0x200B) * 3, reason=_TEXT_REASON, max_scalars=256)
    assert excinfo.value.reason is _TEXT_REASON
    assert excinfo.value.detail == "empty after trimming"


def test_validate_text_trim_is_validation_only_and_never_normalises() -> None:
    """`display_name` is JWS-signed; returning a trimmed value here would sign
    bytes that never arrived."""
    value = chr(0x200B) + "Оля" + chr(0x200B)
    assert validate_text(value, reason=_TEXT_REASON, max_scalars=256) is value


def test_validate_text_cap_is_measured_on_the_untrimmed_value() -> None:
    """256 content scalars plus two trimmed ones is 258, and over the cap."""
    value = chr(0x200B) + ("a" * 256) + chr(0x200B)
    with pytest.raises(WireFormatError) as excinfo:
        validate_text(value, reason=_TEXT_REASON, max_scalars=256)
    assert excinfo.value.detail == "longer than 256 Unicode scalars"


def test_validate_text_optional_fields_skip_the_emptiness_check_entirely() -> None:
    """`location` and `note` are passed `require_non_empty=False`, so the trim
    never runs for them and an empty string stays legal — the fix above changed
    which SET the check uses, not which fields it applies to."""
    assert validate_text("", reason=WireReason.INVALID_LOCATION, max_scalars=500, require_non_empty=False) == ""
    zwsp = chr(0x200B)
    assert (
        validate_text(zwsp, reason=WireReason.INVALID_LOCATION, max_scalars=500, require_non_empty=False)
        == zwsp
    )
