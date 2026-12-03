"""Extended grapheme cluster boundaries, for the sender's display-name truncation.

PROTOCOL.md §8.2 (wire 0.2): a sender truncates a ``display_name`` to the longest
prefix of whole extended grapheme clusters (Unicode UAX #29) that fits in 256 UTF-8
bytes, so no emoji sequence, flag or letter-with-marks is cut in half.

The standard library has no UAX #29 segmenter and this package keeps
``cryptography`` as its only dependency, so the rules are written here from the
data ``unicodedata`` does carry (general category) plus the few code-point lists
UAX #29 needs that it does not.  The rules are CONSERVATIVE: where a property is
not available they join rather than split (every Mn/Me/Mc extends the cluster;
nothing breaks between a ZWJ and a symbol, or between an Indic virama and a
letter).  So every boundary this module reports is a UAX #29 boundary, and a
cluster here is one or more whole UAX #29 clusters — a truncation may end a
cluster earlier than a full segmenter would, never inside one.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterator

__all__ = ["grapheme_clusters"]

_ZWJ = 0x200D

#: GB9b Prepend: the Prepended_Concatenation_Mark scalars and the Indic prepends.
_PREPEND = frozenset(
    [*range(0x0600, 0x0606), 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x0D4E, 0x110BD, 0x110CD,
     0x111C2, 0x111C3, 0x1193F, 0x11941, 0x11A3A, *range(0x11A84, 0x11A8A), 0x11D46, 0x11F02]
)

#: GB9a SpacingMark scalars that are not ``Mc`` (THAI / LAO SIGN SARA AM).
_SPACING_NOT_MC = frozenset([0x0E33, 0x0EB3])

#: GB9 Extend scalars that are not ``Mn``/``Me``/``Mc``/``Cf``: emoji modifiers and
#: the halfwidth katakana sound marks.
_EXTEND_EXTRA = frozenset([*range(0x1F3FB, 0x1F400), 0xFF9E, 0xFF9F])

#: GB9c InCB=Linker: the six viramas of Unicode 15.1.
_LINKERS = frozenset([0x094D, 0x09CD, 0x0ACD, 0x0B4D, 0x0C4D, 0x0D4D])


def _is_extend(cp: int, category: str) -> bool:
    # Of the Cf scalars only ZWNJ and the emoji tag characters are Extend (ZWJ
    # is handled on its own); the other format characters are Control (GB4/GB5).
    return (
        category in ("Mn", "Me", "Mc")
        or cp == 0x200C
        or 0xE0020 <= cp <= 0xE007F
        or cp in _EXTEND_EXTRA
        or cp in _SPACING_NOT_MC
    )


def _is_control(cp: int, category: str) -> bool:
    if category in ("Cc", "Zl", "Zp"):
        return True
    return category == "Cf" and cp not in _PREPEND and not _is_extend(cp, category) and cp != _ZWJ


def _hangul(cp: int) -> str | None:
    if 0x1100 <= cp <= 0x115F or 0xA960 <= cp <= 0xA97C:
        return "L"
    if 0x1160 <= cp <= 0x11A7 or 0xD7B0 <= cp <= 0xD7C6:
        return "V"
    if 0x11A8 <= cp <= 0x11FF or 0xD7CB <= cp <= 0xD7FB:
        return "T"
    if 0xAC00 <= cp <= 0xD7A3:
        return "LV" if (cp - 0xAC00) % 28 == 0 else "LVT"
    return None


def _is_regional_indicator(cp: int) -> bool:
    return 0x1F1E6 <= cp <= 0x1F1FF


def _joins(prev: int, cp: int, *, ri_run: int, linker_pending: bool) -> bool:
    """Whether there is NO boundary between ``prev`` and ``cp``."""
    if prev == 0x0D and cp == 0x0A:  # GB3
        return True
    category = unicodedata.category(chr(cp))
    prev_category = unicodedata.category(chr(prev))
    if _is_control(prev, prev_category) or _is_control(cp, category):  # GB4, GB5
        return False
    h_prev, h = _hangul(prev), _hangul(cp)  # GB6–GB8
    if h_prev == "L" and h in ("L", "V", "LV", "LVT"):
        return True
    if h_prev in ("LV", "V") and h in ("V", "T"):
        return True
    if h_prev in ("LVT", "T") and h == "T":
        return True
    if _is_extend(cp, category) or cp == _ZWJ:  # GB9, GB9a
        return True
    if prev in _PREPEND:  # GB9b
        return True
    # GB9c, conservatively: any letter after a virama (InCB=Consonant spans
    # scripts: a Malayalam virama joins a Devanagari consonant).
    if linker_pending and category.startswith("L"):
        return True
    # GB11, conservatively: after a ZWJ, anything Extended_Pictographic could be
    # (every such scalar below U+1F000 is a symbol or punctuation, or U+2139).
    if prev == _ZWJ and (category[0] in "SP" or cp >= 0x1F000 or cp == 0x2139):
        return True
    if _is_regional_indicator(prev) and _is_regional_indicator(cp):  # GB12, GB13
        return ri_run % 2 == 1
    return False  # GB999


def grapheme_clusters(text: str) -> Iterator[str]:
    """Yield the extended grapheme clusters of ``text``, in order (see the module doc)."""
    if not text:
        return
    start = 0
    ri_run = 1 if _is_regional_indicator(ord(text[0])) else 0
    linker_pending = ord(text[0]) in _LINKERS
    for i in range(1, len(text)):
        prev, cp = ord(text[i - 1]), ord(text[i])
        if not _joins(prev, cp, ri_run=ri_run, linker_pending=linker_pending):
            yield text[start:i]
            start = i
            ri_run = 0
            linker_pending = False
        ri_run = ri_run + 1 if _is_regional_indicator(cp) else 0
        if cp in _LINKERS:
            linker_pending = True
        elif not (_is_extend(cp, unicodedata.category(chr(cp))) or cp == _ZWJ):
            linker_pending = False
    yield text[start:]
