"""Facts the spec states in prose that no vector file pins.

Everything here is transcribed from ``Spec/PROTOCOL.md`` — the golden transcripts
of §8.5.5, the AAD's opening bytes from §7.3, the HKDF ``info`` prefix of §8.5.2 —
and checked against this port.  These are the places where prose and code could
have drifted apart with every vector still green.
"""

from __future__ import annotations

import pytest

from dayward.envelope import BOOTSTRAP_HKDF_SALT, HKDF_SALT, envelope_aad
from dayward.key_confirmation import (
    HKDF_INFO_LABEL,
    ConfirmationLeg,
    RoleSlots,
    confirmation_transcript,
    length_prefixed,
)

# §8.5.5 — the two golden transcripts, hex exactly as printed in the spec.
_LEG2_HEX = (
    "000000107264762d6b632d6163636570742d76310000000c73657373696f6e2d6b632d31"
    "000000403939393939393939393939393939393939393939393939393939393939393939"
    "393939393939393939393939393939393939393939393939393939393939393900000038"
    "6469643a6b65793a7a364d6b7339333161656d584c6d5444477261736241705838617261"
    "756350577852687a503869714c37584868586543000000203c5c6ce2dd99e10d2c3de05d"
    "773aa15e3e6d971ed4e41389c93b4bbdda177212000000386469643a6b65793a7a364d6b"
    "6a45766f656d6f62563263626e346336686136317153636b514d6a6566514b756f52426e"
    "4e4352616b6a705200000020db48257e1237976a74ad8cfedca00213408fe89ac6251f1b"
    "930245f242b5c31a"
)
_LEG3_HEX = (
    "0000000d7264762d6b632d61636b2d76310000000c73657373696f6e2d6b632d31000000"
    "403737373737373737373737373737373737373737373737373737373737373737373737"
    "373737373737373737373737373737373737373737373737373737373700000038646964"
    "3a6b65793a7a364d6b7339333161656d584c6d5444477261736241705838617261756350"
    "577852687a503869714c37584868586543000000203c5c6ce2dd99e10d2c3de05d773aa1"
    "5e3e6d971ed4e41389c93b4bbdda177212000000386469643a6b65793a7a364d6b6a4576"
    "6f656d6f62563263626e346336686136317153636b514d6a6566514b756f52426e4e4352"
    "616b6a705200000020db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245"
    "f242b5c31a"
)

_SLOTS = RoleSlots(
    initiator_did="did:key:z6Mks931aemXLmTDGrasbApX8araucPWxRhzP8iqL7XHhXeC",
    initiator_agreement_public_key=bytes.fromhex(
        "3c5c6ce2dd99e10d2c3de05d773aa15e3e6d971ed4e41389c93b4bbdda177212"
    ),
    responder_did="did:key:z6MkjEvoemobV2cbn4c6ha61qSckQMjefQKuoRBnNCRakjpR",
    responder_agreement_public_key=bytes.fromhex(
        "db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31a"
    ),
)


@pytest.mark.parametrize(
    ("leg", "binding_char", "expected_hex", "expected_length"),
    [
        (ConfirmationLeg.ACCEPT, "9", _LEG2_HEX, 296),
        (ConfirmationLeg.ACK, "7", _LEG3_HEX, 293),
    ],
)
def test_golden_transcripts(
    leg: ConfirmationLeg, binding_char: str, expected_hex: str, expected_length: int
) -> None:
    transcript = confirmation_transcript(
        leg=leg,
        session_id="session-kc-1",
        binding_hash=binding_char * 64,
        slots=_SLOTS,
    )
    assert transcript.hex() == expected_hex
    assert len(transcript) == expected_length


def test_transcript_structural_checks_the_spec_invites() -> None:
    """§8.5.5: begins with a length prefix, legs differ at byte 3, no ``|`` anywhere."""
    accept = confirmation_transcript(
        leg=ConfirmationLeg.ACCEPT, session_id="session-kc-1", binding_hash="9" * 64, slots=_SLOTS
    )
    ack = confirmation_transcript(
        leg=ConfirmationLeg.ACK, session_id="session-kc-1", binding_hash="7" * 64, slots=_SLOTS
    )
    assert accept[:4] == bytes.fromhex("00000010")
    assert ack[:4] == bytes.fromhex("0000000d")
    assert 0x7C not in accept and 0x7C not in ack


def test_aad_opening_bytes() -> None:
    """§7.3: 4 + 56 + 4 + 56 = 120 bytes, beginning ``00 00 00 38 'did:key:'``."""
    did_a = "did:key:z6MkvFXy4X9Xbt6fgoxETm6siJbhYjDNkraGyReiqiFuv4G7"
    did_b = "did:key:z6MktX5zTGistx2v3jN3U9Uvfe6nvSTNjF8tGYzBhpA8oHBN"
    assert len(did_a) == 56 and len(did_b) == 56
    aad = envelope_aad(did_a, did_b)
    assert len(aad) == 120
    assert aad[:12] == bytes.fromhex("00000038") + b"did:key:"
    # No separator byte anywhere between the two fields.
    assert aad[60:64] == bytes.fromhex("00000038")


def test_hkdf_info_prefix_and_salts() -> None:
    """§8.5.2: ``info`` begins ``00 00 00 09 'rdv-kc-v1'``; the two salts differ."""
    info = length_prefixed(HKDF_INFO_LABEL, b"session-kc-1")
    assert info[:13] == bytes.fromhex("00000009") + b"rdv-kc-v1"
    assert BOOTSTRAP_HKDF_SALT == b"rendezvous-v1"
    assert len(BOOTSTRAP_HKDF_SALT) == 13
    # Wire 0.2: every PairSecret-keyed derivation uses its own salt.
    assert HKDF_SALT == b"dayward-v2"
    assert len(b"rendezvous-connect-confirm-v1") == 29
