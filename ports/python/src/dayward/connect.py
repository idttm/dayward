"""The pieces of the connect handshake a library can own (PROTOCOL.md §8.4, §8.7).

Deliberately **not** a state machine.  The handshake's security rests on values
that live in *your* storage — the peer identity you persisted from leg 1, the
``request_hash`` of the request you actually sent, the row you are updating —
and a library that invented its own storage would either duplicate yours or lie
about it.  What is here is the arithmetic that must be identical everywhere:

* :func:`jws_digest` — the leg-binding hash, over the transmitted bytes.
* :func:`check_freshness` — the asymmetric age/skew window.
* :func:`role_slots_for_verify` / :func:`role_slots_for_produce` — the four
  call sites of the role-slot rule, written out so you cannot mix them up.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from hashlib import sha256

from .errors import ConnectError, ConnectReason
from .key_confirmation import RoleSlots

__all__ = [
    "DEFAULT_MAX_AGE",
    "DEFAULT_FUTURE_TOLERANCE",
    "jws_digest",
    "check_freshness",
    "role_slots_for_produce",
    "role_slots_for_verify",
]

#: Application policy, not protocol constants — a conformant peer tolerates any
#: values another implementation picks.  What is normative is that the check
#: exists on legs 1 and 2 and uses a caller-supplied "now".
DEFAULT_MAX_AGE = timedelta(hours=72)
DEFAULT_FUTURE_TOLERANCE = timedelta(minutes=5)


def jws_digest(compact_jws: str) -> str:
    """``request_hash`` / ``accept_hash``: lowercase hex SHA-256 of the JWS **string**.

    Over the exact transmitted characters — never over a re-serialization of the
    decoded message.  Keep the string; do not rebuild it.
    """
    return sha256(compact_jws.encode("utf-8")).hexdigest()


def check_freshness(
    sent_at: datetime,
    *,
    now: datetime,
    max_age: timedelta = DEFAULT_MAX_AGE,
    future_tolerance: timedelta = DEFAULT_FUTURE_TOLERANCE,
) -> None:
    """Reject a stale or future-dated leg.  Exactly at either boundary passes.

    The two bounds are asymmetric on purpose: a message from the past has a
    mundane explanation (a human took a while to open a forwarded link), a
    message from the future does not — beyond clock drift, which is why the
    tolerance is small rather than zero.  Report the two directions
    distinguishably in diagnostics: a device clock five minutes fast makes every
    connect link report as expired, forever, and that is otherwise unguessable.

    Leg 3 has no ``sent_at`` field and structurally cannot be checked.
    """
    if now - sent_at > max_age:
        raise ConnectError(ConnectReason.EXPIRED)
    if sent_at - now > future_tolerance:
        raise ConnectError(ConnectReason.FUTURE_DATED)


def role_slots_for_produce(
    *,
    my_did: str,
    my_agreement_public_key: bytes,
    peer_did: str,
    peer_agreement_public_key: bytes,
    i_am_initiator: bool,
) -> RoleSlots:
    """Slots for a tag you are about to **emit**.

    Your own slots come from your own identity; your peer's come from what you
    **persisted** for that peer — never from the message in hand.  ``i_am_initiator``
    is a fact about who sent leg 1, not about who is sending this leg.
    """
    if i_am_initiator:
        return RoleSlots(
            initiator_did=my_did,
            initiator_agreement_public_key=my_agreement_public_key,
            responder_did=peer_did,
            responder_agreement_public_key=peer_agreement_public_key,
        )
    return RoleSlots(
        initiator_did=peer_did,
        initiator_agreement_public_key=peer_agreement_public_key,
        responder_did=my_did,
        responder_agreement_public_key=my_agreement_public_key,
    )


def role_slots_for_verify(
    *,
    my_did: str,
    my_agreement_public_key: bytes,
    peer_did: str,
    peer_agreement_public_key: bytes,
    i_am_initiator: bool,
) -> RoleSlots:
    """Slots for a tag you are **checking**.  Identical shape, stated separately.

    The distinction that matters is not produce-vs-verify: it is that on leg 2's
    verify path the responder's DID and key come from the accept you are checking
    (you have no record yet), while on leg 3's verify path they come from your
    stored row and **nothing** may be echoed out of the ack.  Pass the values you
    intend; this function will not guess for you.
    """
    return role_slots_for_produce(
        my_did=my_did,
        my_agreement_public_key=my_agreement_public_key,
        peer_did=peer_did,
        peer_agreement_public_key=peer_agreement_public_key,
        i_am_initiator=i_am_initiator,
    )
