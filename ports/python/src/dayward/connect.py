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

And, since wire 0.2, the flow functions that produce and check each leg with its
PQ carrier (PROTOCOL.md §8.6, §8.10): :func:`make_request`, :func:`make_accept`,
:func:`make_ack`, :func:`complete_as_responder`, plus :func:`open_connect_link`
and the carrier helpers.  They still own no storage: you persist what they
return (``OutgoingRequest`` for the initiator, ``AwaitingAck`` for the
responder) and hand it back for the next leg.  Every carrier must be POSTed
(``CarrierPost``) before its link is shared.
"""

from __future__ import annotations

import hmac
import os
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import TYPE_CHECKING

from .errors import (
    ConnectError,
    ConnectFlowError,
    ConnectFlowReason,
    ConnectReason,
    JWSError,
    JWSReason,
    KeyConfirmationError,
    LinkError,
    LinkReason,
    LinkStage,
    PQError,
    PairSecretError,
    PairSecretReason,
)
from .key_confirmation import ConfirmationLeg, RoleSlots, confirmation_tag, verify_confirmation_tag

if TYPE_CHECKING:
    from .identity import Identity
    from .jws import JWSPurpose
    from .links import LinkKind, SignedConnectLeg
    from .pair_secret import EstablishedPair
    from .wire import ConnectAccept, ConnectAck, ConnectRequest

__all__ = [
    "DEFAULT_MAX_AGE",
    "DEFAULT_FUTURE_TOLERANCE",
    "jws_digest",
    "check_freshness",
    "role_slots_for_produce",
    "role_slots_for_verify",
    "PQ_CARRIER_MAILBOX_LABEL",
    "MAX_PQ_CARRIER_BYTES",
    "carrier_mailbox",
    "carrier_hash",
    "select_carrier",
    "CarrierPost",
    "OutgoingRequest",
    "OutgoingAccept",
    "OutgoingAck",
    "AwaitingAck",
    "open_connect_link",
    "verify_connect_leg",
    "make_request",
    "make_accept",
    "make_ack",
    "complete_as_responder",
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
        raise ConnectError(ConnectReason.SENT_IN_FUTURE)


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


# =========================================================================== PQ carriers

#: ``mailbox = lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))`` (TRANSPORT.md §13.12).
PQ_CARRIER_MAILBOX_LABEL = b"rdv-pq-carrier-v1"
#: A body over this many bytes is skipped, unhashed, during selection (§8.10.3).
MAX_PQ_CARRIER_BYTES = 16_384
_CAPABILITY_LENGTH = 16

#: ``fetch(mailbox) -> bodies``: a GET of the carrier mailbox on your relay.
CarrierFetch = Callable[[str], Iterable[bytes | str]]


def carrier_mailbox(capability: bytes) -> str:
    """The relay mailbox a carrier is posted to, named by the link's 16-byte capability."""
    if not isinstance(capability, (bytes, bytearray)) or len(capability) != _CAPABILITY_LENGTH:
        raise ConnectFlowError(ConnectFlowReason.INVALID_PQ_CARRIER_CAPABILITY)
    return sha256(PQ_CARRIER_MAILBOX_LABEL + bytes(capability)).hexdigest()


def carrier_hash(carrier: bytes | str) -> bytes:
    """``SHA-256`` of the carrier's exact bytes (the UTF-8 compact JWS as posted)."""
    data = carrier.encode("utf-8") if isinstance(carrier, str) else bytes(carrier)
    return sha256(data).digest()


def select_carrier(candidates: Iterable[bytes | str], expected_hash: bytes) -> bytes:
    """Pick the body whose SHA-256 is ``expected_hash`` (§8.10.3 steps 1–2).

    Bodies over :data:`MAX_PQ_CARRIER_BYTES` are skipped unhashed.  Nothing is
    decoded before its hash matches.  ``carrier_missing`` for an empty mailbox,
    ``carrier_too_large`` when nothing could be hashed, else ``carrier_hash_mismatch``.
    """
    bodies = [c.encode("utf-8") if isinstance(c, str) else bytes(c) for c in candidates]
    if not bodies:
        raise ConnectFlowError(ConnectFlowReason.CARRIER_MISSING)
    hashed_any = False
    for body in bodies:
        if len(body) > MAX_PQ_CARRIER_BYTES:
            continue
        hashed_any = True
        if hmac.compare_digest(sha256(body).digest(), bytes(expected_hash)):
            return body
    if not hashed_any:
        raise ConnectFlowError(ConnectFlowReason.CARRIER_TOO_LARGE)
    raise ConnectFlowError(ConnectFlowReason.CARRIER_HASH_MISMATCH)


@dataclass(frozen=True, slots=True)
class CarrierPost:
    """One relay POST: ``body`` to ``mailbox`` with ``message_id`` = hex of the carrier hash.

    POST it before the link is shared; a retry with the same bytes is idempotent.
    """

    mailbox: str
    message_id: str
    body: str

    @classmethod
    def for_carrier(cls, capability: bytes, compact_jws: str) -> CarrierPost:
        return cls(carrier_mailbox(capability), carrier_hash(compact_jws).hex(), compact_jws)


# =========================================================================== legs


@dataclass(frozen=True, slots=True)
class OutgoingRequest:
    """Leg 1 as the initiator sent it.  Persist it: the ack needs the exact JWS."""

    request: "ConnectRequest"
    jws: str
    link: str

    @property
    def session_id(self) -> str:
        return self.request.session_id

    @property
    def request_hash(self) -> str:
        return jws_digest(self.jws)


@dataclass(frozen=True, slots=True)
class AwaitingAck:
    """The responder's row after leg 2: everything leg 3 is checked against."""

    session_id: str
    request: "ConnectRequest"
    request_hash: str
    accept_jws: str
    accept_hash: str
    accept_carrier_capability: bytes
    accept_carrier_hash: bytes

    @property
    def initiator_did(self) -> str:
        return self.request.signing_did


@dataclass(frozen=True, slots=True)
class OutgoingAccept:
    accept: "ConnectAccept"
    jws: str
    link: str
    carrier: CarrierPost
    awaiting: AwaitingAck


@dataclass(frozen=True, slots=True)
class OutgoingAck:
    """Leg 3.  POST ``carrier`` and persist ``link`` BEFORE activating ``pair`` (§8.8)."""

    ack: "ConnectAck"
    jws: str
    link: str
    carrier: CarrierPost
    pair: "EstablishedPair"


def _now() -> datetime:
    return datetime.now(UTC)


def verify_connect_leg(leg: "SignedConnectLeg") -> None:
    """Proof of possession (§8.3): the leg verifies under its own ``signing_did``."""
    from .did_key import decode_did_key
    from .jws import verify_compact

    try:
        verify_compact(leg.jws, leg.kind.purpose, decode_did_key(leg.body.signing_did))
    except (JWSError, ValueError) as exc:
        raise LinkError(
            LinkReason.PROOF_OF_POSSESSION_FAILED, LinkStage.JWS_PURPOSE_CHECK
        ) from exc


def open_connect_link(
    url: str,
    kind: "LinkKind",
    *,
    now: datetime | None = None,
    host: str | None = None,
) -> "SignedConnectLeg":
    """Steps 1–5 of a received leg: grammar, caps, pinned purpose, PoP, session binding,
    and (legs 1–2, when ``now`` is given) freshness.
    """
    from .links import LINK_HOST, parse_link

    link = parse_link(url, host=host or LINK_HOST)
    if link.kind is not kind:
        raise LinkError(LinkReason.UNSUPPORTED_PATH)
    leg = link.decode_payload()
    verify_connect_leg(leg)  # type: ignore[arg-type]
    sent_at = getattr(leg.body, "sent_at", None)  # type: ignore[union-attr]
    if now is not None and sent_at is not None:
        check_freshness(sent_at, now=now)
    return leg  # type: ignore[return-value]


def _sign(identity: "Identity", message: object, purpose: "JWSPurpose") -> str:
    return identity.sign(message.to_canonical_bytes(), purpose)  # type: ignore[attr-defined]


def make_request(
    initiator: "Identity",
    *,
    display_name: str,
    session_id: str | None = None,
    sent_at: datetime | None = None,
    host: str | None = None,
) -> OutgoingRequest:
    """Leg 1: EdDSA-signed, with the SHA-256 commitment to the initiator's ML-DSA-65 key."""
    from .jws import JWSPurpose
    from .links import LINK_HOST, LinkKind, build_connect_link
    from .wire import ConnectRequest, truncate_display_name

    request = ConnectRequest(
        # A sender truncates, never refuses, a long name (PROTOCOL.md §8.2).
        display_name=truncate_display_name(display_name),
        signing_did=initiator.did,
        agreement_public_key=initiator.agreement_public_key,
        sent_at=sent_at or _now(),
        session_id=session_id or str(uuid.uuid4()),
        initiator_pq_signing_key_commitment=initiator.pq_signing_key_commitment,
    )
    jws = _sign(initiator, request, JWSPurpose.CONNECT_REQUEST)
    link = build_connect_link(
        kind=LinkKind.CONNECT_REQUEST,
        session_id=request.session_id,
        compact_jws=jws,
        host=host or LINK_HOST,
    )
    return OutgoingRequest(request, jws, link)


def _fresh_capability(capability: bytes | None) -> bytes:
    cap = os.urandom(_CAPABILITY_LENGTH) if capability is None else bytes(capability)
    if len(cap) != _CAPABILITY_LENGTH:
        raise ConnectFlowError(ConnectFlowReason.INVALID_PQ_CARRIER_CAPABILITY)
    return cap


def make_accept(
    responder: "Identity",
    request_leg: "SignedConnectLeg",
    *,
    display_name: str,
    sent_at: datetime | None = None,
    capability: bytes | None = None,
    host: str | None = None,
) -> OutgoingAccept:
    """Leg 2 after the human said yes: the accept carrier, then the EdDSA accept.

    ``request_leg`` comes from :func:`open_connect_link` (PoP already verified).
    POST ``carrier`` before sharing ``link``; persist ``awaiting``.
    """
    from .jws import JWSPurpose
    from .links import LINK_HOST, LinkKind, build_connect_link
    from .wire import ConnectAccept, ConnectAcceptCarrier, ConnectRequest, truncate_display_name

    request = request_leg.body
    if not isinstance(request, ConnectRequest) or request_leg.kind is not LinkKind.CONNECT_REQUEST:
        raise ConnectFlowError(ConnectFlowReason.SESSION_MISMATCH)
    if request.signing_did == responder.did:
        raise ConnectFlowError(ConnectFlowReason.PEER_MISMATCH)
    request_hash = jws_digest(request_leg.jws)
    cap = _fresh_capability(capability)
    carrier = ConnectAcceptCarrier(
        session_id=request.session_id,
        signing_did=responder.did,
        request_hash=request_hash,
        pq_carrier_capability=cap,
        pq_signing_public_key=responder.pq_signing_public_key,
        kem_public_key=responder.kem_public_key,
    )
    carrier_jws = _sign(responder, carrier, JWSPurpose.CONNECT_ACCEPT_CARRIER)
    post = CarrierPost.for_carrier(cap, carrier_jws)
    slots = role_slots_for_produce(
        my_did=responder.did,
        my_agreement_public_key=responder.agreement_public_key,
        peer_did=request.signing_did,
        peer_agreement_public_key=request.agreement_public_key,
        i_am_initiator=False,
    )
    tag = confirmation_tag(
        leg=ConfirmationLeg.ACCEPT,
        session_id=request.session_id,
        binding_hash=request_hash,
        slots=slots,
        my_agreement_private_key=responder.agreement_private_bytes,
        peer_agreement_public_key=request.agreement_public_key,
    )
    accept = ConnectAccept(
        display_name=truncate_display_name(display_name),
        signing_did=responder.did,
        agreement_public_key=responder.agreement_public_key,
        sent_at=sent_at or _now(),
        session_id=request.session_id,
        request_hash=request_hash,
        key_confirmation=tag,
        pq_carrier_capability=cap,
        pq_carrier_hash=carrier_hash(carrier_jws),
    )
    jws = _sign(responder, accept, JWSPurpose.CONNECT_ACCEPT)
    link = build_connect_link(
        kind=LinkKind.CONNECT_ACCEPT,
        session_id=accept.session_id,
        compact_jws=jws,
        host=host or LINK_HOST,
    )
    awaiting = AwaitingAck(
        session_id=request.session_id,
        request=request,
        request_hash=request_hash,
        accept_jws=jws,
        accept_hash=jws_digest(jws),
        accept_carrier_capability=cap,
        accept_carrier_hash=accept.pq_carrier_hash,
    )
    return OutgoingAccept(accept, jws, link, post, awaiting)


def _open_carrier(
    fetch: CarrierFetch,
    *,
    capability: bytes,
    expected_hash: bytes,
    purpose: "JWSPurpose",
    decoder: Callable[[bytes], object],
    signer_did: str,
    session_id: str,
    previous_hash_field: str,
    previous_hash: str,
    commitment: bytes | None,
) -> object:
    from .did_key import decode_did_key
    from .jws import peek_payload, verify_compact

    body = select_carrier(fetch(carrier_mailbox(capability)), expected_hash)
    if not body.isascii():
        raise JWSError(JWSReason.MALFORMED_BASE64)
    compact = body.decode("ascii")
    payload = peek_payload(compact, purpose)
    carrier = decoder(payload)
    if carrier.signing_did != signer_did:  # type: ignore[attr-defined]
        raise ConnectFlowError(ConnectFlowReason.CARRIER_SIGNER_MISMATCH)
    if (
        carrier.session_id != session_id  # type: ignore[attr-defined]
        or carrier.pq_carrier_capability != capability  # type: ignore[attr-defined]
        or getattr(carrier, previous_hash_field) != previous_hash
    ):
        raise ConnectFlowError(ConnectFlowReason.CARRIER_BINDING_MISMATCH)
    pq_key = carrier.pq_signing_public_key  # type: ignore[attr-defined]
    if commitment is not None and not hmac.compare_digest(sha256(pq_key).digest(), commitment):
        raise ConnectFlowError(ConnectFlowReason.PQ_SIGNING_KEY_COMMITMENT_MISMATCH)
    verify_compact(compact, purpose, decode_did_key(signer_did), pq_key)
    return carrier


def make_ack(
    initiator: "Identity",
    pending: OutgoingRequest,
    accept_leg: "SignedConnectLeg",
    *,
    fetch_carriers: CarrierFetch,
    expected_peer_did: str | None = None,
    capability: bytes | None = None,
    host: str | None = None,
) -> OutgoingAck:
    """Leg 2 received by the initiator (§8.6 steps 6–12).

    Gates in order: session, self-connect / peer, ``request_hash`` (before any
    ECDH), the X25519 accept tag, then the accept carrier (§8.10.3).  Encapsulates
    to the responder's X-Wing key, builds and signs the ack carrier, derives the
    PairSecret over the connect transcript, and returns the ack link, the carrier
    to POST and the pair to activate — in that order, POST and persist first.
    """
    from .jws import JWSPurpose
    from .links import LINK_HOST, LinkKind, build_connect_link
    from .pair_secret import (
        ConnectCarrierBinding,
        EstablishedPair,
        PairSecretParties,
        pair_secret_from_parts,
        x25519_static_secret,
    )
    from .pq import xwing_encapsulate
    from .wire import ConnectAccept, ConnectAcceptCarrier, ConnectAck, ConnectAckCarrier

    accept = accept_leg.body
    if not isinstance(accept, ConnectAccept) or accept_leg.kind is not LinkKind.CONNECT_ACCEPT:
        raise ConnectFlowError(ConnectFlowReason.SESSION_MISMATCH)
    if accept.session_id != pending.session_id:
        raise ConnectFlowError(ConnectFlowReason.SESSION_MISMATCH)
    if accept.signing_did == initiator.did or (
        expected_peer_did is not None and accept.signing_did != expected_peer_did
    ):
        raise ConnectFlowError(ConnectFlowReason.PEER_MISMATCH)
    if not hmac.compare_digest(accept.request_hash, pending.request_hash):
        raise ConnectFlowError(ConnectFlowReason.REQUEST_HASH_MISMATCH)
    slots = role_slots_for_verify(
        my_did=initiator.did,
        my_agreement_public_key=initiator.agreement_public_key,
        peer_did=accept.signing_did,
        peer_agreement_public_key=accept.agreement_public_key,
        i_am_initiator=True,
    )
    try:
        verify_confirmation_tag(
            accept.key_confirmation,
            leg=ConfirmationLeg.ACCEPT,
            session_id=pending.session_id,
            binding_hash=pending.request_hash,
            slots=slots,
            my_agreement_private_key=initiator.agreement_private_bytes,
            peer_agreement_public_key=accept.agreement_public_key,
        )
    except KeyConfirmationError as exc:
        raise ConnectFlowError(ConnectFlowReason.TAG_MISMATCH) from exc

    accept_carrier = _open_carrier(
        fetch_carriers,
        capability=accept.pq_carrier_capability,
        expected_hash=accept.pq_carrier_hash,
        purpose=JWSPurpose.CONNECT_ACCEPT_CARRIER,
        decoder=ConnectAcceptCarrier.from_canonical_bytes,
        signer_did=accept.signing_did,
        session_id=accept.session_id,
        previous_hash_field="request_hash",
        previous_hash=pending.request_hash,
        commitment=None,
    )
    assert isinstance(accept_carrier, ConnectAcceptCarrier)
    try:
        ciphertext, ss = xwing_encapsulate(accept_carrier.kem_public_key)
    except PQError as exc:
        raise PairSecretError(PairSecretReason.DECAPSULATION_FAILED) from exc

    accept_hash = jws_digest(accept_leg.jws)
    cap = _fresh_capability(capability)
    ack_carrier = ConnectAckCarrier(
        session_id=pending.session_id,
        signing_did=initiator.did,
        accept_hash=accept_hash,
        pq_carrier_capability=cap,
        pq_signing_public_key=initiator.pq_signing_public_key,
        kem_ciphertext=ciphertext,
    )
    ack_carrier_jws = _sign(initiator, ack_carrier, JWSPurpose.CONNECT_ACK_CARRIER)
    ack_carrier_hash = carrier_hash(ack_carrier_jws)
    parties = PairSecretParties(
        initiator_did=initiator.did,
        initiator_agreement_public_key=initiator.agreement_public_key,
        initiator_pq_signing_public_key=initiator.pq_signing_public_key,
        responder_did=accept.signing_did,
        responder_agreement_public_key=accept.agreement_public_key,
        responder_pq_signing_public_key=accept_carrier.pq_signing_public_key,
        responder_kem_public_key=accept_carrier.kem_public_key,
    )
    binding = ConnectCarrierBinding(
        accept_carrier_capability=accept.pq_carrier_capability,
        accept_carrier_hash=accept.pq_carrier_hash,
        ack_carrier_capability=cap,
        ack_carrier_hash=ack_carrier_hash,
    )
    secret = pair_secret_from_parts(
        z=x25519_static_secret(initiator.agreement_private_bytes, accept.agreement_public_key),
        ss=ss,
        pair_id=parties.pair_id,
        transcript=parties.transcript(ciphertext, binding),
    )
    tag = confirmation_tag(
        leg=ConfirmationLeg.ACK,
        session_id=pending.session_id,
        binding_hash=accept_hash,
        slots=slots,
        pair_secret=secret,
    )
    ack = ConnectAck(
        session_id=pending.session_id,
        signing_did=initiator.did,
        accept_hash=accept_hash,
        key_confirmation=tag,
        pq_carrier_capability=cap,
        pq_carrier_hash=ack_carrier_hash,
    )
    jws = _sign(initiator, ack, JWSPurpose.CONNECT_ACK)
    link = build_connect_link(
        kind=LinkKind.CONNECT_ACK,
        session_id=ack.session_id,
        compact_jws=jws,
        host=host or LINK_HOST,
    )
    pair = EstablishedPair(
        pair_id=parties.pair_id,
        pair_secret=secret,
        session_id=pending.session_id,
        i_am_initiator=True,
        my_did=initiator.did,
        peer_did=accept.signing_did,
        peer_agreement_public_key=accept.agreement_public_key,
        peer_pq_signing_public_key=accept_carrier.pq_signing_public_key,
    )
    return OutgoingAck(ack, jws, link, CarrierPost.for_carrier(cap, ack_carrier_jws), pair)


def complete_as_responder(
    responder: "Identity",
    awaiting: AwaitingAck,
    ack_leg: "SignedConnectLeg",
    *,
    fetch_carriers: CarrierFetch,
) -> "EstablishedPair":
    """Leg 3 received by the responder (§8.6 steps 5–11).

    Gates: session, the ack's signer equals the recorded initiator (and is not
    you), ``accept_hash``, then the ack carrier with the commitment check, the
    decapsulation and the PairSecret-keyed ack tag.  Nothing is written by this
    function; activate the returned pair only after it returns.
    """
    from .jws import JWSPurpose
    from .links import LinkKind
    from .pair_secret import (
        ConnectCarrierBinding,
        EstablishedPair,
        PairSecretParties,
        decapsulate_pair_secret,
    )
    from .wire import ConnectAck, ConnectAckCarrier

    ack = ack_leg.body
    if not isinstance(ack, ConnectAck) or ack_leg.kind is not LinkKind.CONNECT_ACK:
        raise ConnectFlowError(ConnectFlowReason.SESSION_MISMATCH)
    if ack.session_id != awaiting.session_id:
        raise ConnectFlowError(ConnectFlowReason.SESSION_MISMATCH)
    if ack.signing_did != awaiting.initiator_did or ack.signing_did == responder.did:
        raise ConnectFlowError(ConnectFlowReason.PEER_MISMATCH)
    if not hmac.compare_digest(ack.accept_hash, awaiting.accept_hash):
        raise ConnectFlowError(ConnectFlowReason.ACCEPT_HASH_MISMATCH)
    request = awaiting.request
    ack_carrier = _open_carrier(
        fetch_carriers,
        capability=ack.pq_carrier_capability,
        expected_hash=ack.pq_carrier_hash,
        purpose=JWSPurpose.CONNECT_ACK_CARRIER,
        decoder=ConnectAckCarrier.from_canonical_bytes,
        signer_did=request.signing_did,
        session_id=awaiting.session_id,
        previous_hash_field="accept_hash",
        previous_hash=awaiting.accept_hash,
        commitment=request.initiator_pq_signing_key_commitment,
    )
    assert isinstance(ack_carrier, ConnectAckCarrier)
    parties = PairSecretParties(
        initiator_did=request.signing_did,
        initiator_agreement_public_key=request.agreement_public_key,
        initiator_pq_signing_public_key=ack_carrier.pq_signing_public_key,
        responder_did=responder.did,
        responder_agreement_public_key=responder.agreement_public_key,
        responder_pq_signing_public_key=responder.pq_signing_public_key,
        responder_kem_public_key=responder.kem_public_key,
    )
    binding = ConnectCarrierBinding(
        accept_carrier_capability=awaiting.accept_carrier_capability,
        accept_carrier_hash=awaiting.accept_carrier_hash,
        ack_carrier_capability=ack.pq_carrier_capability,
        ack_carrier_hash=ack.pq_carrier_hash,
    )
    secret = decapsulate_pair_secret(
        parties,
        kem_private_key=responder.kem_key,
        kem_ciphertext=ack_carrier.kem_ciphertext,
        my_agreement_private_key=responder.agreement_private_bytes,
        connect_carriers=binding,
    )
    slots = role_slots_for_verify(
        my_did=responder.did,
        my_agreement_public_key=responder.agreement_public_key,
        peer_did=request.signing_did,
        peer_agreement_public_key=request.agreement_public_key,
        i_am_initiator=False,
    )
    try:
        verify_confirmation_tag(
            ack.key_confirmation,
            leg=ConfirmationLeg.ACK,
            session_id=awaiting.session_id,
            binding_hash=awaiting.accept_hash,
            slots=slots,
            pair_secret=secret,
        )
    except KeyConfirmationError as exc:
        raise ConnectFlowError(ConnectFlowReason.TAG_MISMATCH) from exc
    return EstablishedPair(
        pair_id=parties.pair_id,
        pair_secret=secret,
        session_id=awaiting.session_id,
        i_am_initiator=False,
        my_did=responder.did,
        peer_did=request.signing_did,
        peer_agreement_public_key=request.agreement_public_key,
        peer_pq_signing_public_key=ack_carrier.pq_signing_public_key,
    )
