"""Dayward — a small agent-to-agent protocol, in pure Python.

Two devices exchange ``did:key`` identities, derive a shared pair identifier
(``pair_id``), run a three-leg authenticated connect handshake, and then send
each other sealed, signed envelopes through a dumb relay that can read none of
it — at a secret mailbox address only the two of them can compute.

The six things a consumer usually wants::

    from dayward import (
        Identity,          # an Ed25519 signing key + an X25519 agreement key
        derive_pair_id,    # the pair identifier for a pair of DIDs
        derive_mailbox_address,  # the pair's secret long-term mailbox id
        seal_envelope,     # encrypt a message to a peer
        open_envelope,     # decrypt one
        RelayClient,       # the mailbox HTTP client
    )

Everything else is exported too, because a protocol library whose internals are
private is a protocol library you cannot debug.
"""

from __future__ import annotations

from ._base64 import b64_decode, b64_encode, b64url_decode, b64url_encode
from .canonical import decode_json, encode_canonical, format_timestamp, parse_timestamp
from .did_key import (
    decode_did_key,
    encode_did_key,
    is_canonical_ed25519_public_key,
    is_canonical_x25519_public_key,
    is_small_order_ed25519_public_key,
    is_valid_did_key,
)
from .envelope import (
    derive_envelope_key,
    envelope_aad,
    open_envelope,
    open_signed_envelope,
    seal_envelope,
    seal_signed_envelope,
)
from .errors import (
    ConnectError,
    ConnectReason,
    DidKeyError,
    DidKeyReason,
    EnvelopeError,
    EnvelopeReason,
    JWSError,
    JWSReason,
    KeyConfirmationError,
    KeyConfirmationReason,
    LinkError,
    LinkReason,
    LinkStage,
    MailboxAddressError,
    MailboxAddressReason,
    PairIdError,
    PairIdReason,
    RelayPreflightError,
    RelayPreflightReason,
    DaywardError,
    WireFormatError,
    WireReason,
)
from .identity import Identity
from .jws import JWSPurpose, peek_payload, sign_compact, verify_compact
from .key_confirmation import (
    ConfirmationLeg,
    RoleSlots,
    confirmation_key,
    confirmation_tag,
    confirmation_transcript,
    verify_confirmation_tag,
)
from .links import (
    LINK_HOST,
    LinkKind,
    ParsedLink,
    build_connect_link,
    build_invite_link,
    parse_link,
)
from .mailbox_address import (
    MAILBOX_ADDRESS_INFO_PREFIX,
    derive_mailbox_address,
    mailbox_address_from_shared_secret,
)
from .pair_id import derive_pair_id, derive_pair_id_unchecked, pair_id_preimage
from .relay import (
    AppendRequest,
    AppendResponse,
    ListResponse,
    RelayClient,
    RelayError,
    RelayErrorCode,
    RelayMessage,
    RelayPreflight,
    map_relay_error,
    next_cursor,
)
from .wire import (
    PROTOCOL_VERSION,
    Ask,
    BodyType,
    ConnectAccept,
    ConnectAck,
    ConnectRequest,
    CounterProposal,
    FinalizeBody,
    Intent,
    MessageHeader,
    NegotiationOutcome,
    OutcomeKind,
    Proposal,
    ProtocolMessage,
    SealedEnvelope,
    SignedEnvelope,
    Tell,
    TimeSlot,
)

__version__ = "0.6.0"

__all__ = [
    "__version__",
    "PROTOCOL_VERSION",
    # identity
    "Identity",
    "encode_did_key",
    "decode_did_key",
    "is_valid_did_key",
    "is_canonical_ed25519_public_key",
    "is_canonical_x25519_public_key",
    "is_small_order_ed25519_public_key",
    "derive_pair_id",
    "derive_pair_id_unchecked",
    "pair_id_preimage",
    # long-term mailbox address (TRANSPORT.md §13.11)
    "MAILBOX_ADDRESS_INFO_PREFIX",
    "derive_mailbox_address",
    "mailbox_address_from_shared_secret",
    # signing
    "JWSPurpose",
    "sign_compact",
    "verify_compact",
    "peek_payload",
    # encoding
    "encode_canonical",
    "decode_json",
    "parse_timestamp",
    "format_timestamp",
    "b64_encode",
    "b64_decode",
    "b64url_encode",
    "b64url_decode",
    # wire types
    "MessageHeader",
    "ProtocolMessage",
    "Intent",
    "BodyType",
    "OutcomeKind",
    "TimeSlot",
    "Proposal",
    "CounterProposal",
    "FinalizeBody",
    "NegotiationOutcome",
    "Ask",
    "Tell",
    "SealedEnvelope",
    "SignedEnvelope",
    "ConnectRequest",
    "ConnectAccept",
    "ConnectAck",
    # envelope
    "seal_envelope",
    "open_envelope",
    "seal_signed_envelope",
    "open_signed_envelope",
    "derive_envelope_key",
    "envelope_aad",
    # key confirmation
    "ConfirmationLeg",
    "RoleSlots",
    "confirmation_transcript",
    "confirmation_key",
    "confirmation_tag",
    "verify_confirmation_tag",
    # links
    "LINK_HOST",
    "LinkKind",
    "ParsedLink",
    "parse_link",
    "build_invite_link",
    "build_connect_link",
    # relay
    "RelayClient",
    "RelayPreflight",
    "RelayError",
    "RelayErrorCode",
    "RelayMessage",
    "AppendRequest",
    "AppendResponse",
    "ListResponse",
    "map_relay_error",
    "next_cursor",
    # errors
    "DaywardError",
    "DidKeyError",
    "DidKeyReason",
    "MailboxAddressError",
    "MailboxAddressReason",
    "PairIdError",
    "PairIdReason",
    "JWSError",
    "JWSReason",
    "WireFormatError",
    "WireReason",
    "EnvelopeError",
    "EnvelopeReason",
    "KeyConfirmationError",
    "KeyConfirmationReason",
    "LinkError",
    "LinkReason",
    "LinkStage",
    "RelayPreflightError",
    "RelayPreflightReason",
    "ConnectError",
    "ConnectReason",
]

from .one_scan import (
    OneScanInvite,
    OneScanDeposit,
    OneScanConfirm,
    OneScanDecline,
    OneScanLockReceipt,
    OneScanFirstContactMessage,
)

__all__ += [
    "OneScanInvite",
    "OneScanDeposit",
    "OneScanConfirm",
    "OneScanDecline",
    "OneScanLockReceipt",
    "OneScanFirstContactMessage",
]
