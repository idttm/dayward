"""Carried links (TRANSPORT.md §14).

* ``https://<host>/i/<context_id>#p=<base64url(canonical JSON)>`` — unsigned invites.
* ``https://<host>/<connect prefix>/<session_id>#j=<compact JWS>`` — the three
  connect legs, the leg's compact JWS verbatim (wire 0.2; a connect link with the
  0.6 ``p=`` fragment is refused as ``invalid_link``).  Every connect link stays
  at or under 1 536 UTF-8 bytes (§14.4).

The payload rides in the **fragment**, which browsers and operating systems never
send to a server: opening one of these links performs no network request and the
payload never touches the host named in it.  The host is therefore a label, not a
destination — which is exactly why it must be pinned and checked anyway.

Order of checks, and why it is this order:

1. **scheme** — ``https://`` only, refused before host or path is even looked at.
2. **host** — exact match of everything between ``https://`` and the first ``/``,
   so userinfo, a port and ``<host>.evil.example`` all die here.
3. **path prefix** — one of four, each leg on its own; the prefix is *not* a
   security boundary (see below) but a wrong one is still refused outright.
4. **path segment** — a context id (``[A-Za-z0-9._-]``, ≤128) or a UUID.
5. **fragment** — present, ``p=``-prefixed (``/i/``) or ``j=``-prefixed (connect).
6. **size, in UTF-8 BYTES, before any decode.**  The fragment is untrusted text
   that has not yet been shown to be base64url; a fragment of 4-byte emoji sails
   through a 32 768-*character* check while occupying four times the memory.
7. base64url decode (for a connect link: of the JWS payload segment, against the
   decoded-payload cap), then JSON decode, then the pinned JWS purpose.

All of it runs on the RAW string.  A URL parser may strip control characters,
resolve dot segments or decode percent-escapes, and each of those can turn an
invalid link into a valid one.

**The path prefix is not a security boundary.**  Every connect fragment is a bare
compact JWS, so a leg-2 payload delivered under ``/connect/`` parses perfectly and only the pinned purpose header
one layer later refuses it.  Nothing may be trusted before
:meth:`ParsedLink.decode_payload` has run.

A ``/i/`` link is **unsigned and unencrypted**.  It tells you nothing about who
sent it: do not attribute it, do not show it as coming from a known contact, and
do not let it modify any state associated with a pair.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from ._base64 import B64Error, b64url_decode, b64url_encode
from .errors import (
    CanonicalJSONError,
    JWSError,
    JWSReason,
    LinkError,
    LinkReason,
    LinkStage,
    WireFormatError,
)
from .jws import JWSPurpose, peek_payload, split_compact
from .wire import ConnectAccept, ConnectAck, ConnectRequest, ProtocolMessage

__all__ = [
    "LINK_HOST",
    "FRAGMENT_PREFIX",
    "CONNECT_FRAGMENT_PREFIX",
    "MAX_CONNECT_LINK_UTF8_BYTES",
    "MAX_FRAGMENT_UTF8_BYTES",
    "MAX_DECODED_PAYLOAD_BYTES",
    "MAX_CONTEXT_ID_SCALARS",
    "LinkKind",
    "ParsedLink",
    "SignedConnectLeg",
    "parse_link",
    "build_invite_link",
    "build_connect_link",
]

#: The host the conformance vectors use, and the default of the functions below.
#: It is test data, not a service: an application passes its own ``host``.
#: Configuration, not protocol — but a client MUST pin *some* host and reject the rest.
LINK_HOST = "share.example.com"
FRAGMENT_PREFIX = "p="
#: Connect links carry the compact JWS itself (wire 0.2).
CONNECT_FRAGMENT_PREFIX = "j="
#: Every connect link MUST stay at or under this many UTF-8 bytes (TRANSPORT.md §14.4).
MAX_CONNECT_LINK_UTF8_BYTES = 1_536
MAX_FRAGMENT_UTF8_BYTES = 32_768
#: 32768 × 3/4 = 24576 exactly, so the two caps agree about where "too large" starts.
MAX_DECODED_PAYLOAD_BYTES = 24_576
MAX_CONTEXT_ID_SCALARS = 128

# Always used with ``fullmatch``: ``$`` also matches before a trailing newline.
_CONTEXT_ID = re.compile(r"[A-Za-z0-9._-]+")
_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_COMPACT_JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_SCHEME = "https://"
_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f]")


class LinkKind(Enum):
    """The four link families.  Three legs, three prefixes, three JWS purposes."""

    INVITE = "/i/"
    CONNECT_REQUEST = "/connect/"
    CONNECT_ACCEPT = "/connect-accept/"
    CONNECT_ACK = "/connect-ack/"

    @property
    def path_prefix(self) -> str:
        return self.value

    @property
    def is_connect(self) -> bool:
        return self is not LinkKind.INVITE

    @property
    def purpose(self) -> JWSPurpose | None:
        """The pinned JWS purpose for this leg; ``None`` for the unsigned ``/i/`` family."""
        return {
            LinkKind.CONNECT_REQUEST: JWSPurpose.CONNECT_REQUEST,
            LinkKind.CONNECT_ACCEPT: JWSPurpose.CONNECT_ACCEPT,
            LinkKind.CONNECT_ACK: JWSPurpose.CONNECT_ACK,
        }.get(self)

    @property
    def payload_type(self) -> str:
        return {
            LinkKind.INVITE: "dayward_protocol_message",
            LinkKind.CONNECT_REQUEST: "signed_connect_request",
            LinkKind.CONNECT_ACCEPT: "signed_connect_accept",
            LinkKind.CONNECT_ACK: "signed_connect_ack",
        }[self]


@dataclass(frozen=True, slots=True)
class SignedConnectLeg:
    """A connect leg lifted out of a link: the compact JWS **as transmitted**, plus its body.

    Keep :attr:`jws` verbatim.  ``request_hash``/``accept_hash`` are SHA-256 over
    this exact string — never over a re-serialization of :attr:`body`.
    """

    kind: LinkKind
    jws: str
    body: ConnectRequest | ConnectAccept | ConnectAck


@dataclass(frozen=True, slots=True)
class ParsedLink:
    """A link whose *grammar* is valid.  Nothing in it is authenticated yet.

    ``payload`` is the decoded canonical JSON of an ``/i/`` link, or the ASCII
    bytes of a connect link's compact JWS (see :attr:`compact_jws`).
    """

    kind: LinkKind
    identifier: str
    payload: bytes
    url: str

    @property
    def compact_jws(self) -> str | None:
        """The connect leg's compact JWS exactly as carried; ``None`` for ``/i/``."""
        return self.payload.decode("ascii") if self.kind.is_connect else None

    def decode_payload(self) -> ProtocolMessage | SignedConnectLeg:
        """Decode the fragment into a typed value, checking the pinned purpose.

        For a connect link this is where a wrong-leg payload is finally caught —
        the path prefix never catches it.
        """
        if self.kind is LinkKind.INVITE:
            return self._decode_invite()
        return self._decode_connect()

    # -- internals ---------------------------------------------------------

    def _decode_invite(self) -> ProtocolMessage:
        try:
            message = ProtocolMessage.from_canonical_bytes(self.payload)
        except (WireFormatError, CanonicalJSONError) as exc:
            raise LinkError(LinkReason.MALFORMED_PAYLOAD, LinkStage.PAYLOAD_DECODE) from exc
        if message.header.context_id != self.identifier:
            # The path segment is display-only, but the two MUST NOT disagree:
            # a tampered segment would silently relabel the thread.
            raise LinkError(LinkReason.CONTEXT_ID_MISMATCH, LinkStage.PAYLOAD_DECODE)
        return message

    def _decode_connect(self) -> SignedConnectLeg:
        purpose = self.kind.purpose
        assert purpose is not None
        compact = self.payload.decode("ascii")
        try:
            body_bytes = peek_payload(compact, purpose)
        except JWSError as exc:
            if exc.reason is JWSReason.LEGACY_PROTOCOL:
                # A 0.6 (wire 0.1) leg: tell the user to update (PROTOCOL.md §5.2).
                raise LinkError(LinkReason.LEGACY_PROTOCOL, LinkStage.JWS_PURPOSE_CHECK) from exc
            if exc.reason is JWSReason.INVALID_HEADER:
                raise LinkError(
                    LinkReason.PROOF_OF_POSSESSION_FAILED, LinkStage.JWS_PURPOSE_CHECK
                ) from exc
            raise LinkError(LinkReason.MALFORMED_PAYLOAD, LinkStage.PAYLOAD_DECODE) from exc
        decoders = {
            LinkKind.CONNECT_REQUEST: ConnectRequest.from_canonical_bytes,
            LinkKind.CONNECT_ACCEPT: ConnectAccept.from_canonical_bytes,
            LinkKind.CONNECT_ACK: ConnectAck.from_canonical_bytes,
        }
        try:
            body: Any = decoders[self.kind](body_bytes)
        except (WireFormatError, CanonicalJSONError) as exc:
            raise LinkError(LinkReason.MALFORMED_PAYLOAD, LinkStage.PAYLOAD_DECODE) from exc
        if body.session_id != self.identifier:
            # PROTOCOL.md §8.4 (transcript binding): the SIGNED session_id inside
            # the payload MUST equal the UNSIGNED path segment it arrived under.
            # Without this, a validly-signed leg minted for one handshake session
            # could be relabelled under a different session's path and still
            # verify: a cross-session replay.
            raise LinkError(LinkReason.SESSION_MISMATCH, LinkStage.SESSION_ID_BINDING_CHECK)
        return SignedConnectLeg(kind=self.kind, jws=compact, body=body)


def _kind_for_path(path: str) -> tuple[LinkKind, str] | None:
    # Longest prefix first so /connect-accept/ is never read as /connect/…
    for kind in sorted(LinkKind, key=lambda k: -len(k.path_prefix)):
        if path.startswith(kind.path_prefix):
            return kind, path[len(kind.path_prefix) :]
    return None


def parse_link(url: str, *, host: str = LINK_HOST) -> ParsedLink:
    """Parse a carried link.  Raises :class:`LinkError` with a stage and a reason.

    The scheme and ``host`` are case-sensitive, and whitespace is refused: trim
    pasted text first.  Only the link *grammar* is checked here; call
    :meth:`ParsedLink.decode_payload` for the payload and the purpose header.
    """
    if not isinstance(url, str):
        raise LinkError(LinkReason.INVALID_LINK)
    if not url.startswith(_SCHEME):
        raise LinkError(LinkReason.WRONG_SCHEME)
    if _CONTROL_OR_SPACE.search(url):
        raise LinkError(LinkReason.INVALID_LINK)
    authority, slash, rest = url[len(_SCHEME) :].partition("/")
    if authority != host:
        raise LinkError(LinkReason.WRONG_HOST)
    # A query, a percent-escape or a second segment stays in ``path`` and is
    # refused by the segment check below.
    path, _, fragment = rest.partition("#")
    matched = _kind_for_path(slash + path)
    if matched is None:
        raise LinkError(LinkReason.UNSUPPORTED_PATH)
    kind, segment = matched

    # From here the /connect* family reports one reason for every grammar
    # failure; /i/ distinguishes them.  That asymmetry is the reference
    # parser's, and the vectors pin it.
    collapse = kind.is_connect

    def refuse(reason: LinkReason) -> LinkError:
        return LinkError(LinkReason.INVALID_LINK if collapse else reason)

    if not segment:
        raise refuse(LinkReason.MISSING_CONTEXT_ID)
    if kind is LinkKind.INVITE:
        if not _CONTEXT_ID.fullmatch(segment) or len(segment) > MAX_CONTEXT_ID_SCALARS:
            raise LinkError(LinkReason.INVALID_CONTEXT_ID)
    elif not _UUID.fullmatch(segment):
        raise LinkError(LinkReason.INVALID_LINK)

    if not fragment:
        raise refuse(LinkReason.MISSING_FRAGMENT)
    if collapse:
        return _parse_connect_fragment(kind, segment, fragment, url)
    if not fragment.startswith(FRAGMENT_PREFIX):
        raise LinkError(LinkReason.INVALID_FRAGMENT_PAYLOAD)
    encoded = fragment[len(FRAGMENT_PREFIX) :]
    if not encoded:
        raise LinkError(LinkReason.INVALID_FRAGMENT_PAYLOAD)

    # BYTES, and before the decode.  Both halves matter.
    if len(encoded.encode("utf-8", "surrogatepass")) > MAX_FRAGMENT_UTF8_BYTES:
        raise LinkError(LinkReason.PAYLOAD_TOO_LARGE)
    try:
        payload = b64url_decode(encoded)
    except B64Error as exc:
        raise LinkError(LinkReason.INVALID_FRAGMENT_PAYLOAD) from exc
    if len(payload) > MAX_DECODED_PAYLOAD_BYTES:
        raise LinkError(LinkReason.PAYLOAD_TOO_LARGE)
    return ParsedLink(kind=kind, identifier=segment, payload=payload, url=url)


def _parse_connect_fragment(kind: LinkKind, segment: str, fragment: str, url: str) -> ParsedLink:
    # ``p=`` here is the 0.6 grammar: refused like every other connect grammar failure.
    if not fragment.startswith(CONNECT_FRAGMENT_PREFIX):
        raise LinkError(LinkReason.INVALID_LINK)
    compact = fragment[len(CONNECT_FRAGMENT_PREFIX) :]
    if not compact:
        raise LinkError(LinkReason.INVALID_LINK)
    if len(compact.encode("utf-8", "surrogatepass")) > MAX_FRAGMENT_UTF8_BYTES:
        raise LinkError(LinkReason.PAYLOAD_TOO_LARGE)
    if not _COMPACT_JWS.fullmatch(compact):
        raise LinkError(LinkReason.INVALID_LINK)
    try:
        payload_segment = split_compact(compact)[1]
        decoded_payload = b64url_decode(payload_segment)
    except (JWSError, B64Error) as exc:
        raise LinkError(LinkReason.INVALID_LINK) from exc
    # The decoded-payload cap bounds the JWS payload segment (§14.4).
    if len(decoded_payload) > MAX_DECODED_PAYLOAD_BYTES:
        raise LinkError(LinkReason.PAYLOAD_TOO_LARGE)
    return ParsedLink(kind=kind, identifier=segment, payload=compact.encode("ascii"), url=url)


def build_invite_link(*, context_id: str, payload: bytes, host: str = LINK_HOST) -> str:
    """Build ``https://<host>/i/<context_id>#p=…`` from canonical message bytes."""
    if not _CONTEXT_ID.fullmatch(context_id) or len(context_id) > MAX_CONTEXT_ID_SCALARS:
        raise LinkError(LinkReason.INVALID_CONTEXT_ID)
    encoded = b64url_encode(payload)
    if len(encoded.encode("utf-8")) > MAX_FRAGMENT_UTF8_BYTES:
        raise LinkError(LinkReason.PAYLOAD_TOO_LARGE)
    return f"https://{host}{LinkKind.INVITE.path_prefix}{context_id}#{FRAGMENT_PREFIX}{encoded}"


def build_connect_link(
    *, kind: LinkKind, session_id: str, compact_jws: str, host: str = LINK_HOST
) -> str:
    """Build ``https://<host>/<connect prefix>/<session_id>#j=<compact JWS>``.

    ``compact_jws`` is the leg's compact JWS exactly as signed.  Refuses a link
    over 1 536 UTF-8 bytes (``link_too_long``, TRANSPORT.md §14.4).
    """
    if not kind.is_connect:
        raise LinkError(LinkReason.UNSUPPORTED_PATH)
    if not _UUID.fullmatch(session_id):
        raise LinkError(LinkReason.INVALID_LINK)
    if not isinstance(compact_jws, str) or not _COMPACT_JWS.fullmatch(compact_jws):
        raise LinkError(LinkReason.INVALID_LINK)
    url = f"https://{host}{kind.path_prefix}{session_id}#{CONNECT_FRAGMENT_PREFIX}{compact_jws}"
    if len(url.encode("utf-8")) > MAX_CONNECT_LINK_UTF8_BYTES:
        raise LinkError(LinkReason.LINK_TOO_LONG)
    return url
