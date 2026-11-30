"""The relay mailbox binding (TRANSPORT.md §13) — a dumb append-only mailbox.

The relay authenticates nobody and decrypts nothing.  **Access control is
possession of the mailbox id and nothing else**, so treat it as a bearer
capability: anyone who learns it can read every future message and can wedge the
mailbox by filling it.  For an active pair the mailbox id is the derived address
(§13.11), never the bare ``pair_id``.

This API is **not** the Dayward protocol wire format.  It is camelCase, its
timestamps are integer Unix seconds, and nothing in it is signed or hashed — so
none of it goes through :mod:`dayward.canonical`.  Keeping the two encoders
apart is the point: they must be able to version independently, and a port that
applies one key strategy globally sends ``message_id`` here and is rejected by
the server.

Four rules that cost real messages when a port gets them wrong:

* **The ``error`` string classifies the failure, not the HTTP status — and that
  holds even on a 429.**  A recognised code riding a 429 (``429
  {"error":"not_found"}``, say) wins; the fallback below only applies when
  there is no recognised code to read.
* **A 429 falls back to rate-limited only when the body does not name a
  recognised code** — absent, undecodable, or an unrecognised ``error``
  string — because ``Retry-After`` is a header-level signal an intermediary
  can emit with a body shaped like nothing in this contract, and that
  fallback must not be allowed to shadow an unambiguous, recognised code the
  server actually sent.
* **The mailbox id is a bearer capability carried in the request path, so this
  client MUST refuse every HTTP redirect** — a relay or CDN misconfiguration
  answering with a cross-origin ``Location`` would otherwise resend the
  capability wherever it points.
* **The cursor advances to the highest ``seq`` actually returned, never to
  ``latest``.**  ``latest`` is a high-water mark that legitimately runs ahead of
  the page (truncation, or rows aged out by the 30-day timer); jumping to it
  skips messages permanently and invisibly.
"""

from __future__ import annotations

import http.client
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from enum import Enum
from typing import IO, Any, Iterator, Mapping, NoReturn, Sequence

from .errors import (
    CanonicalJSONError,
    DaywardError,
    RelayPreflightError,
    RelayPreflightReason,
    WireFormatError,
    WireReason,
)
from .canonical import decode_relay_json, exact_integer

__all__ = [
    "MAX_MESSAGE_ID_BYTES",
    "MAX_BODY_BYTES",
    "MAX_PAGE_LIMIT",
    "DEFAULT_PAGE_LIMIT",
    "DEFAULT_RETRY_AFTER_SECONDS",
    "MAX_RETRY_AFTER_SECONDS",
    "RelayPreflight",
    "RelayErrorCode",
    "RelayError",
    "AppendRequest",
    "AppendResponse",
    "RelayMessage",
    "ListResponse",
    "map_relay_error",
    "next_cursor",
    "RelayClient",
]

MAX_MESSAGE_ID_BYTES = 256
MAX_BODY_BYTES = 65_536
DEFAULT_PAGE_LIMIT = 100
MAX_PAGE_LIMIT = 500
DEFAULT_RETRY_AFTER_SECONDS = 60
MAX_RETRY_AFTER_SECONDS = 3_600
MAX_SAFE_RELAY_INTEGER = 2**53 - 1
MAX_CURSOR_ADVANCE = 1_000_000

_PAIR_ID = re.compile(r"[a-f0-9]{64}")


# --------------------------------------------------------------------------- preflight


class RelayPreflight:
    """Client-side checks that match the server's **exactly**.

    Being more lenient than the server is a bug, not a kindness: an uppercase
    ``pair_id`` is perfectly good hex and the server still answers ``not_found``,
    so the round trip is pure latency and a confusing error.
    """

    @staticmethod
    def check_pair_id(pair_id: str) -> str:
        if not isinstance(pair_id, str) or not _PAIR_ID.fullmatch(pair_id):
            raise RelayPreflightError(RelayPreflightReason.BAD_PAIR_ID)
        return pair_id

    @staticmethod
    def check_message_id(message_id: str) -> str:
        """1–256 **UTF-8 bytes**.  It must also be unpredictable — use a UUID.

        Dedupe is first-writer-wins, so anyone holding the mailbox id who can
        guess your next id can write a garbage body under it first and your real
        message is accepted-and-discarded.  No length check prevents that; only
        a CSPRNG does.
        """
        if not isinstance(message_id, str):
            raise RelayPreflightError(RelayPreflightReason.BAD_MESSAGE_ID)
        try:
            size = len(message_id.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise RelayPreflightError(RelayPreflightReason.BAD_MESSAGE_ID) from exc
        if not 1 <= size <= MAX_MESSAGE_ID_BYTES:
            raise RelayPreflightError(RelayPreflightReason.BAD_MESSAGE_ID)
        return message_id

    @staticmethod
    def check_body(body: str) -> str:
        """≤ 65 536 **UTF-8 bytes** — counted in bytes, not characters."""
        if not isinstance(body, str):
            raise RelayPreflightError(RelayPreflightReason.BODY_TOO_LARGE)
        try:
            size = len(body.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise CanonicalJSONError("an unpaired surrogate has no UTF-8 encoding") from exc
        if size > MAX_BODY_BYTES:
            raise RelayPreflightError(RelayPreflightReason.BODY_TOO_LARGE)
        return body

    @staticmethod
    def check_cursor(cursor: int) -> int:
        if isinstance(cursor, bool) or not isinstance(cursor, int) or not 0 <= cursor <= MAX_SAFE_RELAY_INTEGER:
            raise DaywardError("bad_cursor", "since must be a non-negative safe integer")
        return cursor

    @staticmethod
    def check_base_url(base_url: str) -> str:
        """``https`` only, with an explicit loopback exception for development."""
        parts = urllib.parse.urlsplit(base_url)
        host = (parts.hostname or "").lower()
        loopback = host in ("localhost", "127.0.0.1", "::1")
        if parts.scheme == "https" or (parts.scheme == "http" and loopback):
            return base_url.rstrip("/")
        raise RelayPreflightError(RelayPreflightReason.INSECURE_BASE_URL)

    @staticmethod
    def clamp_limit(limit: int | None) -> int:
        if limit is None:
            return DEFAULT_PAGE_LIMIT
        return max(1, min(int(limit), MAX_PAGE_LIMIT))


# --------------------------------------------------------------------------- DTOs


def _raise_malformed(message: str) -> NoReturn:
    raise WireFormatError(WireReason.MALFORMED_PAYLOAD, message)


def _relay_integer(value: Any, field: str) -> int:
    """Require an exact 64-bit JSON integer (PROTOCOL.md §6.1 rule 10).

    Cursor safety is checked by :func:`next_cursor`, after the page has been
    decoded, so a page with an unsafe relay ``seq`` or ``latest`` remains
    deliverable while its cursor is held.
    """
    decoded = exact_integer(value)
    if decoded is None:
        _raise_malformed(f"member '{field}' must be an integer")
    return decoded


def _relay_string(value: Any, field: str) -> str:
    if not isinstance(value, str):
        _raise_malformed(f"member '{field}' must be a string")
    return value


def _safe_relay_integer(value: Any, field: str) -> int:
    value = _relay_integer(value, field)
    if not -MAX_SAFE_RELAY_INTEGER <= value <= MAX_SAFE_RELAY_INTEGER:
        _raise_malformed(f"member '{field}' is outside the safe integer range")
    return value


def _relay_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        _raise_malformed(f"member '{field}' must be a boolean")
    return value


def _json_bytes(value: Mapping[str, Any]) -> bytes:
    """Compact, key-sorted JSON — and *not* the protocol's canonical encoder.

    Nothing here is signed, so the solidus escape and the whole-second date rules
    do not apply.  Sorted keys only so the output is stable to eyeball and diff.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


@dataclass(frozen=True, slots=True)
class AppendRequest:
    message_id: str
    body: str

    def to_wire(self) -> dict[str, Any]:
        return {"body": self.body, "messageId": self.message_id}

    def to_json_bytes(self) -> bytes:
        return _json_bytes(self.to_wire())


@dataclass(frozen=True, slots=True)
class AppendResponse:
    seq: int
    duplicate: bool

    @classmethod
    def from_json(cls, data: bytes | str) -> "AppendResponse":
        obj = decode_relay_json(data)
        if not isinstance(obj, dict):
            _raise_malformed("append response must be an object")
        return cls(
            seq=_safe_relay_integer(obj.get("seq"), "seq"),
            duplicate=_relay_bool(obj.get("duplicate", False), "duplicate"),
        )


@dataclass(frozen=True, slots=True)
class RelayMessage:
    seq: int
    message_id: str
    body: str
    received_at: int  #: stamped by the relay; NOT the sender's `sent_at`

    @classmethod
    def from_wire(cls, obj: Mapping[str, Any]) -> "RelayMessage":
        return cls(
            seq=_relay_integer(obj.get("seq"), "seq"),
            message_id=_relay_string(obj.get("messageId"), "messageId"),
            body=_relay_string(obj.get("body"), "body"),
            received_at=_relay_integer(obj.get("receivedAt"), "receivedAt"),
        )


@dataclass(frozen=True, slots=True)
class ListResponse:
    messages: tuple[RelayMessage, ...]
    latest: int

    @classmethod
    def from_json(cls, data: bytes | str) -> "ListResponse":
        obj = decode_relay_json(data)
        if not isinstance(obj, dict):
            _raise_malformed("list response must be an object")
        raw_messages = obj.get("messages", [])
        if not isinstance(raw_messages, list):
            _raise_malformed("messages must be an array")
        return cls(
            messages=tuple(
                RelayMessage.from_wire(item)
                if isinstance(item, Mapping)
                else (_raise_malformed("message row must be an object"))
                for item in raw_messages
            ),
            latest=_relay_integer(obj.get("latest", 0), "latest"),
        )


def next_cursor(page: ListResponse, *, current: int) -> int | None:
    """The next ``since`` value, or ``None`` when caught up.

    Takes the **maximum** ``seq`` over the page rather than the last element:
    the relay is not trusted, and a page ending on a spuriously high ``seq``
    would advance the cursor past undelivered messages, permanently.  An empty
    page returns ``None`` — hold the previous cursor; do not fast-forward to
    ``latest``, and note that ``latest`` ahead of ``current`` at that point means
    rows were lost to the retention timer, which is worth surfacing.
    """
    if not page.messages:
        return None
    if not isinstance(current, int) or isinstance(current, bool) or not 0 <= current <= MAX_SAFE_RELAY_INTEGER:
        return None
    if isinstance(page.latest, bool) or not isinstance(page.latest, int) or not 0 <= page.latest <= MAX_SAFE_RELAY_INTEGER:
        return None
    highest: int | None = None
    for message in page.messages:
        if isinstance(message.seq, bool) or not isinstance(message.seq, int) or not 1 <= message.seq <= MAX_SAFE_RELAY_INTEGER:
            return None
        if message.seq > page.latest or message.seq - current > MAX_CURSOR_ADVANCE:
            return None
        if highest is None or message.seq > highest:
            highest = message.seq
    if highest is None or highest <= current:
        return None
    return highest


# --------------------------------------------------------------------------- errors


class RelayErrorCode(str, Enum):
    NOT_FOUND = "not_found"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    BAD_REQUEST = "bad_request"
    BAD_MESSAGE_ID = "bad_message_id"
    BAD_CURSOR = "bad_cursor"
    BODY_TOO_LARGE = "body_too_large"
    MAILBOX_FULL = "mailbox_full"
    RATE_LIMITED = "rate_limited"
    INTERNAL_ERROR = "internal_error"
    #: Not a server code: "the body named nothing this build knows".
    UNDECODABLE = "undecodable"
    #: Not a server code: a 2xx body did not end before ``max_response_bytes``.
    RESPONSE_TOO_LARGE = "response_too_large"

    @property
    def is_retryable(self) -> bool:
        """``mailbox_full`` is deliberately absent — see :class:`RelayError`."""
        return self in (RelayErrorCode.RATE_LIMITED, RelayErrorCode.INTERNAL_ERROR)


#: The two codes above that are this client's own and never adopted from a body.
_LOCAL_CODES = (RelayErrorCode.UNDECODABLE, RelayErrorCode.RESPONSE_TOO_LARGE)


class RelayError(DaywardError):
    """A typed relay failure.

    ``mailbox_full`` deserves a note: the relay has **no drain path**.  The list
    endpoint is read-only, there is no acknowledge or delete, and the only thing
    that removes a row is the 30-day retention timer.  A full mailbox is wedged
    for up to 30 days and anyone holding the mailbox id can wedge it on purpose.
    Treat it as terminal and surface it to a human — never as a silent retry.
    """

    def __init__(
        self,
        code: RelayErrorCode,
        status_code: int,
        message: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(code, status_code, message, retry_after_seconds)
        self.code = code
        self.status_code = status_code
        self.message = message
        self.retry_after_seconds = retry_after_seconds

    def _key(self) -> tuple[RelayErrorCode, int, str | None, int | None]:
        return (self.code, self.status_code, self.message, self.retry_after_seconds)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RelayError):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.code.value} (HTTP {self.status_code})"

    @property
    def reason(self) -> RelayErrorCode:
        """Uniform with every other error in this package."""
        return self.code


def _normalise_retry_after(value: Any) -> int:
    """Clamp a decoded ``Retry-After`` value, treating a non-positive one as absent.

    Zero is refused for the same reason a negative value is: a ``Retry-After: 0``
    on a 429 is not a usable backoff.  Honouring it literally tells the caller to
    retry instantly against the very limiter that just refused it — indistinguishable
    in effect from having no header at all — so it falls back to the same default
    (60s) rather than being trusted as a literal zero-second wait.  (An
    intermediary in front of the relay, e.g. an edge proxy's block page, has been
    observed answering ``Retry-After: 0``; the header parses fine, so a bound of
    ``< 0`` alone lets it straight through.)
    """
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return DEFAULT_RETRY_AFTER_SECONDS
    if seconds <= 0:
        return DEFAULT_RETRY_AFTER_SECONDS
    return min(seconds, MAX_RETRY_AFTER_SECONDS)


def map_relay_error(
    *,
    status_code: int,
    body: bytes | None,
    retry_after_seconds: int | None = None,
) -> RelayError:
    """Classify a non-2xx response.  Read the status and ``Retry-After`` FIRST.

    Applying a response-size ceiling before reading them throws the backoff
    signal away exactly when it is needed — an intermediary's oversized block
    page is the case that matters.

    TRANSPORT.md §13.4 rule 1 makes the ``error`` code string the source of
    truth for classification, not the HTTP status — and that ordering MUST
    hold even on a 429: a recognised code riding a 429 (``429
    {"error":"not_found"}``, say) wins over the rate-limited fallback,
    because a 429 carrying an unambiguous, recognised code is telling you
    something specific, not merely rate-limiting you with an unusual status.
    The 429-is-rate-limited fallback below is therefore reached only when the
    body is absent, undecodable, or names a code this build does not
    recognise (rule 2's sub-rule 1) — never unconditionally on every 429.
    """
    code: RelayErrorCode | None = None
    message: str | None = None
    if body:
        try:
            decoded = decode_relay_json(body)
        except (CanonicalJSONError, ValueError, TypeError):
            decoded = None
        if isinstance(decoded, dict):
            raw_message = decoded.get("message")
            message = raw_message if isinstance(raw_message, str) else None
            raw_code = decoded.get("error")
            if isinstance(raw_code, str):
                try:
                    code = RelayErrorCode(raw_code)
                except ValueError:
                    code = None
                if code in _LOCAL_CODES:
                    code = None

    if code is not None:
        # A recognised code always wins, whatever the HTTP status — including
        # a 429 naming something other than "rate_limited".
        if code is RelayErrorCode.RATE_LIMITED:
            return RelayError(
                code=code,
                status_code=status_code,
                message=message,
                retry_after_seconds=_normalise_retry_after(retry_after_seconds),
            )
        return RelayError(code=code, status_code=status_code, message=message)
    if status_code == 429:
        # No usable code — absent body, undecodable body, or an unrecognised
        # `error` string — so the 429 fallback preserves the backoff signal
        # rather than discarding it as undecodable.
        return RelayError(
            code=RelayErrorCode.RATE_LIMITED,
            status_code=status_code,
            message=message,
            retry_after_seconds=_normalise_retry_after(retry_after_seconds),
        )
    return RelayError(
        code=RelayErrorCode.UNDECODABLE, status_code=status_code, message=message
    )


# --------------------------------------------------------------------------- client

#: One body read asks for at most this much, so the deadline is checked often.
_READ_CHUNK_BYTES = 64 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every 3xx, unconditionally — PROTOCOL.md §4.3.

    The mailbox id lives in the request *path*, and holding it is the entire
    authorisation for that mailbox. ``urllib.request``'s default
    ``HTTPRedirectHandler.redirect_request`` follows 301/302/303/307/308 for
    GET (and 301/302/303 for POST) by re-issuing the request against
    whatever ``Location`` says — which resends the capability-bearing URL to
    wherever that points, same-origin or not. A relay or CDN misconfiguration
    that answers with a cross-origin ``Location`` would hand the bearer
    capability to that other host.

    Overriding ``redirect_request`` to unconditionally raise turns every 3xx
    into an ``HTTPError`` the caller sees as a normal non-2xx response
    (``map_relay_error`` then classifies it, typically to ``.undecodable`` —
    it is not one of the nine recognised codes) — and, critically, no
    request is ever made to ``Location``.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        # Deliberately ignores `fp` (which may be an unread, transport-owned
        # stream tied to the connection that produced this response) and
        # substitutes an empty, always-readable body — `_request` below
        # calls `.read()` on whatever we raise here.
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, io.BytesIO(b""))


class RelayClient:
    """A minimal, synchronous mailbox client over :mod:`urllib.request`.

        mailbox = derive_mailbox_address(
            private_key=alice.agreement_private_bytes,
            peer_public_key=bob.agreement_public_key,
            pair_id=pair_id,
        )
        client = RelayClient("https://relay.example.com")
        client.append(
            mailbox, message_id=str(uuid4()), body=signed.to_canonical_bytes().decode()
        )
        for message in client.drain(mailbox, since=cursor):
            try:
                signed = SignedEnvelope.from_canonical_bytes(message.body)
            except DaywardError:
                continue  # anyone holding the mailbox id can write to it

    No third-party HTTP dependency: two endpoints, two verbs, no streaming and
    no auth.  Swap in your own transport by subclassing and overriding
    :meth:`_request` — everything above it is pure logic and already covered by
    the vectors.

    The ``pair_id`` argument of every method is the MAILBOX id (TRANSPORT.md
    §13.11).  For an active pair's long-term mailbox pass
    :func:`dayward.mailbox_address.derive_mailbox_address`, never the bare
    ``pair_id``, which anyone who saw both DIDs can compute; during one-scan
    pairing pass :func:`dayward.one_scan.derive_mailbox`.  All three share the
    64-lowercase-hex shape :meth:`RelayPreflight.check_pair_id` enforces.

    ``timeout`` is per HTTP exchange, not per call.  :meth:`list_messages` makes
    several exchanges when it has to ask for smaller pages, and :meth:`drain`
    makes at least one per page, so a call can take several times ``timeout``.

    Redirects are refused unconditionally (see :class:`_NoRedirectHandler`):
    every request goes through an opener built with that handler in place of
    the standard library's default, which follows 3xx responses.
    """

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        max_response_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        self.base_url = RelayPreflight.check_base_url(base_url)
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self._opener = urllib.request.build_opener(_NoRedirectHandler)

    # -- transport ---------------------------------------------------------

    def _request(
        self, method: str, path: str, *, payload: bytes | None = None
    ) -> tuple[int, bytes, Mapping[str, str]]:
        """One bounded exchange: ``(status, body, headers)``.

        ``timeout`` is ONE deadline for the whole exchange, taken from a
        monotonic clock before the request is sent; the body is read in chunks
        and the clock is checked before each read and after the last one.

        * A 2xx whose reading ends at or after the deadline raises
          :class:`TimeoutError`; one whose body could not be read to the end
          (a reset, or fewer bytes than ``Content-Length`` promised) raises
          :class:`ConnectionError`; one longer than ``max_response_bytes``
          raises :class:`RelayError` with ``RESPONSE_TOO_LARGE``.  A cut-off
          body is never returned as if it were complete.
        * A non-2xx in any of these situations keeps its status and headers and gets
          an EMPTY body, so a 429 and its ``Retry-After`` survive.
        * Failures before any response (connect, TLS, refused) propagate as
          the standard library raises them (``urllib.error.URLError``,
          :class:`TimeoutError`) — all :class:`OSError`.

        The true bound: :mod:`urllib.request` exposes no public way to shorten
        a socket's wait mid-exchange, so each socket operation (connect, every
        header read, every body read) may wait up to ``timeout`` on its own.
        The deadline is checked between body reads, so a ``Content-Length`` or
        close-delimited body is bounded by the deadline plus one socket
        timeout (at most ``2 * timeout``).  Two phases are read by
        :mod:`http.client` in calls this client cannot interrupt, each wait in
        them bounded by ``timeout`` but not their sum: the status line and
        headers, and, for a chunked body, one chunk-size line or the trailer.
        Whatever such a call returns at or after the deadline is still a
        timeout by the rule above; it is only the moment of failure that
        stretches.
        """
        request = urllib.request.Request(
            self.base_url + path,
            data=payload,
            method=method,
            headers={"Content-Type": "application/json"} if payload else {},
        )
        deadline = time.monotonic() + self.timeout
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as error:
            # Status and Retry-After are read here, BEFORE any size ceiling.
            headers = dict(error.headers or {})
            if error.fp is None:
                return error.code, b"", headers
            with error:
                body, outcome = self._read_body(error, headers, deadline)
            # A non-2xx keeps its status and headers whatever happened to the
            # body; a body that was cut off or late is emptied, never parsed.
            return error.code, body if outcome is None else b"", headers
        with response:
            status = response.status
            headers = dict(response.headers)
            body, outcome = self._read_body(response, headers, deadline)
        if outcome is None:
            return status, body, headers
        if not 200 <= status < 300:
            return status, b"", headers
        if outcome == "timeout":
            raise TimeoutError("relay response did not finish before the deadline")
        if outcome == "too_large":
            raise RelayError(RelayErrorCode.RESPONSE_TOO_LARGE, status)
        raise ConnectionError("relay response body ended before it was complete")

    def _read_body(
        self, stream: Any, headers: Mapping[str, str], deadline: float
    ) -> tuple[bytes, str | None]:
        """Reads at most ``max_response_bytes`` against ``deadline``.

        Returns the bytes and ``None`` when the body was read to its end before
        the deadline; otherwise ``"timeout"``, ``"incomplete"`` or
        ``"too_large"``.
        """
        declared: int | None = None
        for key, value in headers.items():
            if key.lower() == "content-length":
                declared = _safe_int(value)
                break
        if declared is not None and declared > self.max_response_bytes:
            return b"", "too_large"
        chunks: list[bytes] = []
        received = 0
        outcome: str | None = None
        while True:
            if time.monotonic() >= deadline:
                outcome = "timeout"
                break
            try:
                # One byte past the ceiling tells a body that ends exactly at
                # it from one that goes on.
                chunk = stream.read1(min(_READ_CHUNK_BYTES, self.max_response_bytes + 1 - received))
            except TimeoutError:
                outcome = "timeout"
                break
            except (OSError, http.client.HTTPException):
                # A reset, or a chunked body that ended early (IncompleteRead).
                outcome = "incomplete"
                break
            if not chunk:
                # http.client ends a Content-Length body that stopped short
                # with an ordinary empty read, not an error: compare the count.
                if declared is not None and received < declared:
                    outcome = "incomplete"
                break
            chunks.append(chunk)
            received += len(chunk)
            if received > self.max_response_bytes:
                outcome = "too_large"
                break
        # Lateness decides by the clock when reading ENDED, however it ended:
        # data, end of stream or an error at or after the deadline is a timeout.
        if time.monotonic() >= deadline:
            outcome = "timeout"
        return b"".join(chunks), outcome

    def _check(self, status: int, body: bytes, headers: Mapping[str, str]) -> None:
        if 200 <= status < 300:
            return
        retry_after = None
        for key, value in headers.items():
            if key.lower() == "retry-after":
                retry_after = value
                break
        raise map_relay_error(
            status_code=status,
            body=body,
            retry_after_seconds=None if retry_after is None else _safe_int(retry_after),
        )

    # -- endpoints ---------------------------------------------------------

    def append(self, pair_id: str, *, message_id: str, body: str) -> AppendResponse:
        """POST one opaque string.  ``duplicate=True`` is a **success**, not an error.

        Reuse the same ``message_id`` across retries of the same logical send —
        that is what makes at-least-once delivery idempotent.  Minting a fresh id
        per attempt double-delivers.
        """
        RelayPreflight.check_pair_id(pair_id)
        RelayPreflight.check_message_id(message_id)
        RelayPreflight.check_body(body)
        path = f"/pair/{urllib.parse.quote(pair_id, safe='')}/messages"
        payload = AppendRequest(message_id=message_id, body=body).to_json_bytes()
        status, raw, headers = self._request("POST", path, payload=payload)
        self._check(status, raw, headers)
        return AppendResponse.from_json(raw)

    def list_messages(
        self, pair_id: str, *, since: int = 0, limit: int | None = None
    ) -> ListResponse:
        """GET one page.  ``since`` is **exclusive**; ``since=0`` reads from the start.

        A page over ``max_response_bytes`` is asked for again with half the
        ``limit``, down to one row.  The cursor only advances over rows actually
        returned, so a smaller page loses nothing.  Each request has its own
        ``timeout``.
        """
        return self._list(pair_id, since, RelayPreflight.clamp_limit(limit))[0]

    def _list(self, pair_id: str, since: int, limit: int) -> tuple[ListResponse, int]:
        """One page, and the limit that fitted."""
        RelayPreflight.check_pair_id(pair_id)
        RelayPreflight.check_cursor(since)
        while True:
            query = urllib.parse.urlencode({"since": since, "limit": limit})
            path = f"/pair/{urllib.parse.quote(pair_id, safe='')}/messages?{query}"
            try:
                status, raw, headers = self._request("GET", path)
            except RelayError as error:
                if error.code is not RelayErrorCode.RESPONSE_TOO_LARGE or limit <= 1:
                    raise
                limit //= 2
                continue
            self._check(status, raw, headers)
            return ListResponse.from_json(raw), limit

    def drain(
        self, pair_id: str, *, since: int = 0, limit: int | None = None
    ) -> Iterator[RelayMessage]:
        """Page until an empty page, yielding every message once, in ``seq`` order.

        Stopping early on a short page is wrong: a page can be short because the
        server truncated it, and there is no way to tell from the page itself.
        """
        cursor = since
        size = RelayPreflight.clamp_limit(limit)
        while True:
            page, size = self._list(pair_id, cursor, size)
            for message in sorted(page.messages, key=lambda item: item.seq):
                yield message
            advanced = next_cursor(page, current=cursor)
            if advanced is None or advanced <= cursor:
                return
            cursor = advanced


def _safe_int(value: str) -> int | None:
    try:
        return int(value.strip())
    except (TypeError, ValueError):
        return None


def messages_and_cursor(
    pages: Sequence[ListResponse], *, since: int
) -> tuple[list[RelayMessage], int]:
    """Fold already-fetched pages into ``(messages, cursor)``.  Useful in tests."""
    cursor = since
    collected: list[RelayMessage] = []
    for page in pages:
        collected.extend(page.messages)
        advanced = next_cursor(page, current=cursor)
        if advanced is not None:
            cursor = max(cursor, advanced)
    return collected, cursor


__all__.append("messages_and_cursor")
