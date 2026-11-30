# Changelog

Releases cover the whole repository. See [`docs/VERSIONING.md`](docs/VERSIONING.md). Dates are release
dates. Versions before 0.6.0 were developed in a private repository and have no tags here; they are listed
because peers running them exist.

## 0.6.0 — 2026-11-30

First public release.

### Breaking

- **The relay mailbox of an active pair has a secret address.** It is an HKDF of the pair's X25519 shared
  secret, not the `pairId`, which anyone who saw both DIDs could compute and then fill. A 0.6 peer and a
  0.5 peer do not see each other's mailbox
  ([TRANSPORT §13.11](Spec/TRANSPORT.md#1311-the-long-term-mailbox-address--derived-from-the-shared-secret-not-from-the-pairid)).
  The envelope, the `pairId` and one-scan pairing are unchanged.
- **API changes.**
  - Swift: `DaywardWireDecodingError` gains `notUTF8`. Decoding a message can throw
    `ProtocolVersionError`. Treat both as a permanent refusal of that one message, and still advance the
    cursor. Encoding a date outside years 0001 to 9999 throws. Decode a relay response with the new
    `RelayWireCoding.decode`. `OneScanFirstContactError` gains `responderDIDMismatch`, and
    `Envelope.openMessage` gains an optional `expectedRecipientDID`.
  - Python: `WireReason.UNSUPPORTED_VERSION` is now `UNSUPPORTED_PROTOCOL_VERSION`; `decode_json` returns
    `Decimal` for non-integers; `RelayError` is an ordinary exception class.
  - TypeScript: network, timeout and size failures are `transport_failed`, `response_timeout` and
    `response_too_large`.
  - Go: the module path is `github.com/idttm/dayward/ports/go`; `MaxContextIDScalars` is removed.
  - Every JSON Schema `$id` changed.
- **The repository is `idttm/dayward`**, so the SwiftPM package identity is `dayward`. The library is
  still `DaywardKit`.

### Receivers are stricter

No message from a conformant sender is affected.

- JSON must be UTF-8 with no byte-order mark, and nothing is auto-detected. Swift and TypeScript used to
  accept more.
- Swift reads JSON strictly as RFC 8259: it refuses trailing commas, malformed numbers and unpaired
  surrogate escapes, in unknown members too, and an integer with a nonzero fraction that a double
  rounds away.
- Swift and Kotlin refuse non-canonical standard base64, such as non-zero trailing bits. All six
  implementations now do
  ([PROTOCOL §6.1 rule 8](Spec/PROTOCOL.md#61-the-rules-exhaustively)).
- `protocol_version` other than `0.1` is refused with `unsupported_protocol_version` in all six
  implementations. Swift and Go did not check it.
- Go matches JSON member names exactly, bounds nesting, and refuses CR or LF inside base64 and malformed
  UTF-8.
- Kotlin refuses non-canonical base64url in JWS segments, links and QR payloads. One signed message had
  several accepted spellings.
- Python refuses a trailing newline in identifiers, digests and nonces.
- Links are checked on the raw text: exact `https://` and host, no userinfo, port, query or
  percent-encoding. Trim pasted whitespace before parsing.

### Fixed

- **Kotlin:** a 20-byte number such as `1e600000000` in an unsigned link no longer forces a huge
  computation.
- **Go:** deeply nested JSON from a relay no longer overflows the stack.
- **Python, TypeScript, Go:** a page larger than the response limit is fetched in smaller parts. Python no
  longer parses a cut-off prefix.
- **Relay readers, Swift included:** a stored row whose text holds an unpaired surrogate escape no longer
  blocks the rest of a page. The row is checked on its own.
- **Python:** an integer of thousands of digits in an unknown member is ignored like any other unknown
  value.
- **Kotlin:** a link that holds a space or a control character is `invalid_link`, as in the other ports.
- **Swift:** `RelayCursor.next` returns the maximum `seq`; iCalendar text is escaped by scalar; folded lines
  stay within 75 octets; timestamps round-trip for years 0001 to 9999.
- **Swift:** new `OneScanFirstContactMessage.openDeposit` checks the signed inner agreement key and the
  responder's DID. The outer key alone is not authenticated.
- **Kotlin:** BouncyCastle 1.85.
- **Rust:** ed25519-dalek and x25519-dalek 3.0, with curve25519-dalek 5.1.0 (RUSTSEC-2026-0620), and url
  2.5.9 (RUSTSEC-2026-0592).

### Documentation

- One-scan pairing is now specified in full
  ([TRANSPORT §13.10](Spec/TRANSPORT.md#1310-the-one-scan-bootstrap-mailbox--a-capability-not-a-pairid)).
- The specification, READMEs and source comments were rewritten for outside readers.
- JSON Schema `$id`s use this repository's URL.

### Vectors

- New required set `mailbox_address` (12 cases). There are now twelve sets and 286 cases.
- The link vectors, and the default link host constants of the packages, use `share.example.com`. Set
  your own host.
- No other case changed. Descriptive text in some vector files did, so the manifest digest is new.

## 0.5.1 — 2026-11-13

- Relay clients bound a whole exchange in time and never return a cut-off body as complete.

## 0.5.0 — 2026-11-13

- One exact timestamp grammar in every implementation.
- Vector counts and digest are pinned by a manifest.
- Rust port. New vector sets `timestamps` and `one_scan_receipt`.

## 0.4.0 — 2026-11-13

- Swift builds on Linux through swift-crypto.
- One-scan pairing in the Python, TypeScript, Go and Kotlin ports.
- Full conformance gates and the interoperability matrix.

## 0.3.0 — 2026-08-31

- Bidirectional control characters are refused in every peer-supplied text field.

## 0.2.0 — 2026-08-27

- The project is renamed Dayward. Signed wire labels keep their original names.

## 0.1.0 — 2026-08-26

- Specification, vectors, Swift reference, and the Python, TypeScript, Go and Kotlin ports.
