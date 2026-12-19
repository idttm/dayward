# Changelog

Releases cover the whole repository. See [`docs/VERSIONING.md`](docs/VERSIONING.md). Dates are release
dates. Versions before 0.6.0 were developed in a private repository and have no tags here; they are listed
because peers running them exist.

## Unreleased

### Documentation
- The README's status line says protocol version `0.2` and its Python, Go, Rust and TypeScript
  install lines name the current release. They still said `0.1` and `v0.6.0`: a 0.6 port speaks wire
  `0.1` and cannot talk to a 0.7 peer. The per-port READMEs were already right.
- CI checks that the READMEs, `docs/VERSIONING.md` and the port manifests name the release in
  `DaywardKit.version` (`tools/check_release_docs.py`).

## 0.7.1 — 2026-12-07

Dependency updates in two ports and a test fix. No wire, API, vector or schema change: wire protocol stays
`0.2`, and a 0.7.0 peer and a 0.7.1 peer interoperate.

### Ports

- **Rust port:** the minimum and locked `serde_json` version is 1.0.157 (RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650 are reported against earlier versions). The lockfile also leaves `pin-project-lite`
  0.2.17, which crates.io has yanked, for 0.2.19.
- **Go port:** requires `golang.org/x/crypto` 0.59.0 (and `golang.org/x/sys` 0.50.0, indirect). The advisories
  reported against `x/crypto` 0.54.0 (GO-2026-5932, GO-2026-6303, GO-2026-6354, GO-2026-6355) are in its
  `ssh` and `openpgp` packages; the port imports only `chacha20poly1305` and `curve25519`.

### Tests

- A Swift test that failed at random in about 3% of runs now changes the carrier through the wire coding. One
  regression test was added: the Swift reference package has 816 tests instead of 815, and CI pins the new
  number.
- A Linux CI test correction.

## 0.7.0 — 2026-12-03

Hybrid post-quantum cryptography. Pairing and every signature stay secure while EITHER the classical OR
the post-quantum half holds ([SECURITY §15.7](Spec/SECURITY.md)). Wire protocol `0.2`.

### Breaking

- **Wire protocol `0.2`. A 0.6 peer cannot pair or talk with a 0.7 peer.** A `0.1` message is refused with
  `ProtocolVersionError.unsupportedProtocolVersion`. A 0.6 connect leg or envelope (one of the five exact
  0.6 JWS header literals) is refused as `JWSError.legacyProtocol`, and a 0.6 QR as
  `OneScanQRCodeError.legacyProtocol` — distinct refusals so an app can say "the other phone must
  update". No migration: existing pairs must pair again.
- **Platforms: iOS 26 and macOS 26 minimum.** CryptoKit's `MLDSA65` and `XWingMLKEM768X25519` exist only
  there, so the package no longer builds for older Apple deployment targets. **This is a breaking change
  for every consumer, not just for wire peers.** swift-crypto 4.3 elsewhere.
- **One pair secret.** Pairing derives a 32-byte `PairSecret` = HKDF-SHA256(X25519 Z ‖ X-Wing shared
  secret, salt `dayward-v2`, info bound to the pair id and a transcript of both DIDs, both X25519 keys, both
  ML-DSA-65 keys, the initiator's key commitment, the responder's X-Wing public key and the ciphertext)
  ([PROTOCOL §8.9](Spec/PROTOCOL.md)). The envelope key, the mailbox address and the leg-3/claim
  key-confirmation key derive from it with `v2` labels. In both flows the RESPONDER advertises the X-Wing
  key (`connect_accept`, the one-scan deposit) and the INITIATOR encapsulates (`connect_ack`, the one-scan
  confirm).
- **Composite signatures, Dayward's own.** Envelopes, mandates and the two connect PQ carriers are
  `alg: "DW-MLDSA65-Ed25519-v1"`: ML-DSA-65 (context `dayward-composite-v1`) ‖ Ed25519 over one
  domain-separated message, both must verify. This is NOT the IETF draft-ietf-jose-pq-composite-sigs
  algorithm. The three connect LINK legs are plain `EdDSA` under `-v2` headers
  (`rdv-connect-req-v2+jws`, `rdv-connect-acc-v2+jws`, `rdv-connect-ack-v2+jws`); the cost is in
  [SECURITY §15.7](Spec/SECURITY.md). The DID stays `did:key` Ed25519; the ML-DSA-65 key is proven
  under a composite signature and pinned per pair.
- **Small connect links, PQ carriers on the relay (round 2).** Connect legs 2 and 3 no longer carry PQ
  keys. Each has a composite-signed **PQ carrier** (`ConnectAcceptCarrier`: the responder's ML-DSA-65
  and X-Wing keys; `ConnectAckCarrier`: the initiator's ML-DSA-65 key and the X-Wing ciphertext),
  posted to the relay mailbox `hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))` with
  `messageId` = hex of its hash, before the link is shared. The link carries `pq_carrier_capability`
  (16 bytes) and `pq_carrier_hash` (SHA-256 of the carrier bytes); the receiver checks size and hash
  before anything else. Both carriers' capability and hash are bound into a fourteen-field connect
  transcript (label `dayward/pair-secret-transcript/connect/v2`). **Connect links now carry the compact
  JWS directly: `https://<host>/<prefix>/<session>#j=<compact JWS>`** (no `{"jws":…}` wrapper, no second
  base64); `/i/` keeps `#p=`. Measured: about 675 / 920 / 750 bytes (names "Alice"/"Bob"; a few bytes vary
  with the keys), about 1 010 / 1 260 / 750 with 256-byte names; carriers about 10.6 KB. A missing carrier is its own error
  (`carrier_missing`); an ack link older than the relay's 30-day retention reports it. No relay change
  ([PROTOCOL §8.10](Spec/PROTOCOL.md), [TRANSPORT §13.12](Spec/TRANSPORT.md)).
- **New wire fields.** `connect_request`: `initiator_pq_signing_key_commitment` (SHA-256 of the
  initiator's ML-DSA-65 key). `connect_accept`: `pq_carrier_capability`, `pq_carrier_hash`; its
  `key_confirmation` is X25519-keyed (`rdv-kc-v1`). `connect_ack`: `pq_carrier_capability`,
  `pq_carrier_hash`; its `key_confirmation` is PairSecret-keyed. New messages `connect_accept_carrier`
  (`session_id`, `signing_did`, `request_hash`, `pq_carrier_capability`, `pq_signing_public_key`,
  `kem_public_key`) and `connect_ack_carrier` (`…accept_hash…`, `pq_signing_public_key` matching the
  leg-1 commitment, `kem_ciphertext`). One-scan QR:
  `initiator_pq_signing_key_commitment` (the QR grows by 85 canonical bytes, 556 characters for the test
  invite). One-scan deposit: `responder_pq_signing_public_key`, `responder_kem_public_key`; confirm:
  `kem_ciphertext`; every first-contact body is wrapped with `sender_pq_signing_public_key`.
- **Swift API.** `PairIdentity` holds an ML-DSA-65 and an X-Wing key; its `PersistedRepresentation` gains
  both seeds. `PairPublicIdentity` carries the peer's pinned ML-DSA-65 key. `JWS`, `SignedEnvelope`,
  `MandateSigner`, `MandateAuthorizer` and the signed connect legs take composite keys. `Envelope.seal` /
  `open` / `openMessage`, `MailboxAddress.derive` and `ConnectKeyConfirmation` take a `PairSecret`; the
  old X25519 envelope functions are `sealBootstrap` / `openBootstrap` and serve one-scan first contact
  only. New: `PairSecret`, `PairSecretParties`, `CompositeSigningKey`, `CompositeVerifyingKey`,
  `PQSigningKeyCommitment`.
- **Changed again in the review fix round (for the app team; every item is source-breaking against the
  first 0.7 draft):**
  - `ConnectRequest.init(displayName:signingDID:agreementPublicKey:sentAt:sessionId:initiatorPQSigningKeyCommitment:)`
    replaces the `pqSigningPublicKey:kemPublicKey:` form; `SignedConnectRequest.sign` signs Ed25519 only.
  - `ConnectAccept.init(…keyConfirmation:pqSigningPublicKey:kemPublicKey:)` (was `kemCiphertext:`); its
    tag comes from `ConnectKeyConfirmation.tag(for:myAgreementPrivateKey:peerAgreementPublicKey:)`.
  - `ConnectAck.init(sessionId:signingDID:acceptHash:keyConfirmation:pqSigningPublicKey:kemCiphertext:)`.
  - `SignedConnectAck.verifyAndExtract(initiatorPQSigningKeyCommitment:)` (was no argument).
  - `PairSecretParties.init(…responderKEMPublicKey:)` (was `kemPublicKey:`); new
    `initiatorPQSigningKeyCommitment`; `PairSecret.encapsulate` is now the initiator's call and
    `decapsulate` the responder's.
  - `ConnectConfirmationLeg.accept.usesPairSecret` is now `false`.
  - `OneScanInvite.init(…initiatorAgreementPublicKey:initiatorPQSigningKeyCommitment:sessionId:expiresAt:)`.
  - `OneScanFirstContactMessage.open(…)` is replaced by `openFirstContact(with:pairId:expectedRecipientDID:crossCheckAgreementKey:)`,
    `openFirstContact(with:pairId:expectedRecipientDID:senderAgreementPublicKey:senderPQSigningKeyCommitment:)`
    and `openPinned(with:pairId:expectedRecipientDID:senderAgreementPublicKey:senderPQSigningPublicKey:)`.
  - New: `PairIdentity.pqSigningKeyCommitment`, `JWSPurpose.isComposite`, `JWS.compositeAlgorithm`
    (`"DW-MLDSA65-Ed25519-v1"`).
  - New errors: `JWSError.legacyProtocol`, `JWSError.algorithmNotAllowedForPurpose`,
    `OneScanQRCodeError.legacyProtocol`, `OneScanFirstContactError.senderPQSigningKeyCommitmentMismatch`,
    `SignedConnectError.pqSigningKeyCommitmentMismatch`, `ConnectError.invalidPQSigningKeyCommitment`,
    `PairSecretError.degenerateSecret` (`PairSecret(rawRepresentation:)` refuses 32 zero bytes).
  - `PairSecret` holds its key as a `SymmetricKey`; `rawRepresentation` is the persistence boundary.
- **Changed again in round 2 (small links; source-breaking against the fix round):**
  - `ConnectAccept.init(displayName:signingDID:agreementPublicKey:sentAt:sessionId:requestHash:keyConfirmation:pqCarrierCapability:pqCarrierHash:)`
    and `ConnectAck.init(sessionId:signingDID:acceptHash:keyConfirmation:pqCarrierCapability:pqCarrierHash:)`;
    both gain `pqCarrierMailboxAddress`. `SignedConnectAccept`/`SignedConnectAck` sign and verify
    Ed25519 only; `SignedConnectAck.verifyAndExtract()` takes no argument again.
  - New: `ConnectFlow.makeRequest(initiator:displayName:sentAt:sessionId:)`,
    `makeAccept(answering:responder:displayName:sentAt:using:) -> ConnectOutgoingAccept`,
    `makeAck(sentRequest:receivedAccept:acceptCarrierCandidates:initiator:using:) -> ConnectOutgoingAck`,
    `completeAsResponder(receivedRequest:sentAccept:receivedAck:ackCarrierCandidates:responder:) -> ConnectEstablishedPair`;
    `ConnectAcceptCarrier`, `ConnectAckCarrier`, `ConnectCarrierBinding`, `ConnectPQCarrier`
    (`mailboxAddress(capability:)`, `hash(of:)`, `select(from:expectedHash:)`, `maxCarrierBytes` 16384),
    `PairSecretParties.transcript(kemCiphertext:connectCarriers:)`, `JWSPurpose.connectAcceptCarrier`/`.connectAckCarrier`.
  - New errors: `ConnectFlowError` (`carrierMissing`, `carrierTooLarge`, `carrierHashMismatch`,
    `carrierSignerMismatch`, `carrierBindingMismatch`, `sessionMismatch`, `requestHashMismatch`,
    `acceptHashMismatch`, `peerMismatch`, `keyConfirmationFailed`, `notOwnMessage`);
    `ConnectError.invalidPQCarrierCapability`, `.invalidPQCarrierHash`.
  - The app's link builder and parser change to `#j=<compact JWS>` for the three connect prefixes.

### Spec pass (2026-12-03): the spec is the single source of every refusal reason

- **`display_name` is at most 256 UTF-8 BYTES** (was 256 Unicode scalars), in every message that carries
  one. Receivers refuse a longer one as `invalid_display_name`; senders truncate at an extended grapheme
  cluster boundary (`ConnectDisplayName.truncated`, applied by `ConnectFlow.makeRequest`/`makeAccept`)
  ([PROTOCOL §8.2](Spec/PROTOCOL.md)).
- **A `#p=` fragment on a connect path is `legacy_protocol`** (was `invalid_link`): every 0.6 connect link
  has it, so the person learns the other phone needs an update ([TRANSPORT §14.2](Spec/TRANSPORT.md)).
- **Connect links: a sender MUST NOT build one over 1536 UTF-8 bytes (`link_too_long`); a receiver SHOULD
  refuse one** ([TRANSPORT §14.4](Spec/TRANSPORT.md)). Link sizes are now given as "about" with the
  bound; only a name dense in `"`, `\` and `/` can reach the cap.
- **X-Wing inputs are checked by the protocol, not left to the library:** an X-Wing public key whose
  ML-KEM part fails the FIPS 203 modulus check is `invalid_kem_public_key`, and a ciphertext whose
  X25519 part is one of the seven low-order points is `decapsulation_failed`
  ([PROTOCOL §3.6, §8.9](Spec/PROTOCOL.md); `XWingInputChecks` in the reference).
- **One table of refusal reasons** for both pairing flows and the connect-link grammar
  ([PROTOCOL §8.11](Spec/PROTOCOL.md)): among others `peer_mismatch` (now also self-connect, which the
  reference's `ConnectFlow` checks), `session_mismatch`, `request_hash_mismatch`, `accept_hash_mismatch`,
  `degenerate_pair_secret`, `pinned_pq_signing_key_mismatch`, `sender_agreement_key_mismatch`,
  `responder_did_mismatch`, `qr_payload_hash_mismatch`, `deposit_hash_mismatch`, `expired`,
  `sent_in_future`, `link_too_long`. Key confirmation keeps two names: `key_confirmation_mismatch` for
  the one-scan receipt, `tag_mismatch` everywhere else, connect flow included. A connect LINK parser
  reports every JWS failure as `proof_of_possession_failed`; carriers pass JWS errors through. The
  parse order of a connect link is normative ([TRANSPORT §14.3](Spec/TRANSPORT.md)).
- **Clarified:** the one-scan scanner cross-checks the wrapper's `sender_agreement_public_key` against
  the QR's (TRANSPORT §13.10.3); `pairId` is not validated before PairSecret derivation (it is computed
  locally, PROTOCOL §8.9); PROTOCOL §8.5.3 now says leg 2 is X25519-keyed and leg 3 PairSecret-keyed;
  `ConnectAck` has six fields (§8.7); §3.6 names each new field's length error.
- **X-Wing cross-check done.** `pq_keys.json` agrees with draft-connolly-cfrg-xwing-kem-09 Appendix C
  (vector 1's public key; the ports' libraries reproduce vectors 1–3: @noble/post-quantum 0.7.1,
  cryptography 51.0.0, x-wing 0.1.1), Go's crypto/hpke MLKEM768-X25519 vectors (KEM id `0x647a`), the
  FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 KATs (Python), and BouncyCastle bcprov-jdk18on 1.85
  reproduces every `pq_keys.json` value (Kotlin).
- **A 0.6 JWS inside a `#j=` connect link is `legacy_protocol`** (TRANSPORT §14.3 step 11, decided
  2026-12-03): the link parser lets the JWS layer's `legacy_protocol` through instead of collapsing it
  into `proof_of_possession_failed`, so the person learns the other phone needs an update. Every other
  JWS/PoP failure of a link leg still collapses.
- **Vectors:** 343 cases in 15 sets (was 330). `links.json` +4 (`accept_connect_accept_link_max_display_name`,
  `reject_connect_link_fragment_not_a_compact_jws`, `reject_connect_link_over_1536_bytes`,
  `reject_connect_link_with_v06_jws`), the leg-3 case
  carries `leg1_initiator_pq_signing_key_commitment_b64`, `reject_connect_link_with_p_fragment` now
  expects `legacy_protocol`; `wire_encoding.json` +2 and `one_scan.json` +1 (the byte cap);
  `key_confirmation.json` +1 (`reject_pair_secret_all_zero`) and K_conf fields on
  `accept_leg2_tag_x25519`; `pq_keys.json` +5 (three low-order ciphertexts, two modulus-check cases);
  the one-scan opaque JWS uses the pinned `rdv-env+jws` header. `pq_keys.json` and `links.json` were
  regenerated, so their verify-only ciphertexts and signatures are new bytes.

### Ports

All five ports speak wire 0.2 and pass all 343 cases; CI runs each port's unit tests and its gate on
`Spec/vectors` and blocks on every one. `Spec/v0.6/` stays as a frozen archive that no gate runs
([ports/README.md](ports/README.md)).

- **TypeScript port 0.7.0:** wire 0.2, 343/343. ML-DSA-65 and X-Wing from `@noble/post-quantum` 0.7.1.
- **Python port 0.7.0:** wire 0.2, 343/343. ML-DSA-65, ML-KEM-768 and X25519 from `cryptography` 51.0.0.
- **Go port 0.7.0:** wire 0.2, 343/343. Go 1.27+: `crypto/mldsa`, `crypto/mlkem` and `crypto/ecdh` from
  the standard library.
- **Kotlin port 0.7.0:** wire 0.2, 343/343. BouncyCastle `bcprov-jdk18on` 1.85, JDK 17, Kotlin 2.1.21;
  CI runs `gradle test` on Gradle 9.9.3.
- **Rust port 0.7.0:** wire 0.2, 343/343. RustCrypto `ml-dsa` 0.1.2 and `x-wing` 0.1.1.
- **Interop matrix on wire 0.2.** The six runtimes pair directly: every ordered pair, each runtime with
  itself included (36 role assignments), through one-scan pairing (ML-DSA-65 commitment, X-Wing
  deposit key and ciphertext, PairSecret-keyed claim tag) and an active pair's PairSecret envelope both
  ways, with forged tags, swapped keys and flipped signatures refused. The adapters share one set of
  request field names ([docs/CONFORMANCE.md](docs/CONFORMANCE.md)).

### Vectors

`Spec/vectors` is regenerated for wire 0.2 (330 cases in 15 sets). ML-DSA signatures and X-Wing
ciphertexts are random, so signature vectors are verify-only and the key-schedule sets take the pair
secret as an input ([VECTOR_FORMAT](Spec/VECTOR_FORMAT.md)). New sets: `pair_secret.json` (Z, ss and
every transcript field to the PairSecret, all hex) and `pq_keys.json` (ML-DSA-65 and X-Wing keygen
from seeds, X-Wing decapsulation, one composite signature with M'). `pq_keys.json` is generated by
CryptoKit; its draft-09 vector-1 keygen case and every other value have since been cross-checked
against independent libraries (see the spec pass below). Round 2:
`links.json` moves to the `#j=` connect grammar and carries the legs' real signed carriers,
`jws.json` pins seven purposes, `pair_secret.json` gains the `connect_flow_*` cases (fourteen-field
transcript), and the new `pq_carrier.json` pins the carrier mailbox and the selection by hash.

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
