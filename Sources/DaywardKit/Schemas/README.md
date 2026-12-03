# DaywardKit wire schemas

JSON Schema (draft 2020-12) documents for the Dayward protocol wire
types. The one-scan pairing messages (`Spec/TRANSPORT.md` §13.10) have no
schema here. These are **documentation and
structural-conformance fixtures**, not a runtime validator: DaywardKit
has no JSON Schema validator dependency (Foundation and the CryptoKit API
only; `apple/swift-crypto` is linked on Linux), so nothing
in this package or its consumers validates a wire payload against these
files at runtime. `SchemaConformanceTests.swift` instead checks each
schema *structurally* against the real Swift `Codable` types: every
`required` key appears in a canonical encoded fixture, every fixture's
top-level key is declared in `properties`, and every enum vocabulary here
matches the Swift `CaseIterable` wire strings it documents.

## Index

| Schema file | Swift type | Source |
| --- | --- | --- |
| `message_header.schema.json` | `DaywardMessageHeader` | `Lifecycle/MessageHeader.swift` |
| `time_slot.schema.json` | `TimeSlot` | `Negotiation/Negotiation.swift` |
| `proposal.schema.json` | `Proposal` | `Negotiation/Negotiation.swift` |
| `counter_proposal.schema.json` | `CounterProposal` | `Negotiation/Negotiation.swift` |
| `negotiation_outcome.schema.json` | `NegotiationOutcome` | `Negotiation/Negotiation.swift` |
| `consent_grant.schema.json` | `ConsentGrant` | `Consent/Mandate.swift` (scopes in `Consent/ConsentScopes.swift`) |
| `mandate.schema.json` | `Mandate` | `Consent/Mandate.swift` |
| `sealed_envelope.schema.json` | `SealedEnvelope` | `Identity/Envelope.swift` |
| `signed_envelope.schema.json` | `SignedEnvelope` | `Identity/Envelope.swift` |
| `connect_request.schema.json` | `ConnectRequest` | `Identity/Envelope.swift` |
| `connect_accept.schema.json` | `ConnectAccept` | `Identity/Envelope.swift` |
| `connect_ack.schema.json` | `ConnectAck` | `Identity/Envelope.swift` |
| `protocol_message.schema.json` | `DaywardProtocolMessage` (+ `MessageBody`) | `Message/ProtocolMessage.swift` |
| `finalize_body.schema.json` | `FinalizeBody` | `Negotiation/Negotiation.swift` |
| `signed_connect_request.schema.json` | `SignedConnectRequest` | `Identity/ConnectProofOfPossession.swift` |
| `signed_connect_accept.schema.json` | `SignedConnectAccept` | `Identity/ConnectProofOfPossession.swift` |
| `signed_connect_ack.schema.json` | `SignedConnectAck` | `Identity/ConnectProofOfPossession.swift` |
| `connect_accept_carrier.schema.json` | `ConnectAcceptCarrier` (leg-2 PQ carrier payload) | `Identity/ConnectPQCarrier.swift` |
| `connect_ack_carrier.schema.json` | `ConnectAckCarrier` (leg-3 PQ carrier payload) | `Identity/ConnectPQCarrier.swift` |
| `unpair_notice.schema.json` | `UnpairNotice` (+ `UnpairReason`) | `Lifecycle/UnpairNotice.swift` |
| `ask.schema.json` | `Ask` | `Lifecycle/ThreadMessage.swift` |
| `tell.schema.json` | `Tell` | `Lifecycle/ThreadMessage.swift` |

Not schema'd here: `FinalizeNonce` (embedded as the `nonce` string field of
`negotiation_outcome`'s `finalized` case, not a standalone wire object) and
`DaywardTaskState` (a closed vocabulary with no dedicated `Codable` wire
*object* of its own in this package). `DaywardIntentType` is embedded in
`protocol_message.schema.json` as the `intent` property, a closed
enum-of-strings, not a standalone schema of its own.

## Versioning policy

- **Draft**: every schema declares `"$schema":
  "https://json-schema.org/draft/2020-12/schema"`.
- **Identifiers**: `"$id"` follows
  `https://raw.githubusercontent.com/idttm/dayward/main/Sources/DaywardKit/Schemas/<name>.schema.json`,
  where `<name>` is the file's base name. The identifiers are names: a
  validator should resolve them from the files here, not fetch them.
  Cross-schema references (`proposal` → `time_slot`, `mandate` →
  `consent_grant`) resolve `$ref` against these `$id`s.
- **PINNED FOREVER, additive-only**: every key name, casing, enum wire
  string, and format documented here is part of the public Dayward wire
  format and is pinned forever once shipped, exactly like the Swift
  `WIRE CONTRACT` comments these schemas mirror. A changed meaning gets a
  new field or a new `v2` schema/intent, never a redefinition of an
  existing key or enum value. New fields must be additive and optional
  (absent from `required`). A schema file is never deleted or renamed once
  it ships; a breaking change gets a new file with a new `$id`, not an edit
  to the existing one.

## Why `additionalProperties` is deliberately NOT `false`

Every schema in this directory sets `"additionalProperties": true`. This
is not an oversight -- it is this package's pinned **lenient-read**
posture: a conformant Dayward implementation must be able to
add a new, additive, optional field to a message without breaking every
older peer still running last year's schema. If `additionalProperties`
were `false`, that peer's decoder (or a strict validator run against
these files) would reject an otherwise-valid message purely for carrying
a field it doesn't yet know about, which is exactly backwards for a
peer-to-peer protocol with no central version-coordination point. Wire
*writers* built against this package still only ever emit the fields
documented in each schema's `properties` (nothing here licenses a
conformant sender to invent undocumented fields), and the Swift decoders
these schemas describe already ignore unrecognized keys by construction
(standard `Decodable` behavior) -- `additionalProperties: true` simply
makes that leniency visible in the schema instead
of contradicting it.

## Known schema-vs-code strictness deltas

Several schemas are deliberately **looser** than what the Swift
constructor/decoder enforces. This is the **safe** direction: every
message a conformant sender can produce already satisfies these schemas,
so no conformant message can fail a peer's schema validation -- the gap
only means the schema alone won't catch every hand-crafted payload
Swift's constructors would reject. These are recorded here rather than
tightened, because none of them is expressible as a simple, portable
draft-2020-12 constraint without either a validator-dialect-specific
regex or a cross-field/decoded-length keyword the spec doesn't have.

The opposite direction -- Swift accepting a value the schema refuses --
is a bug, and is fixed in the code, never by loosening the schema: the
schema is the contract. The two exceptions, described below, are reader tolerances that the
specification itself states.
`sealed_envelope`'s `sender_did`/`recipient_did`
and `signed_envelope`'s `jws` are checked at construction for that reason
(`SealedEnvelopeError`, `SignedEnvelopeError.invalidJWSShape` in
`Identity/Envelope.swift`).

**An explicit `null` on an optional member.** The schemas describe what a
writer emits, and a writer omits an absent member. A reader must treat
`null` on `causation_id`, `location`, `note` or `ask`'s `expires_at` as
absent (`Spec/PROTOCOL.md` §6.1 rule 9), and Swift does the same for a
mandate's `expires_at`. The schemas type these
members as plain strings, so a validator refuses a `null` that a conformant
reader accepts.

**The shape of `unpair_notice.pair_id`.** `unpair_notice.pair_id` carries
`^[0-9a-f]{64}$`, which `UnpairNotice`'s CONSTRUCTOR enforces exactly
(via `RelayPreflight.validate(pairId:)`) and its DECODER deliberately
does not re-check. The rule above is about what a conformant
*sender* can emit, and every sender goes through the constructor, so
nothing this package can produce fails the pattern — the safe direction
holds. The decode-side leniency is a separate, deliberate choice
documented on `UnpairNotice.pairId` itself: a malformed `pair_id` can
never equal a caller's independently-known `expectedPairId`, so it is
refused by `UnpairNoticeVerification.validate` as `pairIdMismatch`
rather than at parse time, keeping decode structural. A validator run
over hostile bytes is therefore *stricter* than the reference decoder
here, which costs nothing: it rejects only payloads the reference would
reject one step later anyway.

| Schema | Field(s) | What Swift enforces beyond the schema | Why the schema stays looser |
| --- | --- | --- | --- |
| `connect_request` / `connect_accept` | `display_name` | Non-empty *after* trimming whitespace, and free of any ASCII control character (`< 0x20` or `0x7F`) **and of any `Bidi_Control=Yes` scalar** (the twelve enumerated in `Spec/SECURITY.md` §15.4) anywhere in the untrimmed value -- `ConnectValidation.validateDisplayName` (`Identity/Envelope.swift`), via the shared `WireTextValidation.hasDisallowedControl`. The schema's `minLength`/`maxLength` alone let an all-whitespace, control-character-laced or U+202E-laced string through. | A faithful pattern would have to hand-encode the exact ASCII control-character set, the twelve bidi scalars, and a "not all whitespace" assertion as a portable draft-2020-12 regex, for a schema this package never runs a validator against -- and it would have to do so without catching U+200C/U+200D or U+2028/U+2029, which are deliberately ACCEPTED. Documented, construction-time validation (this is unauthenticated peer input, validated before any human sees it) is simpler and more robust than chasing that pattern here. |
| `connect_request` / `connect_accept` | `agreement_public_key` | Exactly 32 raw bytes once base64-decoded (a valid X25519 public key length) -- `ConnectValidation.validateAgreementPublicKey`. Additionally, the decoded 32 bytes read as a little-endian integer must be `< 2^255 - 19` (a canonical Curve25519 field element), which rejects the high-bit-set twin of every valid key. | JSON Schema draft 2020-12 has no keyword for "decoded byte length of a base64 string" -- `contentEncoding: base64` is annotation-only -- and none at all for the decoded *value* of one. A genuine expressiveness gap, not a design choice. The canonicality rule matters specifically because X25519 masks the high bit: the twin has an **identical shared secret**, so without the check a `key_confirmation` tag would prove possession for an equivalence class of encodings rather than for the exact advertised bytes. Both connect schemas' `description` fields record it. |
| `connect_accept` / `connect_ack` | `key_confirmation` | Exactly 32 raw bytes once base64-decoded (an HMAC-SHA256 tag) -- `ConnectValidation.validateKeyConfirmation`. Whether the tag actually **verifies** is a check in the application layer, since it needs the local identity and the persisted peer material. | Same decoded-byte-length gap as `agreement_public_key`. The `^[A-Za-z0-9+/]{43}=$` pattern in each schema pins the base64 *string* shape (44 characters, one pad), which is as close as draft 2020-12 gets. |
| `connect_request` / `connect_accept` | `signing_did` | A full `did:key` parse -- multibase `z` prefix, base58btc decode, the `ed25519-pub` multicodec bytes, and an exact 32-byte key length (`DIDKey.decode`) -- not just the literal prefix. | Same expressiveness gap: a regex can pin the `did:key:z` prefix but not base58btc alphabet membership, multicodec bytes, or a post-decode length check. Still safe-direction: every string `DIDKey.decode` accepts already starts with `did:key:z`, so nothing Swift accepts can fail this schema. |
| `ask` / `tell` | `text` | Non-empty *after* trimming — where "trimming" means the **26-scalar trim set enumerated in `Spec/MESSAGES.md` §9.8**, which is Unicode `White_Space=Yes` **plus `U+200B`** and is NOT any language's built-in `trim` — and free of any ASCII control character (`< 0x20` or `0x7F`) **and of any `Bidi_Control=Yes` scalar** anywhere in the untrimmed value — `ThreadMessageFieldValidation.validateText` (`Lifecycle/ThreadMessage.swift`). The scalar caps themselves (`ask.text` ≤ 2000, `tell.text` ≤ 4000) ARE expressed as `maxLength`, so only the trimming and character-class rules are schema-looser. Note the reference runs the control-character scan **before** the emptiness check, so `"\t\n"` reports `thread_text_control_character` and `"   "` reports `thread_text_empty` — the opposite order from `ProposalFieldValidation`, and deliberately so: these reason strings are what a port reproduces, and one input must get one answer. | Same posture as `display_name` and `proposal.title` above: a faithful pattern would have to hand-encode the ASCII control-character set plus a "not all whitespace" assertion as a portable draft-2020-12 regex, for a schema this package never runs a validator against. |
| `ask` | `expires_at` | Present-and-out-of-range is REJECTED at construction *and* at decode, against the same fixed absolute window `unpair_notice.sent_at` uses (`2026-01-01Z`…`2100-01-01Z`, `UnpairNoticeVerification.saneSentAtRange`), and the value is floored to the whole second on both paths. `format: date-time` alone admits `1970-01-01T00:00:00Z`, which the reference refuses. | JSON Schema draft 2020-12 has no keyword for a date-time *range* (`formatMinimum`/`formatMaximum` are a draft-07 vendor extension, not core 2020-12), and `format` itself is annotation-only in the default vocabulary. A genuine expressiveness gap, and safe-direction: nothing a conformant sender can emit fails this schema. |
| `proposal` / `counter_proposal` | `proposal_id`, `title`, `location`, `note` | `proposal_id` must be non-empty; `title` must be non-empty *after* trimming whitespace/newlines; `title`/`location`/`note` (when present) must additionally be free of ASCII control characters **and of the twelve `Bidi_Control=Yes` scalars** (`Spec/SECURITY.md` §15.4) -- `ProposalFieldValidation.validate` (`Negotiation/Negotiation.swift`). The length caps themselves (`title` <=200, `location` <=500, `note` <=2000 Unicode scalars) ARE expressed in the schema below via `maxLength`, so only the character-class rejection is schema-looser. | Same posture as `display_name` above for the control-character rejection: documented Swift-side hygiene rather than a schema pattern chasing "no ASCII control characters." The length caps are a portable draft-2020-12 `maxLength` keyword, so those ARE mirrored in the schema. |
| `sealed_envelope` / `consent_grant` | `pair_id` | Non-empty, and free of ASCII control characters and of the twelve `Bidi_Control=Yes` scalars -- `SealedEnvelope.validate` (`Identity/Envelope.swift`) and `ConsentGrant.validatePairId` (`Consent/Mandate.swift`), both through `WireTextValidation.hasDisallowedControl`. Neither schema constrains `pair_id` beyond `type: string` (contrast `unpair_notice`, whose `^[0-9a-f]{64}$` pattern already excludes both classes). | Same regex-expressiveness gap as `display_name`. A `pair_id` is a SHA-256 hex digest in every real message, but this layer deliberately does not require 64-hex (`Spec/PROTOCOL.md` §7.1), so the tight pattern is not available here. |
| `mandate` | `id`, `revocation_id` | Non-empty, and free of ASCII control characters and of the twelve `Bidi_Control=Yes` scalars -- `Mandate.validateIdentityField`. The schema constrains both to `type: string`. Identifiers, not rendered text: the bidi half is there because a bidi control in an opaque handle has no legitimate reading, not because anything reorders. | Same regex-expressiveness gap as `display_name`. |
| `time_slot` | `start`, `end` | `end` must be strictly after `start`, evaluated on the whole-second-canonicalized values -- `TimeSlot.init`. | JSON Schema draft 2020-12 has no core keyword for comparing two sibling fields (`end > start`) without a `$data`-style vendor extension outside the base spec. A genuine expressiveness gap. |
| `mandate` | `issuer_did`, `subject_did` | A full `did:key` parse -- multibase `z` prefix, base58btc decode, the `ed25519-pub` multicodec bytes, and an exact 32-byte key length (`DIDKey.decode`) -- not just the literal prefix (`Mandate.init`/`init(from:)`, like `SealedEnvelope`/`ConnectRequest`/`ConnectAccept`). | Same expressiveness gap as `connect_request`/`connect_accept`'s `signing_did` above: a regex can pin the `did:key:z` prefix but not base58btc alphabet membership, multicodec bytes, or a post-decode length check. Still safe-direction: every string `DIDKey.decode` accepts already starts with `did:key:z`. |
