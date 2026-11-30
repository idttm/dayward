// ProtocolMessage.swift
// DaywardKit
//
// The composite wire message that actually crosses the wire, tying together
// the layers together. `Envelope.seal` takes bare `Data` and defines no
// shape for the plaintext, and `DaywardIntentType`
// (`Negotiation/IntentRegistry.swift`) needs something to carry it. This
// file is the one committed framing for "header + intent + one of these
// nine payload shapes", so two independent consumers of the package do not
// each invent their own.
//
// WIRE CONTRACT: JSON keys and the `body_type` discriminator strings
// here are PINNED FOREVER once shipped, exactly like every other wire
// type in this package.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// MARK: - MessageBody

/// Thrown when decoding a `DaywardProtocolMessage` whose `body_type`
/// discriminator names a payload shape this build doesn't recognize —
/// the expected shape of forward-compat failure when an older build
/// receives a message using a newer protocol's body type (mirrors
/// `DaywardIntentTypeError.unknownIntent`'s posture).
public enum MessageBodyError: Error, Equatable, Sendable {
    case unknownBodyType(String)
}

/// Thrown when decoding a `DaywardProtocolMessage` whose header names a
/// `protocol_version` other than `DaywardProtocolMessage.protocolVersion`.
/// The received value is peer-supplied and unbounded, so it is not carried.
///
/// A PERMANENT REFUSAL OF THAT ONE MESSAGE. No retry changes the answer, so
/// a relay reader records the row as refused and still advances its cursor
/// past it. This is not a `DecodingError`: a receiver whose `catch` clause
/// names only `DecodingError` must add this type, or it will treat the row
/// as a transient failure and never get past it.
public enum ProtocolVersionError: Error, Equatable, Sendable {
    case unsupportedProtocolVersion
}

/// The closed set of payload shapes a `DaywardProtocolMessage` can
/// carry as its `body`. Closed on purpose — an exhaustive `switch` here
/// statically catches a missing case rather than a receiver silently
/// falling through at runtime, the same posture `DaywardIntentType`
/// takes on the intent side.
///
/// Every associated value is a type that ALREADY validates itself at
/// construction/decode (`Proposal`, `CounterProposal`, `FinalizeBody`,
/// `NegotiationOutcome`, `ConnectRequest`, `ConnectAccept`,
/// `UnpairNotice`, `Ask`, `Tell`) — this enum adds no new validation of
/// its own, it only routes.
///
/// THAT SENTENCE IS A GUARANTEE, AND `UnpairNotice` IS THE CASE THAT NEEDS
/// CARE. It is the only body here carrying a discriminator of
/// its OWN (`kind`, `"rdv-unpair-v1"`) alongside this enum's
/// `body_type` — two self-declared identities in one document, which can
/// disagree. The router below dispatches on `body_type` and nothing else,
/// and it has no `expectedPairId`, so it cannot call
/// `UnpairNoticeVerification.validate` to settle the disagreement even if
/// it wanted to. `UnpairNotice.init(from:)` therefore refuses a wrong
/// `kind` AT DECODE (see that property's own doc) —
/// which is exactly what keeps the guarantee above true for this case
/// too: routing on `body_type` alone can never mint an `UnpairNotice` out
/// of a body that says it is something else. `UnpairNoticeRoutingTests`
/// pins that through this router specifically, not only through a direct
/// `UnpairNotice` decode.
///
/// `Ask` AND `Tell` HAVE NO SECOND IDENTITY CLAIM. They are two
/// halves of one free-form exchange, and neither carries a `kind`, a
/// `thread_id`, an `ask_id`, or any other self-declared identity: routing
/// is on `body_type` alone, scoping is `header.context_id`, and a `tell`
/// answers an `ask` through `header.causation_id`. That is a decision, not
/// an omission — see `Lifecycle/ThreadMessage.swift`'s own header, which
/// cites the paragraph above as the reason.
///
/// WIRE CONTRACT: the `body_type` discriminator strings below are
/// PINNED FOREVER — `"proposal"`, `"counter"`, `"finalize"`, `"outcome"`,
/// `"connect_request"`, `"connect_accept"`, `"unpair_notice"`, `"ask"`,
/// `"tell"`.
public enum MessageBody: Sendable, Equatable {
    case proposal(Proposal)
    case counter(CounterProposal)
    /// The wire-level Finalize REQUEST, bound to a specific proposal
    /// revision — see `FinalizeBody`'s doc for how this differs from
    /// `.outcome(.finalized)`.
    case finalize(FinalizeBody)
    case outcome(NegotiationOutcome)
    case connectRequest(ConnectRequest)
    case connectAccept(ConnectAccept)
    /// "The human on the other device unpaired; stop treating this
    /// relationship as live" (`Lifecycle/UnpairNotice.swift`).
    ///
    /// Unlike every sibling case this one is NOT part of a negotiation:
    /// it rides `DaywardIntentType.pairUnpair`, never `.meetInvite`
    /// (see that case's doc for why), and its header's `causation_id` is always absent — a
    /// notice answers nothing. What it DOES inherit, by being here rather
    /// than in a channel of its own, is everything the shared plumbing
    /// already proves: the AAD/pair binding and AEAD tag of
    /// `SealedEnvelope`, the JWS signature of `SignedEnvelope`, §6.1
    /// rule 16's duplicate-key refusal, the link path's 24 576-byte cap,
    /// and the `protocol_version` pin. None of that is re-implemented for
    /// this case, and none of it should be.
    case unpairNotice(UnpairNotice)

    /// "Here is a question for you" (`Lifecycle/ThreadMessage.swift`) —
    /// free-form text, scoped to a thread by `header.context_id`, with an
    /// optional `expires_at`.
    ///
    /// Rides `DaywardIntentType.threadMessage` (`thread.message.v1`),
    /// which it SHARES with `.tell` below: ask and tell are two halves of
    /// one exchange, and `meet.invite.v1` already carries four bodies, so
    /// one intent carrying two is the established shape rather than a
    /// special case invented here.
    case ask(Ask)

    /// "Here is the answer" — or, with no `header.causation_id` at all,
    /// "here is something you did not ask for"
    /// (`Lifecycle/ThreadMessage.swift`). Same intent as `.ask`; the body
    /// is byte-identical whether or not it answers anything, because
    /// whether it does is the HEADER's statement to make.
    case tell(Tell)

    /// The wire discriminator string naming this case — see the type
    /// doc's WIRE CONTRACT.
    public var bodyType: String {
        switch self {
        case .proposal: return "proposal"
        case .counter: return "counter"
        case .finalize: return "finalize"
        case .outcome: return "outcome"
        case .connectRequest: return "connect_request"
        case .connectAccept: return "connect_accept"
        case .unpairNotice: return "unpair_notice"
        case .ask: return "ask"
        case .tell: return "tell"
        }
    }
}

// MARK: - DaywardProtocolMessage

/// The composite message that actually crosses the wire once L1 (a
/// `SignedEnvelope`) is stripped away: a `DaywardMessageHeader`
/// (`Lifecycle/MessageHeader.swift`), the `DaywardIntentType`
/// (`Negotiation/IntentRegistry.swift`) this message belongs to, and one
/// `MessageBody` payload.
///
/// `Envelope.seal(plaintext:...)` takes bare `Data` and defines no shape
/// for it. This type is the one committed framing for what goes inside the
/// ciphertext, so two independent consumers of the package agree on it.
///
/// WIRE CONTRACT: snake_case JSON keys, PINNED FOREVER — `header`,
/// `intent`, `body_type`, `body`. `body`'s shape is determined by
/// `body_type` — see `MessageBody`'s WIRE CONTRACT for the pinned
/// discriminator strings. Decoding an unrecognized `body_type` throws
/// `MessageBodyError.unknownBodyType`.
public struct DaywardProtocolMessage: Sendable, Equatable {
    /// The `protocol_version` this package implements.
    public static let protocolVersion = "0.1"

    public let header: DaywardMessageHeader
    public let intent: DaywardIntentType
    public let body: MessageBody

    public init(header: DaywardMessageHeader, intent: DaywardIntentType, body: MessageBody) {
        self.header = header
        self.intent = intent
        self.body = body
    }
}

extension DaywardProtocolMessage: Codable {
    private enum CodingKeys: String, CodingKey {
        case header
        case intent
        case bodyType = "body_type"
        case body
    }

    /// Custom decode routing through the validating payload types (the
    /// package pattern — mirrors `NegotiationOutcome.init(from:)`'s
    /// discriminator switch): `body_type` selects which `MessageBody`
    /// payload type decodes `body`, and that payload type's own
    /// `init(from:)` (already construction-validating for every case
    /// here) runs exactly as it would standalone. An unrecognized
    /// `body_type` throws `MessageBodyError.unknownBodyType` before any
    /// attempt to decode `body` at all.
    ///
    /// The header's `protocol_version` is checked first (`MESSAGES.md`
    /// §9.6): a message from another version is refused before its intent
    /// or body is read. A bare `DaywardMessageHeader` decodes with any
    /// version.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let header = try container.decode(DaywardMessageHeader.self, forKey: .header)
        guard WireIdentifier.equal(header.protocolVersion, Self.protocolVersion) else {
            throw ProtocolVersionError.unsupportedProtocolVersion
        }
        let intent = try container.decode(DaywardIntentType.self, forKey: .intent)
        let bodyType = try container.decode(String.self, forKey: .bodyType)
        let body: MessageBody
        switch bodyType {
        case "proposal":
            body = .proposal(try container.decode(Proposal.self, forKey: .body))
        case "counter":
            body = .counter(try container.decode(CounterProposal.self, forKey: .body))
        case "finalize":
            body = .finalize(try container.decode(FinalizeBody.self, forKey: .body))
        case "outcome":
            body = .outcome(try container.decode(NegotiationOutcome.self, forKey: .body))
        case "connect_request":
            body = .connectRequest(try container.decode(ConnectRequest.self, forKey: .body))
        case "connect_accept":
            body = .connectAccept(try container.decode(ConnectAccept.self, forKey: .body))
        case "unpair_notice":
            // `UnpairNotice.init(from:)` refuses a body whose own `kind`
            // is not `"rdv-unpair-v1"`, so this arm cannot route a
            // mislabelled body into `.unpairNotice` — see `MessageBody`'s
            // type doc for why that check lives at decode and not here.
            body = .unpairNotice(try container.decode(UnpairNotice.self, forKey: .body))
        case "ask":
            // Nothing to say here that `Ask.init(from:)` does not already
            // enforce — no second identity claim to reconcile, unlike the
            // arm above. That is the point of these two arms being this
            // short; see `MessageBody`'s type doc.
            body = .ask(try container.decode(Ask.self, forKey: .body))
        case "tell":
            body = .tell(try container.decode(Tell.self, forKey: .body))
        default:
            throw MessageBodyError.unknownBodyType(bodyType)
        }
        self.header = header
        self.intent = intent
        self.body = body
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(header, forKey: .header)
        try container.encode(intent, forKey: .intent)
        try container.encode(body.bodyType, forKey: .bodyType)
        switch body {
        case .proposal(let value): try container.encode(value, forKey: .body)
        case .counter(let value): try container.encode(value, forKey: .body)
        case .finalize(let value): try container.encode(value, forKey: .body)
        case .outcome(let value): try container.encode(value, forKey: .body)
        case .connectRequest(let value): try container.encode(value, forKey: .body)
        case .connectAccept(let value): try container.encode(value, forKey: .body)
        case .unpairNotice(let value): try container.encode(value, forKey: .body)
        case .ask(let value): try container.encode(value, forKey: .body)
        case .tell(let value): try container.encode(value, forKey: .body)
        }
    }
}

// MARK: - Envelope convenience: seal/open a whole DaywardProtocolMessage

extension Envelope {
    /// Encodes `message` via `DaywardWireCoding` and seals the result
    /// exactly like `seal(plaintext:from:to:pairId:)` — the composed,
    /// one-call counterpart of "encode a `DaywardProtocolMessage` by
    /// hand, then seal the bytes" that a consumer would otherwise have
    /// to write themselves at every call site.
    public static func seal(
        message: DaywardProtocolMessage,
        from identity: PairIdentity,
        to recipient: PairPublicIdentity,
        pairId: String
    ) throws -> SealedEnvelope {
        let plaintext = try DaywardWireCoding.encoder().encode(message)
        return try seal(plaintext: plaintext, from: identity, to: recipient, pairId: pairId)
    }

    /// Opens `sealed` exactly like `open(_:with:senderAgreementKey:pairId:)`
    /// and decodes the recovered plaintext as a `DaywardProtocolMessage`
    /// — the composed counterpart of `seal(message:from:to:pairId:)`
    /// above. See `open`'s doc for the APPLICATION CONTRACT on
    /// `senderAgreementKey` (must come from the caller's own verified
    /// contact table, never from an unauthenticated `sealed.senderDID`).
    ///
    /// Pass `expectedRecipientDID` (this device's own DID for the pair)
    /// whenever it is known; `nil` skips that check, exactly as in `open`.
    ///
    /// - Throws: whatever `open` throws (see its doc), including
    ///   `EnvelopeError.recipientMismatch`;
    ///   `DaywardWireDecodingError.notUTF8`/`.duplicateKey`,
    ///   `ProtocolVersionError.unsupportedProtocolVersion`,
    ///   `MessageBodyError.unknownBodyType` or a `DecodingError` if the
    ///   decrypted plaintext isn't a valid `DaywardProtocolMessage`. Each of
    ///   these is a permanent refusal of this one message: refuse the row
    ///   and still advance the relay cursor past it. Only some of them are
    ///   `DecodingError`, so catch the others too.
    public static func openMessage(
        _ sealed: SealedEnvelope,
        with myAgreementKey: Curve25519.KeyAgreement.PrivateKey,
        senderAgreementKey: Curve25519.KeyAgreement.PublicKey,
        pairId: String,
        expectedRecipientDID: String? = nil
    ) throws -> DaywardProtocolMessage {
        let plaintext = try open(
            sealed, with: myAgreementKey, senderAgreementKey: senderAgreementKey, pairId: pairId,
            expectedRecipientDID: expectedRecipientDID
        )
        // §6.1 rule 16. `plaintext` is bytes a PEER chose (this device only
        // decrypted them); the AEAD tag above proves the peer authored them,
        // not that they say one thing. `DaywardWireCoding.decode` rejects a
        // repeated key before the decoder gets to pick a winner; see
        // `WireDuplicateKeys.swift` for the measured first-wins/last-wins split
        // this closes.
        return try DaywardWireCoding.decode(DaywardProtocolMessage.self, from: plaintext)
    }
}
