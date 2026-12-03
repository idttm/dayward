// ConnectPQCarrier.swift
// DaywardKit
//
// The connect-link flow's PQ CARRIERS (wire 0.2) and the flow-level API an
// application drives the three-leg handshake with. Normative text:
// Spec/PROTOCOL.md §8.10, Spec/TRANSPORT.md §13.12, Spec/SECURITY.md §15.7.
//
// ============================================================
// THE PROBLEM
// ============================================================
//
// All three connect legs travel as LINKS people send each other through
// chat apps and SMS. Telegram cuts a message at 4096 characters and SMS far
// earlier, so every link must stay under 1.5 KB. Legs 2 and 3 have to move
// the post-quantum material: an ML-DSA-65 key (1952 bytes), the X-Wing key
// (1216) or ciphertext (1120) and a composite signature (3373). Base64'd
// twice inside a link that is ~14 KB.
//
// ============================================================
// THE SPLIT
// ============================================================
//
// Each of legs 2 and 3 becomes two objects:
//
//   * the LINK leg (`SignedConnectAccept`/`SignedConnectAck`) — Ed25519
//     signed, like leg 1, carrying `pq_carrier_capability` (16 fresh random
//     bytes) and `pq_carrier_hash` = SHA-256 of the carrier's exact bytes;
//   * the PQ CARRIER (`ConnectAcceptCarrier`/`ConnectAckCarrier`) — a
//     composite-signed (`DW-MLDSA65-Ed25519-v1`) compact JWS the sender
//     POSTS TO THE RELAY BEFORE IT SHARES THE LINK, at
//     `mid = lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))`.
//
// The receiver fetches the mailbox, keeps the body whose SHA-256 equals the
// link's `pq_carrier_hash` (a constant-size check on at most
// `maxCarrierBytes`, BEFORE any decode or signature work), then checks the
// carrier names the same session, capability, signer and previous-leg hash
// as the link, then verifies the composite signature.
//
// WHY THE CARRIER SIGNS THE PREVIOUS LEG'S HASH, NOT ITS OWN LINK'S. The link
// carries the carrier's hash; a carrier that also signed the link's hash
// would be a cycle (each hash covering the other). The carrier instead
// signs the link's 16-byte capability (fresh per link, so a carrier belongs
// to exactly one link) and the hash of the leg it answers (`request_hash`
// for leg 2, `accept_hash` for leg 3). Link → carrier is bound by SHA-256;
// carrier → link by the capability; both by the `PairSecret` transcript,
// which takes both capabilities and both hashes, so the leg-3
// key-confirmation tag only verifies for the exact carriers both sides used.
//
// CONFIDENTIALITY. A carrier holds only public keys, a KEM ciphertext, DIDs,
// a session id, a hash and signatures, and is posted in the clear (see
// SECURITY.md §15.7 for why sealing it under the bootstrap envelope buys
// nothing against the attacker that matters here).

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// MARK: - Errors

/// The connect flow's own refusals (`ConnectFlow`, the PQ carriers).
/// Value-free apart from a byte count: no capability, key or secret is
/// echoed.
public enum ConnectFlowError: Error, Equatable, Sendable {
    /// The carrier mailbox held no message at all. NOT a forgery: the sender
    /// may not have posted it yet (retry), or the relay dropped it after its
    /// 30-day retention (the link is too old — ask for a new one).
    case carrierMissing
    /// Every message in the carrier mailbox was larger than
    /// `ConnectPQCarrier.maxCarrierBytes`; refused before it was hashed.
    /// Associated value: the largest size seen.
    case carrierTooLarge(Int)
    /// The mailbox held messages, but none hashes to the link's
    /// `pq_carrier_hash` — a substituted or swapped carrier.
    case carrierHashMismatch
    /// The carrier's `signing_did` is not the DID that signed its link.
    case carrierSignerMismatch
    /// The carrier names another session, capability or previous-leg hash
    /// than its link.
    case carrierBindingMismatch
    /// Two legs of one handshake name different session ids.
    case sessionMismatch
    /// The accept answers another request than the one this device sent
    /// (`ConnectAccept.requestHash`).
    case requestHashMismatch
    /// The ack answers another accept than the one this device sent
    /// (`ConnectAck.acceptHash`).
    case acceptHashMismatch
    /// The peer is not who this leg must come from: the ack is signed by
    /// another DID than the request it completes, or a device is talking to
    /// itself (an accept signed by the initiator's own DID, or a request
    /// from the responder's own DID — self-connect, PROTOCOL.md §8.6).
    case peerMismatch
    /// A key-confirmation tag did not verify (leg 2: the responder does not
    /// hold its advertised X25519 key; leg 3: the two sides did not derive
    /// the same `PairSecret` — a swapped ciphertext or carrier).
    case keyConfirmationFailed
    /// The "sent" message handed back to the flow (`sentRequest`,
    /// `sentAccept`) was not made by the identity given with it — a caller
    /// bug, never a wire condition.
    case notOwnMessage
}

// MARK: - Carrier helpers

/// Constants and pure helpers of the PQ carrier: capability, mailbox
/// address, hash and selection. A namespace.
public enum ConnectPQCarrier {
    /// The capability is 128 bits, like `OneScanCapability`.
    public static let capabilityByteCount = 16
    /// SHA-256 output length.
    public static let hashByteCount = 32
    /// The largest carrier a receiver hashes. An honest carrier is about
    /// 10.5 KB; the relay's own body cap is 64 KiB.
    public static let maxCarrierBytes = 16_384

    /// Domain-separation prefix of the carrier mailbox. PINNED FOREVER, and
    /// distinct from one-scan's `rdv-mbox-v1`, so a carrier mailbox can never
    /// be a one-scan mailbox for the same 16 bytes.
    static let mailboxDerivationPrefix = Data("rdv-pq-carrier-v1".utf8)

    /// `mid = lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))` —
    /// 64 lowercase hex characters, the relay's `pairId` shape. Plain
    /// concatenation, as `OneScanMailbox.derive`: both operands have fixed
    /// lengths.
    ///
    /// - Throws: `ConnectError.invalidPQCarrierCapability` unless 16 bytes.
    public static func mailboxAddress(capability: Data) throws -> String {
        try ConnectValidation.validatePQCarrierCapability(capability)
        var preimage = mailboxDerivationPrefix
        preimage.append(capability)
        return lowercaseHex(Data(SHA256.hash(data: preimage)))
    }

    /// SHA-256 of the carrier's exact bytes — the link's `pq_carrier_hash`.
    public static func hash(of carrier: Data) -> Data {
        Data(SHA256.hash(data: carrier))
    }

    /// Picks, from every body the carrier mailbox returned, the one whose
    /// SHA-256 is `expectedHash`. Anyone holding the link can append to the
    /// mailbox, so the receiver never assumes the first message is the
    /// carrier. Oversize bodies are skipped unhashed.
    ///
    /// - Throws: `ConnectFlowError.carrierMissing` for an empty list;
    ///   `.carrierTooLarge` when every body is over `maxCarrierBytes`;
    ///   `.carrierHashMismatch` when none matches.
    public static func select(from candidates: [Data], expectedHash: Data) throws -> Data {
        guard !candidates.isEmpty else { throw ConnectFlowError.carrierMissing }
        var largestOversize = 0
        var hashedAny = false
        for candidate in candidates {
            guard candidate.count <= maxCarrierBytes else {
                largestOversize = max(largestOversize, candidate.count)
                continue
            }
            hashedAny = true
            if hash(of: candidate) == expectedHash { return candidate }
        }
        guard hashedAny else { throw ConnectFlowError.carrierTooLarge(largestOversize) }
        throw ConnectFlowError.carrierHashMismatch
    }

    /// 16 bytes from `generator` — the caller names its CSPRNG explicitly,
    /// as for `OneScanCapability`.
    public static func makeCapability(using generator: inout some RandomNumberGenerator) -> Data {
        Data((0..<capabilityByteCount).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }

    static func lowercaseHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    /// The carrier bytes as the JWS compact string. Not UTF-8 → the same
    /// "cannot be read" verdict as a payload that does not decode.
    static func compact(_ carrier: Data) throws -> String {
        guard let compact = String(data: carrier, encoding: .utf8) else {
            throw SignedConnectError.malformedPayload
        }
        try ConnectJWSShapeValidation.validate(compact)
        return compact
    }
}

/// The four carrier values the connect `PairSecret` transcript binds
/// (`PairSecretParties.transcript(kemCiphertext:connectCarriers:)`).
public struct ConnectCarrierBinding: Sendable, Equatable {
    public let acceptCarrierCapability: Data
    public let acceptCarrierHash: Data
    public let ackCarrierCapability: Data
    public let ackCarrierHash: Data

    public init(
        acceptCarrierCapability: Data, acceptCarrierHash: Data, ackCarrierCapability: Data, ackCarrierHash: Data
    ) throws {
        try ConnectValidation.validatePQCarrierCapability(acceptCarrierCapability)
        try ConnectValidation.validatePQCarrierHash(acceptCarrierHash)
        try ConnectValidation.validatePQCarrierCapability(ackCarrierCapability)
        try ConnectValidation.validatePQCarrierHash(ackCarrierHash)
        self.acceptCarrierCapability = acceptCarrierCapability
        self.acceptCarrierHash = acceptCarrierHash
        self.ackCarrierCapability = ackCarrierCapability
        self.ackCarrierHash = ackCarrierHash
    }

    /// From the two link legs, which carry all four values.
    public init(accept: ConnectAccept, ack: ConnectAck) throws {
        try self.init(
            acceptCarrierCapability: accept.pqCarrierCapability, acceptCarrierHash: accept.pqCarrierHash,
            ackCarrierCapability: ack.pqCarrierCapability, ackCarrierHash: ack.pqCarrierHash
        )
    }
}

// MARK: - Leg 2 carrier

/// Leg 2's PQ carrier: the responder's ML-DSA-65 and X-Wing public keys,
/// composite-signed under `JWSPurpose.connectAcceptCarrier`.
///
/// WIRE CONTRACT (the signed payload): `session_id`, `signing_did` (the
/// responder), `request_hash` (the leg-1 request it answers),
/// `pq_carrier_capability` (the capability of the accept link that names
/// this carrier), `pq_signing_public_key` (1952 bytes) and `kem_public_key`
/// (1216 bytes), binary fields in standard base64. The carrier's bytes on
/// the relay are the UTF-8 compact JWS, nothing around it.
public struct ConnectAcceptCarrier: Codable, Sendable, Equatable {
    public let sessionId: String
    public let signingDID: String
    public let requestHash: String
    public let pqCarrierCapability: Data
    public let pqSigningPublicKey: Data
    public let kemPublicKey: Data

    public init(
        sessionId: String, signingDID: String, requestHash: String, pqCarrierCapability: Data,
        pqSigningPublicKey: Data, kemPublicKey: Data
    ) throws {
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateSigningDID(signingDID)
        try ConnectValidation.validateRequestHash(requestHash)
        try ConnectValidation.validatePQCarrierCapability(pqCarrierCapability)
        try ConnectValidation.validatePQSigningPublicKey(pqSigningPublicKey)
        try ConnectValidation.validateKEMPublicKey(kemPublicKey)
        self.sessionId = sessionId
        self.signingDID = signingDID
        self.requestHash = requestHash
        self.pqCarrierCapability = pqCarrierCapability
        self.pqSigningPublicKey = pqSigningPublicKey
        self.kemPublicKey = kemPublicKey
    }

    private enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case signingDID = "signing_did"
        case requestHash = "request_hash"
        case pqCarrierCapability = "pq_carrier_capability"
        case pqSigningPublicKey = "pq_signing_public_key"
        case kemPublicKey = "kem_public_key"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sessionId: try container.decode(String.self, forKey: .sessionId),
            signingDID: try container.decode(String.self, forKey: .signingDID),
            requestHash: try container.decode(String.self, forKey: .requestHash),
            pqCarrierCapability: try container.decode(Data.self, forKey: .pqCarrierCapability),
            pqSigningPublicKey: try container.decode(Data.self, forKey: .pqSigningPublicKey),
            kemPublicKey: try container.decode(Data.self, forKey: .kemPublicKey)
        )
    }

    /// The carrier's bytes: the UTF-8 compact JWS, composite-signed by
    /// `signingKey`, which must be the advertised DID and ML-DSA-65 key.
    public static func sign(_ carrier: ConnectAcceptCarrier, with signingKey: CompositeSigningKey) throws -> Data {
        guard signingKey.did == carrier.signingDID else { throw SignedConnectError.signerNotAdvertisedDID }
        guard signingKey.publicKey.mlDSA65PublicKeyData == carrier.pqSigningPublicKey else {
            throw SignedConnectError.signerNotAdvertisedPQKey
        }
        let payload = try DaywardWireCoding.encoder().encode(carrier)
        return Data(try JWS.sign(payload: payload, with: signingKey, purpose: .connectAcceptCarrier).utf8)
    }

    /// Verifies `bytes` as the carrier `accept` names. The caller has
    /// already selected `bytes` by hash (`ConnectPQCarrier.select`); this
    /// re-checks the hash, then the purpose header, then the bindings to
    /// `accept` (signer, session, capability, request hash), then the
    /// composite signature under the advertised ML-DSA-65 key and the DID's
    /// Ed25519 key.
    public static func verify(_ bytes: Data, for accept: ConnectAccept) throws -> ConnectAcceptCarrier {
        guard bytes.count <= ConnectPQCarrier.maxCarrierBytes else {
            throw ConnectFlowError.carrierTooLarge(bytes.count)
        }
        guard ConnectPQCarrier.hash(of: bytes) == accept.pqCarrierHash else {
            throw ConnectFlowError.carrierHashMismatch
        }
        let compact = try ConnectPQCarrier.compact(bytes)
        try JWS.requirePurposeHeader(compact, purpose: .connectAcceptCarrier)
        let claimed = try ConnectPayloadDecoding.decode(ConnectAcceptCarrier.self, fromCompact: compact)
        guard claimed.signingDID == accept.signingDID else { throw ConnectFlowError.carrierSignerMismatch }
        guard claimed.sessionId == accept.sessionId,
              claimed.pqCarrierCapability == accept.pqCarrierCapability,
              claimed.requestHash == accept.requestHash else {
            throw ConnectFlowError.carrierBindingMismatch
        }
        let key = try CompositeVerifyingKey(did: claimed.signingDID, mlDSA65PublicKey: claimed.pqSigningPublicKey)
        _ = try JWS.verify(compact, with: key, purpose: .connectAcceptCarrier)
        return claimed
    }
}

// MARK: - Leg 3 carrier

/// Leg 3's PQ carrier: the initiator's ML-DSA-65 public key and the X-Wing
/// ciphertext, composite-signed under `JWSPurpose.connectAckCarrier`.
///
/// WIRE CONTRACT (the signed payload): `session_id`, `signing_did` (the
/// initiator), `accept_hash` (the leg-2 accept it answers),
/// `pq_carrier_capability` (of the ack link naming it),
/// `pq_signing_public_key` (1952 bytes; MUST hash to leg 1's
/// `initiator_pq_signing_key_commitment`) and `kem_ciphertext` (1120 bytes).
public struct ConnectAckCarrier: Codable, Sendable, Equatable {
    public let sessionId: String
    public let signingDID: String
    public let acceptHash: String
    public let pqCarrierCapability: Data
    public let pqSigningPublicKey: Data
    public let kemCiphertext: Data

    public init(
        sessionId: String, signingDID: String, acceptHash: String, pqCarrierCapability: Data,
        pqSigningPublicKey: Data, kemCiphertext: Data
    ) throws {
        try ConnectValidation.validateSessionId(sessionId)
        try ConnectValidation.validateSigningDID(signingDID)
        try ConnectValidation.validateAcceptHash(acceptHash)
        try ConnectValidation.validatePQCarrierCapability(pqCarrierCapability)
        try ConnectValidation.validatePQSigningPublicKey(pqSigningPublicKey)
        try ConnectValidation.validateKEMCiphertext(kemCiphertext)
        self.sessionId = sessionId
        self.signingDID = signingDID
        self.acceptHash = acceptHash
        self.pqCarrierCapability = pqCarrierCapability
        self.pqSigningPublicKey = pqSigningPublicKey
        self.kemCiphertext = kemCiphertext
    }

    private enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case signingDID = "signing_did"
        case acceptHash = "accept_hash"
        case pqCarrierCapability = "pq_carrier_capability"
        case pqSigningPublicKey = "pq_signing_public_key"
        case kemCiphertext = "kem_ciphertext"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            sessionId: try container.decode(String.self, forKey: .sessionId),
            signingDID: try container.decode(String.self, forKey: .signingDID),
            acceptHash: try container.decode(String.self, forKey: .acceptHash),
            pqCarrierCapability: try container.decode(Data.self, forKey: .pqCarrierCapability),
            pqSigningPublicKey: try container.decode(Data.self, forKey: .pqSigningPublicKey),
            kemCiphertext: try container.decode(Data.self, forKey: .kemCiphertext)
        )
    }

    /// The carrier's bytes: the UTF-8 compact JWS, composite-signed by
    /// `signingKey`, which must be the advertised DID and ML-DSA-65 key.
    public static func sign(_ carrier: ConnectAckCarrier, with signingKey: CompositeSigningKey) throws -> Data {
        guard signingKey.did == carrier.signingDID else { throw SignedConnectError.signerNotAdvertisedDID }
        guard signingKey.publicKey.mlDSA65PublicKeyData == carrier.pqSigningPublicKey else {
            throw SignedConnectError.signerNotAdvertisedPQKey
        }
        let payload = try DaywardWireCoding.encoder().encode(carrier)
        return Data(try JWS.sign(payload: payload, with: signingKey, purpose: .connectAckCarrier).utf8)
    }

    /// Verifies `bytes` as the carrier `ack` names: hash, purpose header,
    /// bindings to `ack` (signer, session, capability, accept hash), then
    /// the ML-DSA-65 key against `initiatorPQSigningKeyCommitment` (the
    /// commitment pinned from leg 1 —
    /// `SignedConnectError.pqSigningKeyCommitmentMismatch`, before any
    /// signature work), then the composite signature.
    public static func verify(
        _ bytes: Data, for ack: ConnectAck, initiatorPQSigningKeyCommitment: Data
    ) throws -> ConnectAckCarrier {
        guard bytes.count <= ConnectPQCarrier.maxCarrierBytes else {
            throw ConnectFlowError.carrierTooLarge(bytes.count)
        }
        guard ConnectPQCarrier.hash(of: bytes) == ack.pqCarrierHash else {
            throw ConnectFlowError.carrierHashMismatch
        }
        let compact = try ConnectPQCarrier.compact(bytes)
        try JWS.requirePurposeHeader(compact, purpose: .connectAckCarrier)
        let claimed = try ConnectPayloadDecoding.decode(ConnectAckCarrier.self, fromCompact: compact)
        guard claimed.signingDID == ack.signingDID else { throw ConnectFlowError.carrierSignerMismatch }
        guard claimed.sessionId == ack.sessionId,
              claimed.pqCarrierCapability == ack.pqCarrierCapability,
              claimed.acceptHash == ack.acceptHash else {
            throw ConnectFlowError.carrierBindingMismatch
        }
        guard PQSigningKeyCommitment.matches(claimed.pqSigningPublicKey, commitment: initiatorPQSigningKeyCommitment) else {
            throw SignedConnectError.pqSigningKeyCommitmentMismatch
        }
        let key = try CompositeVerifyingKey(did: claimed.signingDID, mlDSA65PublicKey: claimed.pqSigningPublicKey)
        _ = try JWS.verify(compact, with: key, purpose: .connectAckCarrier)
        return claimed
    }
}

// MARK: - The flow

/// What the responder sends for leg 2: POST `carrier` (as the UTF-8 string
/// `carrierBody`, message id `carrierMessageId`) to
/// `/pair/{carrierMailboxAddress}/messages`, and only once that succeeded
/// share `link`.
public struct ConnectOutgoingAccept: Sendable {
    public let link: SignedConnectAccept
    public let carrier: Data
    public let carrierMailboxAddress: String

    /// The relay body: the carrier's bytes as a string (pure ASCII).
    public var carrierBody: String { String(decoding: carrier, as: UTF8.self) }
    /// A stable relay message id (the carrier hash in hex), so a retried
    /// POST is deduplicated by the relay.
    public var carrierMessageId: String { ConnectPQCarrier.lowercaseHex(ConnectPQCarrier.hash(of: carrier)) }
}

/// What the initiator sends for leg 3 — post the carrier, then share the
/// link, exactly as `ConnectOutgoingAccept` — plus the pair it established.
public struct ConnectOutgoingAck: Sendable {
    public let link: SignedConnectAck
    public let carrier: Data
    public let carrierMailboxAddress: String
    public let established: ConnectEstablishedPair

    public var carrierBody: String { String(decoding: carrier, as: UTF8.self) }
    public var carrierMessageId: String { ConnectPQCarrier.lowercaseHex(ConnectPQCarrier.hash(of: carrier)) }
}

/// Everything a side persists once the handshake completed for it.
public struct ConnectEstablishedPair: Sendable {
    /// SENSITIVE — store `pairSecret.rawRepresentation` as a secret.
    public let pairSecret: PairSecret
    /// The peer, with its PINNED ML-DSA-65 key (from its carrier).
    public let peer: PairPublicIdentity
    /// The display name the peer's link carried (attacker-controlled text;
    /// see SECURITY.md §15.4).
    public let peerDisplayName: String
    public let pairId: String
    /// `MailboxAddress.derive(pairSecret:pairId:)`.
    public let mailboxAddress: String
}

/// The connect-link handshake, flow level. Transport stays outside: the
/// application posts and fetches carriers with its own relay client.
///
/// ```
/// initiator A                                   responder B
/// makeRequest ── link 1 ──────────────────────► verifyAndExtract (+ path,
///                                               freshness, human accepts)
///             ◄── link 2 ──  POST carrier 2 ──  makeAccept
/// verifyAndExtract, GET carrier 2
/// makeAck ──  POST carrier 3, link 3 ─────────► verifyAndExtract, GET carrier 3
/// (A is established)                            completeAsResponder
/// ```
///
/// Not checked here (application policy, as before): the session id in the
/// link PATH against the signed one, `ConnectFreshness`, the human gate, and
/// which pending row a session id names.
public enum ConnectFlow {
    /// Leg 1: the small, Ed25519-signed request link payload.
    /// `displayName` is shortened to the 256-byte wire cap first
    /// (`ConnectDisplayName.truncated`).
    public static func makeRequest(
        initiator: PairIdentity, displayName: String, sentAt: Date, sessionId: String
    ) throws -> SignedConnectRequest {
        let request = try ConnectRequest(
            displayName: ConnectDisplayName.truncated(displayName), signingDID: initiator.did,
            agreementPublicKey: initiator.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: sessionId,
            initiatorPQSigningKeyCommitment: initiator.pqSigningKeyCommitment
        )
        return try SignedConnectRequest.sign(request, with: initiator.signer)
    }

    /// Leg 2 (responder): answers a received request whose PoP the app
    /// already checked (it is re-verified here). Returns the link and the
    /// carrier to post first. Persist `answering` and the returned `link`
    /// with the pending row: `completeAsResponder` needs both.
    ///
    /// `displayName` is shortened to the 256-byte wire cap first
    /// (`ConnectDisplayName.truncated`).
    ///
    /// RANDOMNESS: the carrier capability comes from `generator`; the
    /// composite signature is hedged (sanctioned ambient entropy).
    public static func makeAccept(
        answering signedRequest: SignedConnectRequest, responder: PairIdentity,
        displayName: String, sentAt: Date, using generator: inout some RandomNumberGenerator
    ) throws -> ConnectOutgoingAccept {
        let request = try signedRequest.verifyAndExtract()
        let requestHash = signedRequest.requestHash
        let capability = ConnectPQCarrier.makeCapability(using: &generator)
        let carrier = try ConnectAcceptCarrier.sign(
            try ConnectAcceptCarrier(
                sessionId: request.sessionId, signingDID: responder.did, requestHash: requestHash,
                pqCarrierCapability: capability, pqSigningPublicKey: responder.pqSigningPublicKey,
                kemPublicKey: responder.kemPublicKey
            ),
            with: responder.signer
        )
        let transcript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: request.sessionId, bindingHash: requestHash,
            initiatorDID: request.signingDID, initiatorAgreementPublicKey: request.agreementPublicKey,
            responderDID: responder.did, responderAgreementPublicKey: responder.agreement.publicKey.rawRepresentation
        )
        let accept = try ConnectAccept(
            displayName: ConnectDisplayName.truncated(displayName), signingDID: responder.did,
            agreementPublicKey: responder.agreement.publicKey.rawRepresentation,
            sentAt: sentAt, sessionId: request.sessionId, requestHash: requestHash,
            keyConfirmation: try ConnectKeyConfirmation.tag(
                for: transcript, myAgreementPrivateKey: responder.agreement,
                peerAgreementPublicKey: request.agreementPublicKey
            ),
            pqCarrierCapability: capability, pqCarrierHash: ConnectPQCarrier.hash(of: carrier)
        )
        return ConnectOutgoingAccept(
            link: try SignedConnectAccept.sign(accept, with: responder.signer),
            carrier: carrier, carrierMailboxAddress: accept.pqCarrierMailboxAddress
        )
    }

    /// Leg 2 received, leg 3 made (initiator). `sentRequest` is the request
    /// this device sent (persisted with its pending row); `receivedAccept`
    /// the tapped accept link; `acceptCarrierCandidates` every body the
    /// relay returned for `receivedAccept`'s `pqCarrierMailboxAddress`.
    ///
    /// Order: both links' Ed25519 PoP; session and request hash; the accept
    /// tag (X25519); the carrier by hash (size cap first); its bindings; its
    /// composite signature. Then X-Wing encapsulation to the carrier's key,
    /// the leg-3 carrier, the PairSecret over the fourteen-field transcript,
    /// the ack tag, the ack link.
    ///
    /// Persist (or show) the ack link BEFORE marking the pair active
    /// (PROTOCOL.md §8.8); post the carrier before sharing the link.
    public static func makeAck(
        sentRequest: SignedConnectRequest, receivedAccept: SignedConnectAccept,
        acceptCarrierCandidates: [Data], initiator: PairIdentity,
        using generator: inout some RandomNumberGenerator
    ) throws -> ConnectOutgoingAck {
        let request = try sentRequest.verifyAndExtract()
        guard request.signingDID == initiator.did,
              request.agreementPublicKey == initiator.agreement.publicKey.rawRepresentation,
              request.initiatorPQSigningKeyCommitment == initiator.pqSigningKeyCommitment else {
            throw ConnectFlowError.notOwnMessage
        }
        let accept = try receivedAccept.verifyAndExtract()
        guard accept.sessionId == request.sessionId else { throw ConnectFlowError.sessionMismatch }
        // Self-connect (PROTOCOL.md §8.6, leg 2 step 7): an accept signed by
        // this device's own DID.
        guard accept.signingDID != initiator.did else { throw ConnectFlowError.peerMismatch }
        guard accept.requestHash == sentRequest.requestHash else { throw ConnectFlowError.requestHashMismatch }
        let myAgreementPublicKey = initiator.agreement.publicKey.rawRepresentation
        let acceptTranscript = try ConnectConfirmationTranscript(
            leg: .accept, sessionId: accept.sessionId, bindingHash: accept.requestHash,
            initiatorDID: initiator.did, initiatorAgreementPublicKey: myAgreementPublicKey,
            responderDID: accept.signingDID, responderAgreementPublicKey: accept.agreementPublicKey
        )
        guard try ConnectKeyConfirmation.verify(
            accept.keyConfirmation, for: acceptTranscript, myAgreementPrivateKey: initiator.agreement,
            peerAgreementPublicKey: accept.agreementPublicKey
        ) else {
            throw ConnectFlowError.keyConfirmationFailed
        }
        let acceptCarrierBytes = try ConnectPQCarrier.select(
            from: acceptCarrierCandidates, expectedHash: accept.pqCarrierHash
        )
        let acceptCarrier = try ConnectAcceptCarrier.verify(acceptCarrierBytes, for: accept)

        let parties = try PairSecretParties(
            initiatorDID: initiator.did, initiatorAgreementPublicKey: myAgreementPublicKey,
            initiatorPQSigningPublicKey: initiator.pqSigningPublicKey,
            responderDID: accept.signingDID, responderAgreementPublicKey: accept.agreementPublicKey,
            responderPQSigningPublicKey: acceptCarrier.pqSigningPublicKey,
            responderKEMPublicKey: acceptCarrier.kemPublicKey
        )
        let (ciphertext, sharedSecret) = try PairSecret.encapsulateKEM(to: acceptCarrier.kemPublicKey)
        let acceptHash = receivedAccept.acceptHash
        let ackCapability = ConnectPQCarrier.makeCapability(using: &generator)
        let ackCarrier = try ConnectAckCarrier.sign(
            try ConnectAckCarrier(
                sessionId: request.sessionId, signingDID: initiator.did, acceptHash: acceptHash,
                pqCarrierCapability: ackCapability, pqSigningPublicKey: initiator.pqSigningPublicKey,
                kemCiphertext: ciphertext
            ),
            with: initiator.signer
        )
        let binding = try ConnectCarrierBinding(
            acceptCarrierCapability: accept.pqCarrierCapability, acceptCarrierHash: accept.pqCarrierHash,
            ackCarrierCapability: ackCapability, ackCarrierHash: ConnectPQCarrier.hash(of: ackCarrier)
        )
        let pairSecret = try PairSecret.deriveConnect(
            parties: parties, myAgreementKey: initiator.agreement, xwingSharedSecret: sharedSecret,
            kemCiphertext: ciphertext, carriers: binding
        )
        let ackTranscript = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: request.sessionId, bindingHash: acceptHash,
            initiatorDID: initiator.did, initiatorAgreementPublicKey: myAgreementPublicKey,
            responderDID: accept.signingDID, responderAgreementPublicKey: accept.agreementPublicKey
        )
        let ack = try ConnectAck(
            sessionId: request.sessionId, signingDID: initiator.did, acceptHash: acceptHash,
            keyConfirmation: try ConnectKeyConfirmation.tag(for: ackTranscript, pairSecret: pairSecret),
            pqCarrierCapability: ackCapability, pqCarrierHash: binding.ackCarrierHash
        )
        let pairId = parties.pairId
        return ConnectOutgoingAck(
            link: try SignedConnectAck.sign(ack, with: initiator.signer),
            carrier: ackCarrier, carrierMailboxAddress: ack.pqCarrierMailboxAddress,
            established: ConnectEstablishedPair(
                pairSecret: pairSecret,
                peer: try PairPublicIdentity(
                    did: accept.signingDID, agreementPublicKey: accept.agreementPublicKey,
                    pqSigningPublicKey: acceptCarrier.pqSigningPublicKey
                ),
                peerDisplayName: accept.displayName,
                pairId: pairId,
                mailboxAddress: try MailboxAddress.derive(pairSecret: pairSecret, pairId: pairId)
            )
        )
    }

    /// Leg 3 received (responder). `receivedRequest` and `sentAccept` are
    /// the two links persisted with the awaiting-ack row; `receivedAck` the
    /// tapped ack link; `ackCarrierCandidates` every body the relay returned
    /// for `receivedAck`'s `pqCarrierMailboxAddress`.
    ///
    /// Order: the three links' Ed25519 PoP; signer, session and accept hash;
    /// the carrier by hash (size cap first); its bindings; the initiator's
    /// ML-DSA-65 key against leg 1's commitment; the composite signature;
    /// decapsulation; the PairSecret; the ack tag. Only a returned value
    /// may flip the row to active.
    public static func completeAsResponder(
        receivedRequest: SignedConnectRequest, sentAccept: SignedConnectAccept,
        receivedAck: SignedConnectAck, ackCarrierCandidates: [Data], responder: PairIdentity
    ) throws -> ConnectEstablishedPair {
        let request = try receivedRequest.verifyAndExtract()
        let accept = try sentAccept.verifyAndExtract()
        let myAgreementPublicKey = responder.agreement.publicKey.rawRepresentation
        guard accept.signingDID == responder.did, accept.agreementPublicKey == myAgreementPublicKey else {
            throw ConnectFlowError.notOwnMessage
        }
        guard accept.sessionId == request.sessionId else { throw ConnectFlowError.sessionMismatch }
        guard accept.requestHash == receivedRequest.requestHash else { throw ConnectFlowError.requestHashMismatch }

        let ack = try receivedAck.verifyAndExtract()
        guard ack.signingDID == request.signingDID else { throw ConnectFlowError.peerMismatch }
        // Self-ack (PROTOCOL.md §8.6, leg 3 step 7): the request — and so
        // the ack — came from this device's own DID.
        guard request.signingDID != responder.did else { throw ConnectFlowError.peerMismatch }
        guard ack.sessionId == request.sessionId else { throw ConnectFlowError.sessionMismatch }
        guard ack.acceptHash == sentAccept.acceptHash else { throw ConnectFlowError.acceptHashMismatch }

        let ackCarrierBytes = try ConnectPQCarrier.select(from: ackCarrierCandidates, expectedHash: ack.pqCarrierHash)
        let ackCarrier = try ConnectAckCarrier.verify(
            ackCarrierBytes, for: ack, initiatorPQSigningKeyCommitment: request.initiatorPQSigningKeyCommitment
        )
        let parties = try PairSecretParties(
            initiatorDID: request.signingDID, initiatorAgreementPublicKey: request.agreementPublicKey,
            initiatorPQSigningPublicKey: ackCarrier.pqSigningPublicKey,
            responderDID: responder.did, responderAgreementPublicKey: myAgreementPublicKey,
            responderPQSigningPublicKey: responder.pqSigningPublicKey,
            responderKEMPublicKey: responder.kemPublicKey
        )
        let sharedSecret = try PairSecret.decapsulateKEM(ackCarrier.kemCiphertext, for: parties, myIdentity: responder)
        let pairSecret = try PairSecret.deriveConnect(
            parties: parties, myAgreementKey: responder.agreement, xwingSharedSecret: sharedSecret,
            kemCiphertext: ackCarrier.kemCiphertext, carriers: try ConnectCarrierBinding(accept: accept, ack: ack)
        )
        let ackTranscript = try ConnectConfirmationTranscript(
            leg: .ack, sessionId: ack.sessionId, bindingHash: ack.acceptHash,
            initiatorDID: request.signingDID, initiatorAgreementPublicKey: request.agreementPublicKey,
            responderDID: responder.did, responderAgreementPublicKey: myAgreementPublicKey
        )
        guard try ConnectKeyConfirmation.verify(ack.keyConfirmation, for: ackTranscript, pairSecret: pairSecret) else {
            throw ConnectFlowError.keyConfirmationFailed
        }
        let pairId = parties.pairId
        return ConnectEstablishedPair(
            pairSecret: pairSecret,
            peer: try PairPublicIdentity(
                did: request.signingDID, agreementPublicKey: request.agreementPublicKey,
                pqSigningPublicKey: ackCarrier.pqSigningPublicKey
            ),
            peerDisplayName: request.displayName,
            pairId: pairId,
            mailboxAddress: try MailboxAddress.derive(pairSecret: pairSecret, pairId: pairId)
        )
    }
}
