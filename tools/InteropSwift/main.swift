// Test-only JSON-lines adapter. Never supply production private keys.
// Wire 0.2, with the field names every runtime shares (tools/interop/matrix.py):
// ML-DSA-65 and X-Wing seeds as `pq_seed`/`kem_seed`; `seal` (an active pair)
// and `open` keyed from `pair_secret`, `seal` naming the recipient's ML-DSA-65
// key as `peer_pq`, `open` the sender's as `signing_pq_public`; `pair_secret`
// for the PairSecret-keyed `.oneScanClaim` leg of `tag`/`verify`.
import Foundation
import DaywardKit
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

enum AdapterError: Error { case invalidInput }
/// A tag the port's own verification refused: an "error" result, never an adapter error.
enum VerificationError: Error { case tagMismatch }
func run(_ r: [String: String]) throws -> Data {
    func s(_ key: String) throws -> String {
        guard let value = r[key] else { throw AdapterError.invalidInput }; return value
    }
    func b(_ key: String) throws -> Data {
        guard let value = Data(base64Encoded: try s(key)) else { throw AdapterError.invalidInput }; return value
    }
    func canonical<T: Codable>(_ type: T.Type) throws -> Data {
        try DaywardWireCoding.encoder().encode(DaywardWireCoding.decode(type, from: b("payload")))
    }
    switch try s("op") {
    case "canonical":
        switch try s("kind") {
        case "invite": return try canonical(OneScanInvite.self)
        case "deposit": return try canonical(OneScanDeposit.self)
        case "confirm": return try canonical(OneScanConfirm.self)
        case "decline": return try canonical(OneScanDecline.self)
        case "receipt": return try canonical(OneScanLockReceipt.self)
        default: throw AdapterError.invalidInput
        }
    case "tag", "verify":
        let legs: [String: ConnectConfirmationLeg] = ["one_scan_deposit": .oneScanDeposit,
            "one_scan_claim": .oneScanClaim, "check_code": .checkCode,
            "one_scan_decline": .oneScanDecline, "one_scan_receipt": .oneScanReceipt]
        guard let leg = legs[try s("leg")] else { throw AdapterError.invalidInput }
        let transcript = try ConnectConfirmationTranscript(leg: leg, sessionId: s("session"),
            bindingHash: s("hash"), initiatorDID: s("a_did"), initiatorAgreementPublicKey: b("a_key"),
            responderDID: s("b_did"), responderAgreementPublicKey: b("b_key"))
        if leg.usesPairSecret {
            // 0.7: `.oneScanClaim` is keyed from the PairSecret.
            let secret = try PairSecret(rawRepresentation: b("pair_secret"))
            if r["op"] == "verify" {
                guard try ConnectKeyConfirmation.verify(b("tag"), for: transcript, pairSecret: secret) else {
                    throw VerificationError.tagMismatch
                }
                return Data()
            }
            return try ConnectKeyConfirmation.tag(for: transcript, pairSecret: secret)
        }
        let mine = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b("private"))
        if r["op"] == "verify" {
            // The SDK's own constant-time verification.
            guard try ConnectKeyConfirmation.verify(b("tag"), for: transcript,
                myAgreementPrivateKey: mine, peerAgreementPublicKey: b("peer")) else {
                throw VerificationError.tagMismatch
            }
            return Data()
        }
        return try ConnectKeyConfirmation.tag(for: transcript, myAgreementPrivateKey: mine,
            peerAgreementPublicKey: b("peer"))
    case "qr_hash":
        // The exact bytes the SDK's QR decoder returns, hashed by the SDK.
        return Data(OneScanHashing.sha256Hex(try OneScanQRCode.decode(s("qr")).canonicalBytes).utf8)
    case "mailbox":
        return Data(try DaywardWireCoding.decode(OneScanInvite.self, from: b("payload")).mailboxId.utf8)
    case "deposit_hash":
        return Data(try DaywardWireCoding.decode(OneScanFirstContactMessage.self, from: b("payload"))
            .depositBindingHash().utf8)
    case "seal", "first_seal":
        let identity = try PairIdentity(signing: Curve25519.Signing.PrivateKey(rawRepresentation: b("signing")),
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b("private")),
            pqSigning: MLDSA65.PrivateKey(seedRepresentation: b("pq_seed"), publicKey: nil),
            kem: XWingMLKEM768X25519.PrivateKey(seedRepresentation: b("kem_seed"), publicKey: nil))
        if r["op"] == "first_seal" {
            // One-scan body: the X25519 bootstrap key, to a recipient known by DID and agreement key.
            return try DaywardWireCoding.encoder().encode(OneScanFirstContactMessage.seal(
                plaintext: b("payload"), from: identity, toDID: s("recipient"),
                recipientAgreementKey: Curve25519.KeyAgreement.PublicKey(rawRepresentation: b("peer")),
                pairId: s("mailbox")))
        }
        // An active pair: keyed from the PairSecret.
        let recipient = try PairPublicIdentity(did: s("recipient"), agreementPublicKey: b("peer"),
            pqSigningPublicKey: b("peer_pq"))
        let sealed = try Envelope.seal(plaintext: b("payload"), from: identity, to: recipient,
            pairSecret: PairSecret(rawRepresentation: b("pair_secret")), pairId: s("mailbox"))
        return try DaywardWireCoding.encoder().encode(SignedEnvelope.sign(sealed, with: identity.signer))
    case "first_open":
        let message = try DaywardWireCoding.decode(OneScanFirstContactMessage.self, from: b("payload"))
        return try message.openFirstContact(with: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b("private")),
            pairId: s("mailbox"), expectedRecipientDID: s("recipient")).plaintext
    case "open":
        let message = try DaywardWireCoding.decode(SignedEnvelope.self, from: b("payload"))
        let sealed = try message.verifyAndExtract(with: CompositeVerifyingKey(
            ed25519: Curve25519.Signing.PublicKey(rawRepresentation: b("signing_public")),
            mlDSA65: MLDSA65.PublicKey(rawRepresentation: b("signing_pq_public"))))
        return try Envelope.open(sealed, pairSecret: PairSecret(rawRepresentation: b("pair_secret")),
            pairId: s("mailbox"), expectedRecipientDID: s("recipient"))
    default: throw AdapterError.invalidInput
    }
}
while let line = readLine() {
    let result: [String: Any]
    do {
        guard let r = try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: String] else { throw AdapterError.invalidInput }
        result = ["ok": true, "data": try run(r).base64EncodedString()]
    } catch is AdapterError {
        result = ["ok": false, "adapter_error": "invalid adapter input"]
    } catch { result = ["ok": false, "error": String(describing: error)] }
    let data = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
    FileHandle.standardOutput.write(data + Data([10]))
}
