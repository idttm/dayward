// Test-only JSON-lines adapter. Never supply production private keys.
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
            agreement: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b("private")))
        let recipient = try PairPublicIdentity(signing: DIDKey.decode(s("recipient")),
            agreement: Curve25519.KeyAgreement.PublicKey(rawRepresentation: b("peer")))
        if r["op"] == "first_seal" {
            return try DaywardWireCoding.encoder().encode(OneScanFirstContactMessage.seal(
                plaintext: b("payload"), from: identity, to: recipient, pairId: s("mailbox")))
        }
        let sealed = try Envelope.seal(plaintext: b("payload"), from: identity, to: recipient, pairId: s("mailbox"))
        return try DaywardWireCoding.encoder().encode(SignedEnvelope.sign(sealed, with: identity.signing))
    case "first_open":
        let message = try DaywardWireCoding.decode(OneScanFirstContactMessage.self, from: b("payload"))
        return try message.open(with: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b("private")),
            pairId: s("mailbox"), expectedRecipientDID: s("recipient")).plaintext
    case "open":
        let message = try DaywardWireCoding.decode(SignedEnvelope.self, from: b("payload"))
        let sealed = try message.verifyAndExtract(with: Curve25519.Signing.PublicKey(rawRepresentation: b("signing_public")))
        return try Envelope.open(sealed, with: Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b("private")),
            senderAgreementKey: Curve25519.KeyAgreement.PublicKey(rawRepresentation: b("peer")),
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
