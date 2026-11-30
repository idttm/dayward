// WireDuplicateKeys.swift
// DaywardKit
//
// The duplicate-key preflight that makes `PROTOCOL.md` §6.1 rule 16
// enforceable, and the reason it has to exist at all.
//
// THE DEFECT THIS CLOSES, MEASURED RATHER THAN ASSUMED. Given the object
// `{"session_id":"session-A","x":1,"session_id":"session-B"}`:
//
//   | Reader                                         | Result    |
//   |------------------------------------------------|-----------|
//   | Swift `JSONDecoder`                            | session-A |
//   | Apple Foundation `JSONSerialization`           | session-A |
//   | Linux Foundation `JSONSerialization`           | session-B |
//   | Go `encoding/json` (struct AND `map[string]any`)| session-B |
//   | Python `json.loads`                            | session-B |
//   | Node `JSON.parse`                              | session-B |
//
// Foundation APIs and platforms disagree with each other, as do peers. No
// other rule of §6.1 decides it: rule 13 pins UNKNOWN keys and says nothing
// about REPEATED ones. Rule 16 is the rule that does.
//
// WHY A SIGNATURE DOES NOT SAVE YOU. The signature is over the transmitted
// bytes (§6.3), and there is exactly ONE byte string here; the key
// confirmation tag digests the same one string; the AEAD authenticates the
// same one string. Every cryptographic check passes on BOTH sides. What
// differs is only what each side believes the document SAYS — so a peer can
// sign a single `ConnectRequest` whose payload names `session_id` twice and
// have a Swift device bind its transcript to one value while a Go or
// TypeScript reader of the same bytes binds to the other. The same trick
// reaches `deposit_hash`, `recipient_did`, `agreement_public_key`,
// `context_id`, `proposal_id` and `round`.
//
// WHY REJECT RATHER THAN PICK A WINNER. No platform's default reader can be
// made to agree with a pinned "first wins" or "last wins". Rejecting is the only disposition that (a) no
// honest sender can ever trip — a conformant writer emits sorted, distinct
// keys (§6.1 rules 2/3) and cannot produce a duplicate at all — and (b) every
// implementation can adopt without changing the meaning of a single message
// any conformant peer has ever sent.

import Foundation

/// Errors raised by `DaywardWireCoding`'s decode preflight, before
/// `JSONDecoder` ever runs. Bytes that are not RFC 8259 JSON are a
/// `DecodingError` instead.
///
/// A PERMANENT REFUSAL OF THAT ONE DOCUMENT, in both cases. The bytes do not
/// change on a retry, so a relay reader records the row as refused and still
/// advances its cursor past it, exactly as for a `DecodingError`. Neither
/// case is a `DecodingError`: a receiver whose `catch` clause names only
/// `DecodingError` must add this type, or it will treat the row as a
/// transient failure and never get past it. A `switch` over this enum needs
/// both cases.
public enum DaywardWireDecodingError: Error, Equatable, Sendable {
    /// `PROTOCOL.md` §6.1 rule 1: the document was not UTF-8 without a byte
    /// order mark. Checked first, because `JSONDecoder` detects UTF-16,
    /// UTF-32 and a BOM by itself and would otherwise read bytes that the
    /// duplicate-key scan below (which walks UTF-8) did not.
    case notUTF8
    /// `PROTOCOL.md` §6.1 rule 16: the same key appeared twice in one JSON
    /// object. The associated value is the offending key, decoded for
    /// diagnostics only — comparison itself is byte-exact, never
    /// `String`-equality (see `WireJSONDuplicateKeyScanner`'s doc for why
    /// that distinction is load-bearing in Swift specifically).
    case duplicateKey(String)
}

extension DaywardWireCoding {
    /// The decode entry point for **bytes that came from somewhere else** —
    /// a relay body, a JWS payload, an opened AEAD plaintext, a link
    /// fragment.
    ///
    /// Unlike `decoder().decode(_:from:)`, it first refuses bytes that are
    /// not UTF-8, that repeat a key (`rejectDuplicateKeys(in:)`), or that
    /// are not RFC 8259 JSON: a trailing comma, an ill-formed number, a
    /// lone surrogate anywhere, or more than 128 levels of nesting. It also
    /// reads the integer field `round` exactly (§6.1 rule 10): `1.0` and
    /// `1e0` are `1`, and `1.00000000000000000001` is refused. Prefer this
    /// at every boundary where the bytes were authored by a peer;
    /// `decoder()` stays available for round-tripping this device's OWN
    /// freshly-encoded values, where none of those forms is expressible.
    ///
    /// - Throws: `DaywardWireDecodingError.notUTF8` or `.duplicateKey`, or
    ///   `DecodingError.dataCorrupted` for malformed JSON, before decode;
    ///   otherwise whatever `JSONDecoder.decode` throws,
    ///   including the errors that a type's own `init(from:)` throws
    ///   (`ProtocolVersionError`, `MessageBodyError`, ...). Every error
    ///   here is a permanent refusal of these bytes; a relay reader
    ///   refuses the row and still advances its cursor.
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try rejectDuplicateKeys(in: data)
        let document = try WireJSONValidator.validated(
            data, integerMembers: integerMembers, unpairedSurrogates: .refuse
        )
        return try decoder().decode(type, from: document)
    }

    /// Every integer member of the protocol wire format.
    private static let integerMembers = ["round"]

    /// `PROTOCOL.md` §6.1 rule 16, as a check a caller can run on its own.
    ///
    /// Scans `data` structurally and throws if any JSON object in it names
    /// the same key twice. Runs BEFORE any decode, so the rejection is a
    /// property of the received bytes rather than of whichever type they
    /// were about to be decoded into — the whole point is that two
    /// different types (and two different implementations) must not be able
    /// to read two different documents out of one byte string.
    ///
    /// **Malformed JSON is not this function's business.** Anything the
    /// scanner cannot make structural sense of returns without throwing;
    /// `decode(_:from:)` refuses it in its own pass. This function has
    /// exactly one verdict to give, and gives it only when it is certain.
    ///
    /// - Throws: `DaywardWireDecodingError.notUTF8` if `data` is not UTF-8
    ///   without a BOM (the scan is only meaningful over UTF-8);
    ///   `DaywardWireDecodingError.duplicateKey`.
    public static func rejectDuplicateKeys(in data: Data) throws {
        guard isUTF8WithoutBOM(data) else { throw DaywardWireDecodingError.notUTF8 }
        try WireJSONDuplicateKeyScanner.scan(data)
    }

    /// `PROTOCOL.md` §6.1 rule 1 on the receive side. A zero byte cannot
    /// occur in a JSON document in UTF-8 and occurs in every UTF-16 or
    /// UTF-32 spelling of an ASCII character, so it is refused here too.
    private static func isUTF8WithoutBOM(_ data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(3))
        guard !bytes.starts(with: [0xEF, 0xBB, 0xBF]),
              !bytes.starts(with: [0xFE, 0xFF]),
              !bytes.starts(with: [0xFF, 0xFE]),
              !data.contains(0x00)
        else { return false }
        return String(data: data, encoding: .utf8) != nil
    }
}

/// A minimal, allocation-light structural walk over JSON bytes whose only
/// job is to answer "does any object here repeat a key?".
///
/// NOT A PARSER, DELIBERATELY. It does not validate JSON, does not build a
/// value tree, and does not recurse — nesting is an explicit stack, so a
/// deeply-nested hostile document costs memory proportional to its depth
/// and never a stack overflow. On anything structurally surprising it stops
/// and says nothing, because `WireJSONValidator` runs immediately afterward
/// and is the reporter of malformed input.
///
/// KEYS ARE COMPARED AS BYTES, NOT AS `String`s, AND THAT IS NOT A
/// MICRO-OPTIMISATION. Swift's `String` equality is canonical-equivalence
/// based: `"\u{00E9}"` and `"e\u{0301}"` compare EQUAL. Two JSON keys
/// spelled that way are two different keys — §6.1 rule 15 forbids Unicode
/// normalization in every comparison this protocol makes — so comparing
/// decoded `String`s would report a duplicate where none exists, i.e. this
/// check would refuse a document every other implementation accepts. The
/// scanner therefore compares the unescaped UTF-8 byte sequences and only
/// materialises a `String` to describe a duplicate it has already found.
///
/// ESCAPES ARE RESOLVED BEFORE COMPARISON, for the mirror-image reason:
/// §6.1 rule 14 requires a reader to treat an incoming `\uXXXX` escape as
/// equivalent to the raw character, so an object that spells a key
/// literally and then repeats it in `\uXXXX` form names that key twice —
/// and a scanner comparing raw source bytes would miss it, which is
/// precisely the evasion an attacker would reach for against a naive check.
enum WireJSONDuplicateKeyScanner {
    private struct ObjectScope {
        var keys: Set<[UInt8]> = []
        /// True immediately after `{` and after every `,` at this level:
        /// the next string literal seen here is a KEY. Cleared as soon as
        /// that key is read, so the string on the other side of the `:` is
        /// correctly read as a value.
        var expectingKey = true
    }

    static func scan(_ data: Data) throws {
        let bytes = [UInt8](data)
        // `true` = object, `false` = array. Parallel to `objectScopes`,
        // which only gets an entry for the object frames.
        var containerIsObject: [Bool] = []
        var objectScopes: [ObjectScope] = []
        var index = 0

        while index < bytes.count {
            switch bytes[index] {
            case 0x20, 0x09, 0x0A, 0x0D: // space, tab, LF, CR
                index += 1

            case UInt8(ascii: "{"):
                containerIsObject.append(true)
                objectScopes.append(ObjectScope())
                index += 1

            case UInt8(ascii: "}"):
                guard containerIsObject.last == true else { return } // mismatched — not our problem
                containerIsObject.removeLast()
                objectScopes.removeLast()
                index += 1

            case UInt8(ascii: "["):
                containerIsObject.append(false)
                index += 1

            case UInt8(ascii: "]"):
                guard containerIsObject.last == false else { return }
                containerIsObject.removeLast()
                index += 1

            case UInt8(ascii: ","):
                if containerIsObject.last == true {
                    objectScopes[objectScopes.count - 1].expectingKey = true
                }
                index += 1

            case UInt8(ascii: "\""):
                // Decided BEFORE the string is walked, so a value string —
                // a 64 KiB base64 `sealed` field, say — is skipped over
                // rather than copied out. This runs on every inbound relay
                // body; the scan should cost a pass, not a duplicate of
                // the message.
                let isKey = containerIsObject.last == true
                    && objectScopes[objectScopes.count - 1].expectingKey
                guard let (key, next) = readString(bytes, from: index, collecting: isKey) else { return }
                if isKey {
                    objectScopes[objectScopes.count - 1].expectingKey = false
                    if !objectScopes[objectScopes.count - 1].keys.insert(key).inserted {
                        throw DaywardWireDecodingError.duplicateKey(
                            String(decoding: key, as: UTF8.self)
                        )
                    }
                }
                index = next

            default:
                // Numbers, `true`/`false`/`null`, `:`, and anything else.
                // None of them can contain a `"`, a brace or a bracket, so
                // walking them a byte at a time is both correct and cheap.
                index += 1
            }
        }
    }

    /// Reads the JSON string literal starting at `start` (which must be its
    /// opening quote) and returns the index one past its closing quote —
    /// plus, when `collecting` is true, its UNESCAPED UTF-8 bytes.
    ///
    /// `collecting: false` still walks the string exactly the same way,
    /// escapes and all: skipping cheaply is only correct if the skip
    /// respects `\"` (otherwise a quote inside a value would end the string
    /// early and every subsequent key would be misread). Only the copying
    /// is skipped, never the parsing.
    ///
    /// - Returns: `nil` for an unterminated string or an invalid escape —
    ///   the caller then abandons the scan silently, per this type's doc.
    static func readString(
        _ bytes: [UInt8], from start: Int, collecting: Bool
    ) -> (bytes: [UInt8], next: Int)? {
        var out: [UInt8] = []
        var index = start + 1
        while index < bytes.count {
            let byte = bytes[index]
            if byte == UInt8(ascii: "\"") {
                return (out, index + 1)
            }
            guard byte == UInt8(ascii: "\\") else {
                if collecting { out.append(byte) }
                index += 1
                continue
            }
            index += 1
            guard index < bytes.count else { return nil }
            switch bytes[index] {
            case UInt8(ascii: "\""): if collecting { out.append(UInt8(ascii: "\"")) }; index += 1
            case UInt8(ascii: "\\"): if collecting { out.append(UInt8(ascii: "\\")) }; index += 1
            case UInt8(ascii: "/"): if collecting { out.append(UInt8(ascii: "/")) }; index += 1
            case UInt8(ascii: "b"): if collecting { out.append(0x08) }; index += 1
            case UInt8(ascii: "f"): if collecting { out.append(0x0C) }; index += 1
            case UInt8(ascii: "n"): if collecting { out.append(0x0A) }; index += 1
            case UInt8(ascii: "r"): if collecting { out.append(0x0D) }; index += 1
            case UInt8(ascii: "t"): if collecting { out.append(0x09) }; index += 1
            case UInt8(ascii: "u"):
                guard let (scalarBytes, next) = readUnicodeEscape(bytes, atU: index) else { return nil }
                if collecting { out.append(contentsOf: scalarBytes) }
                index = next
            default:
                return nil
            }
        }
        return nil
    }

    /// Resolves a `\uXXXX` escape — `atU` is the index of the `u` itself —
    /// including a following low surrogate when the first unit is a high
    /// one. An unpaired surrogate resolves to U+FFFD rather than failing:
    /// it is not this scanner's job to reject it, only to compare it
    /// consistently with any other spelling of the same broken input.
    private static func readUnicodeEscape(_ bytes: [UInt8], atU: Int) -> (bytes: [UInt8], next: Int)? {
        guard let high = readHex4(bytes, from: atU + 1) else { return nil }
        var next = atU + 5

        if (0xD800...0xDBFF).contains(high) {
            if next + 1 < bytes.count,
               bytes[next] == UInt8(ascii: "\\"),
               bytes[next + 1] == UInt8(ascii: "u"),
               let low = readHex4(bytes, from: next + 2),
               (0xDC00...0xDFFF).contains(low) {
                let value = 0x10000 + (UInt32(high - 0xD800) << 10) + UInt32(low - 0xDC00)
                next += 6
                guard let scalar = Unicode.Scalar(value) else { return nil }
                return (Array(String(scalar).utf8), next)
            }
            return (Array("\u{FFFD}".utf8), next)
        }
        if (0xDC00...0xDFFF).contains(high) {
            return (Array("\u{FFFD}".utf8), next)
        }
        guard let scalar = Unicode.Scalar(high) else { return nil }
        return (Array(String(scalar).utf8), next)
    }

    static func readHex4(_ bytes: [UInt8], from start: Int) -> UInt16? {
        guard start + 3 < bytes.count else { return nil }
        var value: UInt16 = 0
        for offset in 0..<4 {
            guard let digit = hexValue(bytes[start + offset]) else { return nil }
            value = (value << 4) | UInt16(digit)
        }
        return value
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return byte - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return byte - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return byte - UInt8(ascii: "A") + 10
        default: return nil
        }
    }
}
