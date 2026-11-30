// WireJSONValidation.swift
// DaywardKit
//
// The strict RFC 8259 pass that runs before `JSONDecoder`.
//
// `JSONDecoder` accepts documents the other implementations refuse: a
// trailing comma, an ill-formed number or a lone surrogate in an unknown
// member. It also reads an integer token with a decimal point through
// floating point, so `1.00000000000000000001` becomes `1`. Either leniency
// gives one signed byte string two verdicts, so the bytes are checked here
// and `JSONDecoder` only sees a document every implementation reads alike.

import Foundation

/// One linear pass over a JSON document: grammar, number tokens, string
/// escapes, surrogate pairing and nesting depth.
///
/// It builds no value tree and does not recurse. It does not look for
/// repeated keys; `WireJSONDuplicateKeyScanner` does.
struct WireJSONValidator {
    /// The deepest nesting of arrays and objects a document may have.
    static let maximumDepth = 128

    /// What to do with a `\uD800`-`\uDFFF` escape that is not half of a pair.
    enum UnpairedSurrogates {
        case refuse
        /// Reads as U+FFFD.
        case replace
    }

    private enum Expectation {
        case value, valueOrClose, key, keyOrClose, commaOrClose, end
    }

    private var bytes: [UInt8]
    private var index = 0
    /// `true` = object, `false` = array.
    private var containers: [Bool] = []
    private let integerMembers: [[UInt8]]
    private let unpairedSurrogates: UnpairedSurrogates
    private var replacements: [(range: Range<Int>, text: [UInt8])] = []

    private init(_ data: Data, integerMembers: [String], unpairedSurrogates: UnpairedSurrogates) {
        bytes = [UInt8](data)
        self.integerMembers = integerMembers.map { Array($0.utf8) }
        self.unpairedSurrogates = unpairedSurrogates
    }

    /// Returns the document `JSONDecoder` is to read.
    ///
    /// That is `data` itself, except that each number token of a member named
    /// in `integerMembers` that carries a decimal point or an exponent is
    /// replaced (`PROTOCOL.md` §6.1 rule 10): by its canonical integer
    /// literal when its value is an integer, and otherwise by a JSON string,
    /// which an integer field refuses and an unknown member ignores. No
    /// integer field is ever read through floating point.
    ///
    /// - Throws: `DecodingError.dataCorrupted` for a document that is not
    ///   RFC 8259 JSON or that nests deeper than `maximumDepth`. The error
    ///   names a byte offset and never copies the document.
    static func validated(
        _ data: Data, integerMembers: [String], unpairedSurrogates: UnpairedSurrogates
    ) throws -> Data {
        var validator = WireJSONValidator(
            data, integerMembers: integerMembers, unpairedSurrogates: unpairedSurrogates
        )
        try validator.readDocument()
        return validator.document()
    }

    private func document() -> Data {
        guard !replacements.isEmpty else { return Data(bytes) }
        var out = Data(capacity: bytes.count)
        var copied = 0
        for replacement in replacements {
            out.append(contentsOf: bytes[copied..<replacement.range.lowerBound])
            out.append(contentsOf: replacement.text)
            copied = replacement.range.upperBound
        }
        out.append(contentsOf: bytes[copied...])
        return out
    }

    private func malformed(_ description: String = "not RFC 8259 JSON") -> DecodingError {
        DecodingError.dataCorrupted(
            DecodingError.Context(codingPath: [], debugDescription: "\(description) (byte \(index))")
        )
    }

    private func peek(_ byte: Unicode.Scalar) -> Bool {
        index < bytes.count && bytes[index] == UInt8(ascii: byte)
    }

    private mutating func skipWhitespace() {
        while index < bytes.count {
            switch bytes[index] {
            case 0x20, 0x09, 0x0A, 0x0D: index += 1
            default: return
            }
        }
    }

    // MARK: Structure

    private mutating func readDocument() throws {
        var expectation = Expectation.value
        var isIntegerMember = false
        while true {
            skipWhitespace()
            switch expectation {
            case .end:
                guard index == bytes.count else { throw malformed() }
                return

            case .keyOrClose where peek("}"), .valueOrClose where peek("]"):
                expectation = close()

            case .key, .keyOrClose:
                isIntegerMember = try readKey()
                skipWhitespace()
                guard peek(":") else { throw malformed() }
                index += 1
                expectation = .value

            case .value, .valueOrClose:
                expectation = try readValue(isIntegerMember: isIntegerMember)
                isIntegerMember = false

            case .commaOrClose:
                let inObject = containers.last == true
                if peek(",") {
                    index += 1
                    expectation = inObject ? .key : .value
                } else if peek(inObject ? "}" : "]") {
                    expectation = close()
                } else {
                    throw malformed()
                }
            }
        }
    }

    private func afterValue() -> Expectation {
        containers.isEmpty ? .end : .commaOrClose
    }

    private mutating func close() -> Expectation {
        index += 1
        containers.removeLast()
        return afterValue()
    }

    private mutating func readValue(isIntegerMember: Bool) throws -> Expectation {
        guard index < bytes.count else { throw malformed() }
        switch bytes[index] {
        case UInt8(ascii: "{"), UInt8(ascii: "["):
            guard containers.count < Self.maximumDepth else { throw malformed("nested too deeply") }
            let isObject = bytes[index] == UInt8(ascii: "{")
            containers.append(isObject)
            index += 1
            return isObject ? .keyOrClose : .valueOrClose
        case UInt8(ascii: "\""):
            _ = try readString()
        case UInt8(ascii: "t"):
            try readLiteral("true")
        case UInt8(ascii: "f"):
            try readLiteral("false")
        case UInt8(ascii: "n"):
            try readLiteral("null")
        default:
            try readNumber(isIntegerMember: isIntegerMember)
        }
        return afterValue()
    }

    private mutating func readLiteral(_ literal: StaticString) throws {
        let length = literal.utf8CodeUnitCount
        let expected = UnsafeBufferPointer(start: literal.utf8Start, count: length)
        guard bytes.count - index >= length, bytes[index..<index + length].elementsEqual(expected) else {
            throw malformed()
        }
        index += length
    }

    // MARK: Strings

    /// Reads an object key and returns whether it names an integer member.
    private mutating func readKey() throws -> Bool {
        let start = index
        let hasEscapes = try readString()
        guard !hasEscapes else {
            let key = WireJSONDuplicateKeyScanner.readString(bytes, from: start, collecting: true)?.bytes
            return integerMembers.contains { $0 == key }
        }
        let key = bytes[start + 1..<index - 1]
        return integerMembers.contains { $0.elementsEqual(key) }
    }

    /// Moves past one string literal and returns whether it has an escape.
    private mutating func readString() throws -> Bool {
        guard peek("\"") else { throw malformed() }
        index += 1
        var hasEscapes = false
        while index < bytes.count {
            switch bytes[index] {
            case UInt8(ascii: "\""):
                index += 1
                return hasEscapes
            case UInt8(ascii: "\\"):
                hasEscapes = true
                try readEscape()
            case 0x00..<0x20:
                throw malformed()
            default:
                index += 1
            }
        }
        throw malformed()
    }

    private mutating func readEscape() throws {
        guard index + 1 < bytes.count else { throw malformed() }
        switch bytes[index + 1] {
        case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"), UInt8(ascii: "b"),
             UInt8(ascii: "f"), UInt8(ascii: "n"), UInt8(ascii: "r"), UInt8(ascii: "t"):
            index += 2
        case UInt8(ascii: "u"):
            guard let unit = escapedUnit(at: index) else { throw malformed() }
            if (0xD800...0xDBFF).contains(unit), let low = escapedUnit(at: index + 6),
               (0xDC00...0xDFFF).contains(low) {
                index += 12
                return
            }
            if (0xD800...0xDFFF).contains(unit) {
                guard unpairedSurrogates == .replace else { throw malformed("unpaired surrogate") }
                bytes.replaceSubrange(index..<index + 6, with: "\\ufffd".utf8)
            }
            index += 6
        default:
            throw malformed()
        }
    }

    /// The UTF-16 code unit of the `\uXXXX` escape at `start`, if there is one.
    private func escapedUnit(at start: Int) -> UInt16? {
        guard start + 1 < bytes.count, bytes[start] == UInt8(ascii: "\\"), bytes[start + 1] == UInt8(ascii: "u")
        else { return nil }
        return WireJSONDuplicateKeyScanner.readHex4(bytes, from: start + 2)
    }

    // MARK: Numbers

    private mutating func readNumber(isIntegerMember: Bool) throws {
        let start = index
        if peek("-") { index += 1 }
        let integer = try readDigits()
        guard integer.count == 1 || bytes[integer.lowerBound] != UInt8(ascii: "0") else { throw malformed() }
        var fraction = index..<index
        if peek(".") {
            index += 1
            fraction = try readDigits()
        }
        var exponent = 0
        if peek("e") || peek("E") {
            index += 1
            let isNegative = peek("-")
            if isNegative || peek("+") { index += 1 }
            exponent = saturatedValue(try readDigits())
            if isNegative { exponent = -exponent }
        }
        guard isIntegerMember, index > integer.upperBound else { return }
        let literal = integerLiteral(
            isNegative: bytes[start] == UInt8(ascii: "-"), integer: integer, fraction: fraction, exponent: exponent
        )
        let quote = [UInt8(ascii: "\"")]
        replacements.append((start..<index, literal ?? quote + bytes[start..<index] + quote))
    }

    private mutating func readDigits() throws -> Range<Int> {
        let start = index
        while index < bytes.count, isDigit(bytes[index]) { index += 1 }
        guard index > start else { throw malformed() }
        return start..<index
    }

    private func isDigit(_ byte: UInt8) -> Bool {
        byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
    }

    /// The value of a digit run, capped far above the length of any document.
    private func saturatedValue(_ digits: Range<Int>) -> Int {
        var value = 0
        for byte in bytes[digits] {
            value = min(value * 10 + Int(byte - UInt8(ascii: "0")), 1 << 48)
        }
        return value
    }

    /// The canonical literal of `integer.fraction * 10^exponent`, or `nil`
    /// when the value is not an integer or has more digits than any 64-bit
    /// integer.
    private func integerLiteral(
        isNegative: Bool, integer: Range<Int>, fraction: Range<Int>, exponent: Int
    ) -> [UInt8]? {
        let zero = UInt8(ascii: "0")
        var digits = Array(bytes[integer]) + bytes[fraction]
        guard let first = digits.firstIndex(where: { $0 != zero }),
              let last = digits.lastIndex(where: { $0 != zero })
        else { return [zero] }
        let trailingZeros = digits.count - 1 - last
        let shift = exponent - fraction.count + trailingZeros
        guard shift >= 0, last - first + 1 + shift <= 20 else { return nil }
        digits = Array(digits[first...last]) + [UInt8](repeating: zero, count: shift)
        return isNegative ? [UInt8(ascii: "-")] + digits : digits
    }
}
