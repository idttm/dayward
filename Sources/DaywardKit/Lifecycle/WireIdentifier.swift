// WireIdentifier.swift
// DaywardKit
//
// Byte-exact comparison for identifiers that arrive as arbitrary strings.

/// `PROTOCOL.md` §6.1 rule 15 forbids Unicode normalization in every
/// comparison. Swift's `String ==` compares canonical equivalence
/// (`"\u{E9}" == "e\u{301}"`, `"\u{212A}" == "K"`), so identifiers are
/// compared by their UTF-8 bytes.
enum WireIdentifier {
    static func equal(_ lhs: String, _ rhs: String) -> Bool {
        lhs.utf8.elementsEqual(rhs.utf8)
    }
}
