// WireTextValidationTests.swift
// DaywardKitTests
//
// The shared character-class predicates, pinned once, at the level where
// they are defined — every other suite in this package tests them through
// a message type's initializer, which is what a caller sees but not what
// a PORT has to reproduce. A port reproduces the SET.

import Foundation
import Testing
@testable import DaywardKit

@Suite("WireTextValidation — the shared character classes (SECURITY.md §15.4)")
struct WireTextValidationTests {

    /// The normative set, written out. This literal IS the spec text
    /// (`Spec/SECURITY.md` §15.4) — deliberately not read back from the
    /// implementation, because a test that asks the code what its own
    /// answer is proves nothing.
    static let bidiControls: [UInt32] = [
        0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2066, 0x2067, 0x2068, 0x2069
    ]

    @Test("the set has exactly twelve members and they are the Bidi_Control=Yes scalars")
    func setShape() {
        #expect(Self.bidiControls.count == 12)
        #expect(Set(Self.bidiControls).count == 12)
    }

    @Test("each of the twelve is detected on its own, and in the middle of ordinary text")
    func eachMemberIsDetected() {
        for value in Self.bidiControls {
            let scalar = Unicode.Scalar(value)!
            let label = "U+\(String(format: "%04X", value))"
            #expect(WireTextValidation.hasBidiControl(String(scalar)), "\(label) alone")
            #expect(WireTextValidation.hasBidiControl("before\(scalar)after"), "\(label) embedded")
            #expect(WireTextValidation.hasDisallowedControl("before\(scalar)after"), "\(label) via the union")
        }
    }

    /// THE EXHAUSTIVE HALF, in the shape `ThreadMessageTrimSetTests` uses
    /// for the trim set: sweep `U+0000...U+10FFFF` and assert that the
    /// predicate fires on exactly the twelve and on nothing else. This is
    /// what turns "the set is `Bidi_Control=Yes`" from a claim into a
    /// fact, and it is what would catch a well-meant widening to the
    /// whole `Cf` category — the widening that breaks emoji ZWJ
    /// sequences, Persian ZWNJ text, and `wire_encoding.json`'s
    /// `accept_title_line_separator_not_escaped`.
    @Test("no scalar outside the twelve is ever a bidi control — all of U+0000...U+10FFFF, exhaustively")
    func nothingOutsideTheTwelveIsABidiControl() {
        let members = Set(Self.bidiControls)
        var wrong: [UInt32] = []
        for value in UInt32(0)...0x10FFFF where !(0xD800...0xDFFF).contains(value) {
            guard let scalar = Unicode.Scalar(value) else { continue }
            if WireTextValidation.hasBidiControl(String(scalar)) != members.contains(value) {
                wrong.append(value)
            }
        }
        #expect(
            wrong.isEmpty,
            "hasBidiControl disagrees with the twelve at: \(wrong.map { String(format: "U+%04X", $0) })"
        )
    }

    /// The three named exclusions, stated as tests so a future widening
    /// has to delete an assertion rather than merely edit a comment.
    @Test("the scalars deliberately NOT in the set")
    func deliberateExclusions() {
        // Zl/Zp: pinned ACCEPTED in a proposal title by
        // `wire_encoding.json`'s accept_title_line_separator_not_escaped.
        #expect(!WireTextValidation.hasBidiControl("a\u{2028}b"), "U+2028 LINE SEPARATOR")
        #expect(!WireTextValidation.hasBidiControl("a\u{2029}b"), "U+2029 PARAGRAPH SEPARATOR")
        // Cf members that are not bidi controls: ZWJ carries every
        // multi-person emoji, ZWNJ carries ordinary Persian/Arabic/Indic.
        #expect(!WireTextValidation.hasBidiControl("\u{1F469}\u{200D}\u{1F467}"), "U+200D ZWJ")
        #expect(!WireTextValidation.hasBidiControl("\u{200C}"), "U+200C ZWNJ")
        // U+FEFF is content to this package's trim set (§9.8) and is not
        // a bidi control either.
        #expect(!WireTextValidation.hasBidiControl("\u{FEFF}"), "U+FEFF")
        // C1 controls are a KNOWN DELTA, not part of this rule: U+0085
        // NEL is both a C1 control and a §9.8 trim-set member, and
        // `wire_encoding.json`'s reject_ask_next_line_only_text pins an
        // ask of one U+0085 as thread_text_EMPTY. Making it a control
        // character here would flip that vector's reason string in every
        // port.
        #expect(!WireTextValidation.hasASCIIControl("\u{0085}"), "U+0085 NEL is NOT an ASCII control")
        #expect(!WireTextValidation.hasDisallowedControl("\u{0085}"), "U+0085 NEL reaches the emptiness check")
        #expect(!WireTextValidation.hasDisallowedControl("\u{009F}"), "C1 controls are a known delta, not this rule")
    }

    /// `hasASCIIControl` is `< 0x20 || == 0x7F`, exhaustively.
    @Test("hasASCIIControl is exactly U+0000...U+001F plus U+007F, over the whole scalar space")
    func asciiControlSetIsUnchanged() {
        var wrong: [UInt32] = []
        for value in UInt32(0)...0x10FFFF where !(0xD800...0xDFFF).contains(value) {
            guard let scalar = Unicode.Scalar(value) else { continue }
            let expected = value < 0x20 || value == 0x7F
            if WireTextValidation.hasASCIIControl(String(scalar)) != expected {
                wrong.append(value)
            }
        }
        #expect(wrong.isEmpty, "hasASCIIControl disagrees at: \(wrong.map { String(format: "U+%04X", $0) })")
    }

    @Test("the union is exactly the two halves, and an ordinary string passes both")
    func unionIsTheTwoHalves() {
        #expect(!WireTextValidation.hasDisallowedControl("Оля 😀 — Meet Us"))
        #expect(WireTextValidation.hasDisallowedControl("before\u{0007}after"))
        #expect(WireTextValidation.hasDisallowedControl("before\u{202E}after"))
        #expect(!WireTextValidation.hasDisallowedControl(""))
    }
}
