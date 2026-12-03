// DaywardKitTests.swift
// DaywardKitTests
//
// Deliberately narrow: this pins the package version symbol and the
// DaywardTaskState wire vocabulary (including the exact "input_required"
// snake_case string, since that's the MCP-Tasks-compatible contract) plus
// the terminal-state truth table.

import Foundation
import Testing
@testable import DaywardKit

@Suite("DaywardKitInfo")
struct DaywardKitInfoTests {
    @Test("version is the release being shipped")
    func versionIsTheRelease() {
        #expect(DaywardKitInfo.version == "0.7.0")
    }
}

@Suite("DaywardTaskState")
struct DaywardTaskStateTests {
    @Test(
        "round-trips through Codable with the exact wire string",
        arguments: [
            (DaywardTaskState.working, "\"working\""),
            (DaywardTaskState.inputRequired, "\"input_required\""),
            (DaywardTaskState.completed, "\"completed\""),
            (DaywardTaskState.failed, "\"failed\""),
            (DaywardTaskState.cancelled, "\"cancelled\"")
        ]
    )
    func roundTripsWithExactWireString(state: DaywardTaskState, wireString: String) throws {
        let encoder = JSONEncoder()
        let data = try encoder.encode(state)
        let encoded = String(decoding: data, as: UTF8.self)
        #expect(encoded == wireString)

        let decoder = JSONDecoder()
        let decoded = try decoder.decode(DaywardTaskState.self, from: data)
        #expect(decoded == state)
    }

    @Test("every case is covered by CaseIterable")
    func allCasesCovered() {
        #expect(DaywardTaskState.allCases.count == 5)
    }

    @Test(
        "isTerminal truth table",
        arguments: [
            (DaywardTaskState.working, false),
            (DaywardTaskState.inputRequired, false),
            (DaywardTaskState.completed, true),
            (DaywardTaskState.failed, true),
            (DaywardTaskState.cancelled, true)
        ]
    )
    func isTerminalTruthTable(state: DaywardTaskState, expected: Bool) {
        #expect(state.isTerminal == expected)
    }
}
