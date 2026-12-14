// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter

/// A program's own DNS is kept through a restart of the filter (`Memory.hiddenBlocked`,
/// `unseenByClosed`), and ends once the program asks the system's again (`SystemAsked`).
final class OwnDNSTests: XCTestCase {
    func testKeptInTheMemoryFile() throws {
        var m = FilterState.Memory()
        let when = Date(timeIntervalSince1970: 1_797_000_000)
        m.hiddenBlocked = ["com.google.Chrome": when]
        m.unseenByClosed = ["org.mozilla.firefox": when]
        let back = try JSONDecoder().decode(FilterState.Memory.self, from: JSONEncoder().encode(m))
        XCTAssertEqual(back.hiddenBlocked, ["com.google.Chrome": when])
        XCTAssertEqual(back.unseenByClosed, ["org.mozilla.firefox": when])
    }

    func testAnEarlierFileWithoutThemStillReads() throws {
        let back = try JSONDecoder().decode(FilterState.Memory.self, from: Data(#"{"tunnelTeams":["X"]}"#.utf8))
        XCTAssertNil(back.hiddenBlocked)
        XCTAssertEqual(back.tunnelTeams, ["X"])
    }

    func testEndsOnceTheSystemIsAskedForAWhile() {
        var asked = FilterState.SystemAsked()
        let t = Date(timeIntervalSince1970: 1_797_000_000)
        XCTAssertFalse(asked.asked("a.example", at: t))
        XCTAssertFalse(asked.asked("b.example", at: t.addingTimeInterval(1)))
        XCTAssertFalse(asked.asked("c.example", at: t.addingTimeInterval(2)), "a burst after a network change")
        XCTAssertTrue(asked.asked("a.example", at: t.addingTimeInterval(25)))
    }

    func testOneNameNowAndThenIsNotEnough() {
        var asked = FilterState.SystemAsked()
        let t = Date(timeIntervalSince1970: 1_797_000_000)
        for i in 0..<20 { XCTAssertFalse(asked.asked("dns.example", at: t.addingTimeInterval(Double(i) * 10))) }
    }

    func testAMinuteOfSilenceBeginsAnew() {
        var asked = FilterState.SystemAsked()
        let t = Date(timeIntervalSince1970: 1_797_000_000)
        for (i, name) in ["a.example", "b.example", "c.example"].enumerated() {
            XCTAssertFalse(asked.asked(name, at: t.addingTimeInterval(Double(i))))
        }
        XCTAssertFalse(asked.asked("d.example", at: t.addingTimeInterval(70)))
    }
}
