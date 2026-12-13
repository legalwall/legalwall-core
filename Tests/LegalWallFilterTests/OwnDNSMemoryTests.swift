// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter

/// A program's own DNS is kept through a restart of the filter (`Memory.hiddenBlocked`,
/// `unseenByClosed`), and written at most once a minute while it goes on.
final class OwnDNSMemoryTests: XCTestCase {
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

    func testWrittenOncePerMinute() {
        XCTAssertTrue(FilterState.ownDNSWorthSaving(nil))
        XCTAssertFalse(FilterState.ownDNSWorthSaving(Date()))
        XCTAssertFalse(FilterState.ownDNSWorthSaving(Date(timeIntervalSinceNow: -30)))
        XCTAssertTrue(FilterState.ownDNSWorthSaving(Date(timeIntervalSinceNow: -61)))
    }
}
