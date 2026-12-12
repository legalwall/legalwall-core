// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter

final class FlowTableTests: XCTestCase {
    /// Full, the table lets go of the stale entries first, and of the older half only if none is.
    func testBoundedWithoutDroppingLiveFlows() {
        var table = FlowTable<Int>(most: 4, stale: 60)
        let ids = (0..<6).map { _ in UUID() }
        table.insert(0, for: ids[0], at: 0)
        for i in 1..<4 { table.insert(i, for: ids[i], at: 100) }
        table.insert(4, for: ids[4], at: 110)
        XCTAssertNil(table[ids[0]], "stale: let go")
        XCTAssertEqual((1..<5).compactMap { table[ids[$0]] }, [1, 2, 3, 4], "live: kept")
        table.insert(5, for: ids[5], at: 120)
        XCTAssertEqual(table.count, 3, "none stale: the older half let go, the new one in")
        XCTAssertEqual(table[ids[5]], 5)
        XCTAssertEqual(table[ids[4]], 4)
        XCTAssertEqual(table.removeValue(forKey: ids[4]), 4)
        table[ids[5]] = nil
        XCTAssertEqual(table.count, 1)
    }

    /// With no room, a live entry is never let go: the new one is refused instead.
    func testInsertIfRoomKeepsLiveFlows() {
        var table = FlowTable<Int>(most: 2, stale: 60)
        let ids = (0..<4).map { _ in UUID() }
        XCTAssertTrue(table.insertIfRoom(0, for: ids[0], at: 0))
        XCTAssertTrue(table.insertIfRoom(1, for: ids[1], at: 100))
        XCTAssertTrue(table.insertIfRoom(2, for: ids[2], at: 110), "the stale one made room")
        XCTAssertNil(table[ids[0]])
        XCTAssertFalse(table.insertIfRoom(3, for: ids[3], at: 120), "both live: refused")
        XCTAssertEqual([1, 2].compactMap { table[ids[$0]] }, [1, 2])
        XCTAssertTrue(table.insertIfRoom(5, for: ids[1], at: 120), "one already in: updated")
        XCTAssertEqual(table[ids[1]], 5)
    }
}
