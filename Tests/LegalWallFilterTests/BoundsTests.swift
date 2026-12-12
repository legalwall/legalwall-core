// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// What the filter keeps stays within bounds, whatever comes: the block log on the disk, the
/// identities of the programs in memory.
final class BoundsTests: FilterTestCase {
    /// A day's file past its size keeps its newest records, within half of it.
    func testADaysFileKeepsItsNewestRecords() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let most = 64 << 10
        let log = BlockLog(folder: folder, mostPerDay: most)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        let count = 2_000
        XCTAssertEqual(log.today(), 0)
        for i in 0..<count {
            log.append(FilterEvent(time: noon.addingTimeInterval(Double(i)), host: "site\(i).example", ip: nil, port: "443",
                                   app: "com.example.app", blocked: true))
        }
        let records = log.records(limit: count)
        let files = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.fileSizeKey])
        XCTAssertEqual(files.count, 1)
        let size = try XCTUnwrap(files.first?.resourceValues(forKeys: [.fileSizeKey]).fileSize)
        XCTAssertLessThanOrEqual(size, most)
        XCTAssertEqual(records.first?.host, "site\(count - 1).example", "the newest stays")
        XCTAssertFalse(records.contains { $0.host == "site0.example" }, "the oldest went")
        XCTAssertGreaterThan(records.count, 100)
        XCTAssertEqual(log.today(), count, "the day's count stays whole")
    }

    /// Repeats merge into one record only for the same reason: a connection refused for want of room
    /// isn't told under another one's reason.
    func testRepeatsMergeOnlyForTheSameReason() {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let log = BlockLog(folder: folder)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        var plain = FilterEvent(time: noon, host: nil, ip: "198.18.0.1", port: "19999", app: "com.example.app", blocked: true)
        plain.listMode = "allowlist"
        var room = plain
        room.time = noon.addingTimeInterval(1)
        room.noRoom = true
        var again = plain
        again.time = noon.addingTimeInterval(2)
        for e in [plain, room, again, room] { log.append(e) }
        let records = log.records(limit: 10)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(records.first { $0.noRoom == true }?.count, 2)
        XCTAssertEqual(records.first { $0.noRoom != true }?.count, 2)
    }

    /// Blocks of one site by one program for an address closed always and by the lists merge apart,
    /// on the disk and in the menu's recent blocks, each with its own explanation (`FilterEvent.closed`).
    func testClosedAndListBlocksMergeApart() {
        FilterTestSetup.once()
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let log = BlockLog(folder: folder)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        let site = "closed-\(UUID().uuidString.lowercased()).example"
        let address = FilterEvent(time: noon, host: site, ip: nil, port: "443", app: "com.example.browser", blocked: true,
                                  listMode: "allowlist")
        var closed = address
        closed.time = noon.addingTimeInterval(1)
        closed.closed = true
        var again = address
        again.time = noon.addingTimeInterval(2)
        for e in [address, closed, again, closed] { log.append(e) }
        let records = log.records(limit: 10)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(records.first { $0.closed == true }?.count, 2)
        XCTAssertEqual(records.first { $0.closed != true }?.count, 2)

        // The menu's recent blocks (`FilterState.record`), kept apart the same way.
        let state = FilterState.shared
        let now = Date()
        for var e in [address, closed, again] {
            e.time = now
            state.record(e)
        }
        let recent = state.lock.withLock { state.events.filter { $0.target == site } }
        XCTAssertEqual(recent.count, 2)
        XCTAssertEqual(recent.first { $0.closed == true }?.count, 1)
        XCTAssertEqual(recent.first { $0.closed != true }?.count, 2)
    }

    /// The newest records come from the newest days, read back only as far as needed.
    func testRecordsNewestFirstAcrossDays() {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let log = BlockLog(folder: folder)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        let days = (0..<3).map { noon.addingTimeInterval(Double(-$0) * 86400) }
        for (i, day) in days.reversed().enumerated() {
            log.append(FilterEvent(time: day, host: "site\(i).example", ip: nil, port: "443", app: "com.example.app", blocked: true))
        }
        XCTAssertEqual(log.records(limit: 1).map(\.target), ["site2.example"])
        XCTAssertEqual(log.records(limit: 10).map(\.target), ["site2.example", "site1.example", "site0.example"])
        XCTAssertEqual(log.latest(limit: 2).map(\.target), ["site1.example", "site2.example"])
    }

    /// Without a folder nothing is written, and nothing waits for ever either.
    func testNoFolderNothingKept() {
        let log = BlockLog(folder: nil)
        for i in 0..<500 {
            log.append(FilterEvent(time: Date(), host: "site\(i).example", ip: nil, port: "443", app: nil, blocked: true))
        }
        XCTAssertTrue(log.records(limit: 10).isEmpty)
    }

    /// Full, the identities of the processes that exited go first: those still running stay, with
    /// no need to read them again.
    func testIdentitiesOfExitedProcessesGoFirst() {
        let cache = AppIdentity.Cache(running: { $0 == 7 })
        let running = UInt64(7) << 32 | 3
        cache.put(running, AppIdentity(token: nil), for: nil)
        for pid in 100..<(100 + AppIdentity.Cache.most) { cache.put(UInt64(pid) << 32, AppIdentity(token: nil), for: nil) }
        XCTAssertEqual(cache.count, AppIdentity.Cache.most + 1)
        cache.put(UInt64(99) << 32, AppIdentity(token: nil), for: nil)
        XCTAssertNotNil(cache.get(running), "still running: kept")
        XCTAssertEqual(cache.count, 2)
    }

    func testEmptiedWhenMostStillRun() {
        let cache = AppIdentity.Cache(running: { _ in true })
        for pid in 100...(100 + AppIdentity.Cache.most) { cache.put(UInt64(pid) << 32, AppIdentity(token: nil), for: nil) }
        cache.put(UInt64(99) << 32, AppIdentity(token: nil), for: nil)
        XCTAssertEqual(cache.count, 1)
    }

    /// The real check: this process runs, a number no process can have doesn't.
    func testRunningProcessesTold() {
        let cache = AppIdentity.Cache()
        let me = UInt64(UInt32(getpid())) << 32
        cache.put(me, AppIdentity(token: nil), for: nil)
        for pid in 1_000_000..<(1_000_000 + AppIdentity.Cache.most) { cache.put(UInt64(pid) << 32, AppIdentity(token: nil), for: nil) }
        cache.put(UInt64(999_999) << 32, AppIdentity(token: nil), for: nil)
        XCTAssertNotNil(cache.get(me))
        XCTAssertEqual(cache.count, 2)
    }
}
