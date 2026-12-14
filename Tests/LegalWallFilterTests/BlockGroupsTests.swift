// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// The log's groups add up to its records, however they are read: at once, or on from where the
/// files ended.
final class BlockGroupsTests: FilterTestCase {
    private var folder: URL!

    override func setUp() {
        super.setUp()
        folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: folder)
        super.tearDown()
    }

    private func block(_ host: String, _ time: Date, app: String? = "com.example.app") -> FilterEvent {
        var e = FilterEvent(time: time, host: host, ip: nil, port: "443", app: app, blocked: true)
        e.listMode = "allowlist"
        return e
    }

    /// The same groups from the records themselves.
    private func check(_ log: BlockLog, file: StaticString = #filePath, line: UInt = #line) {
        let groups = log.groups(limit: .max)
        let records = log.records(limit: .max)
        XCTAssertEqual(groups.reduce(0) { $0 + $1.records }, records.count, "every record is in a group", file: file, line: line)
        XCTAssertEqual(groups.map(\.latest.time), groups.map(\.latest.time).sorted(by: >), "the latest first", file: file, line: line)
        for g in groups {
            let own = records.filter { $0.target == g.latest.target && $0.app == g.latest.app && $0.why == g.latest.why }
            XCTAssertEqual(g.records, own.count, g.latest.target, file: file, line: line)
            XCTAssertEqual(g.latest.count, own.reduce(0) { $0 + $1.count }, g.latest.target, file: file, line: line)
            XCTAssertEqual(g.latest.time, own.first?.time, g.latest.target, file: file, line: line)
            XCTAssertEqual(log.records(target: g.latest.target, app: g.latest.app, why: g.latest.why), own, file: file, line: line)
        }
    }

    func testGroupsHoldTheRecordsOfAllDays() {
        let log = BlockLog(folder: folder)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        for day in (0..<4).reversed() {
            for i in 0..<6 {
                let time = noon.addingTimeInterval(Double(-day * 86400 + i * 45))
                log.append(block("a.example", time))
                log.append(block("b.example", time.addingTimeInterval(Double(i * 30)), app: i % 2 == 0 ? "com.example.other" : nil))
                _ = log.records(limit: 1)       // written out: no batch merges them all
            }
        }
        let groups = log.groups(limit: .max)
        XCTAssertEqual(groups.count, 3)
        XCTAssertEqual(groups.first { $0.latest.target == "a.example" }?.latest.count, 24)
        XCTAssertEqual(log.groups(limit: 2).count, 2)
        check(log)
    }

    /// Blocks after the first request are added to what was read, a repeat within a minute to its record.
    func testLaterBlocksAreReadOn() {
        let log = BlockLog(folder: folder)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        for (i, after) in [0.0, 20, 100, 130, 400].enumerated() {
            log.append(block("a.example", noon.addingTimeInterval(after)))
            if i % 2 == 1 { log.append(block("b.example", noon.addingTimeInterval(after + 1))) }
            check(log)
        }
        XCTAssertEqual(log.groups(limit: .max).first?.latest.target, "a.example")
    }

    /// Midnight between two repeats: one record, in the list and in its group.
    func testRepeatsAcrossMidnightAreOneRecord() {
        let log = BlockLog(folder: folder)
        let midnight = Calendar.current.startOfDay(for: Date())
        log.append(block("a.example", midnight.addingTimeInterval(-20)))
        log.append(block("a.example", midnight.addingTimeInterval(20)))
        XCTAssertEqual(log.groups(limit: .max).map(\.records), [1])
        check(log)
    }

    /// The log cleared, a day's file cut down, a day past the thirty gone: gathered anew.
    func testLostRecordsLeaveTheGroups() throws {
        let log = BlockLog(folder: folder, mostPerDay: 16 << 10)
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3600)
        log.append(block("old.example", noon.addingTimeInterval(-86400)))
        XCTAssertEqual(log.groups(limit: .max).count, 1)
        for i in 0..<400 {
            log.append(block("site\(i % 7).example", noon.addingTimeInterval(Double(i * 61))))
            if i % 50 == 0 { check(log) }
        }
        check(log)
        let old = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).min { $0.path < $1.path })
        try FileManager.default.removeItem(at: old)
        XCTAssertFalse(log.groups(limit: .max).contains { $0.latest.target == "old.example" })
        check(log)
        log.clear()
        XCTAssertTrue(log.groups(limit: .max).isEmpty)
        log.append(block("new.example", noon))
        XCTAssertEqual(log.groups(limit: .max).map(\.latest.target), ["new.example"])
    }
}
