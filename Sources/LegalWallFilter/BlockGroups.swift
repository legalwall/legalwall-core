// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// A day's file of the log, as long as it was when listed: later lines are left for the next time.
struct BlockFile {
    let url: URL
    let size: Int

    func read(from: Int) -> Data? {
        guard from < size, let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard (try? handle.seek(toOffset: UInt64(from))) != nil else { return nil }
        return try? handle.read(upToCount: size - from)
    }

    /// Files read side by side.
    static let atOnce = 8

    /// `work` on each file, several at once; the results in the files' order.
    static func each<T>(_ files: ArraySlice<BlockFile>, _ work: (Int, BlockFile) -> T) -> [T] {
        var results = [T?](repeating: nil, count: files.count)
        results.withUnsafeMutableBufferPointer { results in
            // Each iteration writes its own element.
            nonisolated(unsafe) let results = results, work = work
            DispatchQueue.concurrentPerform(iterations: files.count) { i in
                autoreleasepool { results[i] = work(i, files[files.startIndex + i]) }
            }
        }
        return results.compactMap { $0 }
    }
}

/// The log's groups gathered from its files, which only grow: each is read on from where it ended.
struct BlockGroups {
    /// The log's (`BlockLog.edition`) when the gathering began.
    let edition: Int
    private var groups: [Key: BlockGroup] = [:]
    /// How far each file has been read.
    private var ends: [String: Int] = [:]

    private struct Key: Hashable {
        let target, app, why: String
        init(_ e: FilterEvent) { target = e.target; app = e.app ?? ""; why = e.why }
    }

    init(edition: Int) { self.edition = edition }

    /// Whether what was gathered still stands: no file gone (a day past the log's thirty) or cut.
    func holds(_ files: [BlockFile], edition: Int) -> Bool {
        guard edition == self.edition else { return false }
        let sizes = Dictionary(uniqueKeysWithValues: files.map { ($0.url.lastPathComponent, $0.size) })
        return ends.allSatisfy { name, end in sizes[name].map { $0 >= end } == true }
    }

    /// Reads on what the files, the oldest first, have gained: the first time, all of them.
    mutating func read(_ files: [BlockFile]) {
        let new = files.filter { $0.size > ends[$0.url.lastPathComponent] ?? 0 }
        // A few days at a time, so a month's own groups aren't all in memory before they are joined.
        for start in stride(from: 0, to: new.count, by: BlockFile.atOnce) {
            let part = new[start..<min(start + BlockFile.atOnce, new.count)]
            let from = part.map { ends[$0.url.lastPathComponent] ?? 0 }
            let days = BlockFile.each(part) { i, file in file.read(from: from[i]).map(Self.gather) ?? [:] }
            for day in days { add(day) }
            for file in part { ends[file.url.lastPathComponent] = file.size }
        }
    }

    private mutating func add(_ day: [Key: Day]) {
        for (key, d) in day {
            guard var g = groups[key] else {
                groups[key] = BlockGroup(latest: d.latest, records: d.records)
                continue
            }
            let count = g.latest.count + d.latest.count
            // The first block here within a minute of the last one before: one record.
            g.records += d.records - (d.first.timeIntervalSince(g.latest.time) < 60 ? 1 : 0)
            g.latest = d.latest
            g.latest.count = count
            groups[key] = g
        }
    }

    func latest(_ limit: Int) -> [BlockGroup] {
        Array(groups.values.sorted { $0.latest.time > $1.latest.time }.prefix(max(0, limit)))
    }

    /// What a part of a file holds of a group.
    private struct Day {
        var first: Date
        var latest: FilterEvent
        var records = 1
    }

    /// By the rule of `BlockLog.merged`: a block within a minute of the group's last is its repeat.
    private static func gather(_ data: Data) -> [Key: Day] {
        let decoder = JSONDecoder()
        var days: [Key: Day] = [:]
        for line in data.split(separator: 0x0A) {
            guard let e = try? decoder.decode(FilterEvent.self, from: line) else { continue }
            let key = Key(e)
            guard var d = days[key] else {
                days[key] = Day(first: e.time, latest: e)
                continue
            }
            let count = d.latest.count + e.count
            if e.time.timeIntervalSince(d.latest.time) >= 60 { d.records += 1 }
            d.latest = e
            d.latest.count = count
            days[key] = d
        }
        return days
    }
}
