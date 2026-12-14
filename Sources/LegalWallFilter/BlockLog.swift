// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// The blocked connections of the last 30 days, kept on disk: a file of JSON lines per day, in the
/// filter's folder. The app reads them for the Blocked Connections window; files older than 30 days
/// are deleted.
public final class BlockLog: @unchecked Sendable {
    public static let shared = BlockLog(folder: FilterState.folderURL?.appendingPathComponent("log"))
    public static let days = 30
    /// Maximum size of a day's file, some 40,000 records. Past it the older records go, down to half,
    /// so endless blocks don't fill the disk and the newest ones, shown first, stay. The day's count
    /// (`today`) stays whole; after a restart it is read from what is left in the file.
    static let mostPerDay = 8 << 20
    /// Most blocks waiting while they can't be written (files held for removal); past it the
    /// oldest go.
    static let mostWaiting = 5_000

    private let queue = DispatchQueue(label: "block-log")
    private let folder: URL?
    private let mostPerDay: Int
    private var handle: FileHandle?
    private var handleDay = ""
    /// Size of the open file.
    private var handleSize = 0
    private var pruned = ""
    /// Today's blocks, counted as they come; read from today's file once a day.
    private var countDay = ""
    private var count = 0
    /// Changes whenever files lose records (a day trimmed, the log cleared): what was read of them
    /// before no longer adds up.
    private var edition = 0
    /// The groups (`groups`), kept between requests and read on from where the files ended.
    private let grouping = DispatchQueue(label: "block-log-groups")
    private var gathered: BlockGroups?
    private var groupsAsked = Date.distantPast

    public convenience init(folder: URL?) {
        self.init(folder: folder, mostPerDay: Self.mostPerDay)
    }

    init(folder: URL?, mostPerDay: Int) {
        self.folder = folder
        self.mostPerDay = mostPerDay
        if let folder {
            FilterState.makeFolder(folder)
            FilterState.keepOutOfBackups(folder)
        }
    }

    /// The day a file is named by, in the device's time zone.
    private static func day(_ date: Date) -> String {
        let c = Calendar.current.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    /// Written every few seconds, not at each block: with the secure connection down, programs retry
    /// constantly and each try is a block. Repeats within a batch are one line with their count.
    public func append(_ event: FilterEvent) {
        queue.async { [self] in
            let day = Self.day(event.time)
            // LegalWall's own checks: in the log, not in the day's count.
            if day == countDay, event.own != true { count += event.count }
            if let i = waiting.lastIndex(where: { $0.target == event.target && $0.app == event.app && $0.why == event.why
                                                   && Self.day($0.time) == day }) {
                waiting[i].count += event.count
                waiting[i].time = event.time
            } else {
                waiting.append(event)
                // Not written for a while: the oldest go, a quarter at a time.
                if waiting.count > Self.mostWaiting { waiting.removeFirst(Self.mostWaiting / 4) }
            }
            if waiting.count == 1 { queue.asyncAfter(deadline: .now() + 5) { [self] in write() } }
            if waiting.count >= 200 { write() }
        }
    }

    /// Blocks not on disk yet; on `queue` only.
    private var waiting: [FilterEvent] = []

    private func write() {
        guard !waiting.isEmpty else { return }
        // Nowhere to keep them: none wait.
        guard let folder else { waiting = []; return }
        // LegalWall is being removed: the blocks wait.
        guard !FilterState.filesHeld else { return }
        let events = waiting
        waiting = []
        let encoder = JSONEncoder()
        for (day, group) in Dictionary(grouping: events, by: { Self.day($0.time) }).sorted(by: { $0.key < $1.key }) {
            var lines = Data()
            for e in group {
                guard let line = try? encoder.encode(e) else { continue }
                lines.append(line)
                lines.append(0x0A)
            }
            let file = folder.appendingPathComponent(day + ".jsonl")
            if day != handleDay {
                try? handle?.close()
                if !FileManager.default.fileExists(atPath: file.path) { FileManager.default.createFile(atPath: file.path, contents: nil) }
                handle = try? FileHandle(forWritingTo: file)
                handleSize = Int((try? handle?.seekToEnd()) ?? 0)
                handleDay = day
            }
            if let handle, (try? handle.write(contentsOf: lines)) != nil {
                handleSize += lines.count
                if handleSize > mostPerDay { trim(file) }
            }
            if pruned != day { prune(); pruned = day }
        }
    }

    /// Cuts a day's file past `mostPerDay` down to its newer half; it is reopened at the next write.
    private func trim(_ file: URL) {
        try? handle?.close()
        handle = nil
        handleDay = ""
        guard let data = try? Data(contentsOf: file), data.count > mostPerDay / 2 else { return }
        // From the first whole record within the newest half.
        let from = data.index(data.endIndex, offsetBy: -(mostPerDay / 2))
        guard let end = data[data.index(before: from)...].firstIndex(of: 0x0A) else { return }
        edition += 1
        try? data[data.index(after: end)...].write(to: file, options: .atomic)
    }

    /// Today's blocked connections for the menu, counted as they come so the app needn't read the
    /// log. LegalWall's own checks are not counted.
    public func today() -> Int {
        queue.sync {
            let day = Self.day(Date())
            if day != countDay {
                write()
                countDay = day
                count = 0
                if let file = folder?.appendingPathComponent(day + ".jsonl"), let data = try? Data(contentsOf: file) {
                    let decoder = JSONDecoder()
                    for line in data.split(separator: 0x0A) {
                        if let e = try? decoder.decode(FilterEvent.self, from: line), e.own != true { count += e.count }
                    }
                }
            }
            return count
        }
    }

    /// The records, newest first, with repeats merged (`merged`). At most `limit`: days are read
    /// from the newest back until there are enough.
    public func records(limit: Int) -> [FilterEvent] {
        let limit = max(0, limit)     // a negative count would trap in `suffix`
        return queue.sync { newest(limit, tail: nil).reversed() }
    }

    /// How much of a day's file's end `latest` reads: some 300 records.
    static let tail = 64 << 10

    /// The latest records, oldest first, merged; at most `limit`. Gives the menu its recent blocks
    /// after the filter restarts, consistent with today's count, which also comes from the files.
    /// Only the ends of the newest days' files are read.
    public func latest(limit: Int) -> [FilterEvent] {
        queue.sync { newest(limit, tail: Self.tail) }
    }

    /// The newest records merged, oldest first, at most `limit`; of each day's file only its last
    /// `tail` bytes if given. On `queue`.
    private func newest(_ limit: Int, tail: Int?) -> [FilterEvent] {
        write()
        guard let folder, let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { return [] }
        let decoder = JSONDecoder()
        var events: [FilterEvent] = []
        for name in names.filter({ $0.hasSuffix(".jsonl") }).sorted().reversed() {
            guard let handle = try? FileHandle(forReadingFrom: folder.appendingPathComponent(name)) else { continue }
            defer { try? handle.close() }
            let size = (try? handle.seekToEnd()) ?? 0
            let from = tail.map { size > UInt64($0) ? size - UInt64($0) : 0 } ?? 0
            guard (try? handle.seek(toOffset: from)) != nil, let data = try? handle.readToEnd() else { continue }
            var lines = data.split(separator: 0x0A)
            // The first line, cut by where the reading began, isn't whole.
            if from > 0, !lines.isEmpty { lines.removeFirst() }
            events = lines.compactMap { try? decoder.decode(FilterEvent.self, from: $0) } + events
            if Self.merged(events).count >= limit { break }
        }
        return Array(Self.merged(events).suffix(limit))
    }

    /// Merges repeats of a site by one program for one reason within a minute into one record with
    /// their count, as in the menu. Oldest first, in and out.
    static func merged(_ events: [FilterEvent]) -> [FilterEvent] {
        var merged: [FilterEvent] = []
        var latest: [String: Int] = [:]          // "target app why" → index in merged
        for e in events {
            let key = "\(e.target) \(e.app ?? "") \(e.why)"
            if let i = latest[key], e.time.timeIntervalSince(merged[i].time) < 60 {
                merged[i].time = e.time
                merged[i].count += e.count
            } else {
                latest[key] = merged.count
                merged.append(e)
            }
        }
        // A record takes the time of its latest repeat, so it may now be later than records after it.
        return merged.sorted { $0.time < $1.time }
    }

    // MARK: Groups

    /// The blocks of all the days, one group for each site, program and reason, the latest first; at
    /// most `limit`. The files are read outside the log's own queue, so a long log doesn't hold up
    /// the filter's status; what was read is kept for the next request for a while (`groupsKept`).
    public func groups(limit: Int) -> [BlockGroup] {
        grouping.sync {
            let (files, edition) = listing()
            var groups = gathered.flatMap { $0.holds(files, edition: edition) ? $0 : nil } ?? BlockGroups(edition: edition)
            groups.read(files)
            gathered = groups
            groupsAsked = Date()
            grouping.asyncAfter(deadline: .now() + Self.groupsKept) { [self] in
                if Date().timeIntervalSince(groupsAsked) >= Self.groupsKept - 1 { gathered = nil }
            }
            return groups.latest(limit)
        }
    }

    /// How long the groups stay in memory after the last request for them.
    static let groupsKept: TimeInterval = 60

    /// The records of one group, newest first, merged as in `records`.
    public func records(target: String, app: String?, why: String) -> [FilterEvent] {
        let name = Data(target.utf8)
        let days = BlockFile.each(listing().files[...]) { _, file -> [FilterEvent] in
            let decoder = JSONDecoder()
            return (file.read(from: 0) ?? Data()).split(separator: 0x0A).compactMap { line in
                // Only the lines that name the site are decoded: the log may be long.
                guard line.range(of: name) != nil, let e = try? decoder.decode(FilterEvent.self, from: line) else { return nil }
                return e.target == target && e.app == app && e.why == why ? e : nil
            }
        }
        let events = days.flatMap { $0 }
        return Self.merged(events).reversed()
    }

    /// The days' files as they are now, the oldest first, with everything waiting written to them.
    private func listing() -> (files: [BlockFile], edition: Int) {
        queue.sync {
            write()
            guard let folder, let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { return ([], edition) }
            let files = names.filter { $0.hasSuffix(".jsonl") }.sorted().map { name in
                let url = folder.appendingPathComponent(name)
                return BlockFile(url: url, size: (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? Int ?? 0)
            }
            return (files, edition)
        }
    }

    /// Closes the day's file before the files are taken off the disk (`FilterState.holdFiles`).
    func closeFile() {
        queue.sync {
            try? handle?.close()
            handle = nil
            handleDay = ""
        }
    }

    /// Writes what waits now: the files are back, or the filter stops (`wait`: before returning).
    func flush(wait: Bool = false) {
        if wait { queue.sync { write() } } else { queue.async { [self] in write() } }
    }

    public func clear() {
        queue.async { [self] in
            waiting = []
            try? handle?.close()
            handle = nil
            handleDay = ""
            countDay = Self.day(Date())
            count = 0
            edition += 1
            guard let folder, let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { return }
            for name in names { try? FileManager.default.removeItem(at: folder.appendingPathComponent(name)) }
        }
    }

    /// Deletes files older than `days`.
    private func prune() {
        guard let folder, let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path),
              let oldest = Calendar.current.date(byAdding: .day, value: -Self.days, to: Date()) else { return }
        let limit = Self.day(oldest)
        for name in names where name.hasSuffix(".jsonl") && String(name.prefix(10)) < limit {
            try? FileManager.default.removeItem(at: folder.appendingPathComponent(name))
        }
    }
}
