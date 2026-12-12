// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// The names the system's lookups gave each address, to tell the site of a connection whose first
/// bytes may hide it (`HostSniffer.hidesName`). Learned from the answers the filter reads and kept
/// across restarts, since macOS answers again from its cache, unseen, while an answer lives.
///
/// Bounded: two generations of at most `generation` addresses each, the older dropped when the newer
/// fills or is a week old; an address keeps its last `perAddress` names. So no name is kept much
/// longer than two weeks, and "Clear History…" clears them.
public final class LookedUpNames: @unchecked Sendable {
    public static let shared = LookedUpNames(file: FilterState.folderURL?.appendingPathComponent("looked-up-names.json"))
    static let generation = 8192
    static let perAddress = 8
    /// Minimum interval between saves.
    static let saveEvery: TimeInterval = 300
    /// How long a generation is the newer one.
    static let lifetime: TimeInterval = 7 * 86_400

    private let lock = NSLock()
    /// One write at a time, in order.
    private let saving = NSLock()
    private var newer: [String: [String]] = [:]
    private var older: [String: [String]] = [:]
    /// When each generation began.
    private var newerSince = Date()
    private var olderSince = Date()

    /// On disk: all names, older and newer merged, loaded as the older generation at the next start.
    private struct Saved: Codable {
        var since: Date
        var names: [String: [String]]
    }
    private let file: URL?
    private var savedAt = Date.distantPast
    private var unsaved = false

    init(file: URL?) {
        self.file = file
        guard let file, let data = try? Data(contentsOf: file) else { return }
        if let saved = try? JSONDecoder().decode(Saved.self, from: data) {
            (older, olderSince) = (saved.names, saved.since)
        } else if let saved = try? JSONDecoder().decode([String: [String]].self, from: data) {
            older = saved     // legacy format, without a date
        }
    }

    /// Under `lock`: rotates the generations once the newer one is a week old.
    private func age(_ now: Date) {
        // Two weeks at most, however often the filter restarts (a restart begins a newer one).
        if !older.isEmpty, now.timeIntervalSince(olderSince) > 2 * Self.lifetime {
            older = [:]
            unsaved = true
        }
        guard now.timeIntervalSince(newerSince) > Self.lifetime else { return }
        (older, olderSince) = (newer, newerSince)
        (newer, newerSince) = ([:], now)
        if now.timeIntervalSince(olderSince) > Self.lifetime { older = [:] }
        unsaved = true
    }

    /// Forgets every name ("Clear History…", with the record of connections).
    public func clear() {
        lock.withLock {
            (newer, older) = ([:], [:])
            (newerSince, olderSince) = (Date(), Date())
            unsaved = true
        }
        save()
    }

    /// The names, lowercased, the system's lookups gave `address` for; none if no such lookup was seen.
    public func names(of address: String) -> [String] {
        guard let a = NetworkSettings.canonical(address) else { return [] }
        return lock.withLock {
            age(Date())
            return newer[a] ?? older[a] ?? []
        }
    }

    /// Learns from a DNS answer: its addresses belong to the name asked, whatever CNAMEs lie between.
    public func learn(_ m: DNSMessage) {
        guard m.isResponse, let asked = m.name, !m.addresses.isEmpty else { return }
        remember(m.addresses, for: Policy.lookupName(asked))
    }

    /// Addresses found for `name` by the system's resolver, its answer perhaps unseen (from its cache).
    public func remember(_ addresses: [String], for name: String) {
        let name = name.lowercased()
        let save: Bool = lock.withLock {
            age(Date())
            for address in addresses {
                guard let a = NetworkSettings.canonical(address), !Policy.isLocal(a) else { continue }
                if let names = newer[a], names.last == name { continue }
                var names = newer[a] ?? older[a] ?? []
                names.removeAll { $0 == name }
                names.append(name)
                if names.count > Self.perAddress { names.removeFirst(names.count - Self.perAddress) }
                if newer[a] == nil, newer.count >= Self.generation {
                    (older, olderSince) = (newer, newerSince)
                    (newer, newerSince) = ([:], Date())
                }
                newer[a] = names
                unsaved = true
            }
            guard unsaved, -savedAt.timeIntervalSinceNow > Self.saveEvery else { return false }
            savedAt = Date()
            return true
        }
        if save { DispatchQueue.global(qos: .utility).async { self.save() } }
    }

    /// Writes the names if anything changed since the last save (also when the filter stops).
    /// Returns once written, waiting for a save already under way.
    public func save() {
        guard let file else { return }
        saving.withLock {
            let all: Saved? = lock.withLock {
                guard unsaved else { return nil }
                unsaved = false
                // Dated by the older generation's start when it is kept: none lives past its time.
                return Saved(since: older.isEmpty ? newerSince : olderSince, names: older.merging(newer) { $1 })
            }
            guard let all, let data = try? JSONEncoder().encode(all) else { return }
            FilterState.writeFile(data, to: file)
        }
    }
}
