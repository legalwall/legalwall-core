// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// Connections waiting for something of theirs (first bytes, a route), by flow. An entry goes when
/// its flow's bytes come or it closes; one macOS never reports would stay forever, so the table is
/// bounded: when full, entries waiting longer than `stale` go first, then, if still full, the older half.
struct FlowTable<Value> {
    private var entries: [UUID: (value: Value, since: TimeInterval)] = [:]
    let most: Int
    let stale: TimeInterval

    init(most: Int = 4096, stale: TimeInterval = 120) {
        self.most = most
        self.stale = stale
    }

    var count: Int { entries.count }

    subscript(id: UUID) -> Value? {
        get { entries[id]?.value }
        set {
            if let newValue { insert(newValue, for: id) } else { entries[id] = nil }
        }
    }

    @discardableResult
    mutating func removeValue(forKey id: UUID) -> Value? { entries.removeValue(forKey: id)?.value }

    mutating func insert(_ value: Value, for id: UUID, at now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        if entries[id] == nil, entries.count >= most {
            entries = entries.filter { now - $0.value.since < stale }
            if entries.count >= most {
                let keep = entries.sorted { $0.value.since > $1.value.since }.prefix(most / 2)
                entries = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
            }
        }
        entries[id] = (value, now)
    }

    /// Inserts only if stale entries make room; a live entry is never dropped. False when full:
    /// the caller handles the flow another way.
    mutating func insertIfRoom(_ value: Value, for id: UUID, at now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        if entries[id] == nil, entries.count >= most {
            entries = entries.filter { now - $0.value.since < stale }
            if entries.count >= most { return false }
        }
        entries[id] = (value, now)
        return true
    }
}
