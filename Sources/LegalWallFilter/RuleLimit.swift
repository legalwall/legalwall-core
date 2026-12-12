// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// How many system rules macOS takes in one update, learned rather than assumed (macOS 15 refuses a
/// whole update past 1000). With no refusal there is no limit; after one, updates aim between the
/// most taken and the fewest refused until the two are close, then at the most taken. A refusal of
/// no more than was taken, or no fewer than was refused, means the rules failed, not the count.
/// Refusals are forgotten after an hour. Only the VPN servers' and the guard's rules give way
/// (`FilterProvider.rules`); guarded sockets left without room are refused.
struct RuleLimit {
    private(set) var took = 0
    private(set) var refusedCount: Int?
    /// When it last refused rules for their number, by the uptime clock.
    private var refusedAt: TimeInterval = 0

    /// Gap at which the search settles on the most taken; a guarded port takes ten rules.
    static let close = 16
    static let forget: TimeInterval = 3600

    #if DEBUG
    /// On-device tests (app mode `rules-limit:N`): caps the rules as if macOS took no more.
    nonisolated(unsafe) static var testCeiling: Int?
    #endif

    /// The most rules to make now; nil: no limit.
    func most(at time: TimeInterval) -> Int? {
        var most: Int?
        if let refused = refusedCount, time - refusedAt < Self.forget {
            most = refused - took > Self.close ? (took + refused) / 2 : took
        }
        #if DEBUG
        if let ceiling = Self.testCeiling { most = min(most ?? ceiling, ceiling) }
        #endif
        return most
    }

    /// macOS took this many.
    mutating func taken(_ count: Int) {
        took = max(took, count)
        if let refused = refusedCount, refused <= took { refusedCount = nil }
    }

    /// macOS refused this many: true if the refusal is for their number, so fewer are to be tried.
    mutating func refused(_ count: Int, at time: TimeInterval) -> Bool {
        let current = refusedCount.flatMap { time - refusedAt < Self.forget ? $0 : nil }
        guard count > took, current.map({ count < $0 }) ?? true else { return false }
        refusedCount = count
        refusedAt = time
        return true
    }
}
