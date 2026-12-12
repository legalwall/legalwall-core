// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// Connections of a program the user is being asked about, paused instead of dropped until the
/// answer comes: a VPN client whose first socket was closed may never open another. Once answered,
/// or after `longest`, each is judged anew. Past `most` / `mostPerProgram` the rest are dropped.
final class AnswerWait: @unchecked Sendable {
    static let shared = AnswerWait()

    /// After this a held connection is judged as if no answer came.
    static let longest: TimeInterval = 120
    static let mostPerProgram = 16
    static let most = 64

    struct Held {
        let id: Int
        let program: String
        let since: TimeInterval
        /// Still no answer that settles it.
        let waiting: @Sendable () -> Bool
        /// Judges it and lets it go. Called once, possibly right after it was held, so it must not
        /// resume the flow before its pause verdict is returned.
        let settle: @Sendable () -> Void
    }

    private let lock = NSLock()
    private var held: [Held] = []
    private var lastID = 0

    /// False when there is no room left and the connection is to be dropped.
    func hold(_ program: String, at now: TimeInterval = ProcessInfo.processInfo.systemUptime,
              waiting: @escaping @Sendable () -> Bool, settle: @escaping @Sendable () -> Void) -> Bool {
        let room = lock.withLock { () -> Bool in
            guard held.count < Self.most, held.filter({ $0.program == program }).count < Self.mostPerProgram else { return false }
            lastID += 1
            held.append(Held(id: lastID, program: program, since: now, waiting: waiting, settle: settle))
            return true
        }
        if room {
            DispatchQueue.global().asyncAfter(deadline: .now() + Self.longest + 0.1) { [weak self] in self?.expire() }
        }
        return room
    }

    /// After an answer, or when blocking stops: lets go of the connections now settled.
    func recheck() {
        // Outside the lock: `waiting` takes the filter state's own lock.
        let answered = Set(lock.withLock { held }.filter { !$0.waiting() }.map(\.id))
        let ready = lock.withLock { () -> [Held] in
            let ready = held.filter { answered.contains($0.id) }
            held.removeAll { answered.contains($0.id) }
            return ready
        }
        for h in ready { h.settle() }
    }

    /// Lets go of connections held for `longest`, answered or not.
    func expire(at now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        let old = lock.withLock { () -> [Held] in
            let old = held.filter { now - $0.since >= Self.longest }
            held.removeAll { now - $0.since >= Self.longest }
            return old
        }
        for h in old { h.settle() }
    }

    var count: Int { lock.withLock { held.count } }
}
