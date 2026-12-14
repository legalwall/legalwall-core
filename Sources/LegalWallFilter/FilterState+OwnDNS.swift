// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// Programs with a DNS of their own (DNS over HTTPS in a browser): the sites they reach can't be
/// told where the name is hidden. One is found by its connections, and counts as such until it is
/// seen asking the system's DNS again (`askedSystem`), through restarts of the filter too. While it
/// isn't running, or made no such connection for ten minutes, the menu doesn't say so
/// (`Report.ownDNSKept`), and no end of it is told.
extension FilterState {
    /// Records a blocked connection that hid its site's name (ECH) at an address no system lookup
    /// was for: its program resolves names on its own (`Report.ownLookups`).
    func blockedHiddenName(program: String?, pid: Int32?) {
        noteOwnDNS(program, pid: pid, seen: \.hiddenBlockedAt, saved: \.hiddenBlocked)
    }

    /// Records a program whose connection Always Blocked couldn't judge: its name hidden (ECH) or
    /// not given (QUIC), at an address no system lookup was for (`Report.closedUnseen`).
    func unseenByClosed(program: String?, pid: Int32?) {
        noteOwnDNS(program, pid: pid, seen: \.unseenByClosedAt, saved: \.unseenByClosed)
    }

    private func noteOwnDNS(_ program: String?, pid: Int32?, seen: ReferenceWritableKeyPath<FilterState, [String: Date]>,
                            saved: WritableKeyPath<Memory, [String: Date]?>) {
        guard let program else { return }
        let save = lock.withLock { () -> Bool in
            self[keyPath: seen][program] = Date()
            ownDNSProcess[program] = pid
            systemAsked[program] = nil
            // Its connections come many a second: written when new, then once a minute.
            if let last = memory[keyPath: saved]?[program], -last.timeIntervalSinceNow <= 60 { return false }
            memory[keyPath: saved] = self[keyPath: seen]
            return true
        }
        if save { saveMemory() }
    }

    /// A program asked the system's DNS for `name`, and the filter let it: one that had a DNS of its
    /// own, and goes on asking the system's (`SystemAsked`), has it no more.
    func askedSystem(program: String?, name: String?) {
        guard let program, let name,
              lock.withLock({ hiddenBlockedAt[program] != nil || unseenByClosedAt[program] != nil }) else { return }
        // The secure connection is down: the program's own DNS may be out of reach, and it asks the
        // system's only until it is back.
        let down = lock.withLock { chosen } && !RouteProbe.defaultIsTunnel
        let ended = lock.withLock { () -> Bool in
            guard !down else { systemAsked[program] = nil; return false }
            guard systemAsked[program, default: SystemAsked()].asked(name, at: Date()) else { return false }
            systemAsked[program] = nil
            ownDNSProcess[program] = nil
            hiddenBlockedAt[program] = nil
            unseenByClosedAt[program] = nil
            memory.hiddenBlocked?[program] = nil
            memory.unseenByClosed?[program] = nil
            return true
        }
        guard ended else { return }
        FilterLog.main.notice("\(program, privacy: .public): asks the system's DNS again")
        saveMemory()
    }

    /// What the report says of the programs with a DNS of their own. Under `lock`.
    func ownDNSReport(now: Date = Date()) -> (blocked: [String], unseen: [String], kept: [String]) {
        func shown(_ seen: [String: Date]) -> [String] {
            seen.filter { now.timeIntervalSince($0.value) <= Self.ownDNSShownFor && ownDNSProcess[$0.key].map(Self.isRunning) != false }
                .sorted { $0.value > $1.value }.map(\.key)
        }
        let blocked = shown(hiddenBlockedAt), unseen = shown(unseenByClosedAt)
        let all = Set(hiddenBlockedAt.keys).union(unseenByClosedAt.keys)
        return (blocked, unseen, all.subtracting(blocked).subtracting(unseen).sorted())
    }

    /// How long after its last such connection a running program is still told about.
    static let ownDNSShownFor: TimeInterval = 600

    /// Not told (a sandboxed extension may be refused the question): taken for running.
    static func isRunning(_ pid: Int32) -> Bool { kill(pid, 0) == 0 || errno != ESRCH }

    /// How a program with a DNS of its own asks the system's: three names over twenty seconds, with
    /// no minute without a question, and no connection of the first kind between (`noteOwnDNS`). A
    /// browser asks it now and then with its own DNS on as well: for the name of that DNS's server,
    /// and for a moment after the network changes.
    struct SystemAsked {
        private var since = Date.distantPast
        private var last = Date.distantPast
        private var names: Set<String> = []

        /// Returns whether that is enough.
        mutating func asked(_ name: String, at now: Date) -> Bool {
            if now.timeIntervalSince(last) > 60 { (since, names) = (now, []) }
            last = now
            if names.count < 3 { names.insert(name.lowercased()) }
            return names.count >= 3 && now.timeIntervalSince(since) >= 20
        }
    }
}
