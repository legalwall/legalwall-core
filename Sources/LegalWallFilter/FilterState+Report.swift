// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

// MARK: Counting

extension FilterState {
    /// A connection let through, and why; `by: -1` takes back one refused after all.
    func record(_ reason: Policy.Reason, by n: Int = 1) {
        lock.withLock { counts[reason.rawValue, default: 0] += n }
    }

    /// A connection blocked, or one that would have been. The blocked ones go to the 30-day log too.
    func record(_ event: FilterEvent) {
        if event.blocked { BlockLog.shared.append(event) }
        lock.withLock {
            counts[event.blocked ? "blocked" : "wouldBlock", default: 0] += 1
            if let i = events.lastIndex(where: { $0.target == event.target && $0.app == event.app && $0.blocked == event.blocked
                                                 && $0.why == event.why }),
               event.time.timeIntervalSince(events[i].time) < 60 {
                var e = events.remove(at: i)
                e.time = event.time
                e.count += 1
                events.append(e)
            } else {
                events.append(event)
                if events.count > 100 { events.removeFirst(events.count - 100) }
            }
        }
    }

    public func clearEvents() {
        BlockLog.shared.clear()
        LookedUpNames.shared.clear()
        lock.withLock {
            events.removeAll()
            counts["blocked"] = 0
            counts["wouldBlock"] = 0
        }
    }
}

// MARK: Report

extension FilterState {
    /// What the filter reports to the app.
    public struct Report: Sendable {
        public var mode: Policy.Mode
        /// When the mode changes back by itself; nil when it won't.
        public var revertAt: Date?
        /// The entries of the list that decides now: the black list in black list mode.
        public var listEntries: Int
        /// Where traffic to the internet goes right now, and whether that is a tunnel.
        public var route: String?
        public var tunnelUp: Bool
        /// The tunnel carried an answer back (`FilterState.tunnelAnswered`): it works, not only stands.
        /// Nil with routes by the black list while nothing went into it (`FilterState.triedTunnel`).
        public var tunnelWorks: Bool?
        /// The tunnel takes only one half of the internet (`RouteProbe.tunnelTakesHalf`).
        public var partialTunnel = false
        /// Connections since the filter started: by why they were let through (`Policy.Reason`), and
        /// "blocked" / "wouldBlock".
        public var counts: [String: Int]
        public var recent: [FilterEvent]
        public var startedAt: Date
        /// The lists close (`waits`): a secure connection is chosen, or the black list needs none.
        /// Until then the white list closes nothing (`Policy.listWaits`); what is closed always is.
        public var armed: Bool
        /// Lookups go past the secure connection while it is up, and the lists refuse them: its
        /// program leaves them to the device's network (`refusedLookupPast`).
        public var lookupsPast: Bool
        /// The installed apps have been looked through for programs of the secure connection
        /// (`ClientScan.done`): until then the search goes on.
        public var programsSearched: Bool
        /// Connections blocked today, from the log.
        public var blockedToday: Int
        /// The programs of the secure connection found and not answered about, oldest first.
        public var proposedApps: [String]
        /// Of those, the ones found by their connections and held back by the lists now, latest first.
        public var connectingApps: [String]
        /// The content filter is on. The extension may answer while it is turned off in System
        /// Settings: macOS may keep its process running.
        public var filtering: Bool
        /// Programs that resolve sites on their own and hide the names, whose connections past the
        /// secure connection are blocked (`blockedHiddenName`), latest first.
        public var ownLookups: [String]
        /// Programs whose sites Always Blocked couldn't tell (`unseenByClosed`), latest first.
        public var closedUnseen: [String] = []
        /// macOS refused the last system rules, not for their number (`RuleLimit`): the rules in force
        /// stay, the UDP the tunnel guard would cover is refused meanwhile, and the user is told.
        public var rulesFailed: Bool
        /// The network's sign-in page was blocked while its window was open (`NetworkSignIn`).
        public var signInBlocked = false
        /// The allowed VPN client holding the system's proxy in force: the secure connection works
        /// through it (`ProxyWatch`).
        public var proxyClient: String?
        /// Why connections through a proxy aren't checked: "autoConfig" (a file of automatic
        /// setup), "unseen" (macOS doesn't hand the filter the loopback).
        public var proxyUnchecked: String?
        /// The program holding a proxy on this device, not a VPN client.
        public var proxyOwner: String?
        /// Connections went through a proxy on another device lately, judged as direct.
        public var proxyElsewhere = false
        /// A secure connection is chosen (`chosen`): a program of it allowed, or macOS's own VPN
        /// seen. Without one, there is none to drop.
        public var chosen = false
    }

    /// The content filter started (its first rules applied) or stopped.
    func setFiltering(_ on: Bool) { lock.withLock { filtering = on } }

    /// The system rules came into force, or macOS refused them.
    func setRulesFailed(_ failed: Bool) { lock.withLock { rulesFailed = failed } }

    public func report() -> Report {
        // Any address the internet is reached at; nothing is sent.
        let route = RouteProbe.defaultRoute()
        let tunnelUp = route.map(RouteProbe.isTunnel) ?? false
        if tunnelUp { sawTunnel() }
        let blockedToday = BlockLog.shared.today()
        let current = currentPolicy
        var report = lock.withLock {
            let entries = current.listMode == .blocklist ? current.blockList.count : current.list.count
            let proposed = (memory.proposedClients ?? [:]).sorted { $0.value < $1.value }.map(\.key)
            return Report(mode: config.mode, revertAt: revertAt, listEntries: entries, route: route, tunnelUp: tunnelUp,
                          counts: counts, recent: Array(events.suffix(50)), startedAt: startedAt, armed: !waits,
                          lookupsPast: tunnelUp && config.checkLookups && lookupsPastAt.filter { -$0.timeIntervalSinceNow <= 120 }.count >= 3,
                          programsSearched: ClientScan.done,
                          blockedToday: blockedToday, proposedApps: proposed,
                          connectingApps: proposed.filter { memory.connectingClients?.contains($0) == true }
                              .sorted { (heldAt[$0] ?? .distantPast) > (heldAt[$1] ?? .distantPast) },
                          filtering: filtering,
                          ownLookups: hiddenBlockedAt.filter { -$0.value.timeIntervalSinceNow <= Self.hiddenBlockedFor }
                              .sorted { $0.value > $1.value }.map(\.key),
                          rulesFailed: rulesFailed)
        }
        report.closedUnseen = lock.withLock {
            unseenByClosedAt.filter { -$0.value.timeIntervalSinceNow <= Self.hiddenBlockedFor }.sorted { $0.value > $1.value }.map(\.key)
        }
        report.signInBlocked = signInBlockedNow()
        report.chosen = lock.withLock { chosen }
        report.partialTunnel = tunnelUp && RouteProbe.tunnelTakesHalf
        // No tunnel, or a new one: it waits for an answer of its own. With routes by the black list
        // only the sites on it go there: while nothing has, nothing is known of it. Elsewhere almost
        // everything goes there, and a tunnel no answer came back through is a silent one.
        let idles = FilterEnvironment.addOn?.readsAnswers == true && current.listMode == .blocklist
        report.tunnelWorks = lock.withLock { () -> Bool? in
            if !tunnelUp || answeredTunnel != route { answeredTunnel = nil }
            if !tunnelUp || triedTunnel != route { triedTunnel = nil }
            if answeredTunnel != nil { return true }
            return idles && triedTunnel == nil ? nil : false
        }
        let proxies = ProxyWatch.shared.state()
        report.proxyClient = proxies.client
        report.proxyUnchecked = proxies.unchecked
        report.proxyOwner = proxies.owner
        report.proxyElsewhere = proxies.elsewhere
        return report
    }

    /// An answer came back through `tunnel`: it carries traffic (`Report.tunnelWorks`).
    func tunnelAnswered(through tunnel: String) {
        let first = lock.withLock { () -> Bool in
            defer { answeredTunnel = tunnel }
            return answeredTunnel != tunnel
        }
        if first { FilterLog.main.notice("first answer through the tunnel") }
    }

    /// A connection went into `tunnel`, followed for its answer (`Report.tunnelWorks`).
    func tunnelTried(through tunnel: String) {
        lock.withLock { triedTunnel = tunnel }
    }

    /// Connections into `tunnel` are read for its first answer until one comes.
    func awaitsAnswer(through tunnel: String) -> Bool { lock.withLock { answeredTunnel != tunnel } }
}
