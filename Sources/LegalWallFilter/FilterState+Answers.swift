// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

// MARK: The user's answers about the programs of the secure connection

extension FilterState {
    /// Whether a program the signs take for one of the secure connection (`signal`) goes past the
    /// lists: only once the user allowed it. Until answered it is proposed and the lists decide;
    /// ignored, it is an ordinary program. The app's own programs never are: they follow the lists.
    func letsClient(_ app: AppIdentity, signal: Bool) -> Bool {
        guard signal, !app.isOwn, let key = app.key else { return false }
        return propose(key, signer: app.signer, path: app.bundle == nil ? app.path : nil, outsideApp: app.bundle == nil, connecting: false) == .allowed
    }

    /// A lookup refused past the secure connection while it was up: its program doesn't carry the
    /// device's lookups, so the sites the lists keep to it don't open. A few within two minutes
    /// tell the user (`Report.lookupsPast`); one alone may be a program's own, bound to the
    /// device's network.
    func refusedLookupPast() {
        lock.withLock {
            lookupsPastAt.append(Date())
            lookupsPastAt.removeAll { -$0.timeIntervalSinceNow > 120 }
            if lookupsPastAt.count > 20 { lookupsPastAt.removeFirst(lookupsPastAt.count - 20) }
        }
    }

    /// Records a blocked connection that hid its site's name (ECH) at an address no system lookup
    /// was for: its program resolves names on its own. The user is told while it goes on
    /// (`Report.ownLookups`).
    func blockedHiddenName(program: String?) {
        guard let program else { return }
        let changed = lock.withLock { () -> Bool in
            let saved = memory.hiddenBlocked?[program]
            hiddenBlockedAt[program] = Date()
            hiddenBlockedAt = hiddenBlockedAt.filter { -$0.value.timeIntervalSinceNow <= Self.hiddenBlockedFor }
            guard Self.ownDNSWorthSaving(saved) else { return false }
            memory.hiddenBlocked = hiddenBlockedAt
            return true
        }
        if changed { saveMemory() }
    }

    /// Records a program whose connection Always Blocked couldn't judge: its name hidden (ECH) or
    /// not given (QUIC), at an address no system lookup was for. The user is told while it goes on.
    func unseenByClosed(program: String?) {
        guard let program else { return }
        let changed = lock.withLock { () -> Bool in
            let saved = memory.unseenByClosed?[program]
            unseenByClosedAt[program] = Date()
            unseenByClosedAt = unseenByClosedAt.filter { -$0.value.timeIntervalSinceNow <= Self.hiddenBlockedFor }
            guard Self.ownDNSWorthSaving(saved) else { return false }
            memory.unseenByClosed = unseenByClosedAt
            return true
        }
        if changed { saveMemory() }
    }

    /// Whether a program's own DNS, seen again, is written to the disk: when new, or last written
    /// (`saved`) over a minute ago. Its connections come many a second; the ten minutes it is told for
    /// (`hiddenBlockedFor`) don't need them all.
    static func ownDNSWorthSaving(_ before: Date?) -> Bool {
        before.map { -$0.timeIntervalSinceNow > 60 } ?? true
    }

    /// How long after its last such connection a program is still told about.
    static let hiddenBlockedFor: TimeInterval = 600

    /// A secure-connection program's connection the lists blocked: the user is told. Returns the
    /// answer, nil while there is none.
    @discardableResult
    func heldBack(_ app: AppIdentity) -> SecureConnectionApp.State? {
        guard !app.isOwn, let key = app.key else { return nil }
        return propose(key, signer: app.signer, path: app.bundle == nil ? app.path : nil, outsideApp: app.bundle == nil, connecting: true)
    }

    /// A VPN client not answered about connects now, its connections held back or not (with no
    /// secure connection chosen the lists close nothing): asked about before the programs merely
    /// found on the disk, and told at once (`Report.connectingApps`).
    func connecting(_ app: AppIdentity) {
        guard !app.isOwn, let key = app.key, answer(key) == nil, strongSign(app) else { return }
        heldBack(app)
    }

    /// A sign that the program is a VPN client, not merely one run as root (an updater, a remote
    /// desktop): another developer's NetworkExtension provider or an app carrying one; a program
    /// recognised by its server's own route (`isVPNClient`); and, where the filter sees other
    /// processes, a program holding a tunnel or from an app one was seen in (`isTunnelApp`). Such a
    /// program's connections are held for the user's answer. In a sandbox every root program looks
    /// like one that builds tunnels, so only the first three signs count.
    func strongSign(_ app: AppIdentity) -> Bool {
        guard !app.isOwn, !app.isApple else { return false }
        if app.isTunnelProvider || app.appCarriesTunnelProvider { return true }
        if let key = app.key, isVPNClient(program: key) { return true }
        guard !FilterEnvironment.current.sandboxed else { return false }
        return isTunnelApp(app) || app.buildsTunnels
    }

    /// The user's answer about the program, nil while there is none. Asks nothing.
    func answer(_ key: String) -> SecureConnectionApp.State? {
        lock.withLock { memory.clientDecisions?[key] }
    }

    /// The user allowed the program as one of the secure connection. Proposes nothing, unlike
    /// `letsClient`.
    func isAllowedClient(_ key: String) -> Bool { answer(key) == .allowed }

    /// Proposed already, or answered about.
    func knowsClient(_ key: String) -> Bool {
        lock.withLock { memory.clientDecisions?[key] != nil || memory.proposedClients?[key] != nil }
    }

    /// A program found by its signs, by a connection or among the installed apps: proposed to the
    /// user unless already answered. Returns the answer, nil while there is none.
    /// - Parameters:
    ///   - signer: who signed it, if known; stored with it.
    ///   - path: its file, for a program in no app; stored for the user.
    ///   - outsideApp: a program in no app (a service in the user's home folder): an answer about an
    ///     app of the same developer holds for it too.
    ///   - connecting: its connection was held back by the lists.
    @discardableResult
    func propose(_ key: String, signer: String?, path: String? = nil, outsideApp: Bool = false, connecting: Bool) -> SecureConnectionApp.State? {
        var moved = false
        let (decision, isNew, changed) = lock.withLock { () -> (SecureConnectionApp.State?, Bool, Bool) in
            let decisions = memory.clientDecisions ?? [:]
            var signers = memory.clientTeams ?? [:]
            // Its location, for the user: updated as a known program moves.
            if let path, path != key, memory.clientPaths?[key] != path,
               decisions[key] != nil || memory.proposedClients?[key] != nil, signers[key] == signer {
                memory.clientPaths = (memory.clientPaths ?? [:]).merging([key: path]) { $1 }
                moved = true
            }
            if let decision = decisions[key] {
                guard let known = signers[key] else {
                    // Answered before its signer was stored: the first one seen from now on is kept.
                    guard let signer else { return (decision, false, false) }
                    memory.clientTeams = signers.merging([key: signer]) { $1 }
                    moved = true
                    return (decision, false, false)
                }
                if known == signer { return (decision, false, false) }
                // Another developer's program under the same name, or one whose signature doesn't
                // hold: not the one answered about.
                guard let signer, Signer.isFingerprint(known), Signer.isFingerprint(signer) else { return (nil, false, false) }
                // Signed by no developer and changed since (updated or replaced): asked about again.
                // An ignored one stays ignored: an ordinary program, the lists decide.
                memory.clientTeams = signers.merging([key: signer]) { $1 }
                moved = true
                return decision == .ignored ? (.ignored, false, false) : (nil, false, true)
            }
            if outsideApp, let signer, Signer.isDeveloper(signer),
               let app = signers.first(where: { $0.value == signer && decisions[$0.key] != nil })?.key {
                return (decisions[app], false, false)
            }
            var changed = false
            var proposed = memory.proposedClients ?? [:]
            if proposed[key] == nil {
                proposed[key] = Date()
                memory.proposedClients = proposed
                memory.connectingClients = memory.connectingClients?.filter { proposed[$0] != nil }
                if let signer { signers[key] = signer }
                memory.clientTeams = signers.filter { proposed[$0.key] != nil || decisions[$0.key] != nil }
                if let path, path != key { memory.clientPaths = (memory.clientPaths ?? [:]).merging([key: path]) { $1 } }
                memory.clientPaths = memory.clientPaths?.filter { proposed[$0.key] != nil || decisions[$0.key] != nil }
                changed = true
            }
            if connecting, proposed[key] != nil { heldAt[key] = Date() }
            if connecting, proposed[key] != nil, memory.connectingClients?.contains(key) != true {
                memory.connectingClients = (memory.connectingClients ?? []).union([key])
                changed = true
            }
            return (nil, changed, false)
        }
        if changed {
            // Its answer goes, and with it what was learned of its servers; then it is proposed anew.
            FilterLog.main.notice("changed since it was allowed, asked about again: \(key, privacy: .public)")
            decide(key, nil)
            return propose(key, signer: signer, path: path, outsideApp: outsideApp, connecting: connecting)
        }
        if isNew || moved {
            saveMemory()
        }
        if isNew {
            FilterLog.main.notice("\(connecting ? "held back" : "proposed", privacy: .public) as a program of the secure connection: \(key, privacy: .public)")
        }
        return decision
    }

    /// The programs of the secure connection found so far, with the user's answers; the ones not
    /// answered about first, oldest first.
    public func secureConnectionApps() -> [SecureConnectionApp] {
        ClientScan.scanNow()
        return lock.withLock {
            let teams = memory.clientTeams ?? [:], paths = memory.clientPaths ?? [:], names = memory.nativeNames ?? [:]
            let proposed = (memory.proposedClients ?? [:]).sorted { $0.value < $1.value }
                .map { SecureConnectionApp(id: $0.key, state: .proposed, team: teams[$0.key], path: paths[$0.key]) }
            let decided = (memory.clientDecisions ?? [:]).sorted { $0.key < $1.key }
                .map { SecureConnectionApp(id: $0.key, state: $0.value, team: teams[$0.key], path: paths[$0.key], name: names[$0.key]) }
            return proposed + decided
        }
    }

    /// The answers kept in another filter's memory (LegalWall Lite's, read by the extended version):
    /// the programs allowed or ignored there, with what was known of them.
    public static func decidedApps(inMemoryAt file: URL) -> [SecureConnectionApp] {
        guard let data = try? Data(contentsOf: file), let m = try? JSONDecoder().decode(Memory.self, from: data) else { return [] }
        let teams = m.clientTeams ?? [:], paths = m.clientPaths ?? [:], names = m.nativeNames ?? [:]
        return (m.clientDecisions ?? [:]).sorted { $0.key < $1.key }
            .map { SecureConnectionApp(id: $0.key, state: $0.value, team: teams[$0.key], path: paths[$0.key], name: names[$0.key]) }
    }

    /// Takes answers carried over from elsewhere (`decidedApps`) as the user's own, with the team,
    /// file and name known there. A program already answered here keeps its answer. Returns how
    /// many were taken.
    @discardableResult
    public func adopt(_ apps: [SecureConnectionApp]) -> Int {
        let (taken, allowed, waitFlipped) = lock.withLock { () -> (Int, [String], Bool) in
            let waited = waits
            var taken = 0
            var allowed: [String] = []
            for app in apps where app.state != .proposed && memory.clientDecisions?[app.id] == nil {
                if app.state == .allowed { allowed.append(app.id) }
                memory.clientDecisions = (memory.clientDecisions ?? [:]).merging([app.id: app.state]) { $1 }
                memory.proposedClients?[app.id] = nil
                memory.connectingClients?.remove(app.id)
                heldAt[app.id] = nil
                if let team = app.team { memory.clientTeams = (memory.clientTeams ?? [:]).merging([app.id: team]) { $1 } }
                if let path = app.path { memory.clientPaths = (memory.clientPaths ?? [:]).merging([app.id: path]) { $1 } }
                if let name = app.name, SecureConnectionApp.isNative(app.id) {
                    memory.nativeNames = (memory.nativeNames ?? [:]).merging([app.id: name]) { $1 }
                }
                taken += 1
            }
            return (taken, allowed, waits != waited)
        }
        guard taken > 0 else { return 0 }
        saveMemory()
        FilterLog.main.notice("programs of the secure connection carried over: \(taken, privacy: .public)")
        // As if allowed here: their guarded sockets go free.
        allowed.forEach { onClientAllowed?($0) }
        // A secure connection chosen: the white list waits for it no more.
        if waitFlipped { waitingChanged() } else if TunnelGuard.shared.hasAddresses { onRulesChange?() }
        // Their connections held for the answer are judged now.
        if !allowed.isEmpty { AnswerWait.shared.recheck() }
        return taken
    }

    /// The user's "Forget": the answer goes, and the program awaits one again at once, with what was
    /// known of it (its developer, its file). macOS's own VPN is left out: forgotten, it is allowed
    /// again at its next connection (`sawNativeVPN`).
    public func forget(_ id: String) {
        let kept = lock.withLock { (team: memory.clientTeams?[id], path: memory.clientPaths?[id]) }
        decide(id, nil)
        guard !SecureConnectionApp.isNative(id) else { return }
        lock.withLock {
            memory.proposedClients = (memory.proposedClients ?? [:]).merging([id: Date()]) { $1 }
            if let team = kept.team { memory.clientTeams = (memory.clientTeams ?? [:]).merging([id: team]) { $1 } }
            if let path = kept.path { memory.clientPaths = (memory.clientPaths ?? [:]).merging([id: path]) { $1 } }
        }
        saveMemory()
    }

    /// The user's answer: allowed or ignored; nil forgets the program, and its next connection
    /// proposes it again. What was learned of its servers goes unless it is allowed.
    public func decide(_ id: String, _ decision: SecureConnectionApp.State?) {
        let (endpointsGone, waitFlipped) = lock.withLock { () -> (Bool, Bool) in
            let waited = waits
            memory.proposedClients?[id] = nil
            memory.connectingClients?.remove(id)
            heldAt[id] = nil
            var decisions = memory.clientDecisions ?? [:]
            decisions[id] = decision == .proposed ? nil : decision
            memory.clientDecisions = decisions
            if decisions[id] == nil { memory.clientTeams?[id] = nil; memory.clientPaths?[id] = nil }
            guard decision != .allowed else { return (false, waits != waited) }
            memory.vpnTransports = memory.vpnTransports?.filter { !$0.key.hasPrefix(id + " ") }
            let udp = memory.udpTransports ?? [:], tcp = memory.tcpTransports ?? [:]
            memory.udpTransports = udp.filter { Self.endpoint($0.key)?.program != id }
            memory.tcpTransports = tcp.filter { Self.endpoint($0.key)?.program != id }
            return (memory.udpTransports?.count != udp.count || memory.tcpTransports?.count != tcp.count, waits != waited)
        }
        saveMemory()
        FilterLog.main.notice("program of the secure connection \(id, privacy: .public): \(decision?.rawValue ?? "forgotten", privacy: .public)")
        // Its socket to its server, guarded until the answer as UDP into the tunnel, goes free.
        if decision == .allowed { onClientAllowed?(id) }
        // The first secure connection chosen, or the last one forgotten: the white list stops or
        // starts waiting, and everything depending on it follows.
        if waitFlipped { return waitingChanged() }
        // Another program carries the tunnel, or none: the learned routes were of the one before.
        forgetRoutes()
        // Its endpoints are no longer let past the filter by the system's rules.
        if endpointsGone || TunnelGuard.shared.hasAddresses { onRulesChange?() }
        // Its connections held for the answer are judged now.
        AnswerWait.shared.recheck()
    }
}
