// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// The system rules: what the filter always lets through is kept out of its hands altogether, and
/// the rules are updated as the settings, the networks and the guarded sockets change.
extension FilterProvider {
    /// The first rules, fewer at once if macOS refuses them for their number (`RuleLimit`). They
    /// include the guard's rules for the sockets the previous filter guarded (`TunnelGuard.inherit`).
    func applyFirst(_ done: @escaping @Sendable (Error?) -> Void) {
        let settings = rules()
        FilterLog.main.notice("filter started, \(settings.rules.count) system rules")
        apply(Flows.settings(settings)) { [weak self] error in
            guard let self else { return done(error) }
            if let error, self.refusedForTheirNumber(settings.rules.count, error) { return self.applyFirst(done) }
            if error == nil {
                self.limitLock.withLock { self.limit.taken(settings.rules.count) }
                ProxyWatch.shared.check()
            }
            DispatchQueue.main.async {
                self.inForce = error == nil ? settings : nil
                self.applying = false
                self.lastApplied = .now()
                self.letGo(TunnelGuard.shared.applied(error == nil))
                if let next = TunnelGuard.shared.nextExpiry {
                    self.scheduleRules(at: .now() + max(0, next.timeIntervalSinceNow) + Self.lingerSlack)
                }
                // An update requested meanwhile waited for these.
                if self.applyAgain {
                    self.applyAgain = false
                    self.scheduleRules(at: .now())
                }
            }
            done(error)
        }
    }

    /// True if macOS refused this many rules for their number (`RuleLimit`): fewer go at once.
    func refusedForTheirNumber(_ count: Int, _ error: Error) -> Bool {
        let fewer = limitLock.withLock { limit.refused(count, at: ProcessInfo.processInfo.systemUptime) }
        if fewer { FilterLog.main.notice("macOS took no \(count) system rules (\(error.localizedDescription, privacy: .public)): fewer") }
        return fewer
    }

    /// What the filter always lets through is kept out of its hands by system rules: the local
    /// networks, name lookups when they aren't checked, macOS's own VPN, and the servers of the VPN
    /// clients the user allowed. When macOS takes no more (`RuleLimit`), the VPN servers' rules give
    /// way first, then the guard's.
    func rules() -> SystemRules {
        func network(_ address: String, _ prefix: Int, port: String = "0", direction: NETrafficDirection = .any) -> SystemRule {
            SystemRule(address: address, prefix: prefix, port: port, direction: direction, action: .allow)
        }
        let local = Policy.localNetworks.map { network($0.address, $0.prefix) }
        // While another filter is active (`FilterAddOn.yields`) the rules stay those of a filter
        // turned off and every connection is let go as it starts: changing the rules would cut every
        // connection open by then, a VPN client's to its server among them.
        // The system's proxies: their TCP goes to the filter by a rule naming each, ahead of the
        // local networks' rules, which let the rest past it. macOS hands a filter loopback traffic
        // only by a rule that names it (`ProxyWatch`). Never cut for room: they precede the count.
        _ = NetworkSettings.shared
        var rules = ProxyWatch.shared.ruleTargets(seesHolders: !FilterEnvironment.current.sandboxed).map {
            SystemRule(address: $0.address, prefix: $0.address.contains(":") ? 128 : 32, port: $0.port, proto: .TCP,
                       direction: .outbound, action: .filterData)
        }
        // Lookups to the local networks (a router passes them on) come to the filter ahead of the
        // local networks' rules; loopback resolvers excepted. Even when lookups aren't judged, their
        // answers name the addresses (`LookedUpNames`): without them a hidden name (ECH) would be
        // taken for a program's own DNS.
        rules += Policy.localNetworks.filter { $0.address != "127.0.0.0" && $0.address != "::1" }.map {
            SystemRule(address: $0.address, prefix: $0.prefix, port: "53", direction: .outbound, action: .filterData)
        }
        // DNS over TLS can't be read: out of the filter's hands while lookups aren't judged.
        if !state.checksLookups {
            for address in ["0.0.0.0", "::"] { rules.append(network(address, 0, port: "853", direction: .outbound)) }
        }
        rules += local
        // macOS's own VPN, told by its protocol: IKE over UDP 500 and 4500, L2TP over UDP 1701.
        // macOS drops a UDP socket's data whenever the filters it goes through change, and the
        // kernel's L2TP socket breaks at the first such drop; kept out of the filter's hands from
        // the start, it never is. Only while such a VPN is set up
        // (`NetworkSettings.onNativeVPNChange`): otherwise these ports would be any program's way out.
        if NetworkSettings.shared.hasNativeVPN {
            for address in ["0.0.0.0", "::"] {
                for port in ["500", "4500", "1701"] {
                    rules.append(SystemRule(address: address, prefix: 0, port: port, proto: .UDP, direction: .outbound, action: .allow))
                }
            }
        }
        let most = limitLock.withLock { limit.most(at: ProcessInfo.processInfo.systemUptime) }
        // UDP sockets without an address of their own, kept off Wi-Fi once the tunnel drops
        // (`TunnelGuard`). They take the room macOS gives first; what finds none is refused.
        let guarded = TunnelGuard.shared.rules(policy: state.currentPolicy, active: state.listsClose,
                                               room: most.map { max(0, $0 - rules.count) })
        // Allowed VPN clients' servers, so an update doesn't freeze their tunnels. Most recently
        // used first, in the room the guard leaves; one left out only pauses at an update.
        for endpoint in state.transports(room: most.map { max(0, $0 - rules.count - guarded.count) }) {
            rules.append(SystemRule(address: endpoint.address, prefix: endpoint.address.contains(":") ? 128 : 32, port: endpoint.port,
                                    proto: endpoint.udp ? .UDP : .TCP, direction: .outbound, action: .allow))
        }
        let (sockets, addresses, refused) = TunnelGuard.shared.counts
        if !guarded.isEmpty || refused > 0 {
            FilterLog.main.notice("guarded past the tunnel: \(sockets) sockets, \(addresses) addresses, \(refused) of them without a rule for want of room")
        }
        rules += guarded
        return SystemRules(rules: rules, defaultAction: .filterData)
    }

    /// Rebuilds the system rules: after a new setting, when another filter starts or stops, or for
    /// a guarded address. Never later than asked: an update due sooner takes this change along, and
    /// one in progress is followed by another.
    public func refreshRules(after delay: TimeInterval = 1) {
        DispatchQueue.main.async { self.scheduleRules(at: .now() + delay) }
    }

    func scheduleRules(at wanted: DispatchTime) {
        let due = max(wanted, lastApplied + Self.rulesGap)
        if let current = rulesDue, current <= due { return }
        rulesDue = due
        DispatchQueue.main.asyncAfter(deadline: due) { [weak self] in
            guard let self, self.rulesDue == due else { return }
            self.rulesDue = nil
            self.updateRules()
        }
    }

    func updateRules() {
        guard !stopped else { return }
        guard !applying else { applyAgain = true; return }
        applying = true
        let connected = TunnelGuard.shared.connectedMeanwhile()
        if !connected.isEmpty {
            FilterLog.main.info("\(connected.count) held flows connected from the tunnel: no rules needed")
            letGo((connected, []))
        }
        TunnelGuard.shared.endUnreported()
        let settings = rules()
        // Same as in force: nothing is sent, so macOS drops no socket's data. The rest runs as after
        // an update: held flows they cover are let go.
        let same = settings == inForce
        let started = DispatchTime.now()
        let done = { [weak self] (error: Error?) in
            DispatchQueue.main.async {
                guard let self else { return }
                // Refused for their number: fewer at once, the held flows held meanwhile.
                if let error, self.refusedForTheirNumber(settings.rules.count, error) {
                    self.applying = false
                    self.updateRules()
                    return
                }
                let ms = (DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000
                if let error {
                    FilterLog.main.error("rules: \(error.localizedDescription, privacy: .public)")
                    // Retried with a growing delay: the sockets refused meanwhile need the rules.
                    self.retryDelay = min(max(self.retryDelay * 2, 2), 60)
                    self.scheduleRules(at: .now() + self.retryDelay)
                } else {
                    self.retryDelay = 0
                    if !same {
                        FilterLog.main.notice("\(settings.rules.count) system rules, \(ms) ms")
                        self.limitLock.withLock { self.limit.taken(settings.rules.count) }
                    }
                }
                if !same { self.inForce = error == nil ? settings : nil }
                // Checks the filter now sees the proxies' loopback traffic; the user is told if not.
                if error == nil { ProxyWatch.shared.check() }
                // Shown in the menu; the rules in force stay.
                self.state.setRulesFailed(error != nil)
                self.applying = false
                self.lastApplied = .now()
                self.letGo(TunnelGuard.shared.applied(error == nil))
                // Rebuild when the next lingering rule expires.
                if let next = TunnelGuard.shared.nextExpiry {
                    self.scheduleRules(at: .now() + max(0, next.timeIntervalSinceNow) + Self.lingerSlack)
                }
                if self.applyAgain {
                    self.applyAgain = false
                    self.scheduleRules(at: .now())
                }
            }
        }
        if same { done(nil) } else { apply(Flows.settings(settings), completionHandler: done) }
    }

    /// A program allowed as one of the secure connection: the guard releases its UDP held to the
    /// tunnel before the answer, its own server's included.
    func unguard(_ program: String) {
        let (rulesChange, free) = TunnelGuard.shared.letGo(program: program)
        guard rulesChange || !free.isEmpty else { return }
        FilterLog.main.notice("guarded no more, allowed: \(program, privacy: .public)")
        letGo((free, []))
        if rulesChange { refreshRules(after: 0) }
    }

    /// Lets held flows go with their verdicts once the rules cover their address, and refuses those
    /// the rules can't cover. Never before the pause verdict is returned: a flow can be resumed
    /// only once paused.
    func letGo(_ flows: (free: [TunnelGuard.Held], refused: [TunnelGuard.Held])) {
        for held in flows.free {
            let wait = max(0, 0.02 - Date().timeIntervalSince(held.since))
            DispatchQueue.main.asyncAfter(deadline: .now() + wait) { self.resumeFlow(held.flow, with: held.verdict) }
        }
        guard !flows.refused.isEmpty else { return }
        let n = flows.refused.count
        FilterLog.main.notice("\(n) guarded flow\(n == 1 ? "" : "s", privacy: .public) refused: no room for \(n == 1 ? "its rule" : "their rules", privacy: .public)")
        for held in flows.refused {
            guard let socket = held.flow as? NEFilterSocketFlow else { continue }
            let wait = max(0, 0.02 - Date().timeIntervalSince(held.since))
            let start = held.verdict is NEFilterNewFlowVerdict
            let c = Connection(socket, host: socket.remoteHostname, sniffed: !start)
            let verdict: NEFilterVerdict
            if conclude(c, noRoom: true) {
                verdict = held.verdict
            } else {
                refuse(socket, c)
                verdict = start ? NEFilterNewFlowVerdict.drop() : NEFilterDataVerdict.drop()
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + wait) { self.resumeFlow(held.flow, with: verdict) }
        }
    }
}
