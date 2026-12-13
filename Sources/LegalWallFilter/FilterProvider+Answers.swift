// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// Connections that wait before a verdict: for the answer of their name's lookup, and for the
/// first bytes that name their site.
extension FilterProvider {
    /// The site's name the system gives a connection: the one its program asked for (an address
    /// written as a name is none).
    static func givenName(_ socket: NEFilterSocketFlow) -> String? {
        socket.remoteHostname.flatMap { IPv4.parse($0) == nil && IPv6.parse($0) == nil && !$0.isEmpty ? $0 : nil }
    }

    /// A connection into the tunnel to a site the add-on sends past it: closed once its route is
    /// made, so the program's retry goes that way. Not logged as a block: the site opens. At its
    /// start a connection has no source address and no path yet, so the routes decide.
    /// Not while nothing is filtered (a pause, or Lite filtering instead).
    func refusedIntoTunnel(_ c: Connection, host: String?) -> Bool {
        guard let addOn, addOn.readsAnswers, let ip = c.ip, !state.yields else { return false }
        if case .allow(let reason) = c.decision, reason == .off || reason == .unconfigured { return false }
        guard c.path == .tunnel || c.path == nil && RouteProbe.routed(ip).map(RouteProbe.isTunnel) == true,
              addOn.refusesIntoTunnel(host: host, address: ip) else { return false }
        FilterLog.main.info("into the tunnel, a site sent past it: closed for its next attempt (\(c.programKey ?? "?", privacy: .public))")
        return true
    }

    /// A TCP connection let through at its start, before it has a source address, to an address the
    /// add-on has just routed past the tunnel: checked again at its first bytes, where its way shows.
    /// UDP into the tunnel is guarded by `TunnelGuard`.
    func checksWayAtFirstBytes(_ c: Connection) -> Bool {
        guard let addOn, addOn.readsAnswers, !c.udp, c.path == nil, let ip = c.ip, !state.yields else { return false }
        return addOn.routeJustMade(at: ip)
    }

    /// A web connection into the tunnel with no name from the system, whose first bytes the add-on
    /// reads for the site's name; let go whatever they say.
    /// A connection let into a tunnel no answer has come back through yet: its statistics reported
    /// (`handle(_ report:)`), whose bytes received tell the tunnel works (`FilterState.tunnelAnswered`).
    /// Only followed, never held. Not a lookup: a client may answer those itself while its server
    /// is silent. A client accepting connections itself before passing them on sends none of a
    /// site's bytes back until its server answers.
    func answerWatched(_ verdict: NEFilterNewFlowVerdict, _ c: Connection, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard watchesAnswer(c, flow) else { return verdict }
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = Self.reportFrequency
        return verdict
    }

    func answerWatched(_ verdict: NEFilterDataVerdict, _ c: Connection, _ flow: NEFilterFlow) -> NEFilterDataVerdict {
        guard watchesAnswer(c, flow) else { return verdict }
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = Self.reportFrequency
        return verdict
    }

    /// Where a connection whose answer is read as it comes stands (`readsAnswerInbound`).
    enum AnswerInbound {
        /// Its first bytes not judged yet: what comes first (a server speaking first) only passes.
        case waiting
        /// Let on into the tunnel, followed for its answer: its first answer tells the tunnel works,
        /// and both ways go free.
        case passing
        /// Judged otherwise at its first bytes: what comes passes, read no more.
        case other
    }

    /// How much a connection followed for its answer sends before it goes free all the same.
    static let answerPass = 1 << 20

    /// A web connection read at its first bytes (for its way, or for its site's name), into the
    /// tunnel that takes the internet before any answer came back through it: the reports of its
    /// statistics count no bytes received, as only what it sends is read then, so what it receives
    /// is read too, till the first answer. Only while the tunnel awaits one.
    func readsAnswerInbound(_ c: Connection, _ flow: NEFilterFlow) -> Bool {
        guard c.path == nil || c.path == .tunnel, c.canSniff, !c.udp, let tunnel = c.out, RouteProbe.isTunnel(tunnel),
              state.awaitsAnswer(through: tunnel), RouteProbe.defaultRoute() == tunnel else { return false }
        answeringLock.withLock { answerInbound.insert(.waiting, for: flow.identifier) }
        return true
    }

    /// Its first bytes are being judged: whether its answer was to be read.
    func answerInboundJudged(_ flow: NEFilterFlow) -> Bool {
        answeringLock.withLock {
            guard answerInbound[flow.identifier] == .waiting else { return false }
            answerInbound.insert(.other, for: flow.identifier)
            return true
        }
    }

    /// Let on into the tunnel and followed for its answer (`watchesAnswer`): its data passes, its
    /// answer is read. Nil when it isn't followed. A connection kept for its site's country goes
    /// on as kept (`keptForSites`), its answer read all the same.
    func answerInboundPassing(_ flow: NEFilterFlow, count: Int) -> NEFilterDataVerdict? {
        answeringLock.withLock { () -> NEFilterDataVerdict? in
            guard answering[flow.identifier] != nil else { return nil }
            answerInbound.insert(.passing, for: flow.identifier)
            return NEFilterDataVerdict(passBytes: count + Self.answerPass, peekBytes: 1)
        }
    }

    /// It sent `answerPass` with no answer: free.
    func answerInboundPassed(_ flow: NEFilterFlow) -> Bool {
        answeringLock.withLock {
            guard answerInbound[flow.identifier] == .passing else { return false }
            _ = answerInbound.removeValue(forKey: flow.identifier)
            return true
        }
    }

    /// Bytes received by a connection whose answer is read: the first answer through its tunnel.
    func answerArrived(_ flow: NEFilterFlow, _ bytes: Data) -> NEFilterDataVerdict? {
        let (stands, tunnel) = answeringLock.withLock { () -> (AnswerInbound?, String?) in
            let stands = answerInbound[flow.identifier]
            guard stands == .passing else { return (stands, nil) }
            _ = answerInbound.removeValue(forKey: flow.identifier)
            return (stands, answering.removeValue(forKey: flow.identifier))
        }
        switch stands {
        case nil: return nil
        case .waiting?: return NEFilterDataVerdict(passBytes: bytes.count, peekBytes: 1)
        case .other?: return NEFilterDataVerdict(passBytes: bytes.count + (1 << 30), peekBytes: 1)
        case .passing?:
            if let tunnel, !bytes.isEmpty { state.tunnelAnswered(through: tunnel) }
            // Kept for its site's country (`siteRecheck`): what it sends is still read.
            if siteFlowLock.withLock({ siteFlows[flow.identifier] }) != nil {
                return NEFilterDataVerdict(passBytes: bytes.count + (1 << 30), peekBytes: 1)
            }
            return .allow()
        }
    }

    /// Only into the tunnel that takes the internet (`RouteProbe.defaultRoute`): another one beside it
    /// (a second client, a work network's) would take its place, and the main one would seem silent.
    private func watchesAnswer(_ c: Connection, _ flow: NEFilterFlow) -> Bool {
        guard c.path == .tunnel, c.port != "53", let tunnel = c.out, RouteProbe.isTunnel(tunnel),
              state.awaitsAnswer(through: tunnel), RouteProbe.defaultRoute() == tunnel else { return false }
        answeringLock.withLock { answering.insert(tunnel, for: flow.identifier) }
        state.tunnelTried(through: tunnel)
        return true
    }

    /// A lookup into the tunnel that takes the internet: no answer of its counts, a client may give
    /// those itself, but it is a try (`FilterState.tunnelTried`). With a client whose server is
    /// silent, the names are often all that goes into the tunnel: no lookup answered, no site is
    /// asked for.
    func lookupTried(_ c: Connection) {
        guard c.path == .tunnel, let tunnel = c.out, RouteProbe.isTunnel(tunnel),
              state.awaitsAnswer(through: tunnel), RouteProbe.defaultRoute() == tunnel else { return }
        state.tunnelTried(through: tunnel)
    }

    func namesFirst(_ c: Connection, _ socket: NEFilterSocketFlow, _ flow: NEFilterFlow) -> Bool {
        guard let addOn, addOn.readsNames, c.path == .tunnel, c.canSniff, Self.givenName(socket) == nil,
              let ip = c.ip, addOn.wantsName(of: ip), !Lookups.sentByResolver(socket) else { return false }
        namingLock.withLock { naming[flow.identifier] = () }
        return true
    }

    /// A program the user is being asked about: its connection is held until the answer, then judged
    /// anew. A VPN client whose first socket was dropped may never open another and stay connecting
    /// after "Allow". False when the program isn't one, was answered about, or there's no room left.
    /// Only a program with a strong sign of a VPN client waits; one merely run as root (an updater)
    /// would wait for nothing.
    func waitsForAnswer(_ c: Connection, settle: @escaping @Sendable () -> Void) -> Bool {
        guard state.listsClose, c.asksWhenHeld, c.askable, let key = c.app.key, state.heldBack(c.app) == nil,
              state.strongSign(c.app) else { return false }
        let state = self.state
        let held = AnswerWait.shared.hold(key, waiting: { state.listsClose && state.answer(key) == nil }) {
            // Never before the pause verdict is returned: a flow can be resumed only once paused.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.02, execute: settle)
        }
        FilterLog.main.info("\(held ? "held until answered" : "no room to hold", privacy: .public): \(key, privacy: .public)")
        return held
    }

    /// A connection held for the user's answer, judged anew once the answer came or the wait ran
    /// out: let go, dropped, or held by the guard (`held`).
    /// `excluded`: whether the routes sent it past the secure connection on arrival.
    /// `wait`: the verdict that reads its first bytes: where it goes may not be known yet (a tunnel
    /// came up meanwhile), and that isn't taken for a block.
    func afterAnswer<V: NEFilterVerdict>(_ c: Connection, _ socket: NEFilterSocketFlow, _ flow: NEFilterFlow, allow: V, drop: V,
                                         held: V, excluded: Bool, wait: (() -> V)? = nil, follow: (V, Connection) -> V) -> V {
        switch c.decision {
        case .allow(let reason):
            // Held, it was in no queue; it is let through now.
            noteIntoTunnel(c, flow, start: false)
            note(reason, c)
            let verdict = follow(allow, c)
            return guarded(verdict, reason, c, socket, refused: { drop }) { held }
        case .refuse:
            return recognizeVPNServer(c, udp: true) || !state.blocks ? allow : drop
        case .wait where wait != nil:
            return wait!()
        case .block, .wait:
            if c.askable, recognizeVPNServer(c, udp: socket.socketProtocol == IPPROTO_UDP) { return allow }
            return conclude(c, excluded: excluded) ? allow : drop
        }
    }
}
