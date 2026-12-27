// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// The verdicts: reported to the system, guarded, logged; and a VPN client's own server learned.
extension FilterProvider {
    /// A program reaching its VPN server while no tunnel is up: the server has a route of its own
    /// through the router, laid by a root process for this address, as VPN clients do before they
    /// connect. Once the user allowed the program it is let through and only that address and port
    /// are remembered; until then it is proposed. Never macOS's own programs (an Apple browser may
    /// reach such an address too) nor the app's own.
    func recognizeVPNServer(_ c: Connection, udp: Bool) -> Bool {
        guard !c.app.isOwn, !c.app.isApple, let program = c.programKey, let ip = c.ip, let port = c.port,
              !RouteProbe.defaultIsTunnel, RouteProbe.hasOwnRoute(to: ip) else { return false }
        guard state.letsClient(c.app, signal: true) else {
            if state.blocks { state.heldBack(c.app) }
            return false
        }
        state.sawVPNTransport(program: program, ip, port: port, udp: udp)
        return true
    }

    /// A connection let through, reported by macOS from now on while the add-on follows it: opened,
    /// periodic counts, closed (`handle(_ report:)`).
    func reported(_ verdict: NEFilterNewFlowVerdict, _ c: Connection, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard follows(c, flow) else { return verdict }
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = Self.reportFrequency
        return verdict
    }

    func reported(_ verdict: NEFilterDataVerdict, _ c: Connection, _ flow: NEFilterFlow) -> NEFilterDataVerdict {
        guard follows(c, flow) else { return verdict }
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = Self.reportFrequency
        return verdict
    }

    /// About every half a second. macOS's report of a closed connection repeats its last periodic
    /// counts, so what went through since is never told: with `.low` (five seconds) a short
    /// connection isn't counted at all. Half a second loses at most that much and costs no more CPU.
    static let reportFrequency = NEFilterReport.Frequency.high

    func follows(_ c: Connection, _ flow: NEFilterFlow) -> Bool {
        guard let addOn, c.app.pid != Self.ownPID else { return false }
        // A program with the signs of a VPN client, not yet answered about: its connections past
        // the tunnel may be other programs' it carries, already counted as theirs
        // (`FilterAddOn.wentDirectly`).
        if c.signal, !c.builder, let key = c.programKey, state.answer(key) == nil { return false }
        return addOn.follows(c, flow: flow.identifier)
    }

    /// Guards UDP let into the tunnel from a socket without an address of its own (`TunnelGuard`):
    /// such a socket would go on through Wi-Fi once the tunnel drops. The flow is held until a system
    /// rule covers its address, then let go with the verdict; with no room for a rule it is refused
    /// (checking each datagram instead would be too heavy). While the lists close nothing the flow is
    /// noted but not held, so it is guarded once they close again.
    /// A tunnel-building program not yet answered about is held back and the user asked: its UDP is
    /// its own transport to its server, which the guard's rule would keep from leaving.
    func guarded<V: NEFilterVerdict>(_ verdict: V, _ reason: Policy.Reason, _ c: Connection,
                                             _ socket: NEFilterSocketFlow, refused: () -> V, pause: () -> V) -> V {
        guard reason == .tunnel || reason == .off && c.path == .tunnel, socket.socketProtocol == IPPROTO_UDP, let ip = c.ip,
              c.unbound else { return verdict }
        // An allowed VPN client's UDP to its server is its own transport, sent through the real
        // network by a socket scoped there even when the routes send the server's address into the
        // tunnel. Guarding it would drop its datagrams and keep the tunnel down.
        if c.builder { return verdict }
        let closes = state.listsClose
        if closes, c.asksWhenHeld, c.askable,
           c.app.isTunnelProvider && !c.app.isApple || !FilterEnvironment.current.sandboxed && c.buildsTunnels {
            state.heldBack(c.app)
        }
        // Connected UDP (QUIC) needs no guard: macOS hands over the flow before its source address,
        // but the socket is connected from the tunnel's address and its datagrams fail once the
        // tunnel goes, as TCP's do; guarding it would exhaust the system rules. Outside a sandbox
        // this is read from the socket itself; in a sandbox, where sockets can't be read, a flow
        // opened by the site's name through the Network framework is connected to that site alone.
        // Anything else is guarded.
        if FilterEnvironment.current.sandboxed ? Self.givenName(socket) != nil
            : c.app.pid.map({ ProcessSockets.connectedUDP($0, to: ip, port: c.port ?? "", from: TunnelGuard.shared.currentTunnels) }) ?? false {
            return verdict
        }
        verdict.shouldReport = true
        // The whole socket by its port, or by the address while the port isn't known. With the
        // black list a socket goes into the tunnel only for listed addresses: guarded by address.
        let port = Flows.local(socket)?.port ?? "0"
        let whole = c.rules.listMode != .blocklist
        let target: TunnelGuard.Target = !whole || port == "0" || port.isEmpty ? .address(ip) : .port(port)
        switch TunnelGuard.shared.admit(socket, id: socket.identifier, target: target, port: port == "0" || port.isEmpty ? nil : port,
                                        pid: c.app.pid, program: c.app.key,
                                        remote: c.port.map { TunnelGuard.Remote(ip: ip, port: $0) }, verdict: verdict, hold: closes) {
        case .free:
            return verdict
        case .noRoom:
            FilterLog.main.info("a guarded flow refused: no room for its rule")
            if conclude(c, noRoom: true) { return verdict }
            refuse(socket, c)
            return refused()
        case .held:
            FilterLog.main.info("guarding \(String(describing: target), privacy: .private(mask: .hash))")
            // A moment for its socket to get connected (`TunnelGuard.connectedMeanwhile`).
            refreshRules(after: 0.01)
            // Reported however macOS takes a verdict given at resume: its end lets the rule go.
            let paused = pause()
            paused.shouldReport = true
            return paused
        }
    }

    /// A guarded flow refused for want of room. macOS reports nothing of a dropped flow, so it ends
    /// here for the guard and the add-on, and counts as blocked, not let through.
    func refuse(_ socket: NEFilterSocketFlow, _ c: Connection) {
        TunnelGuard.shared.refuse(socket.identifier)
        addOn?.traffic(of: socket.identifier, sent: 0, received: 0, closed: true)
        state.record(.tunnel, by: -1)
        forgetIntoTunnel(c, socket)
    }

    /// Dropped at its start after it went into the queue of connections into the tunnel: out of it
    /// again (`noteIntoTunnel`).
    func dropped(_ c: Connection, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        forgetIntoTunnel(c, flow)
        return .drop()
    }

    func note(_ reason: Policy.Reason, _ c: Connection) {
        state.record(reason)
        if Self.unseenByClosed(reason, c), state.blocks { state.unseenByClosed(program: c.programKey, pid: c.app.pid) }
        switch reason {
        case .tunnel:
            state.sawTunnel()
        case .transport:
            if RouteProbe.defaultIsTunnel { state.sawTunnel() }
        case .shared:
            if let ip = c.ip { addOn?.wentShared(host: Self.sharedName(c), address: ip) }
        default:
            break
        }
    }

    /// A connection let through whose site Always Blocked can't tell: a hidden name (ECH), or QUIC
    /// with no name from the system and no system lookup for its address. Its program is reported,
    /// as for the black list (`hiddenNameBlocks`).
    static func unseenByClosed(_ reason: Policy.Reason, _ c: Connection) -> Bool {
        guard [.listed, .tunnel, .unlisted, .shared].contains(reason), c.rules.closed.hasNames,
              !c.app.isOwn, !c.dns, !c.denied, c.ip.map(Policy.isLocal) != true else { return false }
        if c.hiddenUnknown { return true }
        return isQUIC(c) && c.host == nil && (c.ip.map(LookedUpNames.shared.names(of:)) ?? []).isEmpty
    }

    /// The hidden name alone blocks a connection (`Policy.decide`, black list): neither the name
    /// it carries nor its address is listed, and taken for the site's name, that name would let it
    /// through. Not a site the black list names, nor a program without access.
    static func hiddenNameBlocks(_ policy: Policy, host: String?, ip: String?, path: Policy.Path?, denied: Bool) -> Bool {
        guard policy.listMode == .blocklist else { return false }
        if case .allow = policy.decide(host: host, ip: ip, path: path, canSniff: false, deniedApp: denied) {
            return true
        }
        return false
    }

    /// A connection to block: blocked when enforcing (once a tunnel has been seen); otherwise let
    /// through and noted. Returns whether it is let through.
    /// `noRoom`: a flow to guard the rules have no room for.
    /// `excluded`: whether the routes sent it past the secure connection when it came, for one held
    /// for the user's answer; nil to use the current routes.
    func conclude(_ c: Connection, noRoom: Bool = false, excluded: Bool? = nil) -> Bool {
        let blocks = state.blocks
        // A VPN client not yet answered about is reported as held back, unless only the lack of
        // room refuses it: the lists let it through.
        if blocks && c.asksWhenHeld && c.askable && !noRoom { state.heldBack(c.app) }
        var event = FilterEvent(time: Date(), host: c.host, ip: c.ip, port: c.port, app: c.program.shown, blocked: blocks)
        // While the secure connection is up, a connection to block was sent past it by its routes.
        event.excluded = excluded ?? Self.pastTunnel()
        if c.bypassing { event.bypassed = true }
        if blocks, event.excluded == true || c.bypassing, c.program.isMacOS() { event.macOS = true }
        if c.app.isOwn { event.own = true }
        event.listMode = c.listMode?.rawValue
        if c.denied { event.denied = true }
        else if Self.closes(c.rules, host: c.host, ip: c.ip) { event.closed = true }
        if c.blockedForLauncher { event.launchedBy = c.launchedBy }
        // The network's sign-in blocked: the user is told, with a pause to sign in.
        if blocks, c.signIn != nil || NetworkSignIn.isPart(c.program) {
            state.signInBlocked(window: c.signIn?.window ?? (c.program.identifier == SignIn.window
                ? c.program.pid.flatMap(ProcessSockets.owner) : nil))
        }
        if noRoom { event.noRoom = true }
        Self.markProxy(&event, c)
        state.record(event)
        FilterLog.main.info("""
            \(blocks ? "blocked" : "would block", privacy: .public) \(c.host ?? "-", privacy: .private(mask: .hash)) \
            \(c.ip ?? "-", privacy: .private(mask: .hash)):\(c.port ?? "-", privacy: .public) \
            from \(c.app.identifier ?? "?", privacy: .private(mask: .hash)) via \(c.out ?? "?", privacy: .public)
            """)
        return !blocks
    }
}

extension FilterProvider {
    /// Blocked as an address closed always (`Policy.closes`), not by the lists: the log says so. A
    /// connection that names no site, by the names the system's lookups gave its address.
    static func closes(_ rules: Policy, host: String?, ip: String?) -> Bool {
        guard !rules.closed.isEmpty else { return false }
        let behind = host == nil ? ip.map(LookedUpNames.shared.names(of:)) ?? [] : []
        return rules.closes(host: host, ip: ip, behind: behind)
    }

    /// A site through a proxy: logged as such, with who holds the proxy (`FilterEvent.viaProxy`).
    static func markProxy(_ event: inout FilterEvent, _ c: Connection) {
        guard c.throughProxy, let proxy = c.proxy else { return }
        event.viaProxy = proxy.holder.kind
        event.proxyOwner = proxy.holder.owner
        event.excluded = nil
        event.bypassed = nil
    }
}
