// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
@preconcurrency import NetworkExtension
import LegalWallRules

// MARK: Sites closed by the country they would see (extended version)

/// A site the user closes when it would see a country its condition doesn't allow
/// (`FilterAddOn.siteExit`). Going directly it sees the device's own address; through the secure
/// connection, the server's exit. The way is told by the connection's route and, for one into the
/// tunnel, by the client's own connections: sent directly by the client's rules, the site sees the
/// device's address all the same. The condition only closes: what the lists close stays closed.
extension FilterProvider {
    /// What a site's condition does to a connection the lists let through.
    enum SiteGate {
        /// Not a watched site, or the country it would see is allowed.
        case free
        /// Closed: the verdict says why.
        case close(SiteExit, SiteExit.Verdict)
        /// Not measured since the last change: the connection waits for it (`siteWait`).
        case wait(SiteExit)
        /// Allowed one way and not the other, and the way isn't known yet: the client's route
        /// tells (`startVerify`).
        case byRoute(SiteExit)

        var exit: SiteExit? {
            switch self {
            case .free: return nil
            case .close(let exit, _), .wait(let exit), .byRoute(let exit): return exit
            }
        }
    }

    /// Why a connection goes on that no site's condition concerns: the local network, the secure
    /// connection's own, the app's servers, nothing filtered, lookups.
    static let siteExempt: Set<Policy.Reason> = [.local, .transport, .server, .off, .unconfigured, .dns]

    /// The longest a connection waits for its site's countries after a change: past the lookup
    /// services' own 6 s, so a slow network makes the first opening slower, not closed as unverified.
    static let siteWait: TimeInterval = 7

    /// The site's condition for a connection the lists let through for `reason`.
    /// - Parameter names: the site's names, when not the connection's own (`siteNames`).
    /// - Parameter way: the way the route check saw this connection take, for one kept since.
    func siteGate(_ c: Connection, _ reason: Policy.Reason, names: [String]? = nil, way: SiteWay? = nil) -> SiteGate {
        guard let addOn, addOn.watchesSites, !Self.siteExempt.contains(reason), !c.builder, !c.app.isOwn, !c.dns,
              c.ip.map(Policy.isLocal) != true else { return .free }
        let names = names ?? siteNames(c)
        guard !names.isEmpty else { return .free }
        let tunnelOf = { (name: String?) in name.flatMap { RouteProbe.isTunnel($0) ? $0 : nil } }
        let tunnel = tunnelOf(c.ip.flatMap { RouteProbe.routed($0) }) ?? tunnelOf(RouteProbe.defaultRoute())
        guard let exit = addOn.siteExit(names: names, tunnel: tunnel) else { return .free }
        let intoTunnel = headsIntoTunnel(c), keys = routeKeys(c)
        if intoTunnel, let way { return Self.siteGate(exit, intoTunnel: true, direct: way == .direct, viaServer: way == .viaServer) }
        return Self.siteGate(exit, intoTunnel: intoTunnel, direct: intoTunnel && state.confirmedDirect(keys),
                             viaServer: intoTunnel && state.knownViaServer(keys, lasting: exit.viaServer == .met))
    }

    /// The gate by the way a connection goes: past the tunnel, the device's own country; into it,
    /// the way the client was seen to take the site lately (`direct`, `viaServer`), else the
    /// countries of both ways when they agree, else the client's route for this very connection.
    static func siteGate(_ exit: SiteExit, intoTunnel: Bool, direct: Bool, viaServer: Bool) -> SiteGate {
        guard intoTunnel else { return gate(exit, exit.direct) }
        if direct { return gate(exit, exit.direct) }
        if viaServer { return gate(exit, exit.viaServer) }
        if exit.direct == .pending || exit.viaServer == .pending { return .wait(exit) }
        if exit.direct == .met, exit.viaServer == .met { return .free }
        if exit.direct.refuses, exit.viaServer.refuses { return .close(exit, exit.viaServer) }
        return .byRoute(exit)
    }

    static func gate(_ exit: SiteExit, _ verdict: SiteExit.Verdict) -> SiteGate {
        switch verdict {
        case .met: return .free
        case .pending: return .wait(exit)
        case .notMet, .notMetInTurn, .unmeasurable: return .close(exit, verdict)
        }
    }

    /// The names a connection is judged by: its site's. Without one, QUIC by the names the system's
    /// lookups gave its address: one address serves many sites, and another connection to it closed
    /// for one of them would close the others' too, while QUIC closed only falls back to TCP, which
    /// names its site.
    func siteNames(_ c: Connection) -> [String] {
        if let host = Self.siteName(c.host) { return [host] }
        guard c.udp, c.port == "443", let ip = c.ip else { return [] }
        return LookedUpNames.shared.names(of: ip)
    }

    /// The networks changed for the sites' countries and for the add-on's routes
    /// (`FilterAddOn.networkChanged`): the default route, or the addresses of the real networks or
    /// of the tunnels. Not every message of the routing socket: an interface's flags flickering
    /// (AirDrop's) change nothing.
    static func sitesNetworkChanged() {
        guard let addOn = FilterEnvironment.addOn, addOn.watchesSites || addOn.followsNetwork else { return }
        let now = TunnelGuard.readAddresses()
        let print = [RouteProbe.defaultRoute(fresh: true) ?? "-"] + now.tunnels.sorted() + ["|"] + now.real.sorted()
        let changed = printLock.withLock { () -> Bool in
            defer { lastPrint = print }
            return lastPrint != nil && lastPrint != print
        }
        if changed { addOn.networkChanged() }
    }

    private static let printLock = NSLock()
    nonisolated(unsafe) private static var lastPrint: [String]?

    /// The public services of DNS over HTTPS, by their names: a constant table of services, like
    /// the table of national domains, not of programs.
    static let resolverNames = ["dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com",
                                "dns.adguard-dns.com", "common.dot.dns.yandex.net", "dns.nextdns.io"]

    /// A name of a public service of DNS over HTTPS (`resolverNames`), or of one of its parts
    /// (a name under one of them).
    public static func isResolverName(_ name: String) -> Bool {
        resolverNames.contains { name == $0 || name.hasSuffix("." + $0) }
    }

    /// A name hidden (ECH) and none from the system: the names the system's lookups gave the
    /// address, the watched sites' among them (`SiteExitWatch.lookUpSites`), and the public one.
    func hiddenSiteNames(_ c: Connection) -> [String] {
        Array(Set((c.ip.map(LookedUpNames.shared.names(of:)) ?? []) + [c.host].compactMap { $0 }))
    }

    // MARK: Connections let through, looked at again

    /// About how long a connection let through goes on between two looks (`siteRecheck`) while it
    /// sends: the bytes let through between them follow its pace, at most doubled from one look to
    /// the next, so that a burst at its start doesn't put the next look off for long.
    static let siteRecheckEvery: TimeInterval = 10
    /// Bytes let through before the first look, and the bounds of those between later ones.
    static let siteRecheckFirst = 4_096
    static let siteRecheckLeast = 4_096
    static let siteRecheckMost = 8_388_608

    /// A web connection let through while sites are watched, kept to be looked at again about every
    /// `siteRecheckEvery` (`siteRecheck`): its site may be closed later, and macOS lets a filter end
    /// only a connection it still reads. Only outgoing bytes are read, a few at a time; nil: let go
    /// for good.
    /// - Parameters:
    ///   - end: where the bytes at hand end among those the connection sent.
    ///   - count: how many bytes are at hand.
    func keptForSites(_ c: Connection, _ reason: Policy.Reason, names: [String], _ flow: NEFilterFlow,
                      end: Int, count: Int, way: SiteWay? = nil) -> NEFilterDataVerdict? {
        guard let addOn, addOn.watchesSites || addOn.keepsSiteFlows, state.blocks, !names.isEmpty,
              !Self.siteExempt.contains(reason), !c.builder, !c.app.isOwn, !c.dns, c.ip.map(Policy.isLocal) != true
        else { return nil }
        let f = SiteFlow(c: c, reason: reason, names: names, at: ProcessInfo.processInfo.systemUptime, sent: end, way: way ?? knownWay(c))
        guard siteFlowLock.withLock({ siteFlows.insertIfRoom(f, for: flow.identifier) }) else { return nil }
        return NEFilterDataVerdict(passBytes: count + Self.siteRecheckFirst, peekBytes: 1)
    }

    /// The way remembered for a connection into the tunnel, let through by it without waiting for its
    /// own route: kept with it, as the mark may be gone by the next look.
    func knownWay(_ c: Connection) -> SiteWay? {
        guard headsIntoTunnel(c) else { return nil }
        let keys = routeKeys(c)
        if state.confirmedDirect(keys) { return .direct }
        return state.knownViaServer(keys, lasting: true) ? .viaServer : nil
    }

    /// A connection let through once the client's route for it was known (`settle`): kept as any.
    func keptAfterRoute(_ p: Pending, _ flow: NEFilterFlow, end: Int, count: Int, way: SiteWay) -> NEFilterDataVerdict {
        guard case .allow(let reason) = p.c.decision else { return .allow() }
        let names = p.c.hidden ? hiddenSiteNames(p.c) : siteNames(p.c)
        return keptForSites(p.c, reason, names: names, flow, end: end, count: count, way: way) ?? .allow()
    }

    /// A kept connection's next bytes: closed if its site's condition now refuses the country its
    /// route shows, else let on for about `siteRecheckEvery` more. A country yet unmeasured or
    /// unmeasurable closes only connections to come.
    func siteRecheck(_ f: SiteFlow, _ flow: NEFilterFlow, _ offset: Int, _ bytes: Data) -> NEFilterDataVerdict {
        guard state.blocks, let addOn, addOn.watchesSites || addOn.keepsSiteFlows else {
            _ = siteFlowLock.withLock { siteFlows.removeValue(forKey: flow.identifier) }
            return .allow()
        }
        if case .close(let exit, let verdict) = siteGate(f.c, f.reason, names: f.names, way: f.way), verdict.refuses {
            _ = siteFlowLock.withLock { siteFlows.removeValue(forKey: flow.identifier) }
            FilterLog.main.info("site: open connection closed")
            return closeSite(f.c, exit, verdict, flow) ? .allow() : .drop()
        }
        let now = ProcessInfo.processInfo.systemUptime
        let end = offset + bytes.count
        let more = Self.siteRecheckWindow(sent: end - f.sent, over: now - f.at)
        siteFlowLock.withLock {
            siteFlows[flow.identifier]?.at = now
            siteFlows[flow.identifier]?.sent = end
        }
        return NEFilterDataVerdict(passBytes: bytes.count + more, peekBytes: 1)
    }

    /// The bytes let through till the next look, for those `sent` since the last one `over` that
    /// many seconds: about `siteRecheckEvery` at that pace, no more than twice as many as then.
    static func siteRecheckWindow(sent: Int, over elapsed: TimeInterval) -> Int {
        let sent = max(sent, 1)
        let paced = Double(sent) * siteRecheckEvery / max(elapsed, 0.001)
        let most = Double(min(siteRecheckMost, 2 * max(sent, siteRecheckLeast)))
        return Int(min(max(paced, Double(siteRecheckLeast)), most))
    }

    /// QUIC: closed without a record, as the browser falls back to TCP, which is judged and told.
    static func isQUIC(_ c: Connection) -> Bool { c.udp && c.port == "443" }

    /// A connection closed by its site's condition: logged with the site and why, let through
    /// while nothing is blocked. `origin`: the program whose connection the client sends directly.
    /// Returns whether it is let through.
    @discardableResult
    func closeSite(_ c: Connection, _ exit: SiteExit, _ verdict: SiteExit.Verdict, _ flow: NEFilterFlow?,
                   blocks: Bool? = nil, origin: FilterState.Carrier? = nil) -> Bool {
        let blocks = blocks ?? state.blocks
        var event = FilterEvent(time: Date(), host: Self.siteName(c.host) ?? origin?.host, ip: c.ip, port: c.port,
                                app: origin?.shown ?? c.program.shown, blocked: blocks)
        event.listMode = c.listMode?.rawValue
        if origin != nil { event.excluded = true }
        if origin?.own == true { event.own = true }
        event.site = exit.site
        switch verdict {
        case .notMet(let country):
            event.siteState = "notMet"
            event.siteCountry = country
        case .notMetInTurn(let countries):
            event.siteState = "notMet"
            event.siteCountry = countries
            event.siteInTurn = true
        case .unmeasurable:
            event.siteState = "unmeasurable"
        case .pending, .met:
            event.siteState = "unverified"
        }
        state.record(event)
        if blocks, let flow { forgetIntoTunnel(c, flow) }
        FilterLog.main.info("""
            site \(event.siteState ?? "", privacy: .public): \(blocks ? "blocked" : "would block", privacy: .public) \
            \(c.host ?? "-", privacy: .private(mask: .hash)) \(c.ip ?? "-", privacy: .private(mask: .hash)):\(c.port ?? "-", privacy: .public)
            """)
        return !blocks
    }

    /// At a connection's start, let through by the lists for `reason`: its site's condition. nil:
    /// none applies, and the connection goes on as the lists said.
    func siteAtStart(_ c: Connection, _ reason: Policy.Reason, _ socket: NEFilterSocketFlow, _ flow: NEFilterFlow,
                     settled: Bool = false) -> NEFilterNewFlowVerdict? {
        guard let addOn, addOn.watchesSites || addOn.keepsSiteFlows && state.blocks, !Self.siteExempt.contains(reason),
              !c.builder, !c.dns else { return nil }
        let peek = { () -> NEFilterNewFlowVerdict in
            self.noteStart(flow)
            self.readsFirst(c, flow)
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 4096)
        }
        // A web connection without a site's name yet: its first bytes name it.
        if c.canSniff, Self.siteName(c.host) == nil { return peek() }
        // QUIC: its first packets name its site (`quicFirstBytes`), whatever name the system gave.
        if Self.isQUIC(c), c.ip.map(Policy.isLocal) != true, !c.app.isOwn {
            quicLock.withLock { quicNaming[flow.identifier] = QUICNaming(c: c, reason: reason) }
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true,
                                      peekOutboundBytes: QUICInitial.most)
        }
        let gate = siteGate(c, reason)
        switch gate {
        case .free:
            // Its first bytes read all the same: it is kept for a later look (`keptForSites`).
            return c.canSniff && state.blocks ? peek() : nil
        case .close(let exit, let verdict):
            if Self.isQUIC(c) { return state.blocks ? dropped(c, flow) : nil }
            return closeSite(c, exit, verdict, flow) ? nil : .drop()
        case .byRoute(let exit):
            // A ClientHello lets the client choose its route, and then tells it (`startVerify`).
            if c.canSniff { return peek() }
            if Self.isQUIC(c) { return state.blocks ? dropped(c, flow) : nil }
            // Anything else carries the program's data from its first bytes: not let on before its
            // route is known.
            return closeSite(c, exit, .pending, flow) ? nil : .drop()
        case .wait(let exit):
            // Measured once already, and still not: closed till it is.
            if settled {
                if Self.isQUIC(c) { return state.blocks ? dropped(c, flow) : nil }
                return closeSite(c, exit, .pending, flow) ? nil : .drop()
            }
            guard state.blocks else { return nil }
            addOn.whenExitSettled(exit.site, within: Self.siteWait) { [weak self] in
                // Never before the pause verdict is returned: a flow can be resumed only once paused.
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.02) {
                    guard let self else { return }
                    var verdict = self.siteAtStart(c, reason, socket, flow, settled: true)
                    // The site's countries hold: on as the lists said, a web connection by its first
                    // bytes (`keptForSites`). UDP isn't guarded after a wait (the guard may hold it
                    // once more): QUIC is closed instead, and falls back.
                    if verdict == nil {
                        if c.udp {
                            verdict = .drop()
                        } else if c.canSniff, self.state.blocks {
                            verdict = peek()
                        } else {
                            self.note(reason, c)
                            verdict = self.reported(NEFilterNewFlowVerdict.allow(), c, flow)
                        }
                    }
                    self.resumeFlow(flow, with: verdict!)
                }
            }
            return .pause()
        }
    }

    /// At a connection's first bytes, let through by the lists for `reason`: its site's condition.
    /// nil: on as the lists said.
    /// - Parameter hiddenNames: the name was hidden (ECH) and the system gave none: the names the
    ///   system's lookups gave the address stand for the site's.
    func siteAtFirstBytes(_ c: Connection, _ reason: Policy.Reason, _ flow: NEFilterFlow, _ bytes: Data, since: Date?,
                          hiddenNames: Bool, settled: Bool = false) -> NEFilterDataVerdict? {
        var names: [String]?
        if hiddenNames { names = hiddenSiteNames(c) }
        let gate = siteGate(c, reason, names: names)
        switch gate {
        case .free:
            return nil
        case .close(let exit, let verdict):
            return closeSite(c, exit, verdict, flow) ? nil : .drop()
        case .byRoute(let exit):
            // A name hidden too: the client sees no more of it than the filter does, the address
            // and the public name, and its route for this very connection shows all the same.
            return startVerify(c, flow, bytes, since: since, site: exit)
        case .wait(let exit):
            if settled { return closeSite(c, exit, .pending, flow) ? nil : .drop() }
            guard state.blocks, let addOn else { return nil }
            addOn.whenExitSettled(exit.site, within: Self.siteWait) { [weak self] in
                // Never before the pause verdict is returned: a flow can be resumed only once paused.
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.02) {
                    guard let self else { return }
                    // Settled: never paused again.
                    let verdict = self.siteAtFirstBytes(c, reason, flow, bytes, since: since, hiddenNames: hiddenNames,
                                                        settled: true)
                    // A verdict given (closed, or on to the route check that keeps it itself): not
                    // kept here too, or its later bytes would skip the route check (`siteFlows` first).
                    if let verdict { return self.resumeFlow(flow, with: verdict) }
                    self.note(reason, c)
                    let names = hiddenNames ? self.hiddenSiteNames(c) : self.siteNames(c)
                    let kept = self.keptForSites(c, reason, names: names, flow, end: bytes.count, count: bytes.count)
                    self.resumeFlow(flow, with: self.reported(kept ?? .allow(), c, flow))
                }
            }
            // Paused until the client's route for the site is known: resumed here then.
            return .pause()
        }
    }

    /// A QUIC connection's first packets: the site's name read from them (`QUICInitial`) for its
    /// site's condition; the rest goes on unread. Closed without a record: the browser falls back to
    /// TCP, which is judged and logged. A name that may hide another (ECH) stands with the names the
    /// system's lookups gave the address; with none read, those alone.
    /// - Parameter at: where the bytes begin among those the connection sent: macOS hands its
    ///   datagrams over one at a time, each at its own place, those before still held.
    func quicFirstBytes(_ q: QUICNaming, _ socket: NEFilterSocketFlow, _ flow: NEFilterFlow, _ bytes: Data, at: Int) -> NEFilterDataVerdict {
        var q = q
        // Closed already: the rest goes with it, without a record of its own.
        if q.closed {
            quicLock.withLock { quicNaming[flow.identifier] = q }
            return .drop()
        }
        q.datagrams = q.datagrams.prefix(max(0, at)) + bytes
        q.count += 1
        let reading = QUICInitial.read(q.datagrams)
        if reading == .partial, q.datagrams.count < QUICInitial.most, q.count < Self.quicDatagramsMost {
            quicLock.withLock { quicNaming[flow.identifier] = q }
            return NEFilterDataVerdict(passBytes: 0, peekBytes: QUICInitial.most)
        }
        let c = q.c
        _ = takeStart(flow)
        var names: [String]?
        if case .hello(let name?, let hidden) = reading {
            // A hidden one (ECH): the names the address was looked up for, the watched sites' among
            // them (`SiteExitWatch.lookUpSites`); none, it is no watched site's.
            names = hidden ? Array(Set((c.ip.map(LookedUpNames.shared.names(of:)) ?? []) + [name])) : [name]
        }
        let on = { () -> NEFilterDataVerdict in
            self.note(q.reason, c)
            let kept = self.keptForSites(c, q.reason, names: names ?? self.siteNames(c), flow, end: at + bytes.count, count: bytes.count)
            return self.guarded(self.reported(kept ?? .allow(), c, flow), q.reason, c, socket, refused: { .drop() }) { .pause() }
        }
        let gate = siteGate(c, q.reason, names: names)
        FilterLog.main.debug("""
            site: QUIC \(names == nil ? "unnamed" : "named", privacy: .public) \(names?.first ?? "-", privacy: .private(mask: .hash)) \
            \(gate.exit == nil ? "free" : "watched", privacy: .public)
            """)
        switch gate {
        case .free:
            return on()
        // Not yet measured: closed at once too. UDP isn't guarded after a wait (the guard may hold
        // it once more), and the browser's TCP waits for the countries in its place.
        case .close, .byRoute, .wait:
            guard state.blocks else { return on() }
            forgetIntoTunnel(c, flow)
            q.closed = true
            q.datagrams = Data()
            quicLock.withLock { quicNaming[flow.identifier] = q }
            return .drop()
        }
    }

    /// A connection the client sends directly for another program, to a watched site: judged by
    /// the country the device's own address has. Returns whether it is let through.
    func carriedSite(_ c: Connection, _ origin: FilterState.Carrier, quic: Bool) -> Bool {
        guard let addOn, addOn.watchesSites else { return true }
        var names = [origin.host, Self.siteName(c.host)].compactMap { $0 }
        if names.isEmpty, quic, let ip = c.ip { names = LookedUpNames.shared.names(of: ip) }
        guard !names.isEmpty, let exit = addOn.siteExit(names: Array(Set(names)), tunnel: nil) else { return true }
        if exit.direct == .met { return true }
        if quic && origin.host == nil && Self.siteName(c.host) == nil { return !state.blocks }
        return closeSite(c, exit, exit.direct, nil, origin: origin)
    }
}

// MARK: The watch's own checks

extension FilterProvider {
    /// The extension's own connection into a tunnel while sites are watched: a check of a site's exit
    /// (`SiteExitWatch`), whose request names the site. Queued as any connection into the tunnel, by
    /// its address and by the name and ClientHello of its first bytes (`ownProbeBytes`): should the
    /// client send it directly, that connection is closed before a byte goes out (`carried`). Only
    /// its first bytes are read. Any other connection of the extension's goes on.
    func ownProbe(_ c: Connection, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard addOn?.watchesSites == true, !c.udp, !c.dns, let ip = c.ip, !Policy.isLocal(ip), let port = c.port,
              Self.queuesIntoTunnel(port: port), headsIntoTunnel(c) else { return .allow() }
        state.wentIntoTunnel(ip, port: port, udp: false, app: c.app, flow: flow.identifier, probe: true)
        state.awaitHello(flow.identifier, address: ip, port: port, udp: false, host: nil)
        state.noteOwnProbe(flow.identifier)
        return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 4096)
    }

    /// An own check's first bytes: the name they give and the random of its ClientHello, which a
    /// client relaying it keeps (`FilterState.relayed`). Let on whole then.
    func ownProbeBytes(_ socket: NEFilterSocketFlow, _ readBytes: Data) -> NEFilterDataVerdict {
        let host = HostSniffer.host(in: readBytes)
        if host == nil, HostSniffer.needsMore(readBytes), readBytes.count < 16_384 {
            state.noteOwnProbe(socket.identifier)
            return NEFilterDataVerdict(passBytes: 0, peekBytes: 16_384)
        }
        let remote = Flows.remote(socket)
        state.wentIntoTunnel(remote?.host, port: remote?.port, udp: false, host: Self.siteName(host?.lowercased()),
                             hello: TLSRecord.helloRandom(readBytes), read: true, flow: socket.identifier, probe: true)
        return .allow()
    }
}

extension FilterState {
    /// An own check whose first bytes are to be read (`FilterProvider.ownProbe`). Those that never
    /// sent any go after a minute, once there are many.
    func noteOwnProbe(_ flow: UUID, now: Date = Date()) {
        ownProbeLock.withLock {
            if ownProbeFlows.count > 256 { ownProbeFlows = ownProbeFlows.filter { now.timeIntervalSince($0.value) < 60 } }
            ownProbeFlows[flow] = now
        }
    }

    /// Taken out as its first bytes come, or as it ends: whether it was one.
    func takeOwnProbe(_ flow: UUID) -> Bool {
        ownProbeLock.withLock { !ownProbeFlows.isEmpty && ownProbeFlows.removeValue(forKey: flow) != nil }
    }

    /// The client sent an own check directly, and its connection was closed (`FilterProvider.carried`).
    func ownProbeWasCarried(now: Date = Date()) {
        intoTunnelLock.withLock { ownProbeCarriedAt = now }
        FilterLog.main.notice("own check of a site's exit sent directly by the client: closed")
    }

    /// The client sent an own check directly since `since`: the exit is to be measured another way
    /// (`SiteExitWatch`), the site's own connections telling its route.
    public func ownProbeCarried(since: Date) -> Bool {
        intoTunnelLock.withLock { ownProbeCarriedAt.map { $0 >= since } ?? false }
    }
}
