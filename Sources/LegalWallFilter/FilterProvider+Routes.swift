// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// The routes of the secure connection's program: which connections it sends into the tunnel and
/// which past it, told by their first bytes and its own connections.
extension FilterProvider {
    /// A site's name, not an address: what the lists and the queue by name know.
    static func siteName(_ host: String?) -> String? {
        host.flatMap { IPv4.parse($0) == nil && IPv6.parse($0) == nil ? $0 : nil }
    }

    /// The site a connection let through at a listed site's address is reported by: none for a bare
    /// address or a hidden name, whose public front is no site the user opened.
    static func sharedName(_ c: Connection) -> String? {
        c.hidden ? nil : siteName(c.host)
    }

    /// Goes into the tunnel, or is bound for it: by its route; with none yet, by where the routes
    /// send its address; a connection by name with no address yet, by where the default route goes.
    func headsIntoTunnel(_ c: Connection) -> Bool {
        switch c.path {
        case .tunnel?:
            return true
        case nil:
            if let ip = c.ip { return RouteProbe.routed(ip).map(RouteProbe.isTunnel) == true }
            return c.host != nil && RouteProbe.defaultIsTunnel
        case .transport?, .direct?:
            return false
        }
    }

    /// Into the tunnel (or bound for it) and let on: queued, since the client carrying it may send it
    /// directly by its own rules. Only connections let through or waiting for their first bytes, so
    /// a client's direct connection is never paired with one the filter closed; one closed later, or
    /// found going another way at its first bytes, leaves the queue.
    /// `start`: at its start, nothing of it queued yet. `firstBytes`: at its first bytes, with its
    /// ClientHello's random if any (`hello`).
    /// Never a lookup to a DNS port: the resolver is no site, and the client's own lookups to it
    /// would be taken for a carry and dropped.
    func noteIntoTunnel(_ c: Connection, _ flow: NEFilterFlow, start: Bool, hello: Data? = nil, firstBytes: Bool = false) {
        guard !c.builder, c.ip.map(Policy.isLocal) != true, let port = c.port, Self.queuesIntoTunnel(port: port) else { return }
        // A lookup's name is the one asked for, not where it goes: the resolver looks up the
        // client's own server, and the client's connection there carries nothing.
        let name = c.dns ? nil : Self.siteName(c.host)
        guard c.ip != nil || name != nil else { return }
        let state = FilterState.shared
        let goesOn: Bool
        switch c.decision {
        case .allow, .wait: goesOn = true
        // Let through only while nothing is blocked.
        case .block, .refuse: goesOn = !state.blocks
        }
        if goesOn && headsIntoTunnel(c) {
            state.wentIntoTunnel(c.ip, port: port, udp: c.udp, app: c.program, host: name, hello: hello, read: firstBytes, flow: flow.identifier,
                                 forebears: c.forebears, launchedBy: c.launchedBy)
        } else if !start {
            state.forget(flow.identifier, address: c.ip, port: port, udp: c.udp, host: name)
        }
    }

    /// Lookups to a DNS port are never queued.
    static func queuesIntoTunnel(port: String) -> Bool { port != "53" && port != "853" }

    /// Where it goes, or its site, shows with its first bytes: read then. A web connection's bytes
    /// also name the site for the lists, should it go out directly.
    func waitForFirstBytes(_ c: Connection, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        if c.canSniff { noteStart(flow) }
        readsFirst(c, flow)
        let inbound = readsAnswerInbound(c, flow)
        return .filterDataVerdict(withFilterInbound: inbound, peekInboundBytes: inbound ? 1 : 0, filterOutbound: true,
                                  peekOutboundBytes: c.canSniff ? 4096 : 1)
    }

    /// Its first bytes are read before they go on: till then no client relays it, and a ClientHello
    /// of the client's in its place is the client's own. TCP only: only there does a ClientHello's
    /// random identify it.
    func readsFirst(_ c: Connection, _ flow: NEFilterFlow) {
        guard !c.builder, !c.udp, let port = c.port else { return }
        FilterState.shared.awaitHello(flow.identifier, address: c.ip, port: port, udp: false, host: c.dns ? nil : Self.siteName(c.host))
    }

    /// A connection into the tunnel the filter closed after all: out of the queue.
    func forgetIntoTunnel(_ c: Connection, _ flow: NEFilterFlow) {
        guard !c.builder, let port = c.port else { return }
        FilterState.shared.forget(flow.identifier, address: c.ip, port: port, udp: c.udp, host: c.dns ? nil : Self.siteName(c.host))
    }

    /// What the client's routes are remembered by: the site's name, or the address when there is
    /// none or it hides behind a public front (ECH). Not both: a site's route would then stand for
    /// every site at the same CDN address, which the client may route apart.
    func routeKeys(_ c: Connection) -> [String] {
        [(c.hidden ? nil : Self.siteName(c.host)) ?? c.ip].compactMap { $0 }
    }

    /// A confirmed direct route is kept by the address too: QUIC names no site and is found by it.
    static func directKeys(_ p: Pending) -> [String] {
        [p.host, p.c.ip].compactMap { $0 }
    }

    /// The names a carried connection marks its route by: the site's name in its first bytes, which
    /// the client routes it by. Major browsers mark every ClientHello as hiding a name (GREASE ECH)
    /// yet carry the site's own name. A name that really hides another names a public front, told by
    /// the program's own connection (`origin`) having had another name: the program's name marks it
    /// then, if the connection is known for sure (`exact`); otherwise the mark is by the address, as
    /// it is when the bytes name nothing.
    static func markNames(_ name: String?, _ bytes: Data, carrying origin: FilterState.Carrier?, exact: Bool) -> [String] {
        guard let name else { return [] }
        guard HostSniffer.hidesName(in: bytes), let theirs = origin?.host, theirs != name else { return [name] }
        return exact ? [theirs] : []
    }

    /// How soon after a program's UDP into the tunnel the client's unbound UDP to a web port is taken
    /// for its carry: a client relays datagrams as they come, while its own transport to a server at
    /// an address a site shares may open at any time.
    static let unboundWindow: TimeInterval = 3

    /// The default route leads into a tunnel: a connection to block was sent past it by its routes.
    static func pastTunnel() -> Bool {
        RouteProbe.defaultIsTunnel
    }

    /// When a connection began whose site condition the route may decide: a client routing by address
    /// or by program sends it directly as it opens, before the program's first bytes, and that
    /// counts. Taken back at its first bytes or when it closes. At most 4096 entries; with no room,
    /// its first bytes stand for its start.
    func noteStart(_ flow: NEFilterFlow) {
        guard addOn?.watchesSites == true else { return }
        let now = Date()
        startedLock.withLock {
            if started.count >= 4096, now.timeIntervalSince(startedSwept) > 1 {
                started = started.filter { now.timeIntervalSince($0.value) < FilterState.carrierWindow }
                startedSwept = now
            }
            if started.count < 4096 { started[flow.identifier] = now }
        }
    }

    func takeStart(_ flow: NEFilterFlow) -> Date? {
        startedLock.withLock { started.removeValue(forKey: flow.identifier) }
    }

    /// The first bytes of a connection into the tunnel whose site condition the route decides. A TLS
    /// ClientHello is let on to the client, which routes by the name in it; the rest waits for the
    /// route. Without a ClientHello the client has nothing to route by, nor the filter to learn the
    /// route from: closed as not known yet.
    /// - Parameters:
    ///   - since: when the connection began; nil: its first bytes stand for it.
    ///   - site: the site's country condition: sent directly, the device's country must meet it;
    ///     through the server, the server's exit.
    func startVerify(_ c: Connection, _ flow: NEFilterFlow, _ bytes: Data, since: Date?, site: SiteExit) -> NEFilterDataVerdict {
        let keys = routeKeys(c)
        // A datagram is let through whole or not at all: no ClientHello passes on its own.
        let now = Date(), record = c.udp ? nil : TLSRecord.firstLength(bytes)
        // A ClientHello split over segments: all of it first, so the client has it whole to route by
        // and nothing after it goes before the route is known. Its start stays noted.
        if let record, record > bytes.count, record <= TLSRecord.most {
            if let since { startedLock.withLock { started[flow.identifier] = since } }
            return NEFilterDataVerdict(passBytes: 0, peekBytes: record)
        }
        guard let record else { return closeSite(c, site, .pending, flow) ? .allow() : .drop() }
        let p = Pending(c: c, host: c.hidden ? nil : Self.siteName(c.host), keys: keys, since: since ?? now, at: now, site: site)
        FilterLog.main.debug("site: \(c.host ?? "-", privacy: .private(mask: .hash)) held for the client's route")
        verifyLock.withLock { verifying[flow.identifier] = p }
        return NEFilterDataVerdict(passBytes: min(record, bytes.count), peekBytes: 1)
    }

    /// The program's next bytes, after its ClientHello: let through once the client was seen
    /// sending the connection directly; held meanwhile, while anything is blocked.
    /// - Parameters:
    ///   - end: where those bytes end among those the connection sent.
    ///   - count: how many they are.
    func verify(_ p: Pending, _ flow: NEFilterFlow, end: Int, count: Int) -> NEFilterDataVerdict {
        if wasCarried(p) { return passedDirectly(p, flow, end: end, count: count) }
        guard FilterState.shared.blocks else { return onUnheld(p, flow) }
        holdForRoute(p, flow, paused: true, end: end, count: count)
        return .pause()
    }

    /// Nothing is blocked: the connection goes on at once and its route, once known, is only logged.
    /// Held, it would wait for nothing.
    func onUnheld(_ p: Pending, _ flow: NEFilterFlow) -> NEFilterDataVerdict {
        let verdict = reported(NEFilterDataVerdict.allow(), p.c, flow)
        holdForRoute(p, flow, paused: false, end: 0, count: 0)
        return verdict
    }

    /// A connection waiting for the client's route.
    struct Holding {
        var p: Pending
        var flow: NEFilterFlow
        /// Paused, to be resumed with its verdict. Otherwise gone on already, nothing being blocked:
        /// only logged.
        var paused: Bool
        /// When it was held: resumed no sooner than its pause verdict is returned.
        var since: Date
        var keys: [String]
        /// The bytes it was held at: where they end among those it sent, and how many they are.
        var end: Int
        var count: Int
    }

    /// Waits, for at most `verifyWait` from its first bytes, until the client is seen sending the
    /// connection directly. Not seen: sent through its server, if the client had the ClientHello to
    /// choose its route by; otherwise not confirmed, which isn't the same, and is told so.
    func holdForRoute(_ p: Pending, _ flow: NEFilterFlow, paused: Bool, end: Int, count: Int) {
        let id = flow.identifier
        let address = p.c.ip.flatMap { ip in p.c.port.map { FilterState.routeKey(ip, port: $0, udp: p.c.udp) } }
        let keys = [address, p.host].compactMap { $0 }
        holdLock.withLock {
            holding[id] = Holding(p: p, flow: flow, paused: paused, since: Date(), keys: keys, end: end, count: count)
            for key in keys { holdingAt[key, default: []].insert(id) }
        }
        // Sent directly between the last look and now: not missed.
        if wasCarried(p) { settle(id, atDeadline: false) }
        let left = p.at.addingTimeInterval(Self.verifyWait).timeIntervalSinceNow
        DispatchQueue.global().asyncAfter(deadline: .now() + max(0.02, left)) { [weak self] in self?.settle(id, atDeadline: true) }
    }

    /// The client sent another program's connection directly: the connections held for that route
    /// go on at once. `carrying`: the connection it carries, once known. The watch's own probe is
    /// skipped: it names a site at another's address and confirms no site's route.
    func carriedDirectly(_ address: String, port: String, udp: Bool, hosts: [String] = [], carrying origin: FilterState.Carrier? = nil) {
        if origin?.probe == true { return }
        FilterState.shared.carriedDirectly(address, port: port, udp: udp, hosts: hosts)
        let keys = [FilterState.routeKey(address, port: port, udp: udp)] + hosts
        let woken = holdLock.withLock { holdingAt.isEmpty ? [] : keys.reduce(into: Set<UUID>()) { $0.formUnion(holdingAt[$1] ?? []) } }
        for id in woken { settle(id, atDeadline: false) }
    }

    /// A held connection settled: let through once the client was seen sending it directly;
    /// otherwise, at its deadline, blocked. Once: whoever takes it out of `holding` settles it.
    func settle(_ id: UUID, atDeadline: Bool) {
        guard let p = holdLock.withLock({ holding[id]?.p }) else { return }
        let carried = wasCarried(p)
        guard carried || atDeadline else { return }
        let taken: Holding? = holdLock.withLock {
            guard let h = holding.removeValue(forKey: id) else { return nil }
            for key in h.keys {
                holdingAt[key]?.remove(id)
                if holdingAt[key]?.isEmpty == true { holdingAt[key] = nil }
            }
            return h
        }
        guard let h = taken else { return }
        let verdict: NEFilterDataVerdict
        let state = FilterState.shared
        let site = h.p.site
        if carried, site.direct != .met {
            // Sent directly, and the site would see the device's own country, which its condition
            // doesn't allow.
            FilterState.shared.sentDirectly(Self.directKeys(h.p))
            let through = closeSite(h.p.c, site, site.direct, h.flow, blocks: h.paused ? state.blocks : false)
            guard h.paused else { return }
            verdict = through ? .allow() : .drop()
        } else if carried {
            guard h.paused else { return markPassed(h.p, h.flow) }
            verdict = passed(h.p, h.flow, end: h.end, count: h.count)
        } else {
            // Through the server: the site sees its exit.
            state.markViaServer(h.p.keys)
            if site.viaServer == .met {
                guard h.paused else { return }
                verdict = reported(keptAfterRoute(h.p, h.flow, end: h.end, count: h.count, way: .viaServer), h.p.c, h.flow)
            } else {
                let through = closeSite(h.p.c, site, site.viaServer, h.flow, blocks: h.paused ? state.blocks : false)
                guard h.paused else { return }
                verdict = through ? .allow() : .drop()
            }
        }
        // Never before the pause verdict is returned: a flow can be resumed only once paused.
        let wait = max(0, 0.02 - Date().timeIntervalSince(h.since))
        DispatchQueue.global().asyncAfter(deadline: .now() + wait) { [weak self] in self?.resumeFlow(h.flow, with: verdict) }
    }

    /// The client sent it directly since it began. A ClientHello waits for the client's own to be
    /// read: its server may share the site's name and address.
    func wasCarried(_ p: Pending) -> Bool {
        FilterState.shared.wasCarried(p.c.ip, port: p.c.port, udp: p.c.udp, host: p.host, since: p.since)
    }

    /// Seen sent directly by the client: let through, unless its site's condition doesn't allow the
    /// device's own country.
    func passedDirectly(_ p: Pending, _ flow: NEFilterFlow, end: Int, count: Int) -> NEFilterDataVerdict {
        if p.site.direct != .met {
            FilterState.shared.sentDirectly(Self.directKeys(p))
            return closeSite(p.c, p.site, p.site.direct, flow) ? .allow() : .drop()
        }
        return passed(p, flow, end: end, count: count)
    }

    /// Seen sent directly by the client: let through, followed, and reported to the add-on as gone
    /// directly (possibly a second time, by the client's connection).
    func passed(_ p: Pending, _ flow: NEFilterFlow, end: Int, count: Int) -> NEFilterDataVerdict {
        let verdict = reported(keptAfterRoute(p, flow, end: end, count: count, way: .direct), p.c, flow)
        markPassed(p, flow)
        return verdict
    }

    /// The client's routes for it hold: the next connections to it go at once, and it counts as gone
    /// directly.
    func markPassed(_ p: Pending, _ flow: NEFilterFlow) {
        FilterState.shared.sentDirectly(Self.directKeys(p))
        if case .allow(let reason) = p.c.decision { addOn?.wentDirectly(flow.identifier, reason: reason) }
    }

    /// How long the program's next bytes wait for the client to send its connection directly.
    static let verifyWait: TimeInterval = 2

    struct Pending: Sendable {
        /// The connection at its first bytes: its address then, if any (a connection by name may
        /// have none), is the one the client's route is looked for at.
        var c: Connection
        /// The site's name, if known.
        var host: String?
        var keys: [String]
        /// When the connection began, else its first bytes: the client's direct connection since
        /// then counts.
        var since: Date
        /// Its first bytes, a TLS ClientHello let on to the client to route by: the wait for the
        /// route runs from them.
        var at: Date
        /// The site's country condition, which the route decides.
        var site: SiteExit
    }

    /// The client's direct connection for another program's (`origin`). With the route check on, it
    /// is judged by the lists as that program's own direct connection. Let through, the program's
    /// connection, when known, is reported to the add-on as gone directly with the lists' reason:
    /// HTTP/3 to an allowlisted site names no site, yet goes directly by the white list all the same.
    /// With nothing to judge or mark, the connection isn't built at all. Returns whether it is let
    /// through.
    func carried(_ connection: @autoclosure () -> Connection, _ origin: FilterState.Carrier, quic: Bool) -> Bool {
        // The watch's own check of a site's exit, sent directly: closed before a byte goes out, in
        // any mode, since it is not the user's traffic.
        if origin.probe {
            FilterState.shared.ownProbeWasCarried()
            return false
        }
        let checks = FilterState.shared.checksRoutes
        let sites = addOn?.watchesSites == true
        guard checks || sites || origin.flow != nil && addOn != nil else { return true }
        let c = connection()
        let decision = carriedDecision(c, origin, quic: quic)
        if checks, !judgeCarried(c, origin, decision, quic: quic) { return false }
        // A site closed by the country it would see: sent directly, it sees the device's own.
        if sites, Self.leavesToSite(decision, checks: checks), !carriedSite(c, origin, quic: quic) { return false }
        if let flow = origin.flow, let addOn {
            var reason: Policy.Reason?
            if case .allow(let why) = decision { reason = why }
            addOn.wentDirectly(flow, reason: reason)
        }
        // Reported as the program's own would be: only while carried connections are judged,
        // otherwise any site goes directly.
        if checks, decision == .allow(.shared), let ip = c.ip { addOn?.wentShared(host: Self.sharedName(c), address: ip) }
        return true
    }

    /// Whether a site's condition is still to judge a connection the client sends directly: the lists
    /// let it on, or don't judge it at all, the route check being off. Off, the lists' block is no
    /// verdict: taken for one, it let a site off the white list see the device's own country
    /// (20.12.2026). On, a block was acted on and logged already (`judgeCarried`).
    static func leavesToSite(_ decision: Policy.Decision, checks: Bool) -> Bool {
        if case .allow = decision { return true }
        return !checks
    }

    /// The lists' decision on a connection the client sends directly for another program: as that
    /// program's own connection out directly, by the site's name its first bytes gave, else by the
    /// names the system's lookups gave the address. A site off the white list at the address of one
    /// on it is let through, as the program's own would be.
    func carriedDecision(_ c: Connection, _ origin: FilterState.Carrier, quic: Bool) -> Policy.Decision {
        let policy = FilterState.shared.currentPolicy
        let name = Self.siteName(c.host)
        // A hidden name (ECH) is the public one in front: the address's lookups tell the site, as
        // for the program's own connection.
        let hidden = c.hidden && name != nil
        let lookedUp = name == nil || hidden ? c.ip.map(LookedUpNames.shared.names(of:)) ?? [] : []
        let rules = Self.programRules(origin, policy)
        // At the address of a white list site, out directly as the program's own would go: the
        // route is the address's, whoever sends the connection.
        return policy.decide(host: name, ip: c.ip, path: .direct, canSniff: false,
                             quic: quic, hidden: hidden || name == nil && !lookedUp.isEmpty, lookedUp: lookedUp,
                             deniedApp: rules.denied, listedAt: Connection.listedAt)
    }

    /// Always Blocked for the program a carried connection is for, by its own rule or a launcher's,
    /// and the launcher whose rule it is.
    static func programRules(_ origin: FilterState.Carrier, _ policy: Policy) -> (denied: Bool, launchedBy: String?) {
        let inherited = policy.inheritedRule(program: Forebear(identifier: origin.program, bundle: origin.bundle), forebears: origin.forebears)
        let ownDenied = policy.isDeniedApp(identifier: origin.program, bundle: origin.bundle)
        let byLauncher = !ownDenied && inherited != nil
        return (ownDenied || inherited != nil, byLauncher ? inherited.map { origin.forebears[$0.depth - 1].key ?? "?" } : nil)
    }

    /// A connection the client sends directly for another program, by the lists' decision on it.
    /// Blocked, it is logged under that program. Returns whether it is let through.
    /// QUIC that names no site is dropped without a record, as on the main path, even when the
    /// system's lookups named its address: its row would show a bare address that may stand for many
    /// sites. The browser falls back to TCP, which names the site and is logged by it.
    func judgeCarried(_ c: Connection, _ origin: FilterState.Carrier, _ decision: Policy.Decision, quic: Bool = false) -> Bool {
        if case .allow = decision { return true }
        let state = FilterState.shared
        let policy = state.currentPolicy
        let name = Self.siteName(c.host)
        let blocks = state.blocks
        if decision == .refuse || quic && name == nil { return !blocks }
        var event = FilterEvent(time: Date(), host: name, ip: c.ip, port: c.port, app: origin.shown, blocked: blocks)
        event.excluded = true
        event.listMode = policy.listMode?.rawValue
        if origin.own { event.own = true }
        let rules = Self.programRules(origin, policy)
        if rules.denied { event.denied = true }
        else if Self.closes(policy, host: name, ip: c.ip) { event.closed = true }
        event.launchedBy = rules.launchedBy
        state.record(event)
        FilterLog.main.info("""
            carried \(blocks ? "blocked" : "would block", privacy: .public) \(name ?? "-", privacy: .private(mask: .hash)) \
            \(c.ip ?? "-", privacy: .private(mask: .hash)):\(c.port ?? "-", privacy: .public) \
            for \(origin.shown ?? "?", privacy: .private(mask: .hash)) by \(c.app.identifier ?? "?", privacy: .private(mask: .hash))
            """)
        return !blocks
    }
}
