// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Network
import NetworkExtension
import LegalWallRules

/// Sees every new connection on the device and lets it through or drops it by the `Policy`.
///
/// Where a connection goes is asked of the system: the routes for its destination (`RouteProbe`)
/// and the interface its source address belongs to. So any tunnel and split routing are handled as
/// the system applies them, whatever the client and its protocol. The connection's program matters
/// only for the program lists and the secure-connection programs the user allowed; otherwise it is
/// only logged.
///
/// The app's extension names a subclass as its filter provider. The subclass may start what its
/// edition needs (`startFilter`); every verdict stays here, in the open code.
///
/// The system calls it on its own queues concurrently: state is under locks, or on the main queue
/// (the system rules).
open class FilterProvider: NEFilterDataProvider, @unchecked Sendable {
    let state = FilterState.shared

    let addOn = FilterEnvironment.addOn

    /// This extension's own process: its connections and lookups are the external-address check the
    /// app asks for (`SiteProbe`), nothing of the user's. Told by the process, not by the signing
    /// identifier, which any program signed ad hoc can claim.
    static let ownPID = getpid()

    open override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        // Started again after a stop: rules are made again, from none in force.
        DispatchQueue.main.async {
            self.stopped = false
            self.inForce = nil
            // No update alongside the first rules (`applyFirst`): one asked for meanwhile follows them.
            self.applying = true
            self.applyAgain = false
        }
        state.onRulesChange = { [weak self] in self?.refreshRules() }
        state.onClientAllowed = { [weak self] in self?.unguard($0) }
        state.startedAgain()
        // An IPv6-only network maps IPv4-only sites into its own prefix: the lists see through it.
        NAT64.readPrefixes { Interfaces.nat64Prefixes() }
        // A tunnel's new address lets the guarded UDP out through it; any network change rereads the
        // prefix at once.
        Self.sitesNetworkChanged()
        TunnelGuard.shared.watch(network: { NAT64.networkChanged(); FilterProvider.sitesNetworkChanged() }) { [weak self] in self?.refreshRules(after: 0) }
        // macOS's own VPN set up or removed: its ports' rules at once.
        NetworkSettings.shared.onNativeVPNChange { [weak self] in self?.refreshRules(after: 0) }
        // Proxies switched on, off or changed: their rules at once.
        ProxyWatch.shared.onChange { [weak self] in self?.refreshRules(after: 0) }
        // UDP sockets the previous filter guarded, still open: guarded from the first rules.
        let inherited = TunnelGuard.shared.inherit()
        if inherited > 0 { FilterLog.main.notice("guarding \(inherited) targets of the filter before") }
        state.saveAtStart()
        // Who launched the programs still running, as the previous filter knew it.
        if FilterEnvironment.addOn != nil { Lineage.shared.restore(from: Lineage.file) }
        ClientScan.start()
        applyFirst { [state] error in
            state.setFiltering(error == nil)
            if error == nil { FilterEnvironment.addOn?.started() }
            completionHandler(error)
        }
    }

    public override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        FilterLog.main.notice("filter stopped: \(String(describing: reason), privacy: .public)")
        state.setFiltering(false)
        DispatchQueue.main.async {
            self.stopped = true
            self.inForce = nil
        }
        state.saveAtStop()
        BlockLog.shared.flush(wait: true)
        LookedUpNames.shared.save()
        TunnelGuard.shared.save()
        if FilterEnvironment.addOn != nil { Lineage.shared.save(to: Lineage.file) }
        FilterEnvironment.addOn?.stopped()
        completionHandler()
    }

    // MARK: The state of the connections in hand

    /// How many system rules macOS takes in one update, learned from its answers.
    var limit = RuleLimit()

    let limitLock = NSLock()

    /// When the next update of the system rules is due; one in progress; another wanted after it.
    /// Kept on the main queue.
    var rulesDue: DispatchTime?

    var applying = false

    var applyAgain = false

    /// After a failed update, how long until the next try; 0 while updates succeed.
    var retryDelay: TimeInterval = 0

    var lastApplied = DispatchTime(uptimeNanoseconds: 0)

    /// The rules last applied, if macOS took them: the same ones aren't sent again. The start's too
    /// (`applyFirst`): no update runs alongside them.
    var inForce: SystemRules?

    /// Stopped: an update still due is dropped. A filter replaced by an update lives on for a while,
    /// but its rules no longer apply.
    var stopped = false

    /// Minimum time between two updates: a torrent finds new addresses constantly, and each update
    /// costs the system some milliseconds.
    static let rulesGap: TimeInterval = 0.2

    /// Rules whose linger ends within this much are let go together.
    static let lingerSlack: TimeInterval = 5

    /// A VPN client's TCP connections waiting for their first byte to tell where they went, by flow.
    /// Closed before sending anything, they are let go too.
    var learning = FlowTable<Learning>()

    let learningLock = NSLock()

    /// Connections into the tunnel whose first bytes are read for the add-on, for their site's
    /// name alone (`namesFirst`).
    var naming = FlowTable<Void>()

    let namingLock = NSLock()

    /// Connections into a tunnel no answer has come back through yet, followed for that answer
    /// (`watchesAnswer`), by flow: the tunnel each went into.
    var answering = FlowTable<String>()

    /// Connections whose answer is read as it comes, since their way showed only at their first
    /// bytes (`readsAnswerInbound`), by where they stand. Under `answeringLock`.
    var answerInbound = FlowTable<AnswerInbound>()

    let answeringLock = NSLock()

    struct Learning {
        var program: String
        var ip: String
        var port: String
        /// Its program can build tunnels: its server is learned from it (`sawTCPTransport`).
        var learns: Bool
    }

    /// The client's connections to another program's address, waiting for their first bytes to name
    /// the site and tell whether they carry it or are the client's own (`FilterState.isOwnConnection`).
    var carriedFlows = FlowTable<CarriedFlow>()

    let carriedLock = NSLock()

    struct CarriedFlow {
        /// The program's connection found at its start: it is judged as that one if none is left to
        /// pair by its first bytes, and while that one's bytes went on unread, it is never taken for
        /// the client's own, whatever the age.
        var found: FilterState.Carrier
        /// The client (`AppIdentity.key`); nil for one of macOS's own.
        var client: String?
        /// The client can build tunnels.
        var learns: Bool
        /// Where it went at its start.
        var ip: String
        var port: String
    }

    /// Connections to a proxy read for their first message (`proxyBytes`), and the sites through a
    /// VPN client's proxy whose next message is read (`proxyNextBytes`), by flow.
    var proxyFlows = FlowTable<ProxyFlow>()

    var proxyNext = FlowTable<ProxyNext>()
    /// Plain-HTTP connections to a proxy whose next request is read (`proxyFollowBytes`), by flow.
    var proxyFollow = FlowTable<ProxyFollow>()

    let proxyLock = NSLock()

    /// White list connections into the tunnel waiting for the client's route (`verify`), by flow.
    var verifying = FlowTable<Pending>()

    let verifyLock = NSLock()

    /// White list connections waiting for the client's route, by flow, and the flows waiting at each
    /// route key ("protocol address port", the site's name). Woken when the client is seen sending
    /// one directly, else settled at their deadline: no polling, which many connections the client
    /// sends through its server would turn into dozens of wake-ups each.
    var holding: [UUID: Holding] = [:]

    var holdingAt: [String: Set<UUID>] = [:]

    let holdLock = NSLock()

    /// QUIC connections whose first packets are read for their site's name while sites are closed
    /// by country, by flow, as judged at their start.
    var quicNaming = FlowTable<QUICNaming>()

    let quicLock = NSLock()

    /// Web connections let through while sites are closed by the country they would see: rechecked
    /// now and then (`siteRecheck`), as a site's condition may close them later. None is dropped
    /// while it lasts (`FlowTable.insertIfRoom`): its next bytes would be taken for a new connection's.
    var siteFlows = FlowTable<SiteFlow>(most: 8192, stale: 86_400)
    let siteFlowLock = NSLock()

    struct SiteFlow {
        var c: Connection
        var reason: Policy.Reason
        var names: [String]
        /// When it was last judged (uptime), and where the bytes it had sent then ended.
        var at: TimeInterval
        var sent: Int
        /// The route the check saw it take (`settle`), or the one remembered for its site
        /// (`knownWay`): a connection's route through the client doesn't change in its life, while
        /// the site's marks go.
        var way: SiteWay? = nil
    }

    /// Into the tunnel, the way the client sent a connection: directly, or through its server.
    enum SiteWay { case direct, viaServer }

    /// Connections let through past the tunnel during a timed pause: judged again at their next
    /// bytes once blocking resumes (`keptThroughPause`). Bounded as `siteFlows`.
    var pausedFlows = FlowTable<PausedFlow>(most: 8192, stale: 86_400)
    let pausedFlowLock = NSLock()

    struct PausedFlow {
        /// The name the system gave it, if any.
        var host: String?
        /// Its first bytes were read: the site's name in them, if any, and whether they hide it (ECH).
        var read = false
        var named: String?
        var hides = false
        /// When it was last looked at (uptime), and where the bytes it had sent then ended.
        var at: TimeInterval
        var sent: Int
    }

    struct QUICNaming {
        var c: Connection
        var reason: Policy.Reason
        /// Its datagrams so far: macOS hands each over alone, and a ClientHello runs over two or more.
        var datagrams = Data()
        /// How many: a ClientHello fits in two or three, each at least 1 200 bytes (RFC 9000 §14.1).
        var count = 0
        /// Closed by them: macOS still hands over a datagram that was already waiting.
        var closed = false
    }

    /// Most datagrams read for a QUIC connection's name; each new one has all read again.
    static let quicDatagramsMost = 8

    /// When the connections the route check will judge by their first bytes began (`noteStart`).
    var started: [UUID: Date] = [:]

    var startedSwept = Date.distantPast

    let startedLock = NSLock()

    // MARK: Connections and their data

    public override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow else { return .allow() }
        let c = Connection(socket, host: socket.remoteHostname, sniffed: false)
        // The extension's own connections: the external-address checks (`SiteProbe`), out the way
        // they chose on purpose. Judged by the lists, the white list would close them; followed, they
        // would count as the user's traffic. One into a tunnel is queued as any program's, and closed
        // if the client sends it directly (`ownProbe`).
        if c.app.pid == Self.ownPID {
            // To a proxy: the self-check of its rule (`ProxyWatch.check`), or a check of the
            // external address the system sends through the proxy. Either shows the rule works.
            if c.proxy != nil { ProxyWatch.shared.sawCheck(ip: c.ip, port: c.port) }
            return ownProbe(c, flow)
        }
        // Another filter works: every connection goes as it is, out of this filter's sight after its
        // start. Its rules stay as they were.
        if state.yields { return .allow() }
        // To a proxy of the system's settings: judged by the site its first message names.
        if let proxy = c.proxy, let verdict = proxyStart(c, proxy, flow) { return verdict }
        // Into the tunnel: a tunnel client's connection to the same place just after is this one,
        // carried by the client's own rules, not its server (`FilterState.claim`).
        noteIntoTunnel(c, flow, start: true)
        // A VPN client not answered about, connecting now (`FilterState.connecting`).
        if c.signal, !c.builder, c.askable { state.connecting(c.app) }
        // A tunnel client's connection, wherever it goes: let go at once and whole. macOS still cuts
        // off every socket the filter has seen when the filter stops or starts (an update restarts
        // it); only the system rules for its server keep the tunnel's own connections out of sight.
        if c.builder {
            let pastTunnel = RouteProbe.defaultIsTunnel
            if pastTunnel { state.sawTunnel() }
            let udp = socket.socketProtocol == IPPROTO_UDP
            let client = c.app.isApple ? nil : c.programKey
            // A program able to build tunnels (one run as root): its connections past the tunnel may
            // be the tunnel's own, its server learned from them. Not another program of the client
            // allowed with it (its window): it sends no tunnel.
            let learns = c.app.mayBuildTunnels || c.buildsTunnels
            // UDP from an unbound socket that the routes send into the tunnel: a client never sends
            // into its own tunnel, so it goes out through the device's network by the socket's own
            // binding, unseen by the routes. To where another program's connection just went into the
            // tunnel (a client of fake addresses), it carries that one.
            let unbound = udp && learns && c.path == .tunnel && (c.local.map(RouteProbe.isUnspecified) ?? true)
            // Such UDP to a web port may be the client's own transport (a tunnel protocol over QUIC),
            // which `isServer` never knows there, at an address a site shares: so not where the client
            // reaches a server of its own on any port, and only right after the program's
            // (`unboundWindow`), as a client carrying it sends it.
            let unboundWeb = unbound && FilterState.webPorts.contains(c.port ?? "")
            // Another program's connection the client sends directly by its own rules, past its
            // tunnel. Not by the address alone at the client's own server: one behind a CDN shares it
            // with sites, and the first bytes tell (`learning`).
            if c.path != .tunnel || unbound, !c.nativeVPN, let ip = c.ip, let port = c.port,
               let found = state.carrier(ip, port: port, udp: udp, within: unboundWeb ? Self.unboundWindow : FilterState.carrierWindow,
                                         notOf: c.app.program),
               !state.isServer(program: client, ip, port: port, udp: udp), !(unboundWeb && state.holdsTransport(program: client, ip)) {
                state.record(.transport)
                // The site's name comes with its first bytes: for the lists, when the route check
                // judges the connection; for telling which connection it carries, when sites of
                // different names wait at the address. Paired then; the connection found now stands
                // in if none is left by then (its program sent its first bytes long after opening).
                // The client's own connection to its server under the site's name and address shows
                // only then, by its ClientHello.
                if c.canSniff, state.checksRoutes || addOn?.watchesSites == true
                    || addOn != nil && state.ambiguous(ip, port: port, udp: false) {
                    carriedLock.withLock {
                        carriedFlows[flow.identifier] = CarriedFlow(found: found, client: client, learns: learns, ip: ip, port: port)
                    }
                    return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true,
                                              peekOutboundBytes: 4096)
                }
                let origin = state.claim(host: Self.siteName(c.host), address: ip, port: port, udp: udp) ?? found.unpaired
                carriedDirectly(ip, port: port, udp: udp, carrying: origin)
                return carried(c, origin, quic: udp && port == "443") ? .allow() : .drop()
            }
            // Not macOS's own VPN: its ports have system rules of their own. Not UDP it may relay for
            // another program through its proxy (calls, games): with no tunnel up while it holds a
            // proxy, or after a relay was asked for, unless the address has a route of its own, as a
            // client's server does.
            if socket.socketProtocol == IPPROTO_UDP, c.path != .tunnel, !c.nativeVPN, let ip = c.ip, let port = c.port,
               !ProxyWatch.shared.udpMayBeRelayed(tunnel: pastTunnel) || RouteProbe.hasOwnRoute(to: ip) {
                state.sawUDPTransport(program: c.app.isApple ? nil : c.programKey, ip, port: port)
            }
            state.record(c.path == .tunnel ? .tunnel : .transport)
            // Its TCP server while the tunnel is up. A program that binds its socket to Wi-Fi itself
            // has no source address yet, and the routes send the server into the tunnel: the first
            // byte tells. In proxy mode, with no tunnel: its connections to web ports while its proxy
            // carried another program's lately, for the sites it sends directly; never taken for its
            // server then, as without a tunnel almost all of them are sites.
            let proxyMode = !pastTunnel && c.canSniff && addOn?.extendedRules == true && ProxyWatch.shared.clientLately()
            if socket.socketProtocol == IPPROTO_TCP, pastTunnel || proxyMode, !c.app.isApple, let program = c.programKey,
               let ip = c.ip, let port = c.port {
                // To a web port it may be a site the client dials by name, at another of its
                // addresses: its first bytes name the site, and it is no server then. Servers are
                // learned only of a program able to build tunnels: another program allowed with the
                // client (its window) has none, and its connections are read only for a site the
                // client carries by name.
                if c.path == .transport, !c.canSniff {
                    if learns { state.sawTCPTransport(program: program, ip, port: port) }
                } else if c.path == .transport || c.unbound, learns || c.canSniff {
                    learningLock.withLock {
                        learning[flow.identifier] = Learning(program: program, ip: ip, port: port, learns: learns && pastTunnel)
                    }
                    return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true,
                                              peekOutboundBytes: c.canSniff ? 4096 : 1)
                }
            }
            // Never reported. Its server's system rule comes only at the filter's next start
            // (`FilterState.transports`).
            return .allow()
        }
        // The site's name the system gives (the program asked for it by name), told to the add-on.
        // Not for macOS's resolver: its encrypted lookups go where the system sends them.
        if let addOn, addOn.readsAnswers, let ip = c.ip, let host = Self.givenName(socket), !Lookups.sentByResolver(socket) {
            addOn.named(host: host, address: ip)
        }
        if Lookups.isLookup(socket), Lookups.asker(socket).app.pid != Self.ownPID { lookupTried(c) }
        if Lookups.isLookup(socket), state.checksLookups {
            // A VPN client's: let go whole. Otherwise every message is judged as it goes: a socket
            // may ask several, and one sent into the tunnel may find it gone at its next message,
            // which would then go out directly. With the white list the answers are read too: where a
            // listed site's name leads (`Lookups.learnAliases`), which the resolver later asks for on
            // its own, even after the tunnel drops; and the names the addresses are for.
            let asker = Lookups.asker(socket)
            // The extension's own: the name of the external-address service (`SiteProbe`), asked of
            // macOS's resolver. Judged, the white list would refuse it.
            if asker.app.pid == Self.ownPID { return .allow() }
            if case .allow(let reason)? = Lookups.free(path: c.path, app: asker.app), reason != .tunnel {
                state.record(reason)
                return .allow()
            }
            return .filterDataVerdict(withFilterInbound: true, peekInboundBytes: 4096, filterOutbound: true, peekOutboundBytes: 1024)
        }
        // Lookups not judged by name: their answers still name the addresses (`LookedUpNames`).
        // Into the tunnel too while the add-on reads every answer; the questions to a server the
        // add-on set up are read for the one that would make the system's resolver encrypt them
        // (`Lookups.refusesDiscovery`).
        if Lookups.isLookup(socket), case .allow(let reason) = c.decision,
           reason != .tunnel || addOn?.readsAnswers == true {
            note(reason, c)
            // Its questions read as well: an answer counts only to one of them (`AskedQuestions`).
            return reported(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 4096, filterOutbound: true,
                                               peekOutboundBytes: 1024), c, flow)
        }
        switch c.decision {
        case .allow(let reason):
            // A site the add-on sends past the tunnel, going into it (`FilterAddOn.refusesIntoTunnel`).
            if refusedIntoTunnel(c, host: Self.givenName(socket)) { return dropped(c, flow) }
            // Its way past the tunnel made a moment ago: it may have found the old one (`checksWayAtFirstBytes`).
            if checksWayAtFirstBytes(c) { return waitForFirstBytes(c, flow) }
            // A site closed by the country it would see (extended version): its condition first.
            if let gated = siteAtStart(c, reason, socket, flow) { return gated }
            note(reason, c)
            if reason == .off, let kept = keptThroughPause(c, socket, flow) { return reported(kept, c, flow) }
            let names = namesFirst(c, socket, flow)
            let inbound = names && readsAnswerInbound(c, flow)
            let base: NEFilterNewFlowVerdict = names
                ? .filterDataVerdict(withFilterInbound: inbound, peekInboundBytes: inbound ? 1 : 0, filterOutbound: true, peekOutboundBytes: 4096)
                : .allow()
            let verdict = answerWatched(reported(base, c, flow), c, flow)
            return guarded(verdict, reason, c, socket, refused: { .drop() }) { .pause() }
        case .wait:
            return waitForFirstBytes(c, flow)
        case .block:
            if c.askable, recognizeVPNServer(c, udp: socket.socketProtocol == IPPROTO_UDP) { return .allow() }
            let host = socket.remoteHostname
            // Where the routes sent it as it came: logged so when it is judged after the answer.
            let excluded = Self.pastTunnel()
            if waitsForAnswer(c, settle: { [weak self] in
                guard let self else { return }
                let held = NEFilterNewFlowVerdict.pause()
                let c = Connection(socket, host: host, sniffed: false)
                let verdict = self.afterAnswer(c, socket, flow, allow: NEFilterNewFlowVerdict.allow(), drop: NEFilterNewFlowVerdict.drop(),
                                               held: held, excluded: excluded, wait: { self.waitForFirstBytes(c, flow) }) {
                    self.reported($0, $1, flow)
                }
                if verdict !== held { self.resumeFlow(flow, with: verdict) }
            }) { return .pause() }
            return conclude(c) ? .allow() : .drop()
        case .refuse:
            if recognizeVPNServer(c, udp: true) { return .allow() }
            return state.blocks ? .drop() : .allow()
        }
    }

    public override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        _ = learningLock.withLock { learning.removeValue(forKey: flow.identifier) }
        _ = namingLock.withLock { naming.removeValue(forKey: flow.identifier) }
        _ = carriedLock.withLock { carriedFlows.removeValue(forKey: flow.identifier) }
        _ = verifyLock.withLock { verifying.removeValue(forKey: flow.identifier) }
        _ = quicLock.withLock { quicNaming.removeValue(forKey: flow.identifier) }
        _ = siteFlowLock.withLock { siteFlows.removeValue(forKey: flow.identifier) }
        _ = pausedFlowLock.withLock { pausedFlows.removeValue(forKey: flow.identifier) }
        _ = takeStart(flow)
        _ = state.takeOwnProbe(flow.identifier)
        _ = answeringLock.withLock { answerInbound.removeValue(forKey: flow.identifier) }
        proxyLock.withLock {
            proxyFlows[flow.identifier] = nil
            proxyNext[flow.identifier] = nil
            proxyFollow[flow.identifier] = nil
        }
        return .allow()
    }

    public override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        guard let socket = flow as? NEFilterSocketFlow else { return .allow() }
        if let f = siteFlowLock.withLock({ siteFlows[flow.identifier] }) { return siteRecheck(f, flow, offset, readBytes) }
        if let f = pausedFlowLock.withLock({ pausedFlows[flow.identifier] }) { return afterPause(f, socket, flow, offset, readBytes) }
        if answerInboundPassed(flow) { return .allow() }
        if state.takeOwnProbe(flow.identifier) { return ownProbeBytes(socket, readBytes) }
        if let pf = proxyLock.withLock({ proxyFlows.removeValue(forKey: flow.identifier) }) { return proxyBytes(pf, socket, readBytes) }
        if let next = proxyLock.withLock({ proxyNext.removeValue(forKey: flow.identifier) }) {
            return proxyNextBytes(next, socket, readBytes)
        }
        if let f = proxyLock.withLock({ proxyFollow.removeValue(forKey: flow.identifier) }) { return proxyFollowBytes(f, socket, readBytes) }
        if namingLock.withLock({ naming.removeValue(forKey: flow.identifier) }) != nil {
            let host = HostSniffer.host(in: readBytes)
            if host == nil, HostSniffer.needsMore(readBytes), readBytes.count < 16_384 {
                namingLock.withLock { naming[flow.identifier] = () }
                return NEFilterDataVerdict(passBytes: 0, peekBytes: 16_384)
            }
            // A name hidden in the bytes (ECH) is the provider's, not the site's: not told.
            if let host, !HostSniffer.hidesName(in: readBytes), let ip = Flows.remote(socket)?.host { addOn?.named(host: host, address: ip) }
            if answerInboundJudged(flow), let passing = answerInboundPassing(flow, count: readBytes.count) { return passing }
            return .allow()
        }
        if let server = learningLock.withLock({ learning.removeValue(forKey: flow.identifier) }) {
            let web = FilterState.webPorts.contains(server.port)
            let host = web ? HostSniffer.host(in: readBytes) : nil
            if web, host == nil, HostSniffer.needsMore(readBytes), readBytes.count < 16_384 {
                learningLock.withLock { learning[flow.identifier] = server }
                return NEFilterDataVerdict(passBytes: 0, peekBytes: 16_384)
            }
            let local = Flows.local(socket).flatMap { RouteProbe.interface(owning: $0.host) }
            let real = local.map(Interfaces.isRealNetwork) == true
            // A site another program's connection went into the tunnel for, dialled by name: the
            // client carries that connection directly. At the client's own server only a connection
            // to this very address counts, as the client's own connections there may name any site
            // and a server behind a CDN shares its address with sites. A ClientHello relaying a
            // program's, by the random, is that connection wherever it went; one whose own
            // ClientHello had another random, or is yet to come, never is.
            let mine = TLSRecord.helloRandom(readBytes)
            if real, let host = host?.lowercased() {
                if let mine, let relayed = state.relayed(hello: mine) {
                    carriedDirectly(server.ip, port: server.port, udp: false,
                                    hosts: Self.markNames(host, readBytes, carrying: relayed, exact: true),
                                    carrying: relayed)
                    return carried(Connection(socket, host: host, sniffed: true, hidden: HostSniffer.hidesName(in: readBytes)), relayed, quic: false) ? .allow() : .drop()
                }
                let own = state.isServer(program: server.program, server.ip, port: server.port, udp: false)
                if let found = own ? state.carrier(host: host, address: server.ip, port: server.port, hello: mine)
                                   : state.carrier(host: host, hello: mine) {
                    // A server of the client's under a site's name: the client goes to this address
                    // under this name on its own, which is no carry of the user's visit to the site.
                    // Taken for a carry by name only when the address is the site's, as the system's
                    // lookups or the request gave it, or the client doesn't go there on its own.
                    let confirmed = LookedUpNames.shared.names(of: server.ip).contains(host)
                        || found.key == FilterState.routeKey(server.ip, port: server.port, udp: false)
                    if !confirmed, state.clientWentOwn(server.ip, port: server.port, host: host) { return .allow() }
                    let origin = state.claim(host: host, address: server.ip, port: server.port, udp: false, hello: mine) ?? found.unpaired
                    carriedDirectly(server.ip, port: server.port, udp: false,
                                    hosts: Self.markNames(host, readBytes, carrying: origin, exact: false),
                                    carrying: origin)
                    return carried(Connection(socket, host: host, sniffed: true, hidden: HostSniffer.hidesName(in: readBytes)), origin, quic: false) ? .allow() : .drop()
                }
                // Carrying none: the client's own, under this name.
                state.noteClientOwn(server.ip, port: server.port, host: host)
            }
            // Out through a real network, past the tunnel: the client's server.
            if real, server.learns { state.sawTCPTransport(program: server.program, server.ip, port: server.port) }
            return .allow()
        }
        if let pending = verifyLock.withLock({ verifying.removeValue(forKey: flow.identifier) }) {
            return verify(pending, flow, end: offset + readBytes.count, count: readBytes.count)
        }
        if let q = quicLock.withLock({ quicNaming.removeValue(forKey: flow.identifier) }) {
            return quicFirstBytes(q, socket, flow, readBytes, at: offset)
        }
        if let pending = carriedLock.withLock({ carriedFlows[flow.identifier] }) {
            let host = HostSniffer.host(in: readBytes)
            if host == nil, HostSniffer.needsMore(readBytes), readBytes.count < 16_384 { return NEFilterDataVerdict(passBytes: 0, peekBytes: 16_384) }
            carriedLock.withLock { _ = carriedFlows.removeValue(forKey: flow.identifier) }
            let name = host?.lowercased()
            let remote = Flows.remote(socket)
            let address = remote?.host ?? pending.ip, port = remote?.port ?? pending.port
            // Gone into the tunnel after all (a client that binds its socket to Wi-Fi itself has no
            // source address at its start, and the routes send the place into the tunnel): the
            // client's own connection through its tunnel, carrying nothing directly.
            let local = Flows.local(socket).flatMap { RouteProbe.interface(owning: $0.host) }
            if local.map(RouteProbe.isTunnel) == true { return .allow() }
            let mine = TLSRecord.helloRandom(readBytes)
            let seen = host ?? socket.remoteHostname
            // Its ClientHello relays a program's, by the random: it carries that very connection,
            // whatever the queues still hold.
            if let mine, let relayed = state.relayed(hello: mine) {
                carriedDirectly(address, port: port, udp: false, hosts: Self.markNames(name, readBytes, carrying: relayed, exact: true), carrying: relayed)
                return carried(Connection(socket, host: seen, sniffed: true, hidden: HostSniffer.hidesName(in: readBytes)), relayed, quic: false) ? .allow() : .drop()
            }
            // A random of no connection's, and every connection waiting there had a ClientHello of
            // its own or is yet to send one: this one carries none of them. It is the client's own
            // connection to its server under the site's name at the site's address: neither judged
            // nor taken as confirming the site's route.
            if let mine, state.isOwnConnection(host: name, address: address, port: port, hello: mine, found: pending.found) {
                if local.map(Interfaces.isRealNetwork) == true, pending.learns, let client = pending.client {
                    state.sawTCPTransport(program: client, address, port: port)
                }
                return .allow()
            }
            // Paired once the name is read: the connection to that site among those at the address.
            // None left (its program's connection older than the window by now): judged as the one
            // found at its start, never let through unjudged.
            let origin = state.claim(host: name, address: address, port: port, udp: false, hello: mine) ?? pending.found.unpaired
            carriedDirectly(address, port: port, udp: false, hosts: Self.markNames(name, readBytes, carrying: origin, exact: false), carrying: origin)
            return carried(Connection(socket, host: seen, sniffed: true, hidden: HostSniffer.hidesName(in: readBytes)), origin, quic: false) ? .allow() : .drop()
        }
        if Lookups.isLookup(socket), state.checksLookups { return lookup(socket, readBytes) }
        // A lookup not judged by name: its questions kept for their answers (`AskedQuestions`); for
        // the add-on, only the discovery of an encrypted resolver is refused.
        if Lookups.isLookup(socket) {
            let tcp = socket.socketProtocol == IPPROTO_TCP
            if addOn?.readsAnswers == true,
               Lookups.refusesDiscovery(Lookups.name(in: readBytes, tcp: tcp), server: Flows.remote(socket)?.host) { return .drop() }
            Lookups.sent(readBytes, tcp: tcp, flow: socket.identifier)
            return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: 1024)
        }
        let host = HostSniffer.host(in: readBytes)
        // The bytes so far may not reach the site's name yet (a ClientHello written in parts): the
        // rest is waited for, so a black-listed site isn't judged nameless.
        if host == nil, HostSniffer.needsMore(readBytes) { return NEFilterDataVerdict(passBytes: 0, peekBytes: 16_384) }
        let readsAnswer = answerInboundJudged(flow)
        // A name hidden in the bytes (ECH): the one the system gave, if any, is the site's.
        let system = Self.givenName(socket)
        let hides = host != nil && HostSniffer.hidesName(in: readBytes)
        let c = Connection(socket, host: hides ? system ?? host : host ?? socket.remoteHostname, sniffed: true,
                           hidden: hides && system == nil)
        // The name read is told to the add-on (a hidden one is the provider's; the system's was told
        // at the start).
        if let addOn, addOn.readsAnswers, system == nil, !hides, let host, let ip = c.ip, !Lookups.sentByResolver(socket) {
            addOn.named(host: host, address: ip)
        }
        // Asked at its start already, except for a connection whose way its first bytes showed
        // (`.wait`): by the name the system gave it, else the one read, if not hidden.
        if case .allow = c.decision, refusedIntoTunnel(c, host: hides ? system : system ?? host) {
            forgetIntoTunnel(c, flow)
            _ = takeStart(flow)
            return .drop()
        }
        let start = takeStart(flow)
        noteIntoTunnel(c, flow, start: false, hello: TLSRecord.helloRandom(readBytes), firstBytes: true)
        if case .allow(let reason) = c.decision, addOn?.watchesSites == true {
            // A site closed by the country it would see (extended version).
            if let verdict = siteAtFirstBytes(c, reason, flow, readBytes, since: start, hiddenNames: hides && system == nil) {
                return verdict
            }
        }
        if case .allow(let reason) = c.decision {
            note(reason, c)
            let names = hides && system == nil ? hiddenSiteNames(c) : siteNames(c)
            let kept = keptForSites(c, reason, names: names, flow, end: offset + readBytes.count, count: readBytes.count)
            var verdict = answerWatched(reported(kept ?? .allow(), c, flow), c, flow)
            // Kept for its site's country, it goes on as kept; its answer is read all the same.
            if readsAnswer, let passing = answerInboundPassing(flow, count: readBytes.count), kept == nil { verdict = passing }
            return guarded(verdict, reason, c, socket, refused: { .drop() }) { .pause() }
        }
        if c.decision == .refuse {
            if recognizeVPNServer(c, udp: true) { return .allow() }
            return state.blocks ? .drop() : .allow()
        }
        if c.askable, recognizeVPNServer(c, udp: socket.socketProtocol == IPPROTO_UDP) { return .allow() }
        let named = c.host
        let excluded = Self.pastTunnel()
        if waitsForAnswer(c, settle: { [weak self] in
            guard let self else { return }
            let held = NEFilterDataVerdict.pause()
            let verdict = self.afterAnswer(Connection(socket, host: named, sniffed: true), socket, flow, allow: NEFilterDataVerdict.allow(),
                                           drop: NEFilterDataVerdict.drop(), held: held, excluded: excluded) { self.reported($0, $1, flow) }
            if verdict !== held { self.resumeFlow(flow, with: verdict) }
        }) { return .pause() }
        // Told only where the hidden name is what blocks it (`hiddenNameBlocks`). The white list
        // blocks a site it can't tell anyway, a black-listed site is blocked for that, and a program
        // asked about as a VPN client's is told about as such.
        if c.hiddenUnknown, state.blocks, !c.asksWhenHeld,
           Self.hiddenNameBlocks(c.rules, host: c.host, ip: c.ip, path: c.path, denied: c.denied) {
            state.blockedHiddenName(program: c.programKey, pid: c.app.pid)
        }
        return conclude(c) ? .allow() : .drop()
    }

    public override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if let verdict = answerArrived(flow, readBytes) { return verdict }
        guard let socket = flow as? NEFilterSocketFlow, Lookups.isLookup(socket) else { return .allow() }
        Lookups.learn(from: readBytes, tcp: socket.socketProtocol == IPPROTO_TCP, flow: socket.identifier)
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: 4096)
    }

    /// A lookup's message, by the name it asks for. Let through, the next one is read too. Over
    /// TCP each message comes after its length, and the bytes at hand may hold part of one or
    /// several: one whole message is judged and passed at a time.
    func lookup(_ socket: NEFilterSocketFlow, _ bytes: Data) -> NEFilterDataVerdict {
        let asker = Lookups.asker(socket)
        // The extension's own: never judged, never logged.
        if asker.app.pid == Self.ownPID { return .allow() }
        let tcp = socket.socketProtocol == IPPROTO_TCP
        var message = bytes
        if tcp {
            guard bytes.count >= 2 else { return NEFilterDataVerdict(passBytes: 0, peekBytes: 2) }
            let length = 2 + (Int(bytes[bytes.startIndex]) << 8 | Int(bytes[bytes.startIndex + 1]))
            guard bytes.count >= length else { return NEFilterDataVerdict(passBytes: 0, peekBytes: length) }
            message = bytes.prefix(length)
        }
        let name = Lookups.name(in: message, tcp: tcp)
        if Lookups.refusesDiscovery(name, server: Flows.remote(socket)?.host) { return .drop() }
        // By the routes of this moment, not the last second's. A tunnel that has just dropped would
        // send this message out directly. One that has just come back takes it in; and once refused,
        // the socket is dead for good, while macOS's resolver keeps asking on it for minutes.
        let path = Connection.path(of: socket, fresh: true)
        let pass = NEFilterDataVerdict(passBytes: message.count, peekBytes: tcp ? 2 : 1024)
        switch Lookups.decide(name: name, path: path, asker: asker) {
        case .allow(let reason):
            Lookups.sent(message, tcp: tcp, flow: socket.identifier)
            state.askedSystem(program: asker.app.key, name: name)
            state.record(reason)
            if case .direct? = path, reason != .local { FilterLog.main.debug("lookup \(name ?? "?", privacy: .private(mask: .hash)): \(reason.rawValue, privacy: .public)") }
            return pass
        case .block, .refuse, .wait:
            guard Lookups.conclude(name: name, server: Flows.remote(socket)?.host, path: path, asker: asker) else { return .drop() }
            Lookups.sent(message, tcp: tcp, flow: socket.identifier)
            return pass
        }
    }

    public override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        if report.event == .flowClosed {
            // Its rule lingers (`TunnelGuard.linger`); those over by then are let go together.
            if TunnelGuard.shared.release(flow.identifier) { refreshRules(after: TunnelGuard.linger + Self.lingerSlack) }
        }
        // Bytes came back through the tunnel (`watchesAnswer`): it works.
        if report.event == .statistics || report.event == .flowClosed, report.bytesInboundCount > 0 || report.event == .flowClosed,
           let tunnel = answeringLock.withLock({ answering.removeValue(forKey: flow.identifier) }), report.bytesInboundCount > 0 {
            state.tunnelAnswered(through: tunnel)
        }
        guard let addOn else { return }
        switch report.event {
        case .statistics, .flowClosed:
            addOn.traffic(of: flow.identifier, sent: Int64(report.bytesOutboundCount),
                          received: Int64(report.bytesInboundCount), closed: report.event == .flowClosed)
        default:
            break
        }
    }
}
