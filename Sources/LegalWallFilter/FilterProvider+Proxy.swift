// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

// MARK: Connections through a proxy of the system's settings

/// A program's connection to a proxy (`ProxyWatch`) goes wherever its first message asks
/// (`ProxyRequest`). Where the decision depends on it, that message is read before any of it reaches
/// the proxy, and the site it names is judged in the connection's place (`Connection.Proxied`): a
/// program without internet access is closed whatever the proxy; through another program's proxy on
/// this device the site takes the routes' way, through another device's or one on the internet, the
/// direct way; a VPN client's own proxy sends it on by the client's rules.
extension FilterProvider {
    /// A connection to a proxy, being read for its first message.
    struct ProxyFlow {
        var c: Connection
        var stage: ProxyRequest.Stage
    }

    /// A site through a VPN client's proxy, its request let on: its next message, a ClientHello,
    /// is read for its random, which the client's direct connection relays.
    struct ProxyNext {
        var target: Connection
    }

    /// A plain-HTTP connection to a proxy: one connection carries requests to many sites, each read
    /// in turn (`HTTPFraming`). `site`: the last one judged; `chunked`: amid a chunked body.
    struct ProxyFollow {
        var c: Connection
        var site: String?
        var chunked = false
        /// The last request asked to turn the connection into another protocol: what follows is
        /// read as a request only when it starts like one.
        var upgraded = false
    }

    /// At its start: the verdict, or nil to go the usual way (a proxy out in the internet, reached
    /// through the tunnel: as any connection into it).
    func proxyStart(_ c: Connection, _ found: ProxyWatch.Found, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict? {
        switch c.decision {
        case .allow(.off), .allow(.unconfigured): return .allow()
        default: break
        }
        // The client's own connections to its proxy (its window, its checks).
        if c.builder { return found.holder == .internet ? nil : .allow() }
        let extended = addOn?.extendedRules == true
        let reads: Bool
        switch found.holder {
        case .client: reads = c.denied || extended
        case .unknown: reads = c.denied
        case .program, .device: reads = true
        case .internet:
            // Reached directly and let through by the lists: the site behind it is judged too. Not
            // one waiting for its own first bytes: those are judged the usual way, by the name they
            // give, a proxy's request among them.
            guard c.path == .direct, case .allow = c.decision else { return nil }
            reads = true
        }
        guard reads else {
            // Shown as the proxy it goes to, its way not known.
            note(.proxy, c)
            return reported(NEFilterNewFlowVerdict.allow(), c, flow)
        }
        ProxyWatch.shared.carries(found.holder)
        proxyLock.withLock {
            proxyFlows[flow.identifier] = ProxyFlow(c: c, stage: .first)
        }
        return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 512)
    }

    /// Its first message, as much as came.
    func proxyBytes(_ pf: ProxyFlow, _ socket: NEFilterSocketFlow, _ bytes: Data) -> NEFilterDataVerdict {
        let c = pf.c
        switch ProxyRequest.read(bytes, stage: pf.stage, proxy: ProxyWatch.shared.names) {
        case .more where bytes.count < ProxyRequest.most:
            proxyLock.withLock { proxyFlows[socket.identifier] = pf }
            return NEFilterDataVerdict(passBytes: 0, peekBytes: ProxyRequest.most)
        case .skip(let length, let stage):
            proxyLock.withLock { proxyFlows[socket.identifier] = ProxyFlow(c: c, stage: stage) }
            return NEFilterDataVerdict(passBytes: length, peekBytes: 512)
        case .device:
            // The proxy's own device: a place of the local network, or one out there the lists let
            // the connection reach.
            if case .internet = c.proxy?.holder, case .allow(let reason) = c.decision {
                note(reason, c)
                return reported(followRequests(c, socket, bytes, site: nil), c, socket)
            }
            note(.local, c)
            return followRequests(c, socket, bytes, site: nil)
        case .target(let host, let port, let length, let connect):
            return proxyTarget(c, socket, host: host, port: port, length: connect ? length : nil, request: connect ? nil : bytes)
        case .malformed:
            FilterLog.main.info("proxy: a request against the grammar of HTTP or SOCKS, its connection closed")
            return proxyBlock(proxied(c, socket, host: nil, port: c.port ?? "0"))
        case .udp, .bind:
            if c.denied { return proxyBlock(proxied(c, socket, host: nil, port: c.port ?? "0")) }
            if case .client = c.proxy?.holder { ProxyWatch.shared.sawUDPRelay() }
            return .allow()
        case .more, .unreadable:
            // Nothing to name the site by: closed to a program without access; for the lists, a
            // direct connection without a name; a VPN client's own proxy decides itself.
            if case .client = c.proxy?.holder, !c.denied { return .allow() }
            let target = proxied(c, socket, host: nil, port: c.port ?? "0")
            if case .allow(let reason) = target.decision {
                note(reason, target)
                return reported(NEFilterDataVerdict.allow(), target, socket)
            }
            return proxyBlock(target)
        }
    }

    /// The site the program asked for, judged in the connection's place.
    /// - Parameter length: the request's own length, when it asks for a connection (CONNECT, SOCKS),
    ///   the site's bytes following it; nil when the request is the site's data itself (plain HTTP).
    /// - Parameter request: plain HTTP's bytes from the request's start: the requests after it on
    ///   the same connection are read too (`followRequests`).
    func proxyTarget(_ c: Connection, _ socket: NEFilterSocketFlow, host: String, port: String, length: Int?,
                     request: Data? = nil) -> NEFilterDataVerdict {
        // An address another proxy reads otherwise: never judged as the one written.
        if ProxyRequest.isAmbiguousAddress(host) {
            FilterLog.main.info("proxy: an address with a leading zero, its connection closed")
            return .drop()
        }
        let followed = { length == nil ? request.map { self.followRequests(c, socket, $0, site: host) } : nil }
        // A place of the local network, the device itself: open even without access to the internet.
        if ProxyRequest.isLocal(host) {
            note(.local, c)
            return followed() ?? .allow()
        }
        let target = proxied(c, socket, host: host, port: port)
        guard case .allow(let reason) = target.decision else { return proxyBlock(target) }
        guard case .client = c.proxy?.holder else {
            note(reason, target)
            return reported(followed() ?? .allow(), target, socket)
        }
        // A VPN client's: where it sends the site, its own connections tell. Queued as a connection
        // into its tunnel, by the site's name or the address the request gave.
        let name = Self.siteName(target.host)
        state.wentIntoTunnel(target.ip, port: port, udp: false, app: target.program, host: name, flow: socket.identifier,
                             forebears: target.forebears, launchedBy: target.launchedBy)
        // The site's bytes are read before they go on: till then the client relays nothing of it,
        // and its connection under the name before them is its own (a server's mask).
        if length != nil { state.awaitHello(socket.identifier, address: target.ip, port: port, udp: false, host: name) }
        note(reason, target)
        guard let length else { return reported(followed() ?? .allow(), target, socket) }
        proxyLock.withLock { proxyNext[socket.identifier] = ProxyNext(target: target) }
        // The request let on, and the site's first message read after the client's answer. Followed
        // from now on.
        return reported(NEFilterDataVerdict(passBytes: length, peekBytes: 512), target, socket)
    }

    /// The site's first message after the request: its ClientHello's random, which the client's
    /// direct connection relays (`FilterState.relayed`).
    func proxyNextBytes(_ next: ProxyNext, _ socket: NEFilterSocketFlow, _ bytes: Data) -> NEFilterDataVerdict {
        let target = next.target
        // A ClientHello in more than one segment: the whole of it first, as `startVerify` has it.
        if let record = TLSRecord.firstLength(bytes), record > bytes.count, record <= TLSRecord.most {
            proxyLock.withLock { proxyNext[socket.identifier] = next }
            return NEFilterDataVerdict(passBytes: 0, peekBytes: record)
        }
        state.wentIntoTunnel(target.ip, port: target.port, udp: false, app: target.program, host: Self.siteName(target.host),
                             hello: TLSRecord.helloRandom(bytes), read: true, flow: socket.identifier)
        return .allow()
    }

    /// The site judged in the connection's place: its name or address, its port, and its way by
    /// who holds the proxy.
    func proxied(_ c: Connection, _ socket: NEFilterSocketFlow, host: String?, port: String) -> Connection {
        guard let found = c.proxy else { return c }
        let address = host.flatMap { IPv6.mapped($0) ?? NetworkSettings.canonical($0) }
        let name = address == nil ? host : nil
        let path: Policy.Path
        switch found.holder {
        case .client, .unknown:
            path = .tunnel
        case .program:
            // As if the program went to the site itself: the routes' way.
            path = Policy.path(actual: nil, routed: address.flatMap { RouteProbe.routed($0) }, defaultRoute: RouteProbe.defaultRoute(),
                               sniffed: true, isTunnel: RouteProbe.isTunnel) ?? .direct
        case .device, .internet:
            path = .direct
        }
        return Connection(socket, host: nil, sniffed: true,
                          proxied: Connection.Proxied(host: name, ip: address, port: port, path: path, proxy: found))
    }

    /// Blocked, logged with the site and the proxy; let on while nothing is blocked.
    func proxyBlock(_ target: Connection) -> NEFilterDataVerdict {
        conclude(target) ? .allow() : .drop()
    }

    /// A plain-HTTP request let through: its headers and body let on, the next request on the
    /// connection read. A request asking to turn the connection into another protocol keeps it to
    /// its site: the rest goes on.
    func followRequests(_ c: Connection, _ socket: NEFilterSocketFlow, _ bytes: Data, site: String?) -> NEFilterDataVerdict {
        switch HTTPFraming.request(bytes) {
        case .more:
            keepFollowing(ProxyFollow(c: c, site: site), socket)
            return NEFilterDataVerdict(passBytes: 0, peekBytes: HTTPFraming.most)
        case .unreadable:
            FilterLog.main.info("proxy: a plain-HTTP request not read, its connection closed")
            return .drop()
        case .request(let headers, .length(let body), true):
            // Turned into another protocol only if the proxy agrees: a request that follows it is
            // read all the same (`proxyFollowBytes`).
            keepFollowing(ProxyFollow(c: c, site: site, upgraded: true), socket)
            return NEFilterDataVerdict(passBytes: headers + body, peekBytes: 1024)
        case .request(let headers, .chunked, true):
            keepFollowing(ProxyFollow(c: c, site: site, chunked: true, upgraded: true), socket)
            return NEFilterDataVerdict(passBytes: headers, peekBytes: 64)
        case .request(let headers, .length(let body), false):
            keepFollowing(ProxyFollow(c: c, site: site), socket)
            return NEFilterDataVerdict(passBytes: headers + body, peekBytes: 1024)
        case .request(let headers, .chunked, false):
            keepFollowing(ProxyFollow(c: c, site: site, chunked: true), socket)
            return NEFilterDataVerdict(passBytes: headers, peekBytes: 64)
        }
    }

    /// The bytes at a request's start, or a chunk's, on a plain-HTTP connection to a proxy. Another
    /// site's request is judged as a first one: refused, the connection closes, and the client
    /// sends it again on a new one, judged from its start.
    func proxyFollowBytes(_ f: ProxyFollow, _ socket: NEFilterSocketFlow, _ bytes: Data) -> NEFilterDataVerdict {
        if f.chunked {
            switch HTTPFraming.chunk(bytes) {
            case .more:
                keepFollowing(f, socket)
                return NEFilterDataVerdict(passBytes: 0, peekBytes: HTTPFraming.most)
            case .unreadable:
                FilterLog.main.info("proxy: a chunked body not read, its connection closed")
                return .drop()
            case .chunk(let length):
                keepFollowing(f, socket)
                return NEFilterDataVerdict(passBytes: length, peekBytes: 64)
            case .last(let length):
                keepFollowing(ProxyFollow(c: f.c, site: f.site, upgraded: f.upgraded), socket)
                return NEFilterDataVerdict(passBytes: length, peekBytes: 1024)
            }
        }
        // After an upgrade the other protocol's bytes (a WebSocket's frames) go on; a request is
        // still read as one.
        if f.upgraded {
            let start = [UInt8](bytes.prefix(32))
            // A method's capitals so far, split off from the rest: the rest is waited for.
            if start.count <= 20, start.allSatisfy({ $0 >= 0x41 && $0 <= 0x5A }) {
                keepFollowing(f, socket)
                return NEFilterDataVerdict(passBytes: 0, peekBytes: 1024)
            }
            if !ProxyRequest.looksLikeRequest(start) { return .allow() }
        }
        switch ProxyRequest.read(bytes, stage: .first, proxy: ProxyWatch.shared.names) {
        case .more where bytes.count < ProxyRequest.most:
            keepFollowing(f, socket)
            return NEFilterDataVerdict(passBytes: 0, peekBytes: ProxyRequest.most)
        case .target(let host, let port, let length, true):
            // CONNECT after plain requests: as a first message.
            return proxyTarget(f.c, socket, host: host, port: port, length: length)
        case .target(let host, _, _, false) where host == f.site:
            return followRequests(f.c, socket, bytes, site: host)
        case .target(let host, let port, _, false):
            return proxyTarget(f.c, socket, host: host, port: port, length: nil, request: bytes)
        case .device:
            note(.local, f.c)
            return followRequests(f.c, socket, bytes, site: nil)
        default:
            FilterLog.main.info("proxy: not a request where one should begin, its connection closed")
            return .drop()
        }
    }

    private func keepFollowing(_ f: ProxyFollow, _ socket: NEFilterSocketFlow) {
        proxyLock.withLock { proxyFollow[socket.identifier] = f }
    }
}

extension ProxyWatch.Holder {
    /// As the log has it (`FilterEvent.viaProxy`).
    var kind: String {
        switch self {
        case .client: return "client"
        case .unknown: return "unknown"
        case .program: return "program"
        case .device: return "device"
        case .internet: return "internet"
        }
    }

    var owner: String? {
        if case .program(let key) = self { return key }
        return nil
    }
}
