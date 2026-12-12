// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// One connection, with everything the policy needs to decide.
public struct Connection: Sendable {
    /// The site's name, if known: from the system, the TLS server name or the HTTP Host.
    public let host: String?
    /// The remote address; nil when the connection is by name and has none yet.
    public let ip: String?
    public let port: String?
    /// UDP, not TCP: QUIC and TCP to the same address and port are different connections.
    let udp: Bool
    /// The process that opened it; whether it builds tunnels decides whether it may go past one.
    public let app: AppIdentity
    /// The interface it goes out through, as far as known.
    public let out: String?
    /// Its source address, once the system gave it one.
    public let local: String?
    /// Its source address is no interface's: none given yet, or gone with its interface.
    var unbound: Bool { local.flatMap { RouteProbe.interface(owning: $0) } == nil }
    /// Its first bytes can still be read: TCP to a web port, not read yet.
    public let canSniff: Bool
    public let decision: Policy.Decision
    /// Made by a VPN client: a program that builds tunnels, another program of the same client, or
    /// macOS's own VPN.
    public let builder: Bool
    /// Its program is taken for a VPN client's by its signs, allowed by the user or not.
    public let signal: Bool
    /// Its program builds tunnels; read once per connection.
    let buildsTunnels: Bool
    /// When held back by the lists, the user is asked about its program: one with a VPN client's
    /// signs, or one run as root.
    let asksWhenHeld: Bool
    /// macOS's own VPN, told by its protocol and its sender.
    let nativeVPN: Bool
    /// Sent past the tunnel by its own program: the routes take the address through the tunnel,
    /// but the program bound itself to the device's network (a remote desktop, a messenger).
    let bypassing: Bool
    /// The key its program is remembered by.
    let programKey: String?
    public let path: Policy.Path?
    /// Its first bytes hid the site's name, and no system lookup was for its address: the program
    /// found the address on its own.
    let hiddenUnknown: Bool
    /// Its first bytes may hide the site's name: `host` is the public name in front of it, not the
    /// site's.
    let hidden: Bool

    /// Allowlist mode: whether a listed site goes directly by this address.
    static func listedAt(_ address: String) -> Bool {
        FilterEnvironment.addOn?.listedSite(at: address) != nil
    }
    /// No access to the internet: its program's own, or passed on by a program that launched it.
    public let denied: Bool
    /// Its program is in Always Blocked itself.
    let ownDenied: Bool
    /// The program the connection is for: the one a system service opened it for (WebKit for Safari
    /// and web views, nsurlsessiond for downloads), else the process (`app`). Program rules, the log
    /// and the statistics go by it; what the process is (a VPN client, the resolver) stays `app`'s.
    public let program: AppIdentity
    /// The programs that launched it, nearest first; read only while some rule acts on launched
    /// programs, and never for a VPN client, LegalWall itself or a program allowed as a client.
    let forebears: [Forebear]
    /// The rule a program that launched it passes on.
    let inherited: InheritedRule?
    /// That program, as the lists name it.
    public let launchedBy: String?
    /// The network sign-in it belongs to; looked up only for a connection a default would block
    /// from going directly.
    public let signIn: NetworkSignIn.Found?
    /// The system-settings proxy it goes to; TCP only.
    public let proxy: ProxyWatch.Found?
    /// It stands for the site a program asked a proxy for: its address, port, name and path are the
    /// site's; the proxy is `proxy`.
    public let throughProxy: Bool

    /// A site a program asked a proxy for in its first message.
    struct Proxied: Sendable {
        /// Its name, or nil when the request gave an address.
        public var host: String?
        public var ip: String?
        public var port: String
        /// Its way: the routes', for another program's proxy on this device; directly, for another
        /// device's or the internet's; into the tunnel, for a VPN client's, which chooses.
        public var path: Policy.Path
        public var proxy: ProxyWatch.Found
    }
    /// A name lookup: to a DNS port, or sent by macOS's resolver. The name macOS gives it is the one
    /// asked for, not the place it goes to.
    public let dns: Bool
    /// The mode of the rules that judged it.
    public let listMode: Policy.ListMode?

    /// The rules that judged it, as they are now.
    public var rules: Policy { FilterState.shared.currentPolicy }

    /// Where a flow goes once its first bytes are here, whoever sends it.
    /// `fresh`: by the routes and addresses of this moment rather than the last second's, so a
    /// tunnel that has just dropped no longer counts.
    static func path(of flow: NEFilterSocketFlow, fresh: Bool = false) -> Policy.Path? {
        let ip = Flows.remote(flow)?.host
        let actual = Flows.local(flow).flatMap { RouteProbe.interface(owning: $0.host, fresh: fresh) }
        return Policy.path(actual: actual, routed: ip.flatMap { RouteProbe.routed($0, fresh: fresh) },
                           defaultRoute: RouteProbe.defaultRoute(fresh: fresh), sniffed: true, isTunnel: RouteProbe.isTunnel)
    }

    /// - Parameter hidden: its first bytes may hide the site's name and the system gave none, so
    ///   `host`, read from them, may not be the site's.
    /// - Parameter proxied: the site a program asked a proxy for, judged in the flow's place.
    init(_ flow: NEFilterSocketFlow, host: String?, sniffed: Bool, hidden: Bool = false, proxied: Proxied? = nil) {
        let endpoint = Flows.remote(flow)
        let remote = endpoint?.host, port = proxied?.port ?? endpoint?.port
        // A connection by name has "::" for its address until it is resolved.
        let ip = proxied.map { $0.ip } ?? remote.flatMap { RouteProbe.isUnspecified($0) ? nil : $0 }
        self.ip = ip
        self.port = port
        let processToken = flow.sourceProcessAuditToken ?? flow.sourceAppAuditToken
        let app = AppIdentity(token: processToken)
        self.app = app
        // The source address comes with the first bytes; it tells an app bound to Wi-Fi past the tunnel.
        let local = Flows.local(flow)?.host
        let actual = local.flatMap { RouteProbe.interface(owning: $0) }
        let routed = ip.flatMap { RouteProbe.routed($0) }
        let defaultRoute = RouteProbe.defaultRoute()
        let udp = flow.socketProtocol == IPPROTO_UDP
        self.udp = udp
        // macOS's own VPN (IKEv2, L2TP, IPSec), told by its protocol (IKE over UDP 500 or 4500, L2TP
        // over UDP 1701) and its sender: racoon for IKE, the kernel for L2TP, which pppd sets up
        // there. System rules keep these ports from the filter; this covers the time until they
        // apply. The senders are checked by validated signature, since any program can use the port.
        let nativeVPN: Bool
        switch udp ? port : nil {
        case "500"?, "4500"?: nativeVPN = ["com.apple.racoon", "com.apple.NetworkExtension.IKEv2Provider"].contains(app.identifier ?? "") && app.isMacOS()
        case "1701"?: nativeVPN = app.isKernel || app.identifier == "com.apple.pppd" && app.isMacOS()
        default: nativeVPN = false
        }
        self.nativeVPN = nativeVPN
        bypassing = proxied == nil && defaultRoute.map(RouteProbe.isTunnel) == true && routed.map(RouteProbe.isTunnel) == true
            && actual.map(RouteProbe.isTunnel) == false
        // A VPN client: the program that builds the tunnel, or another program of the same client
        // (its window updating a subscription before the tunnel is up).
        let state = FilterState.shared
        let buildsTunnels = app.buildsTunnels
        self.buildsTunnels = buildsTunnels
        if buildsTunnels || app.appCarriesTunnelProvider { state.sawTunnelBuilder(app) }
        let programKey = app.key
        self.programKey = programKey
        // A program recognised earlier by its server's route, connecting to that server.
        let knownServer = programKey.flatMap { key in ip.map { state.isVPNTransport(program: key, $0, port: port ?? "") } } ?? false
        // Recognised by its signs, it goes past the lists only once the user allows it; until then
        // it is offered and the lists decide. A program run as root counts once the user was asked.
        let signal = buildsTunnels || app.appCarriesTunnelProvider || state.isTunnelApp(app) || knownServer
            || app.mayBuildTunnels && programKey.map(state.knowsClient) == true
        let builder = nativeVPN || state.letsClient(app, signal: signal)
        self.builder = builder
        self.signal = signal && !app.isOwn
        asksWhenHeld = (signal || app.mayBuildTunnels) && !app.isOwn
        // UDP from a socket with no address of its own (`sendto`) has none in its first bytes either,
        // so the routes decide at once; `TunnelGuard` covers such a socket bound past them.
        let settled = sniffed || udp && (local.map(RouteProbe.isUnspecified) ?? true)
        if let proxied {
            path = proxied.path
            // Into the tunnel by the client's choice; otherwise out through the main network.
            out = proxied.path == .tunnel ? defaultRoute : nil
        } else {
            path = Policy.path(actual: actual, routed: routed, defaultRoute: defaultRoute, sniffed: settled,
                               builder: builder, isTunnel: RouteProbe.isTunnel)
            out = actual ?? routed ?? (settled ? defaultRoute : nil)
        }
        // An empty name is none: the address stands for it.
        let host = (proxied.map { $0.host } ?? host).flatMap { $0.isEmpty ? nil : $0.lowercased() }
        self.host = host
        self.local = local
        canSniff = proxied == nil && !sniffed && !udp && FilterState.webPorts.contains(port ?? "")
        // macOS's resolver by its signature too: an identifier alone any program may claim.
        let dns = proxied == nil && (port == "53" || port == "853" || app.identifier == "com.apple.mDNSResponder" && app.isMacOS())
        self.dns = dns
        let proxy = proxied?.proxy ?? (udp ? nil : ProxyWatch.shared.found(ip: ip, host: remote, port: port))
        self.proxy = proxy
        throughProxy = proxied != nil
        // The program it is for, where a service of the system's opened it.
        let forToken = Self.programToken(flow, process: app, resolver: dns)
        let program = forToken.map { AppIdentity(token: $0) } ?? app
        self.program = program
        let policy = state.currentPolicy
        listMode = policy.listMode
        // The names the address was looked up for: needed for a hidden name, and for a nameless
        // address while sites are closed by name or the active list has names; if its first bytes
        // may still name it, only for the closed ones.
        let nameless = host.map(Policy.isAddress) ?? true
        let activeNames = policy.listMode == .allowlist ? policy.list.hasNames : policy.listMode == .blocklist && policy.blockList.hasNames
        let byNames = hidden || nameless && (policy.closed.hasNames || !canSniff && activeNames)
        let lookedUp = byNames ? ip.map(LookedUpNames.shared.names(of:)) ?? [] : []
        self.hidden = hidden
        hiddenUnknown = hidden && lookedUp.isEmpty
        // Who launched it, while rules act on launched programs; VPN clients, LegalWall and programs
        // allowed as clients inherit nothing.
        let inherits = !builder && !app.isOwn && !program.isOwn && !(program.key.map(state.isAllowedClient) ?? false)
            && state.inheritsAnywhere
        let forebears = inherits ? (forToken ?? processToken).map(Lineage.shared.forebears(token:)) ?? [] : []
        self.forebears = forebears
        let inherited = policy.inheritedRule(program: Forebear(identifier: program.program, bundle: program.bundle), forebears: forebears)
        self.inherited = inherited
        launchedBy = inherited.map { forebears[$0.depth - 1].key ?? "?" }
        let ownDenied = !builder && policy.isDeniedApp(identifier: program.program, bundle: program.bundle)
        self.ownDenied = ownDenied
        let denied = ownDenied || !builder && inherited != nil
        self.denied = denied
        var signInFound: NetworkSignIn.Found?
        decision = policy.decide(host: host, ip: ip, path: path, dns: dns, canSniff: canSniff,
                                 // Browsers' QUIC; a root program's UDP to 443 may be a tunnel coming up.
                                 quic: udp && port == "443" && app.euid != 0, hidden: hidden, lookedUp: lookedUp,
                                 deniedApp: denied, proxy: proxied == nil && proxy != nil, signIn: {
                                     signInFound = NetworkSignIn.found(program: program, process: app)
                                     return NetworkSignIn.letsOut(signInFound)
                                 }, listedAt: Connection.listedAt)
        signIn = signInFound
    }

    /// Blocked by a launcher's rule rather than one of its own: no access passed on.
    var blockedForLauncher: Bool { inherited != nil && !ownDenied }

    /// Whether the user may be asked about it as a VPN client: not a program in Always Blocked
    /// itself, nor one under a launcher's rule without a VPN client's own signs. A program run as
    /// root from a blocked Terminal (`sudo`) stays blocked: allowed, it would pass the lists for good.
    var askable: Bool { !ownDenied && !(inherited != nil && !signal) }

    /// The token of the program a flow is for, when not the process's own. Naming another program
    /// takes root or an Apple entitlement, so only macOS's own processes are believed; never the
    /// resolver, whose connections serve every program at once.
    static func programToken(_ flow: NEFilterFlow, process: AppIdentity, resolver: Bool) -> Data? {
        let forApp = flow.sourceAppAuditToken, by = flow.sourceProcessAuditToken
        return speaksFor(forApp: forApp, process: by, resolver: resolver, processIsApple: { process.isMacOS() }) ? forApp : nil
    }

    /// Whether the program token names another program than the process, to be believed.
    static func speaksFor(forApp: Data?, process: Data?, resolver: Bool, processIsApple: () -> Bool) -> Bool {
        guard let forApp, let process, forApp.count == process.count, forApp.count == MemoryLayout<audit_token_t>.size,
              AppIdentity.cacheKey(forApp) != AppIdentity.cacheKey(process), !resolver else { return false }
        return processIsApple()
    }
}
