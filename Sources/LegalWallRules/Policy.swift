// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// What the filter does with a connection. The rule, in order:
///   1. the local network (router, printers, AirDrop): always;
///   2. a program in Always Blocked (`deniedApps`): never, by any way; a program that builds
///      tunnels is never closed so, as the tunnel would go with it;
///   3. the secure connection's own traffic past the tunnel (`Path.transport`): always, the tunnel
///      coming back after a drop included. Anyone else's connection out through a real network is
///      direct, whatever the routes: bound to Wi-Fi, an exclusion route, IPv6;
///   4. an address in Always Blocked (`closed`): never, by any way, the secure connection's too;
///   5. the app's own servers, with the user's leave (`allowServer`): always;
///   6. the list mode the user chose:
///      - white list: the listed addresses always; everything else only into a tunnel, except the
///        network's sign-in and a site at an address a listed site goes directly by; while no
///        secure connection is chosen (`listWaits`), everything;
///      - black list: the listed addresses only into a tunnel; everything else always, except what
///        can't be told from a listed site going directly (`refuse`, a hidden name).
///   The lists hold addresses only (sites, IP addresses, networks, zones): a rule acts on every
///   program alike. Plain name lookups (port 53) are judged by the name they ask for, the router's
///   too, unless the user lets them all go out (`checkLookups`).
/// The "observe" mode blocks nothing and only logs what would be: for testing, not offered to users.
public struct Policy: Sendable, Equatable {
    public enum Mode: String, Sendable, Codable, CaseIterable {
        case off, observe, enforce
    }

    public enum Decision: Equatable, Sendable {
        case allow(Reason)
        case block
        /// Not known yet: where the connection goes, or the site it is for, shows with its first bytes.
        case wait
        /// Dropped without a record: QUIC whose site isn't named, out directly in black list mode.
        /// Its site can't be read from it (a browser may resolve names itself, and QUIC's first bytes
        /// are encrypted); the browser tries again over TCP, whose first bytes name it.
        case refuse
    }

    public enum Reason: String, Equatable, Sendable {
        case off, local, dns, listed, tunnel, transport
        /// Not closed by the list: black list mode, not on the black list; white list mode while it
        /// waits for a secure connection (`listWaits`). Free to go anywhere.
        case unlisted
        /// No list mode chosen yet: nothing is filtered.
        case unconfigured
        /// To the app's own servers, with the user's leave.
        case server
        /// The network's own sign-in: the system's check of the network, or its sign-in window, out
        /// directly where only a default would have blocked it.
        case signIn
        /// To a system-settings proxy in the local network or on this device: a way to the internet,
        /// judged once its request names the site.
        case proxy
        /// White list mode: a site off the list, out directly to an address of a site on it. An
        /// address goes one way for every site it serves: the route is the address's, not the name's.
        case shared
    }

    /// Which list decides: the sites that may go without the tunnel, or the ones that may not.
    public enum ListMode: String, Sendable, Codable, CaseIterable {
        case allowlist, blocklist
    }

    /// Where a connection goes.
    public enum Path: Equatable, Sendable {
        /// Into a tunnel: any interface that isn't a real network.
        case tunnel
        /// Out through a real network, made by a program that builds tunnels: the secure connection's
        /// own — a tunnel reaching its server (bound to Wi-Fi, or by a route of its own), a tunnel
        /// client sending something directly by its own rules, or reconnecting while the tunnel is down.
        case transport
        /// Out through a real network, made by anyone else: past the secure connection.
        case direct
    }

    public var mode: Mode = .observe
    /// The list mode; nil: nothing is filtered, Always Blocked included.
    public var listMode: ListMode? = .allowlist
    /// White list mode: what may go without the tunnel.
    public var list = SiteList()
    /// White list mode, no secure connection chosen yet: the list closes nothing. Otherwise the
    /// device would reach only the listed sites, and the VPN client not even its server. Always
    /// Blocked still holds: it needs no secure connection. Set by the filter, never by the settings.
    public var listWaits = false
    /// Black list mode: what may go only into a tunnel.
    public var blockList = SiteList()
    /// Always Blocked programs: every connection of theirs to the internet is blocked, whatever its
    /// route and in either mode, matched by app or program identifier, whoever signed them. The
    /// local networks stay open to them.
    public var deniedApps: Set<String> = []
    /// Always Blocked addresses: sites, addresses, networks and zones closed whatever the way, the
    /// secure connection's too, in either mode. Extended version.
    public var closed = SiteList()
    /// The route check: connections the VPN client sends directly for other programs, by its own
    /// rules, are judged by the lists as those programs' own direct ones. Off: its routes are trusted.
    public var checksRoutes = true

    /// Plain name lookups are judged by the name they ask for: a lookup tells the name server, and
    /// the network on its way, which site a program is about to reach. Off: every lookup goes out,
    /// DNS over TLS too.
    public var checkLookups = true
    /// Connections to the app's own servers, by any program, go out directly in either mode. Off
    /// here, on in the settings until the user turns it off: such a connection shows the network
    /// that the app is in use, and the server the real address.
    public var allowServer = false
    /// The app's own servers, each with its subdomains: given by the app that carries the filter,
    /// never by the settings.
    public var ownServers: [String] = []
    /// The entries of `deniedApps` whose rule acts on the programs they launch too, and on what
    /// those launch. Extended version.
    public var inheritDenied: Set<String> = []
    /// By entry, the programs taken out of its rule: each of them, and what it launches, is no
    /// longer under that entry's rule (another entry's still holds).
    public var inheritDeniedExcept: [String: Set<String>] = [:]

    public init(mode: Mode = .observe, listMode: ListMode? = .allowlist, list: SiteList = SiteList(), blockList: SiteList = SiteList(),
                deniedApps: Set<String> = [], closed: SiteList = SiteList(), checksRoutes: Bool = true,
                checkLookups: Bool = true, allowServer: Bool = false, ownServers: [String] = []) {
        self.mode = mode
        self.listMode = listMode
        self.list = list
        self.blockList = blockList
        self.deniedApps = deniedApps
        self.closed = closed
        self.checksRoutes = checksRoutes
        self.checkLookups = checkLookups
        self.allowServer = allowServer
        self.ownServers = ownServers
    }

    /// One of the app's own servers.
    func isOwnServer(_ host: String) -> Bool { ownServers.contains { Self.isName(host, under: $0) } }

    /// `name` is `domain` or a name under it. Compared without building strings: every lookup asks
    /// this of several domains.
    static func isName(_ name: String, under domain: String) -> Bool {
        let n = name.utf8, d = domain.utf8
        guard n.count >= d.count, n.elementsEqual(d) || n.suffix(d.count).elementsEqual(d) else { return false }
        return n.count == d.count || n.dropLast(d.count).last == UInt8(ascii: ".")
    }

    /// An address in Always Blocked: by the site's name, by the address, or, with the name unknown or
    /// hidden, by the names the system's lookups gave the address (`behind`), only if every one of
    /// them is closed: one address serves many sites, and closing the others would be a block the
    /// user didn't ask for.
    public func closes(host: String?, ip: String?, behind: [String] = []) -> Bool {
        guard !closed.isEmpty else { return false }
        if let host, closed.contains(host: host) { return true }
        if let ip, closed.contains(ip: ip) { return true }
        return !behind.isEmpty && behind.allSatisfy(closed.contains(host:))
    }

    /// - Parameters:
    ///   - host: the site name if known (from the system, the TLS server name or the HTTP Host)
    ///   - ip: the remote address
    ///   - path: where it goes; nil when that shows only with the first bytes
    ///   - dns: it is a name lookup (port 53 or 853, or the system resolver)
    ///   - canSniff: its first bytes can still be read (TCP to a web port)
    ///   - quic: UDP to port 443
    ///   - hidden: its first bytes may hide the site's name: `host`, read from them, may name whoever
    ///     serves the site rather than the site
    ///   - lookedUp: the names the system's lookups gave the address for, lowercased
    ///   - deniedApp: it belongs to an app with no access to the internet
    ///   - signIn: the connection is the network's own sign-in; asked only where a default would block
    ///     it going directly, never where the user named it (a program without access, a black list site)
    ///   - listedAt: white list mode, the address is one a listed site goes directly by: another
    ///     site's direct connection to it is let through. Asked only where the list would block it
    ///     going directly, never for a site the user closed or a program without access.
    public func decide(host: String?, ip: String?, path: Path?, dns: Bool = false, canSniff: Bool,
                quic: Bool = false, hidden: Bool = false, lookedUp: [String] = [], deniedApp: Bool = false,
                proxy: Bool = false, signIn: () -> Bool = { false },
                listedAt: (String) -> Bool = { _ in false }) -> Decision {
        if mode == .off { return .allow(.off) }
        guard let listMode else { return .allow(.unconfigured) }
        if let ip, Self.isLocal(ip) {
            // A proxy the system's settings name: a way to the internet, closed to a program without
            // access to it. Where it leads is judged once its request names the site.
            if proxy { return deniedApp ? .block : .allow(.proxy) }
            return .allow(.local)
        }
        // No access to the internet: neither directly nor through the secure connection.
        if deniedApp { return .block }
        if path == .transport { return .allow(.transport) }
        // A hidden name: unless the name read was looked up for the address itself (then it is the
        // site's own), the site is one of those the address was looked up for. The same for a
        // connection that names no site and can't any more, and for the client's carried copy of it.
        let nameless = !canSniff && (host.map(Self.isAddress) ?? true)
        let behind = (hidden || nameless) && !(host.map { lookedUp.contains($0.lowercased()) } ?? false) ? lookedUp : []
        if !closed.isEmpty {
            // A lookup's name is the one asked for, not where it goes: judged by its server's address.
            // One that may still name its site in its first bytes waits for them (below): the names
            // looked up for a shared address aren't all its sites.
            if dns ? ip.map(closed.contains(ip:)) == true : closes(host: host, ip: ip, behind: behind) {
                return .block
            }
            // Not known to be closed yet: a web connection names its site in its first bytes, the
            // secure connection's way too.
            if !dns && host == nil && canSniff && closed.hasNames { return .wait }
        }
        if allowServer, let host, isOwnServer(host) { return .allow(.server) }
        switch listMode {
        case .allowlist:
            if dns && !checkLookups { return .allow(.dns) }
            if let host, list.contains(host: host) { return .allow(.listed) }
            if let ip, list.contains(ip: ip) { return .allow(.listed) }
            // Behind a hidden name, a listed site only if every site the address is for is listed:
            // one address serves many.
            if !behind.isEmpty, behind.allSatisfy({ list.contains(host: $0) }) { return .allow(.listed) }
            // Waiting for a secure connection: free whatever the way, which needn't be waited for.
            if listWaits { return path == .tunnel ? .allow(.tunnel) : .allow(.unlisted) }
            if let decision = intoTunnel(path) { return decision }
            if host == nil && canSniff { return .wait }
            if path == .direct, !dns, let ip, listedAt(ip) { return .allow(.shared) }
            return path == .direct && signIn() ? .allow(.signIn) : .block
        case .blocklist:
            if dns && !checkLookups { return .allow(.dns) }
            let listed = host.map { blockList.contains(host: $0) } == true || ip.map { blockList.contains(ip: $0) } == true
                || behind.contains { blockList.contains(host: $0) }
            if listed { return intoTunnel(path) ?? .block }
            // Not known to be on the list yet: a web connection names its site in its first bytes.
            if host == nil && canSniff && path != .tunnel { return .wait }
            if host == nil && quic && path == .direct && blockList.hasNames { return .refuse }
            // The name hidden, and the address looked up by no lookup of the system's: the program
            // found it on its own (its own DNS), and the site can't be told.
            if hidden && lookedUp.isEmpty && path == .direct && blockList.hasNames { return signIn() ? .allow(.signIn) : .block }
            return .allow(.unlisted)
        }
    }

    /// A plain name lookup (port 53), by the name it asks for: past the secure connection only the
    /// names the lists let go directly are asked; the rest are dropped.
    /// - Parameters:
    ///   - name: the name asked for; nil when the message can't be read
    ///   - path: where the lookup goes; nil while that isn't known yet
    ///   - builder: the program it is for is a VPN client: it asks for its server's name before its
    ///     tunnel is up
    ///   - alias: the name a listed site's lookup led to (CNAME), which the resolver asks next
    public func decideLookup(name: String?, path: Path?, builder: Bool = false,
                      alias: Bool = false, deniedApp: Bool = false,
                      signIn: () -> Bool = { false }) -> Decision {
        let name = name.map(Self.lookupName)
        // A program with no access to the internet asks for no name outside the local network.
        if deniedApp, mode != .off, listMode != nil, checkLookups, !builder,
           !(name.map(Self.isLocalName) ?? false) { return .block }
        if let free = freeLookup(path: path, builder: builder) { return free }
        guard let listMode, path != nil else { return .wait }
        // A reverse lookup names an address: judged by the address.
        let reverse = name.flatMap(Self.reverseAddress)
        if let name, Self.isLocalName(name) { return .allow(.local) }
        if let reverse, Self.isLocal(reverse.ip) { return .allow(.local) }
        if allowServer, let name, isOwnServer(name) { return .allow(.server) }
        let ip = reverse?.whole == true ? reverse?.ip : nil
        switch listMode {
        case .allowlist:
            if let name, list.contains(host: name) { return .allow(.listed) }
            if let ip, list.contains(ip: ip) { return .allow(.listed) }
            if alias { return .allow(.listed) }
            if listWaits { return .allow(.unlisted) }
            return path == .direct && signIn() ? .allow(.signIn) : .block
        case .blocklist:
            if let name, blockList.contains(host: name) { return .block }
            if let ip, blockList.contains(ip: ip) { return .block }
            return .allow(.unlisted)
        }
    }

    /// A message to port 53 judged as a lookup, by the name it asks for, rather than by its address
    /// like any other connection. With the white list, only one to the local network or to a system
    /// name server (`systemServer`: one macOS is set up to ask, or the one its resolver asks); one to
    /// a program's own server is judged by its address. With the black list, any but one to a listed
    /// address.
    public func isLookup(server: String, systemServer: @autoclosure () -> Bool) -> Bool {
        switch listMode {
        case .allowlist?: return Self.isLocal(server) || systemServer()
        case .blocklist?: return !blockList.contains(ip: server)
        case nil: return true
        }
    }

    /// A lookup decided whatever its name: nothing is filtered, lookups aren't checked, a VPN client's
    /// own, into the tunnel. nil: the name decides, or where it goes isn't known yet.
    public func freeLookup(path: Path?, builder: Bool = false) -> Decision? {
        if mode == .off { return .allow(.off) }
        guard listMode != nil else { return .allow(.unconfigured) }
        if !checkLookups { return .allow(.dns) }
        if builder { return .allow(.transport) }
        switch path {
        case .tunnel?: return .allow(.tunnel)
        case .transport?: return .allow(.transport)
        case .direct?, nil: return nil
        }
    }

    /// The name as the lists know it: lower case, without the final dot and without the service
    /// labels in front ("_443._https.example.com" asks about example.com).
    public static func lookupName(_ name: String) -> String {
        // As it comes nearly always: in lower case, no empty label, no service label.
        let plain = name.utf8.first.map { $0 != UInt8(ascii: "_") && $0 != UInt8(ascii: ".") } ?? true
            && name.utf8.last != UInt8(ascii: ".")
            && !name.utf8.contains { $0 >= UInt8(ascii: "A") && $0 <= UInt8(ascii: "Z") || $0 >= 0x80 }
            && !name.contains("..")
        if plain { return name }
        var labels = name.lowercased().split(separator: ".", omittingEmptySubsequences: true)
        while labels.count > 1, labels[0].hasPrefix("_") { labels.removeFirst() }
        return labels.joined(separator: ".")
    }

    /// A name that never leaves the local network for a public one: a single label, and the
    /// domains reserved for private use (RFC 6761, 6762, 8375, 9462, ICANN's ".internal"). And
    /// "ipv4only.arpa" (RFC 8880): the name the system asks on an IPv6-only network to learn how it
    /// reaches IPv4; it says nothing of the user, and refused, IPv4 sites stop working there.
    static func isLocalName(_ name: String) -> Bool {
        guard name.utf8.contains(UInt8(ascii: ".")) else { return true }
        return reservedNames.contains { isName(name, under: $0) }
    }

    private static let reservedNames = ["local", "localhost", "localdomain", "home.arpa", "resolver.arpa", "ipv4only.arpa",
                                        "internal", "lan", "home", "corp"]

    /// The address a reverse lookup asks about ("34.113.0.203.in-addr.arpa", the nibbles of "ip6.arpa"),
    /// from the address labels just before the suffix; a network's (fewer labels) is filled with
    /// zeros and isn't `whole`.
    static func reverseAddress(_ name: String) -> (ip: String, whole: Bool)? {
        guard name.hasSuffix(".arpa") else { return nil }
        let labels = name.split(separator: ".").map(String.init)
        if name.hasSuffix(".in-addr.arpa") {
            let parts = labels.dropLast(2).reversed().prefix { UInt8($0) != nil }.prefix(4)
            guard !parts.isEmpty else { return nil }
            let octets = Array(parts) + Array(repeating: "0", count: 4 - parts.count)
            return (octets.joined(separator: "."), parts.count == 4)
        }
        if name.hasSuffix(".ip6.arpa") {
            let nibbles = labels.dropLast(2).reversed().prefix { $0.count == 1 && $0.first!.isHexDigit }.prefix(32)
            guard !nibbles.isEmpty else { return nil }
            let all = Array(nibbles) + Array(repeating: "0", count: 32 - nibbles.count)
            let groups = stride(from: 0, to: 32, by: 4).map { all[$0..<$0 + 4].joined() }
            let ip = groups.joined(separator: ":")
            guard IPv6.parse(ip) != nil else { return nil }
            return (ip, nibbles.count == 32)
        }
        return nil
    }

    /// Into a tunnel: allowed; not known yet: wait; out directly: nil, the caller decides.
    private func intoTunnel(_ path: Path?) -> Decision? {
        switch path {
        case .tunnel?: return .allow(.tunnel)
        case .transport?: return .allow(.transport)
        case nil: return .wait
        case .direct?: return nil
        }
    }

    /// The app has no access to the internet: by its program or by the app bundle it lies in, exactly
    /// or as a prefix ending at a dot, whoever signed it. In either mode.
    public func isDeniedApp(identifier: String?, bundle: String?) -> Bool {
        guard !deniedApps.isEmpty, listMode != nil else { return false }
        // Each prefix of its names ending at a dot is looked up, rather than each entry tried.
        for name in [identifier, bundle].compactMap({ $0 }) {
            var rest = Substring(name)
            while true {
                if deniedApps.contains(String(rest)) { return true }
                guard let dot = rest.lastIndex(of: ".") else { break }
                rest = rest[..<dot]
            }
        }
        return false
    }

    /// Where a connection goes, from the interfaces involved.
    /// - Parameters:
    ///   - actual: the interface its source address belongs to, once it has one
    ///   - routed: where the routes send its destination
    ///   - defaultRoute: where the routes send the internet at large
    ///   - sniffed: its first bytes are here; nothing more will be known
    ///   - builder: made by a program that can build tunnels
    ///   - isTunnel: whether an interface is a tunnel (not a real network)
    /// - Returns: nil while the source address is missing and the routes lead into a tunnel or
    ///   nowhere: whether it really goes into the tunnel or is bound past it shows with the first bytes.
    public static func path(actual: String?, routed: String?, defaultRoute: String?, sniffed: Bool, builder: Bool = false,
                     isTunnel: (String) -> Bool) -> Path? {
        // Out through a real network: the secure connection's own only if its program builds
        // tunnels. The routes can't tell: an exclusion route looks just like a tunnel's route to its server.
        func classify(_ out: String) -> Path {
            if isTunnel(out) { return .tunnel }
            return builder ? .transport : .direct
        }
        if let actual { return classify(actual) }
        if !sniffed {
            guard let routed, !isTunnel(routed) else { return nil }
            return classify(routed)
        }
        guard let out = routed ?? defaultRoute else { return .direct }      // no network at all
        return classify(out)
    }

    /// The networks `isLocal` covers, for the filter's system rules: traffic to them never reaches the
    /// filter, so a restart of the filter (an update) can't cut it. "0.0.0.0/8" is left out: a
    /// connection by name has no address yet and must still reach the filter.
    public static let localNetworks: [(address: String, prefix: Int)] = [
        ("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("127.0.0.0", 8), ("169.254.0.0", 16),
        ("100.64.0.0", 10), ("192.0.0.0", 29), ("224.0.0.0", 4), ("255.255.255.255", 32),
        ("::1", 128), ("fe80::", 10), ("fc00::", 7), ("ff00::", 8),
    ]

    public static func isLocal(_ ip: String) -> Bool {
        if let a = IPv4.parse(ip) { return IPv4.isLocal(a) }
        if let a = IPv6.parse(ip) { return IPv6.isLocal(a) }
        return false
    }

    /// An IP address written out, not a name.
    public static func isAddress(_ text: String) -> Bool {
        IPv4.parse(text) != nil || IPv6.parse(text) != nil
    }
}
