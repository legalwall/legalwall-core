// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import Darwin
import LegalWallRules

/// The proxies macOS's settings name, and who holds each: what a program's connection to one is
/// judged as.
///
/// Read from the settings as they change, never polled. A proxy on this device is held by the
/// process listening on its port, found by one look at the processes' sockets: when the settings
/// change, at the start, when its owner exits, and, if none is found, at a connection to it, no
/// sooner than 10 s after the last look, then 20, 40 … up to 10 minutes.
public final class ProxyWatch: @unchecked Sendable {
    public static let shared = ProxyWatch()

    /// Who holds a proxy, and so how a connection through it is judged.
    public enum Holder: Equatable, Sendable {
        /// A VPN client the user allowed, on this device: it sends each site on, directly or through
        /// its server, by its own rules, followed as in its tunnel's mode. Its program's key.
        case client(String)
        /// On this device, its owner not found, or a VPN client not answered about yet: let through.
        case unknown
        /// Another program on this device (a debugging proxy, a company's agent): a site through it
        /// is judged as if the program went to it itself. Its program's key, if known.
        case program(String?)
        /// Another device of the local network: a site through it is judged as a direct connection.
        case device
        /// An address out in the internet: a site through it, as a direct connection, when the
        /// proxy itself is reached directly.
        case internet
    }

    /// A connection's proxy: its pair from the settings, and who holds it.
    public struct Found: Sendable, Equatable {
        var pair: ProxyPair
        public var holder: Holder
    }

    enum Place: Equatable, Sendable {
        case loopback, ownAddress, lan, internet
    }

    /// A proxy's address, one per address its pair's name stands for.
    struct Entry: Equatable, Sendable {
        var pair: ProxyPair
        var address: String
        var place: Place
    }

    struct Owner: Sendable {
        var process: TunnelGuard.Owner
        var app: AppIdentity
        /// Shows a VPN client's signs: while not answered about, let through.
        var signs: Bool
    }

    private let lock = NSLock()
    private var settings = ProxySettings()
    /// Counts the settings read: those whose names were looked up in the background are taken only
    /// if no later ones came meanwhile.
    private var generation = 0
    /// By "address port".
    private var entries: [String: Entry] = [:]
    /// The pairs by name alone ("localhost"), for a connection by name.
    private var byName: [String: Entry] = [:]
    /// The proxies' own names and addresses: a request naming them is to the device.
    private var ownNames: Set<String> = []
    /// The owners of the ports of the proxies on this device.
    private var owners: [String: Owner] = [:]
    private var exits: [Int32: DispatchSourceProcess] = [:]
    private var nextLook = Date.distantPast
    private var lookGap: TimeInterval = 10
    private var looking = false
    /// When a connection last went through an allowed VPN client's proxy, and through another
    /// device's.
    private var clientAt: Date?
    private var elsewhereAt: Date?
    /// When a program last asked a VPN client's proxy to relay UDP (SOCKS 5's UDP ASSOCIATE).
    private var udpRelayAt: Date?
    /// The self-check of the loopback rules: the pairs checked, and those the filter saw.
    private var checked: Set<String> = []
    private var seen: Set<String> = []
    private var unseen = false
    private var changed: (@Sendable () -> Void)?
    private let queue = DispatchQueue(label: "proxy watch", qos: .utility)

    init() {}

    /// Told when the rules are to be made anew: the proxies changed.
    public func onChange(_ handler: @escaping @Sendable () -> Void) {
        lock.withLock { changed = handler }
    }

    // MARK: The settings

    /// New settings, read by `NetworkSettings`: names looked up and owners found off the caller's
    /// thread; the rules made anew if the proxies changed.
    func update(_ new: ProxySettings) {
        // Addresses alone are taken at once, before the first rules; a name is looked up in the
        // background.
        let literal = new.pairs.allSatisfy { pair in
            let bare = pair.host.split(separator: "%").first.map(String.init) ?? pair.host
            return bare == "localhost" || NetworkSettings.canonical(bare) != nil
        }
        let mine = lock.withLock { () -> Int in
            generation &+= 1
            return generation
        }
        if literal { apply(new, mine) } else { queue.async { self.apply(new, mine) } }
    }

    private func apply(_ new: ProxySettings, _ mine: Int) {
        var found: [String: Entry] = [:], names: [String: Entry] = [:]
        var own = Set<String>()
        let local = Self.ownAddresses()
        for pair in new.pairs {
            own.insert(pair.host)
            for address in Self.addresses(of: pair.host) {
                own.insert(address)
                let place: Place
                if Self.isLoopback(address) { place = .loopback } else if local.contains(address) { place = .ownAddress } else if Policy.isLocal(address) {
                    place = .lan
                } else {
                    place = .internet
                }
                let entry = Entry(pair: pair, address: address, place: place)
                if found[Self.key(address, pair.port)] == nil { found[Self.key(address, pair.port)] = entry }
                if IPv4.parse(pair.host) == nil, IPv6.parse(pair.host) == nil, names[Self.key(pair.host, pair.port)] == nil {
                    names[Self.key(pair.host, pair.port)] = entry
                }
            }
        }
        let (differ, handler) = lock.withLock { () -> (Bool, (@Sendable () -> Void)?) in
            // Later settings came while these were looked up: theirs stand.
            guard mine == generation else { return (false, nil) }
            let differ = found != entries || new != settings
            settings = new
            entries = found
            byName = names
            ownNames = own
            if differ {
                owners = [:]
                lookGap = 10
                nextLook = .distantPast
            }
            return (differ, changed)
        }
        guard differ else { return }
        FilterLog.main.notice("""
            proxies: \(found.count, privacy: .public) address\(found.count == 1 ? "" : "es", privacy: .public)\
            \(new.autoConfig ? ", automatic setup" : "", privacy: .public)
            """)
        lookForOwners()
        handler?()
    }

    // MARK: A connection's proxy

    /// The proxy a TCP connection goes to, if any: by its address and port, or by the name it was
    /// made by ("localhost"). A lookup in a small table.
    public func found(ip: String?, host: String?, port: String?) -> Found? {
        guard let port else { return nil }
        let entry: Entry? = lock.withLock {
            guard !entries.isEmpty else { return nil }
            if let ip, let e = entries[Self.key(ip, port)] { return e }
            return host.flatMap { byName[Self.key($0.lowercased(), port)] }
        }
        guard let entry else { return nil }
        switch entry.place {
        case .lan: return Found(pair: entry.pair, holder: .device)
        case .internet: return Found(pair: entry.pair, holder: .internet)
        case .loopback, .ownAddress: return Found(pair: entry.pair, holder: holder(port: entry.pair.port, now: Date()))
        }
    }

    /// A program's connection went through a proxy and is read: a VPN client's, whose direct
    /// connections are then read for the sites they carry; another device's, judged as direct,
    /// which the user is told of.
    func carries(_ holder: Holder, now: Date = Date()) {
        lock.withLock {
            switch holder {
            case .client: clientAt = now
            case .device, .internet: elsewhereAt = now
            case .unknown, .program: break
            }
        }
    }

    /// The holder of a proxy on this device, by its port's owner, as the user's answers stand now.
    private func holder(port: String, now: Date) -> Holder {
        let owner = lock.withLock { owners[port] }
        guard let owner, ProcessSockets.owner(owner.process.pid) == owner.process else {
            lookAgain(now)
            return .unknown
        }
        if owner.app.isOwn { return .unknown }
        if let key = owner.app.key, FilterState.shared.isAllowedClient(key) { return .client(key) }
        return owner.signs ? .unknown : .program(owner.app.key)
    }

    /// The proxies' own names and addresses.
    public var names: Set<String> { lock.withLock { ownNames } }

    /// The VPN client's proxy carried a connection lately: its direct connections are read for the
    /// sites they carry.
    func clientLately(within: TimeInterval = 10, now: Date = Date()) -> Bool {
        lock.withLock { clientAt.map { now.timeIntervalSince($0) < within } ?? false }
    }

    /// A relay of UDP through a VPN client's proxy was asked for.
    func sawUDPRelay(now: Date = Date()) {
        lock.withLock { udpRelayAt = now }
    }

    /// A VPN client's UDP past any tunnel may be another program's relayed through its proxy (calls,
    /// games), not its server's: while no tunnel is up and an allowed client holds a proxy in force,
    /// or a relay was asked for lately.
    func udpMayBeRelayed(tunnel: Bool, now: Date = Date()) -> Bool {
        if lock.withLock({ udpRelayAt.map { now.timeIntervalSince($0) < 10 } ?? false }) { return true }
        return !tunnel && clientHolding != nil
    }

    /// The allowed VPN client holding a proxy in force, while its process lives.
    var clientHolding: String? {
        let ports = lock.withLock { Set(entries.values.filter { $0.place == .loopback || $0.place == .ownAddress }.map(\.pair.port)) }
        for port in ports.sorted() {
            if case .client(let key) = holder(port: port, now: Date()) { return key }
        }
        return nil
    }

    // MARK: The system rules

    /// The addresses and ports whose TCP the filter is to see: macOS hands it loopback traffic only by
    /// a rule naming it. The loopback and this device's own addresses only when not sandboxed
    /// (`seesHolders`), since Lite can't tell who holds them. Another device's in both. None of the
    /// internet's: those come anyway.
    func ruleTargets(seesHolders: Bool) -> [(address: String, port: String)] {
        lock.withLock {
            entries.values.filter { $0.place == .lan || seesHolders && ($0.place == .loopback || $0.place == .ownAddress) }
                .sorted { ($0.address, $0.pair.port) < ($1.address, $1.pair.port) }
                .map { ($0.address, $0.pair.port) }
        }
    }

    // MARK: The owner

    /// Looked for again at a connection, should none be known: no sooner than the gap allows, the
    /// gap doubling each time up to 10 minutes. Nothing at all while no connection comes.
    private func lookAgain(_ now: Date) {
        let due = lock.withLock { () -> Bool in
            guard now >= nextLook, !looking else { return false }
            nextLook = now.addingTimeInterval(lookGap)
            lookGap = min(lookGap * 2, 600)
            return true
        }
        if due { lookForOwners() }
    }

    private func lookForOwners() {
        let ports = lock.withLock { () -> Set<UInt16> in
            looking = true
            return Set(entries.values.filter { $0.place == .loopback || $0.place == .ownAddress }.compactMap { UInt16($0.pair.port) })
        }
        guard !ports.isEmpty, !FilterEnvironment.current.sandboxed else {
            lock.withLock { looking = false }
            return
        }
        queue.async {
            let listeners = Self.listeners(on: ports)
            var found: [String: Owner] = [:]
            let state = FilterState.shared
            for (port, pids) in listeners {
                // More than one: whose the proxy is can't be told.
                guard pids.count == 1, let pid = pids.first, let process = ProcessSockets.owner(pid) else { continue }
                let app = AppIdentity(pid: pid)
                let signs = app.buildsTunnels || app.appCarriesTunnelProvider || state.isTunnelApp(app)
                    || app.key.map(state.isVPNClient(program:)) == true || app.mayBuildTunnels && app.key.map(state.knowsClient) == true
                found[String(port)] = Owner(process: process, app: app, signs: signs)
            }
            self.lock.withLock {
                self.owners = found
                self.looking = false
            }
            for owner in found.values { self.watchExit(owner.process) }
            if !found.isEmpty {
                FilterLog.main.notice("proxy owners: \(found.values.compactMap(\.app.key).joined(separator: ", "), privacy: .private(mask: .hash))")
            }
        }
    }

    /// Its owner gone, a proxy's owner is looked for anew: its program restarted, or another took the port.
    private func watchExit(_ process: TunnelGuard.Owner) {
        let new = lock.withLock { () -> Bool in
            guard exits[process.pid] == nil else { return false }
            return true
        }
        guard new else { return }
        let source = DispatchSource.makeProcessSource(identifier: process.pid, eventMask: .exit, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self else { return }
            source.cancel()
            self.lock.withLock {
                self.exits[process.pid] = nil
                self.owners = self.owners.filter { $0.value.process != process }
                self.nextLook = .distantPast
                self.lookGap = 10
            }
            self.lookForOwners()
        }
        lock.withLock { exits[process.pid] = source }
        source.resume()
    }

    /// The processes listening on each of the ports, by one look at every process's sockets.
    static func listeners(on ports: Set<UInt16>) -> [UInt16: Set<pid_t>] {
        var found: [UInt16: Set<pid_t>] = [:]
        for pid in ProcessSockets.allPIDs() where pid > 1 {
            for info in ProcessSockets.socketInfos(pid) {
                guard Int(info.psi.soi_kind) == Int(SOCKINFO_TCP) else { continue }
                let tcp = info.psi.soi_proto.pri_tcp
                guard tcp.tcpsi_state == TSI_S_LISTEN else { continue }
                let port = UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.tcpsi_ini.insi_lport))
                if ports.contains(port) { found[port, default: []].insert(pid) }
            }
        }
        return found
    }

    // MARK: The self-check

    /// The loopback rules are in force: one connection to each pair not checked yet, made and dropped
    /// at once with nothing sent. Unseen by the filter within 2 s, macOS isn't handing it the
    /// loopback, and the user is told the proxy's connections aren't checked.
    func check() {
        let pairs = lock.withLock { () -> [Entry] in
            let loop = entries.values.filter { $0.place == .loopback }
            let keys = Set(loop.map { Self.key($0.address, $0.pair.port) })
            let new = loop.filter { !checked.contains(Self.key($0.address, $0.pair.port)) }
            checked = keys
            seen.formIntersection(keys)
            if keys.isEmpty { unseen = false }
            return new
        }
        guard !pairs.isEmpty, !FilterEnvironment.current.sandboxed else { return }
        queue.async {
            for entry in pairs { Self.touch(entry.address, port: entry.pair.port) }
            self.queue.asyncAfter(deadline: .now() + 2) {
                let missing = self.lock.withLock { () -> Bool in
                    let missing = pairs.contains { !self.seen.contains(Self.key($0.address, $0.pair.port)) }
                    self.unseen = missing
                    return missing
                }
                if missing { FilterLog.main.error("proxy self-check: the loopback's connections don't reach the filter") }
            }
        }
    }

    /// The filter saw the extension's own connection to a proxy: the rule for it works.
    func sawCheck(ip: String?, port: String?) {
        guard let ip, let port else { return }
        lock.withLock {
            seen.insert(Self.key(ip, port))
            if checked.isSubset(of: seen) { unseen = false }
        }
    }

    /// A TCP connection begun and closed half a second later, nothing sent.
    private static func touch(_ address: String, port: String) {
        guard let port = UInt16(port) else { return }
        let v6 = IPv6.parse(address) != nil
        let fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        if v6, let bytes = IPv6.parse(address) {
            var a = sockaddr_in6()
            a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            a.sin6_family = sa_family_t(AF_INET6)
            a.sin6_port = port.bigEndian
            withUnsafeMutableBytes(of: &a.sin6_addr) { $0.copyBytes(from: bytes) }
            let length = socklen_t(a.sin6_len)
            _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, length) } }
        } else if let v4 = IPv4.parse(address) {
            var a = sockaddr_in()
            a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            a.sin_family = sa_family_t(AF_INET)
            a.sin_port = port.bigEndian
            a.sin_addr.s_addr = v4.bigEndian
            let length = socklen_t(a.sin_len)
            _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, length) } }
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.5) { close(fd) }
    }

    // MARK: The report

    /// What the menu tells of the proxies.
    struct State: Equatable {
        /// The allowed VPN client holding a proxy in force.
        var client: String?
        /// Why the connections through a proxy aren't checked: "autoConfig", "unseen".
        var unchecked: String?
        /// The program holding a proxy on this device, not a VPN client.
        var owner: String?
        /// Connections went through a proxy on another device lately.
        var elsewhere = false
    }

    func state(now: Date = Date(), sandboxed: Bool = FilterEnvironment.current.sandboxed) -> State {
        let (settings, unseen, elsewhereAt, loop, ports) = lock.withLock {
            (self.settings, self.unseen, self.elsewhereAt, entries.values.contains { $0.place == .loopback || $0.place == .ownAddress },
             Set(entries.values.filter { $0.place == .loopback || $0.place == .ownAddress }.map(\.pair.port)))
        }
        var s = State()
        s.client = clientHolding
        // Lite has no rule for the loopback, and needs none: it blocks no program and counts nothing.
        if settings.autoConfig { s.unchecked = "autoConfig" } else if unseen && !sandboxed && loop {
            s.unchecked = "unseen"
        }
        for port in ports.sorted() {
            if case .program(let key) = holder(port: port, now: now) { s.owner = key ?? s.owner }
        }
        s.elsewhere = elsewhereAt.map { now.timeIntervalSince($0) < 600 } ?? false
        return s
    }

    // MARK: Addresses

    static func key(_ address: String, _ port: String) -> String { address + " " + port }

    static func isLoopback(_ address: String) -> Bool {
        if let v4 = IPv4.parse(address) { return v4 >> 24 == 127 }
        return address == "::1"
    }

    /// The addresses a proxy's host stands for: itself, in one form; both loopbacks for "localhost";
    /// a name looked up once, here, away from any connection.
    static func addresses(of host: String) -> [String] {
        let bare = host.split(separator: "%").first.map(String.init) ?? host
        if let mapped = IPv6.mapped(bare) { return [mapped] }
        if let a = NetworkSettings.canonical(bare) { return [a] }
        if bare == "localhost" { return ["127.0.0.1", "::1"] }
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(bare, nil, &hints, &list) == 0, let first = list else { return [] }
        defer { freeaddrinfo(list) }
        var found: [String] = []
        for p in sequence(first: first, next: { $0.pointee.ai_next }) {
            guard let addr = p.pointee.ai_addr else { continue }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(addr, p.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let text = String(cString: buffer)
            if let a = IPv6.mapped(text) ?? NetworkSettings.canonical(text), !found.contains(a) { found.append(a) }
        }
        return Array(found.prefix(4))
    }

    /// This device's own addresses, on every interface.
    static func ownAddresses() -> Set<String> {
        let (tunnels, real) = TunnelGuard.readAddresses()
        return tunnels.union(real)
    }

    /// The interfaces up and with an address: a network's own proxy settings count only for those.
    static func liveInterfaces() -> Set<String> {
        Set(Interfaces.entries().filter { $0.has(IFF_UP) && $0.bytes != nil }.map(\.name))
    }
}
