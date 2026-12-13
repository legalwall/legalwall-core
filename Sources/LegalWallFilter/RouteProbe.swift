// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Darwin
import Foundation
import SystemConfiguration
import LegalWallRules

/// Which network interface the system would send a packet to `ip` through, right now.
///
/// A UDP socket "connected" to the address sends nothing, but makes the kernel pick the route and
/// a source address; the interface that owns that source address is the one. So it follows any
/// tunnel and any split routing exactly as the system applies them.
public enum RouteProbe {
    /// The interface for `ip` as a socket of this extension gets it.
    public static func interface(for ip: String) -> String? { probe(ip) }

    /// Where the routing table sends `ip`, asked of the table itself (`RTM_GET`, as `route get`
    /// does) rather than through a socket: macOS keeps this extension's own sockets out of some
    /// tunnels (its own IKEv2 among them), so a socket would see Wi-Fi where every program has the
    /// tunnel. nil when the table can't be read; then a socket is asked.
    /// `fresh`: asked anew, not the last second's answer.
    public static func routed(_ ip: String, fresh: Bool = false) -> String? {
        if !fresh, let (route, at) = recentLock.withLock({ recentRoutes[ip] }), -at.timeIntervalSinceNow < 1 { return route }
        let route = table(ip) ?? interface(for: ip)
        recentLock.withLock {
            if recentRoutes.count > 256 { recentRoutes.removeAll(keepingCapacity: true) }
            recentRoutes[ip] = (route, Date())
        }
        return route
    }

    /// The routes and the source addresses asked for in the last second, like the default route:
    /// every lookup asks again about the same one or two name servers.
    private static let recentLock = NSLock()
    nonisolated(unsafe) private static var recentRoutes: [String: (String?, Date)] = [:]
    nonisolated(unsafe) private static var recentOwners: [String: (String?, Date)] = [:]

    public static func table(_ ip: String) -> String? {
        var destination = sockaddr_storage()
        let destinationLength: Int
        if let v4 = IPv4.parse(ip) {
            destinationLength = MemoryLayout<sockaddr_in>.size
            withUnsafeMutableBytes(of: &destination) { b in
                b.storeBytes(of: UInt8(destinationLength), toByteOffset: 0, as: UInt8.self)
                b.storeBytes(of: sa_family_t(AF_INET), toByteOffset: 1, as: sa_family_t.self)
                b.storeBytes(of: v4.bigEndian, toByteOffset: 4, as: UInt32.self)
            }
        } else if let v6 = IPv6.parse(ip) {
            destinationLength = MemoryLayout<sockaddr_in6>.size
            withUnsafeMutableBytes(of: &destination) { b in
                b.storeBytes(of: UInt8(destinationLength), toByteOffset: 0, as: UInt8.self)
                b.storeBytes(of: sa_family_t(AF_INET6), toByteOffset: 1, as: sa_family_t.self)
                for (i, byte) in v6.enumerated() { b[8 + i] = byte }
            }
        } else {
            return nil
        }
        let fd = socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else { failed("route socket"); return nil }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 0, tv_usec: 200_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        func padded(_ n: Int) -> Int { n > 0 ? (n + 3) & ~3 : 4 }
        var link = sockaddr_dl()
        link.sdl_len = UInt8(MemoryLayout<sockaddr_dl>.size)
        link.sdl_family = sa_family_t(AF_LINK)
        let length = MemoryLayout<rt_msghdr>.size + padded(destinationLength) + padded(MemoryLayout<sockaddr_dl>.size)
        let seq = sequence()
        var header = rt_msghdr()
        header.rtm_msglen = UInt16(length)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_addrs = RTA_DST | RTA_IFP
        header.rtm_pid = getpid()
        header.rtm_seq = seq
        var message = [UInt8](repeating: 0, count: 2048)
        message.withUnsafeMutableBytes { b in
            b.storeBytes(of: header, as: rt_msghdr.self)
            var at = MemoryLayout<rt_msghdr>.size
            withUnsafeBytes(of: destination) { for i in 0..<destinationLength { b[at + i] = $0[i] } }
            at += padded(destinationLength)
            withUnsafeBytes(of: link) { for (i, byte) in $0.enumerated() { b[at + i] = byte } }
        }
        guard write(fd, message, length) == length else { return nil }      // no route: ESRCH
        for _ in 0..<20 {
            let got = read(fd, &message, message.count)
            guard got >= MemoryLayout<rt_msghdr>.size else { return nil }
            let reply = message.withUnsafeBytes { $0.load(as: rt_msghdr.self) }
            guard reply.rtm_type == UInt8(RTM_GET), reply.rtm_seq == seq, reply.rtm_pid == getpid() else { continue }
            guard reply.rtm_errno == 0 else { return nil }
            var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
            return if_indextoname(UInt32(reply.rtm_index), &name) != nil ? String(cString: name) : nil
        }
        return nil
    }

    /// A route of its own to `ip` over a real network: a static route to that very address through
    /// a gateway, which some VPN clients set up for their server before the tunnel (a /32 route via
    /// the router). Only root can add one. IPv4 only; the table is read whole, as `netstat -r`
    /// does, since a lookup returns the per-address copy, which carries no such flags.
    static func hasOwnRoute(to ip: String) -> Bool {
        // LegalWall's own routes (split routes) name sites, not a VPN client's server.
        guard let address = IPv4.parse(ip) else { return false }
        return ownRoutes().contains { $0.address == address && Interfaces.isRealNetwork($0.interface) }
    }

    private static let ownRoutesLock = NSLock()
    nonisolated(unsafe) private static var cachedOwnRoutes: ([(address: UInt32, interface: String)], Date)?

    /// Static IPv4 routes to single addresses through a gateway, kept for a second.
    private static func ownRoutes() -> [(address: UInt32, interface: String)] {
        if let (routes, at) = ownRoutesLock.withLock({ cachedOwnRoutes }), -at.timeIntervalSinceNow < 1 { return routes }
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0]
        var size = 0
        guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return [] }
        var buffer = [UInt8](repeating: 0, count: size + 4096)
        size = buffer.count
        guard sysctl(&mib, 6, &buffer, &size, nil, 0) == 0 else { return [] }
        func padded(_ n: Int) -> Int { n > 0 ? (n + 3) & ~3 : 4 }
        var found: [(UInt32, String)] = []
        var at = 0
        while at + MemoryLayout<rt_msghdr>.size <= size {
            let header = buffer.withUnsafeBytes { $0.load(fromByteOffset: at, as: rt_msghdr.self) }
            let length = Int(header.rtm_msglen)
            guard length > 0 else { break }
            defer { at += length }
            let flags = header.rtm_flags
            guard flags & RTF_STATIC != 0, flags & RTF_GATEWAY != 0, flags & RTF_WASCLONED == 0,
                  flags & steeringFlag == 0 else { continue }
            // The addresses after the header, in the order of their bits: destination, gateway, mask…
            var cursor = at + MemoryLayout<rt_msghdr>.size
            var destination: UInt32?
            var mask: UInt32?
            for bit in 0..<8 where header.rtm_addrs & (1 << bit) != 0 {
                guard cursor < at + length else { break }
                let saLength = Int(buffer[cursor])
                let family = buffer[cursor + 1]
                if bit == 0, family == UInt8(AF_INET), saLength >= 8 {
                    destination = UInt32(buffer[cursor + 4]) << 24 | UInt32(buffer[cursor + 5]) << 16 | UInt32(buffer[cursor + 6]) << 8 | UInt32(buffer[cursor + 7])
                } else if bit == 2 {
                    // A mask may come cut short: its missing bytes are zeros.
                    var value: UInt32 = 0
                    for i in 0..<4 { value = value << 8 | UInt32(4 + i < saLength ? buffer[cursor + 4 + i] : 0) }
                    mask = value
                }
                cursor += padded(saLength)
            }
            let single = flags & RTF_HOST != 0 || mask == 0xFFFF_FFFF
            guard single, let destination else { continue }
            var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
            guard if_indextoname(UInt32(header.rtm_index), &name) != nil else { continue }
            found.append((destination, String(cString: name)))
        }
        let routes = found.map { (address: $0.0, interface: $0.1) }
        ownRoutesLock.withLock { cachedOwnRoutes = (routes, Date()) }
        return routes
    }

    private static let sequenceLock = NSLock()
    nonisolated(unsafe) private static var lastSequence: Int32 = 0

    /// The number of a message of this process to the routing socket, which its answer carries back.
    /// One count for every writer in the process: the socket hands each message of the process to
    /// every socket of it, and a number taken twice would pass another's answer for its own.
    public static func sequence() -> Int32 {
        sequenceLock.withLock { lastSequence &+= 1; return lastSequence }
    }

    /// The mark of LegalWall's own routes in the kernel's table (the extended version's split
    /// routes): a flag the system leaves to whoever adds a route, and nothing else here sets.
    public static let steeringFlag: Int32 = RTF_PROTO1

    /// The addresses `defaultRoute` looks up to tell whether a tunnel takes the internet at large;
    /// LegalWall never routes them past the tunnel, so they stay telling. One of 128/1 too: a tunnel
    /// left with that half alone takes part of the internet all the same (`tunnelTakesHalf`).
    public static let samples = ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "149.112.112.112"]

    /// Ordinary public addresses of the two halves of IPv4 (0/1 and 128/1), two in each: a client
    /// takes the internet by these halves. Only looked up in the table: nothing is sent.
    public static let halves = [["1.1.1.1", "8.8.8.8"], ["149.112.112.112", "208.67.222.222"]]

    /// A tunnel takes one half of the internet while the routes leave the other to the device's
    /// network: two clients that took the halves' routes in turn, one of them gone since
    /// (`FilterState.Report.partialTunnel`). The filter closes what goes past the tunnel; this only
    /// tells why.
    public static var tunnelTakesHalf: Bool {
        let past = halves.map { half in half.allSatisfy { routed($0).map(isTunnel) == false } }
        return past[0] != past[1]
    }

    /// Forgets the last second's answer for `ip`: a route of LegalWall's own was just added or
    /// removed for it.
    public static func forget(_ ip: String) {
        recentLock.withLock { _ = recentRoutes.removeValue(forKey: ip) }
    }

    private static func probe(_ ip: String) -> String? {
        if let v4 = IPv4.parse(ip) {
            var dst = sockaddr_in()
            dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            dst.sin_family = sa_family_t(AF_INET)
            dst.sin_port = in_port_t(53).bigEndian
            dst.sin_addr = in_addr(s_addr: v4.bigEndian)
            return withUnsafePointer(to: &dst) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { probe(AF_INET, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        }
        if let v6 = IPv6.parse(ip) {
            var dst = sockaddr_in6()
            dst.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            dst.sin6_family = sa_family_t(AF_INET6)
            dst.sin6_port = in_port_t(53).bigEndian
            withUnsafeMutableBytes(of: &dst.sin6_addr) { $0.copyBytes(from: v6) }
            return withUnsafePointer(to: &dst) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { probe(AF_INET6, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
        }
        return nil
    }

    /// The interface that has this local address: where a connection that already has its source
    /// address goes out. An app can bind to Wi-Fi past the tunnel; the routing table won't show it.
    public static func interface(owning local: String, fresh: Bool = false) -> String? {
        if !fresh, let (owner, at) = recentLock.withLock({ recentOwners[local] }), -at.timeIntervalSinceNow < 1 { return owner }
        let owner = findOwner(local)
        recentLock.withLock {
            if recentOwners.count > 256 { recentOwners.removeAll(keepingCapacity: true) }
            recentOwners[local] = (owner, Date())
        }
        return owner
    }

    private static func findOwner(_ local: String) -> String? {
        var storage = sockaddr_storage()
        if let v4 = IPv4.parse(local), v4 != 0 {
            withUnsafeMutableBytes(of: &storage) { b in
                b.storeBytes(of: UInt8(MemoryLayout<sockaddr_in>.size), toByteOffset: 0, as: UInt8.self)
                b.storeBytes(of: sa_family_t(AF_INET), toByteOffset: 1, as: sa_family_t.self)
                b.storeBytes(of: v4.bigEndian, toByteOffset: 4, as: UInt32.self)
            }
        } else if let v6 = IPv6.parse(local), v6.contains(where: { $0 != 0 }) {
            withUnsafeMutableBytes(of: &storage) { b in
                b.storeBytes(of: UInt8(MemoryLayout<sockaddr_in6>.size), toByteOffset: 0, as: UInt8.self)
                b.storeBytes(of: sa_family_t(AF_INET6), toByteOffset: 1, as: sa_family_t.self)
                for (i, byte) in v6.enumerated() { b[8 + i] = byte }
            }
        } else {
            return nil          // not chosen yet
        }
        return owner(of: storage)
    }

    /// Where traffic to the internet at large goes: the system's primary interface, as macOS itself
    /// keeps it. Not only a route to some sample address: tunnel clients may leave reserved ranges
    /// out of the tunnel, and then the tunnel would look down while it is up.
    /// Asked for every connection, so kept for a second.
    public static func defaultRoute(fresh: Bool = false) -> String? {
        if !fresh, let (route, at) = defaultCache.withLock({ cachedDefault }), -at.timeIntervalSinceNow < 1 { return route }
        // A tunnel is up when the system calls it primary (its routes may skip some ranges), or
        // when the table sends ordinary public addresses into it (0/1 and 128/1 routes, the primary
        // left as it was). The sample addresses are only looked up in the table: nothing is sent.
        let primary = primaryInterface()
        var route = primary
        if primary.map(isTunnel) != true {
            for sample in samples {
                if let through = routed(sample, fresh: fresh), isTunnel(through) { route = through; break }
            }
        }
        if route == nil { route = routed("1.1.1.1", fresh: fresh) ?? routed("2606:4700:4700::1111", fresh: fresh) }
        defaultCache.withLock { cachedDefault = (route, Date()) }
        return route
    }

    private static let store = SCDynamicStoreCreate(nil, "route probe" as CFString, nil, nil)

    private static func primaryInterface() -> String? {
        guard let store else { return nil }
        for key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
            if let value = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
               let name = value["PrimaryInterface"] as? String { return name }
        }
        return nil
    }

    private static let defaultCache = NSLock()
    nonisolated(unsafe) private static var cachedDefault: (String?, Date)?

    static func isUnspecified(_ ip: String) -> Bool {
        if let v4 = IPv4.parse(ip) { return v4 == 0 }
        if let v6 = IPv6.parse(ip) { return v6.allSatisfy { $0 == 0 } }
        return true
    }

    /// A tunnel: any interface that isn't a real network. Whatever the client, its protocol, or the
    /// interface's name (`utun`, `ipsec`, `ppp`, …).
    public static func isTunnel(_ name: String) -> Bool { !Interfaces.isRealNetwork(name) }

    /// Traffic to the internet at large goes into a tunnel now.
    public static var defaultIsTunnel: Bool { defaultRoute().map(isTunnel) == true }

    private static func probe(_ family: Int32, _ dst: UnsafePointer<sockaddr>, _ len: socklen_t) -> String? {
        let fd = socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { failed("socket"); return nil }
        defer { close(fd) }
        // No route at all (the network is gone): no interface either.
        guard connect(fd, dst, len) == 0 else { if errno != ENETUNREACH && errno != EHOSTUNREACH { failed("connect") }; return nil }
        var local = sockaddr_storage()
        var localLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let got = withUnsafeMutablePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &localLen) } }
        guard got == 0 else { return nil }
        return owner(of: local)
    }

    private static let reported = NSLock()
    nonisolated(unsafe) private static var reportedOnce = false
    private static func failed(_ call: String) {
        let code = errno
        let first = reported.withLock { defer { reportedOnce = true }; return !reportedOnce }
        if first { FilterLog.main.error("route probe: \(call, privacy: .public) failed, errno \(code)") }
    }

    /// The interface that has this local address.
    private static func owner(of local: sockaddr_storage) -> String? {
        let family = Int32(local.ss_family)
        guard family == AF_INET || family == AF_INET6 else { return nil }
        let mine = withUnsafeBytes(of: local) { family == AF_INET ? Array($0[4..<8]) : Array($0[8..<24]) }
        return Interfaces.entries().first { $0.family == family && $0.bytes == mine }?.name
    }
}
