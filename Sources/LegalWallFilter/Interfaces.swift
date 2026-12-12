// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Darwin
import Foundation
import SystemConfiguration
import LegalWallRules

/// The device's real networks: Wi-Fi, Ethernet, iPhone over USB, Thunderbolt Bridge: the interfaces with
/// a hardware address. Tunnels have none and are point-to-point.
public enum Interfaces {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var real: Set<String> = []
    nonisolated(unsafe) private static var known: Set<String> = []
    nonisolated(unsafe) private static var readAt = Date.distantPast

    public static func isRealNetwork(_ name: String) -> Bool {
        lock.withLock {
            // Read again every few seconds, and at once for an interface not seen yet (just plugged in).
            if -readAt.timeIntervalSinceNow > 5 || !known.contains(name) { read() }
            return real.contains(name)
        }
    }

    /// One entry of the system's list of the interfaces' addresses (`getifaddrs`).
    struct Entry {
        let name: String
        let flags: UInt32
        /// AF_INET, AF_INET6 or AF_LINK, mostly.
        let family: Int32
        /// An IPv4 or IPv6 address's bytes.
        let bytes: [UInt8]?
        /// The length of a link-level address (AF_LINK): 6 for a hardware one.
        let linkLength: Int?

        func has(_ flag: Int32) -> Bool { flags & UInt32(flag) != 0 }
    }

    /// Every interface's addresses, as the system lists them now.
    static func entries() -> [Entry] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        return sequence(first: first, next: { $0.pointee.ifa_next }).compactMap { p in
            guard let addr = p.pointee.ifa_addr else { return nil }
            let family = Int32(addr.pointee.sa_family)
            var bytes: [UInt8]?, linkLength: Int?
            switch family {
            case AF_INET:
                bytes = (0..<4).map { UnsafeRawPointer(addr).load(fromByteOffset: 4 + $0, as: UInt8.self) }    // sin_addr
            case AF_INET6:
                bytes = (0..<16).map { UnsafeRawPointer(addr).load(fromByteOffset: 8 + $0, as: UInt8.self) }   // sin6_addr
            case AF_LINK:
                linkLength = Int(addr.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { $0.pointee.sdl_alen })
            default:
                break
            }
            return Entry(name: String(cString: p.pointee.ifa_name), flags: p.pointee.ifa_flags, family: family,
                         bytes: bytes, linkLength: linkLength)
        }
    }

    private static func read() {
        var r = Set<String>(), k = Set<String>()
        for entry in entries() where entry.family == AF_LINK {
            k.insert(entry.name)
            let pointToPoint = entry.has(IFF_POINTOPOINT) || entry.has(IFF_LOOPBACK)
            if entry.linkLength == 6 && !pointToPoint { r.insert(entry.name) }
        }
        real = r
        known = k
        readAt = Date()
    }

    /// The translating networks' prefixes (NAT64) the system keeps on the interfaces: on a network with
    /// IPv6 alone macOS asks its DNS how sites with only IPv4 are written (ipv4only.arpa, RFC 7050).
    static func nat64Prefixes() -> [NAT64.Prefix] {
        let names = Set(entries().filter { !$0.has(IFF_LOOPBACK) }.map(\.name))
        let fd = socket(AF_INET6, SOCK_DGRAM, 0)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        var found: [NAT64.Prefix] = []
        for name in names.sorted() {
            // struct if_nat64req (xnu): the name in 16 bytes, then four of in6_addr and a uint32 length.
            var request = [UInt8](repeating: 0, count: 96)
            for (i, byte) in name.utf8.prefix(15).enumerated() { request[i] = byte }
            guard request.withUnsafeMutableBytes({ ioctl(fd, siocgifnat64prefix, $0.baseAddress!) }) == 0 else {
                // ENOENT (no prefix on this interface) and ENOMEM (no IPv6) are usual, as for ifconfig.
                // Anything else is logged once: a later macOS may renumber the request.
                let code = errno
                if code != ENOENT && code != ENOMEM && code != ENXIO && !nat64Warned {
                    nat64Warned = true
                    FilterLog.main.error("NAT64 prefixes: cannot read, errno \(code)")
                }
                continue
            }
            for k in 0..<4 {
                let at = 16 + k * 20
                let bytes = Array(request[at..<at + 16])
                let raw = Int(request[at + 16..<at + 20].withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
                // The kernel keeps the length in bytes (NAT64_PREFIX_LEN_96 is 12); one in bits is taken too.
                let bits = [4, 5, 6, 7, 8, 12].contains(raw) ? raw * 8 : raw
                guard bytes.contains(where: { $0 != 0 }), let prefix = NAT64.Prefix(bytes: bytes, length: bits),
                      !found.contains(prefix) else { continue }
                found.append(prefix)
            }
        }
        if found != nat64Seen {
            nat64Seen = found
            let shown = found.map { "\(IPv6.string($0.bytes))/\($0.length)" }.joined(separator: ", ")
            FilterLog.main.info("NAT64 prefixes: \(shown.isEmpty ? "none" : shown, privacy: .public)")
        }
        return found
    }

    // Read under `NAT64`'s lock, one caller at a time.
    nonisolated(unsafe) private static var nat64Seen: [NAT64.Prefix] = []
    nonisolated(unsafe) private static var nat64Warned = false

    /// SIOCGIFNAT64PREFIX: _IOWR('i', 193, struct if_nat64req), private in xnu's sys/sockio_private.h;
    /// the number `ifconfig -v` uses on macOS 15.
    private static let siocgifnat64prefix: UInt = 0xC060_69C1
}
