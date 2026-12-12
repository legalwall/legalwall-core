// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

public enum IPv4 {
    /// Four numbers of up to three digits, 255 at most, joined by dots; nothing else, not a sign.
    /// Parsed byte by byte: it runs several times for every connection.
    public static func parse<S: StringProtocol>(_ s: S) -> UInt32? {
        var value: UInt32 = 0, part: UInt32 = 0, digits = 0, dots = 0
        for b in s.utf8 {
            if b == UInt8(ascii: ".") {
                guard digits > 0, dots < 3 else { return nil }
                value = value << 8 | part
                part = 0
                digits = 0
                dots += 1
            } else if b >= UInt8(ascii: "0"), b <= UInt8(ascii: "9"), digits < 3 {
                part = part * 10 + UInt32(b - UInt8(ascii: "0"))
                digits += 1
                guard part <= 255 else { return nil }
            } else {
                return nil
            }
        }
        guard dots == 3, digits > 0 else { return nil }
        return value << 8 | part
    }

    public static func string(_ a: UInt32) -> String {
        "\(a >> 24).\(a >> 16 & 0xFF).\(a >> 8 & 0xFF).\(a & 0xFF)"
    }

    /// Private, loopback, link-local, CGNAT, the device's own on an IPv6-only network (192.0.0.0/29,
    /// RFC 7335: the address the system translates IPv4 from, CLAT), multicast and broadcast: the
    /// local side of the world.
    public static func isLocal(_ a: UInt32) -> Bool {
        localNets.contains { net, bits in a >> UInt32(32 - bits) == net >> UInt32(32 - bits) }
    }

    private static let localNets: [(UInt32, Int)] = [(0x0A00_0000, 8), (0xAC10_0000, 12), (0xC0A8_0000, 16), (0x7F00_0000, 8),
                                                     (0xA9FE_0000, 16), (0x6440_0000, 10), (0xC000_0000, 29), (0xE000_0000, 4),
                                                     (0xFFFF_FFFF, 32), (0, 8)]
}

public enum IPv6 {
    public static func parse(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        let ok = s.withCString { inet_pton(AF_INET6, $0, &addr) } == 1
        guard ok else { return nil }
        return withUnsafeBytes(of: addr) { Array($0) }
    }

    /// The address in its usual short form ("2001:db8::"); the 16 bytes of `parse`.
    public static func string(_ a: [UInt8]) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: a.prefix(16)) }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(buffer.count)) != nil else { return "::" }
        return buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }

    /// An IPv4 address written as IPv6 (`::ffff:192.0.2.1`), as a socket of both stacks has it:
    /// its IPv4 form, so that the lists, the local networks and the proxies see it as one.
    public static func mapped(_ s: String) -> String? {
        guard s.contains(":"), s.contains("."), let a = parse(s), a[0..<10].allSatisfy({ $0 == 0 }), a[10] == 0xFF, a[11] == 0xFF
        else { return nil }
        return IPv4.string(UInt32(a[12]) << 24 | UInt32(a[13]) << 16 | UInt32(a[14]) << 8 | UInt32(a[15]))
    }

    /// Loopback, link-local, unique-local and multicast.
    public static func isLocal(_ a: [UInt8]) -> Bool {
        if a.count == 16, a[15] == 1, a[0..<15].allSatisfy({ $0 == 0 }) { return true }   // ::1
        return a[0] == 0xFE && a[1] & 0xC0 == 0x80                          // fe80::/10
            || a[0] & 0xFE == 0xFC                                          // fc00::/7
            || a[0] == 0xFF                                                 // ff00::/8
    }
}

/// The addresses a translating network gives sites that have only IPv4 (NAT64, RFC 6052): on a network
/// with IPv6 alone the IPv4 address comes written inside an IPv6 one, behind the network's prefix,
/// `64:ff9b::192.0.2.33`. Such an address stands for its IPv4 one wherever the lists are checked.
public enum NAT64 {
    /// A prefix and its length in bits: 32, 40, 48, 56, 64 or 96.
    public struct Prefix: Sendable, Hashable {
        public let bytes: [UInt8]
        public let length: Int

        public init?(bytes: [UInt8], length: Int) {
            guard bytes.count == 16, [32, 40, 48, 56, 64, 96].contains(length) else { return nil }
            self.bytes = Array(bytes[0..<length / 8]) + [UInt8](repeating: 0, count: 16 - length / 8)
            self.length = length
        }
    }

    /// 64:ff9b::/96, the prefix most translating networks use, Apple's own test network among them.
    static let wellKnown = Prefix(bytes: [0, 0x64, 0xFF, 0x9B] + [UInt8](repeating: 0, count: 12), length: 96)!

    private static let lock = NSLock()
    nonisolated(unsafe) private static var reader: (@Sendable () -> [Prefix])?
    nonisolated(unsafe) private static var known: [Prefix] = []
    nonisolated(unsafe) private static var readAt = Date.distantPast
    nonisolated(unsafe) private static var freshUntil = Date.distantPast

    /// Where the networks' own prefixes come from: the system, as the filter reads it. Without a reader
    /// only the well-known prefix counts.
    public static func readPrefixes(with read: @escaping @Sendable () -> [Prefix]) {
        lock.withLock { reader = read; readAt = .distantPast; freshUntil = .distantPast }
    }

    /// A network came, went or changed. Its prefix is learned a moment after its addresses (RFC 7050
    /// asks its DNS), so for ten seconds every lookup reads the system again: a blacklisted site must
    /// not pass on a new network for want of its prefix.
    public static func networkChanged() {
        lock.withLock { readAt = .distantPast; freshUntil = Date(timeIntervalSinceNow: 10) }
    }

    /// The networks' own prefixes, read only when asked (an address the well-known prefix doesn't
    /// cover): every time just after a network change, otherwise every two seconds at most.
    static func networkPrefixes() -> [Prefix] {
        lock.withLock {
            guard let reader else { return [] }
            let now = Date()
            if now < freshUntil || now.timeIntervalSince(readAt) > 2 { known = reader(); readAt = now }
            return known
        }
    }

    /// The IPv4 address inside `a`, when `a` lies behind the well-known prefix or a network's own.
    public static func embedded(_ a: [UInt8]) -> UInt32? {
        guard a.count == 16 else { return nil }
        if let four = embedded(a, in: wellKnown) { return four }
        return networkPrefixes().lazy.compactMap { embedded(a, in: $0) }.first
    }

    /// RFC 6052, 2.2: the IPv4 address follows the prefix; bits 64 to 71 are left out and are zero.
    public static func embedded(_ a: [UInt8], in prefix: Prefix) -> UInt32? {
        let start = prefix.length / 8
        guard a.count == 16, a[0..<start].elementsEqual(prefix.bytes[0..<start]) else { return nil }
        guard prefix.length == 96 || a[8] == 0 else { return nil }
        return (start..<16).lazy.filter { $0 != 8 }.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32(a[$1]) }
    }
}
