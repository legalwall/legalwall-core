// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// A network: its address's bytes (4 for IPv4, 16 for IPv6) and the length of its prefix in bits;
/// one address is a network of all its bits. The bits past the prefix are cleared, so a network
/// has one way of being written.
public struct IPNetwork: Hashable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8]
    public let prefix: Int

    public init?(bytes: [UInt8], prefix: Int) {
        guard bytes.count == 4 || bytes.count == 16, (0...bytes.count * 8).contains(prefix) else { return nil }
        self.bytes = bytes.enumerated().map { i, b in
            let keep = max(0, min(8, prefix - i * 8))
            return keep == 8 ? b : b & UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
        }
        self.prefix = prefix
    }

    /// One address, "203.0.113.7" or "2001:db8::1"; nil for anything else.
    public init?(address: String) {
        if let v4 = IPv4.parse(address) {
            self.init(bytes: withUnsafeBytes(of: v4.bigEndian, Array.init), prefix: 32)
        } else if let v6 = IPv6.parse(address) {
            self.init(bytes: v6, prefix: 128)
        } else {
            return nil
        }
    }

    public var v6: Bool { bytes.count == 16 }
    public var bits: Int { bytes.count * 8 }
    public var isHost: Bool { prefix == bits }

    public var address: String {
        v6 ? IPv6.string(bytes) : bytes.map(String.init).joined(separator: ".")
    }

    public var description: String { isHost ? address : "\(address)/\(prefix)" }

    public func contains(_ other: IPNetwork) -> Bool {
        guard other.bytes.count == bytes.count, other.prefix >= prefix else { return false }
        // In place, to the prefix: no network made for it (a route lookup asks it per route).
        let whole = prefix / 8, rest = prefix % 8
        for i in 0..<whole where bytes[i] != other.bytes[i] { return false }
        guard rest > 0 else { return true }
        let mask = UInt8(truncatingIfNeeded: 0xFF << (8 - rest))
        return bytes[whole] == other.bytes[whole] & mask
    }

    /// This network without `excluded`: as few networks as cover the rest.
    public func subtracting(_ excluded: [IPNetwork]) -> [IPNetwork] {
        let inside = excluded.filter { $0.v6 == v6 && (contains($0) || $0.contains(self)) }
        if inside.isEmpty { return [self] }
        if inside.contains(where: { $0.contains(self) }) { return [] }
        var upper = bytes
        upper[prefix / 8] |= 0x80 >> UInt8(prefix % 8)
        guard let low = IPNetwork(bytes: bytes, prefix: prefix + 1),
              let high = IPNetwork(bytes: upper, prefix: prefix + 1) else { return [] }
        return low.subtracting(inside) + high.subtracting(inside)
    }
}
