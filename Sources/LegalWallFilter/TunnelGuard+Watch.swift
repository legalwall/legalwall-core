// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// The tunnels' addresses, watched on the routing socket: a tunnel's new address is let past the
/// rules at once.
extension TunnelGuard {
    /// Follows the tunnels' own addresses: a tunnel coming up with a new one needs the rules made
    /// again to get past them. The routing socket tells of every address that comes or goes; nothing
    /// is polled. `network` hears of every such change; `changed`, only of one the rules need: the
    /// tunnels', or inherited targets let go.
    /// Once per process: a filter started again in it (turned off and on) gets the news instead.
    func watch(network: @escaping @Sendable () -> Void = {}, _ changed: @escaping @Sendable () -> Void) {
        let first = lock.withLock { () -> Bool in
            let now = Self.readAddresses()
            tunnels = Self.next(tunnels, now, keep: false, at: ProcessInfo.processInfo.systemUptime)
            tunnelAddresses = now.tunnels
            realAddresses = now.real
            listeners = (network, changed)
            defer { watching = true }
            return !watching
        }
        guard first else { return }
        RoutingSocket.shared.listen { [self] message in
            guard message.lost || message.isAddress else { return }
            let now = Self.readAddresses()
            let (network, changed, moved) = lock.withLock { () -> (@Sendable () -> Void, @Sendable () -> Void, Bool) in
                let moved = message.lost || now.tunnels != tunnelAddresses || now.real != realAddresses
                if now.tunnels != tunnelAddresses {
                    tunnelAddresses = now.tunnels
                    tunnelsChangedAt = ProcessInfo.processInfo.systemUptime
                    epoch &+= 1
                }
                realAddresses = now.real
                return (listeners.network, listeners.changed, moved)
            }
            // The networks changed only with their addresses: a message for the same ones (a
            // link-local address of AirDrop's coming and going) changes nothing of them.
            if moved { network() }
            let differs = lock.withLock { () -> Bool in
                let next = Self.next(tunnels, now, keep: guarding, at: ProcessInfo.processInfo.systemUptime)
                defer { tunnels = next }
                return Set(next.keys) != Set(tunnels.keys) && guarding
            }
            if differs { changed() }
        }
    }

    /// The tunnels' addresses to let past the rules, with when each was last seen: those of now and,
    /// while anything is guarded (`keep`), those seen within `forgetTunnel`, except an address a real
    /// network has now.
    static func next(_ before: [String: TimeInterval], _ now: (tunnels: Set<String>, real: Set<String>), keep: Bool,
                     at time: TimeInterval) -> [String: TimeInterval] {
        var next = keep ? before.filter { time - $0.value < forgetTunnel } : [:]
        for tunnel in now.tunnels { next[tunnel] = time }
        for address in now.real { next[address] = nil }
        return next
    }

    /// The tunnels' own addresses, and the real networks': of each interface, those a datagram to
    /// the internet may leave from. IPv6 only among the global and private ones: the rest is never
    /// covered.
    static func readAddresses() -> (tunnels: Set<String>, real: Set<String>) {
        var tunnels = Set<String>(), real = Set<String>()
        for entry in Interfaces.entries() where entry.name != "lo0" {
            guard let bytes = entry.bytes, let address = IPNetwork(bytes: bytes, prefix: bytes.count * 8),
                  address.isSource else { continue }
            if Interfaces.isRealNetwork(entry.name) { real.insert(address.address) } else { tunnels.insert(address.address) }
        }
        return (tunnels, real)
    }

    #if DEBUG
    /// Tunnels' addresses as `watch` would have seen them, with when (by the uptime clock): tests.
    func sawTunnels(_ seen: [String: TimeInterval]) { lock.withLock { tunnels.merge(seen) { $1 } } }

    /// The tunnels' addresses up now, and the real networks', as `watch` would have read them: tests.
    func tunnelsUp(_ addresses: Set<String>, real: Set<String> = []) {
        lock.withLock {
            if addresses != tunnelAddresses { epoch &+= 1 }
            tunnelAddresses = addresses
            realAddresses = real
        }
    }
    #endif
}
