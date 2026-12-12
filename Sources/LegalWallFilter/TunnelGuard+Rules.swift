// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// The guard's system rules: UDP from a guarded socket dropped at every address but the tunnels'.
extension TunnelGuard {
    /// The rules: UDP out from each guarded socket's port, or to each guarded address, from any
    /// address of this device but the tunnels' own, dropped. A port's UDP from a tunnel is let go by
    /// a rule ahead of its drops (macOS takes the first rule a flow matches); an address's drops come
    /// from the sources minus the tunnels' addresses. None unless `active` (the lists close). An
    /// address the white list lets go directly is left alone: it may go out from Wi-Fi anyway.
    /// At most `room` rules (nil: no limit), in order: targets with an open flow the rules in force
    /// cover (removing their rule would cut the flow off), other targets with a flow open or held,
    /// then lingering ones; a socket before an address. What finds no room is left out, its flows
    /// refused. An address is never merged into a wider network, which would drop UDP the lists let
    /// go to its neighbours. In a steady order, so the same targets make the same rules.
    func rules(policy: Policy, active: Bool, room: Int? = nil, now: Date = Date(),
               uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) -> [SystemRule] {
        let (targets, inForce, flowing, tunnels, real) = lock.withLock {
            () -> ([Target], Set<Target>, Set<Target>, [String: TimeInterval], Set<String>) in
            let over = lingering.filter { $0.value <= now }.keys
            if !over.isEmpty {
                for target in over { lingering[target] = nil }
                let all = covered
                owners = owners.filter { all.contains($0.key) }
                targetPrograms = targetPrograms.filter { all.contains($0.key) }
                addressPorts = addressPorts.filter { all.contains($0.key) }
                unboundBefore = unboundBefore.filter { all.contains($0.key) }
                changed()
            }
            leftOut = []
            coming = []
            // Room is counted again: what had none may find it now.
            noRoom = []
            rulesActive = active
            // A tunnel up now is seen now, however long since its address last changed; only one
            // gone is forgotten.
            for tunnel in tunnelAddresses { self.tunnels[tunnel] = uptime }
            return (active ? Array(covered) : [], ruled,
                    Set(open.keys).union(inherited.keys), self.tunnels, realAddresses)
        }
        guard !targets.isEmpty else { return [] }
        // The tunnels' own addresses, the latest of them, are let past the rules. macOS cuts off an
        // open flow that a new rule comes to cover, even one allowing it, so the rules must never
        // come to cover a tunnel flow the filter let go.
        // A guarded port is a socket held until its rules come: one rule per tunnel, ahead of its
        // drops, lets its UDP from that tunnel go. An address may be any socket's: a rule letting
        // UDP from the tunnel go to it would cut off a connection to it already open, so its drops
        // come from the sources without the tunnels' addresses, some thirty networks each.
        let exceptions = Self.exceptions(tunnels, at: uptime)
        let besides = Self.sources.flatMap { $0.subtracting(Self.carved(exceptions, real: real)) }
        let fours = besides.filter { !$0.v6 }, sixes = besides.filter(\.v6)
        let perPort = Self.sources.count + exceptions.count
        func rank(_ target: Target) -> (Int, Int, String) {
            let stage = flowing.contains(target) ? (inForce.contains(target) ? 0 : 1) : (inForce.contains(target) ? 2 : 3)
            switch target {
            case .port(let port): return (stage, 0, port)
            case .address(let ip): return (stage, ip.contains(":") ? 2 : 1, ip)
            }
        }
        var left = room ?? .max
        var covering = Set<Target>(), ports: [String] = [], four: [String] = [], six: [String] = []
        for target in targets.sorted(by: { rank($0) < rank($1) }) {
            switch target {
            case .address(let ip) where policy.listMode == .allowlist && policy.list.contains(ip: ip):
                covering.insert(target)
            case .port(let port) where perPort <= left:
                left -= perPort
                ports.append(port)
                covering.insert(target)
            case .address(let ip) where (ip.contains(":") ? sixes : fours).count <= left:
                left -= (ip.contains(":") ? sixes : fours).count
                if ip.contains(":") { six.append(ip) } else { four.append(ip) }
                covering.insert(target)
            default:
                break
            }
        }
        lock.withLock {
            coming = covering
            leftOut = Set(targets).subtracting(covering)
        }
        var rules: [SystemRule] = []
        func rule(to address: String, prefix: Int, from source: IPNetwork, port: String = "0", _ action: NEFilterAction) {
            rules.append(SystemRule(address: address, prefix: prefix, local: source.address, localPrefix: source.prefix,
                                    localPort: port, proto: .UDP, direction: .outbound, action: action))
        }
        ports.sort()
        for tunnel in exceptions {
            for port in ports { rule(to: tunnel.v6 ? "::" : "0.0.0.0", prefix: 0, from: tunnel, port: port, .allow) }
        }
        for source in Self.sources {
            for port in ports { rule(to: source.v6 ? "::" : "0.0.0.0", prefix: 0, from: source, port: port, .drop) }
        }
        let fourIn = four.sorted(), sixIn = six.sorted()
        for source in besides {
            for ip in source.v6 ? sixIn : fourIn { rule(to: ip, prefix: source.v6 ? 128 : 32, from: source, .drop) }
        }
        return rules
    }

    /// What an address's drops leave out for each tunnel: its own address, and for IPv6 its whole
    /// /64 unless a real network has an address in it. Cut out of fc00::/7, one address takes 121
    /// networks, each a rule per guarded address; its /64 takes 57. Every address of the /64 is the
    /// tunnel's: a VPN gives a device a /64 or a single address of one.
    static func carved(_ tunnels: [IPNetwork], real: Set<String>) -> [IPNetwork] {
        let reals = real.compactMap(IPNetwork.init(address:)).filter(\.v6)
        return tunnels.map { tunnel in
            guard tunnel.v6, let network = IPNetwork(bytes: tunnel.bytes, prefix: 64),
                  !reals.contains(where: network.contains) else { return tunnel }
            return network
        }
    }

    /// The tunnels' addresses the rules let past: seen not long ago, the latest `mostTunnels`, in a
    /// steady order.
    static func exceptions(_ tunnels: [String: TimeInterval], at time: TimeInterval) -> [IPNetwork] {
        tunnels.filter { time - $0.value < forgetTunnel }
            .sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            .prefix(mostTunnels)
            .compactMap { IPNetwork(address: $0.key) }
            .filter { prefix in sources.contains { $0.contains(prefix) } }
            .sorted { $0.v6 != $1.v6 ? !$0.v6 : $0.bytes.lexicographicallyPrecedes($1.bytes) }
    }

    /// Every address a datagram may leave from, as few networks as cover them: IPv4 from 1.0.0.0
    /// on, eight networks (not 0.0.0.0/8, where an unbound socket is: a rule naming it would cut the
    /// socket off), and IPv6 global and private. For a guarded port the tunnels' own addresses are
    /// let past by rules of their own ahead of these rather than cut out of the sources: cutting
    /// takes some thirty networks for an IPv4 tunnel and over a hundred for a private IPv6 one, each
    /// a rule per guarded port, beyond what macOS takes. For a guarded address they are cut out.
    static let sources: [IPNetwork] = IPNetwork.allSources.flatMap { $0.subtracting([IPNetwork(bytes: [0, 0, 0, 0], prefix: 8)!]) }
}

extension IPNetwork {
    /// IPv4 from 1.0.0.0 on; IPv6 global (2000::/3) and private (fc00::/7).
    static let allSources: [IPNetwork] = [
        IPNetwork(bytes: [0, 0, 0, 0], prefix: 0)!,
        IPNetwork(bytes: [0x20] + Array(repeating: 0, count: 15), prefix: 3)!,
        IPNetwork(bytes: [0xfc] + Array(repeating: 0, count: 15), prefix: 7)!,
    ]

    /// An address a datagram to the internet may leave from.
    var isSource: Bool {
        v6 ? Self.allSources.dropFirst().contains { $0.contains(self) } : bytes[0] != 0 && bytes[0] != 127
    }
}
