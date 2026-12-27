// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// Keeps the guard to the sockets that need it, by reading the sockets themselves. A filter that
/// can't see other processes (a sandboxed one) does neither.
extension TunnelGuard {
    /// Ends the flows macOS never reported closed: it loses some reports, and each would hold its
    /// address's rules until the filter restarts, leaving no room for others. Such a target lingers as
    /// after any flow's end. A target stays while a flow of it is new (`settled`), held or of an
    /// unknown process, or while a process of its flows holds a socket that may send to it: connected
    /// to the address, or one `living` tells. Called as the rules are made, so nothing runs while
    /// nothing changes.
    func endUnreported(now: Date = Date(), uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        guard let inheritance else { return }
        let (asked, known, before) = lock.withLock { () -> ([Target: Set<Owner>], [Target: Set<String>], [Target: [Owner: Set<String>]]) in
            var fresh = Set(held.map(\.target))
            var asked: [Target: Set<Owner>] = [:]
            for (id, target) in flows {
                guard let flow = flowOwners[id], let owner = flow.owner, uptime - flow.since >= Self.settled else {
                    fresh.insert(target)
                    continue
                }
                asked[target, default: []].insert(owner)
            }
            return (asked.filter { !fresh.contains($0.key) }, addressPorts, unboundBefore)
        }
        guard !asked.isEmpty else { return }
        var read: [Owner: Sockets?] = [:]
        for owner in Set(asked.values.joined()) { read[owner] = .some(inheritance.sockets(owner)) }
        let ended = asked.filter { target, owners in
            !owners.contains { owner in
                guard let sockets = read[owner] ?? nil else { return false }
                switch target {
                case .port(let port):
                    return sockets.ports.contains(port)
                case .address(let ip):
                    if let bytes = IPNetwork(address: ip)?.bytes, sockets.peers.contains(bytes) { return true }
                    // Its sockets by their ports; those with none at their first flow are newer than
                    // the ones the process had then.
                    if !sockets.unboundPorts.isDisjoint(with: known[target] ?? []) { return true }
                    guard let had = before[target]?[owner] else { return false }
                    return !sockets.unboundPorts.isSubset(of: had)
                }
            }
        }
        guard !ended.isEmpty else { return }
        let count = lock.withLock { () -> Int in
            var count = 0
            for target in ended.keys {
                let ids = flows.filter { $0.value == target }.keys
                // A flow came while the sockets were read.
                guard !ids.isEmpty, ids.allSatisfy({ uptime - (flowOwners[$0]?.since ?? uptime) >= Self.settled }) else { continue }
                for id in ids {
                    flows[id] = nil
                    flowPrograms[id] = nil
                    flowOwners[id] = nil
                }
                open[target] = nil
                lingering[target] = now.addingTimeInterval(Self.linger)
                count += 1
            }
            return count
        }
        if count > 0 { FilterLog.main.notice("\(count) guarded addresses or sockets ended with no report") }
    }

    /// Held flows whose sockets turned out connected from a tunnel's address: they need no guard. macOS
    /// may hand over a flow before its socket is connected (`FilterProvider.guarded`); by the time
    /// rules are made for it, it is. Taken off the guard, to be let go with their verdicts.
    func connectedMeanwhile(_ connected: (pid_t, Remote, Set<String>) -> Bool = {
        ProcessSockets.connectedUDP($0, to: $1.ip, port: $1.port, from: $2)
    }) -> [Held] {
        guard inheritance != nil else { return [] }
        let (waiting, tunnels) = lock.withLock { (held, tunnelAddresses) }
        let ids = Set(waiting.filter { h in
            guard let pid = h.pid, let remote = h.remote else { return false }
            return connected(pid, remote, tunnels)
        }.map(\.id))
        guard !ids.isEmpty else { return [] }
        // Only those still held: another thread may have let one go meanwhile.
        let free = lock.withLock { () -> [Held] in
            let free = held.filter { ids.contains($0.id) }
            held.removeAll { ids.contains($0.id) }
            return free
        }
        for h in free { refuse(h.id) }
        return free
    }
}
