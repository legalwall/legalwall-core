// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// The servers of the VPN clients: the addresses and ports their tunnels go to, let past the filter
/// by system rules while they are in use.
extension FilterState {
    /// A VPN client's UDP endpoint. Web ports aren't kept: QUIC to ordinary sites would pass
    /// unwatched for everyone. Nor the ports of public services.
    /// - Parameter program: the VPN client's key; nil for macOS's own VPN.
    func sawUDPTransport(program: String?, _ address: String, port: String) {
        guard !["53", "853", "443", "80", "0"].contains(port), !Self.publicUDPPorts.contains(port), !Policy.isLocal(address),
              !isCarried(address, port: port, udp: true) else { return }
        let key = "\(program ?? "") \(address) \(port)"
        let isNew: Bool = lock.withLock {
            var endpoints = memory.udpTransports ?? [:]
            let isNew = endpoints.updateValue(Date(), forKey: key) == nil
            memory.udpTransports = endpoints
            return isNew
        }
        guard isNew else { return }
        saveMemory()
        // No address in the system log, not even hashed: the port tells enough.
        FilterLog.main.notice("VPN client UDP endpoint, port \(port, privacy: .public)")
    }

    /// A VPN client's TCP server, reached past its tunnel once the tunnel is up. Not what it fetches
    /// before (a subscription), nor a site it sends directly by its own rules. A new server may sit
    /// behind the same tunnel interface and address, which keep the epoch, so what the route check
    /// learned of the routes is forgotten. Not so for a UDP endpoint, learned from any unpaired
    /// direct UDP: the "through its server" message would keep coming and going.
    func sawTCPTransport(program: String, _ address: String, port: String) {
        guard !["53", "853", "0"].contains(port), !Policy.isLocal(address), !isCarried(address, port: port, udp: false) else { return }
        let key = "\(program) \(address) \(port)"
        let isNew: Bool = lock.withLock {
            var endpoints = memory.tcpTransports ?? [:]
            let isNew = endpoints.updateValue(Date(), forKey: key) == nil
            memory.tcpTransports = endpoints
            return isNew
        }
        guard isNew else { return }
        saveMemory()
        forgetRoutes()
        FilterLog.main.notice("VPN client TCP endpoint, port \(port, privacy: .public)")
    }

    /// A program reaching its VPN server, recognised by the server's own route.
    func sawVPNTransport(program: String, _ address: String, port: String, udp: Bool) {
        let key = "\(program) \(address) \(port)"
        let isNew: Bool = lock.withLock {
            var transports = memory.vpnTransports ?? [:]
            let isNew = transports.updateValue(Date(), forKey: key) == nil
            memory.vpnTransports = transports
            return isNew
        }
        if udp { sawUDPTransport(program: program, address, port: port) }
        guard isNew else { return }
        saveMemory()
        forgetRoutes()
        FilterLog.main.notice("VPN client by its server's route: \((program as NSString).lastPathComponent, privacy: .public), port \(port, privacy: .public)")
    }

    func isVPNTransport(program: String, _ address: String, port: String) -> Bool {
        lock.withLock { memory.vpnTransports?["\(program) \(address) \(port)"] != nil }
    }

    /// One of the VPN client's own servers: its connection there carries no other program's. A
    /// server behind a CDN shares its address with the CDN's sites, and a site opened through the
    /// tunnel just before would otherwise take the tunnel's own connection for its carrier, marked
    /// direct and judged by the lists.
    func isServer(program: String?, _ address: String, port: String, udp: Bool) -> Bool {
        let key = "\(program ?? "") \(address) \(port)"
        return lock.withLock {
            memory.vpnTransports?[key] != nil || (udp ? memory.udpTransports : memory.tcpTransports)?[key] != nil
        }
    }

    /// The client reaches this address as its server, on any port and by either protocol: its UDP
    /// there to a web port, which `isServer` never knows, may be its tunnel's own.
    func holdsTransport(program: String?, _ address: String) -> Bool {
        let prefix = "\(program ?? "") \(address) "
        return lock.withLock {
            [memory.tcpTransports, memory.udpTransports, memory.vpnTransports].contains { $0?.keys.contains { $0.hasPrefix(prefix) } == true }
        }
    }

    /// How long a VPN client's endpoint is kept unused. One wrongly taken for a server (a site a
    /// fake-address client reached on its own) goes after this, its system rule with it.
    static let transportLifetime: TimeInterval = 30 * 86_400

    /// The VPN clients' endpoints as "address port", for finding them in use.
    var transportTargets: Set<String> {
        lock.withLock {
            var targets = Set<String>()
            for endpoints in [memory.udpTransports, memory.tcpTransports, memory.vpnTransports] {
                for key in (endpoints ?? [:]).keys {
                    if let e = Self.endpoint(key) { targets.insert((NetworkSettings.canonical(e.address) ?? e.address) + " " + e.port) }
                }
            }
            return targets
        }
    }

    /// The endpoints in use now, though the system rules hide them from the filter: those a socket is
    /// connected to ("address port"), and the UDP ones of programs holding a tunnel with an
    /// unconnected UDP socket. Marked seen, saved once a day. Those unseen for `transportLifetime`
    /// are forgotten once the filter has run long enough to find the ones in use (a device off for a
    /// month keeps its clients' endpoints).
    func sweepTransports(inUse: Set<String>, udpPrograms: Set<String>, now: Date = Date(), settled: Bool? = nil) {
        let settled = settled ?? (ProcessInfo.processInfo.systemUptime - startedUptime > 600)
        var forgotten = 0
        let changed: Bool = lock.withLock {
            var changed = false
            func sweep(_ endpoints: [String: Date]?, udp: Bool) -> [String: Date]? {
                guard var endpoints else { return nil }
                for (key, seen) in endpoints {
                    guard let e = Self.endpoint(key) else { continue }
                    let target = (NetworkSettings.canonical(e.address) ?? e.address) + " " + e.port
                    if inUse.contains(target) || udp && udpPrograms.contains(e.program) {
                        if now.timeIntervalSince(seen) > 86_400 { endpoints[key] = now; changed = true }
                    } else if settled && now.timeIntervalSince(seen) > Self.transportLifetime {
                        endpoints[key] = nil
                        forgotten += 1
                        changed = true
                    }
                }
                return endpoints
            }
            memory.udpTransports = sweep(memory.udpTransports, udp: true)
            memory.tcpTransports = sweep(memory.tcpTransports, udp: false)
            memory.vpnTransports = sweep(memory.vpnTransports, udp: true)
            return changed
        }
        guard changed else { return }
        saveMemory()
        if forgotten > 0 { FilterLog.main.notice("VPN client endpoints unused for 30 days forgotten: \(forgotten)") }
    }

    /// The VPN clients' endpoints the system rules let past the filter: those known at its start and
    /// still kept. One learned since waits for the next start: macOS drops a socket's data once the
    /// filters it goes through change, so a rule added at once would silence the very socket the
    /// endpoint was learned from; meanwhile the client's sockets pass as an allowed program's.
    /// TCP endpoints on web ports are left out: a client dials sites there for the programs it
    /// carries, and a rule would let every program reach that site past the filter.
    /// At most `room` (nil: no limit), the ones used last, in a steady order so the same endpoints
    /// make the same rules.
    func transports(room: Int? = nil) -> [(address: String, port: String, udp: Bool)] {
        lock.withLock {
            let udp = memory.udpTransports ?? [:], tcp = memory.tcpTransports ?? [:]
            let ruled = endpointsAtStart ?? Set(udp.keys.map { "udp " + $0 } + tcp.keys.map { "tcp " + $0 })
            endpointsAtStart = ruled
            func kept(_ endpoints: [String: Date], _ kind: String) -> [(key: String, seen: Date)] {
                endpoints.filter { ruled.contains(kind + " " + $0.key) && (kind == "udp" || Self.endpoint($0.key).map { !Self.webPorts.contains($0.port) } == true) }
                    .map { (kind + " " + $0.key, $0.value) }
            }
            var all = kept(udp, "udp") + kept(tcp, "tcp")
            if let room, all.count > room {
                all = Array(all.sorted { $0.seen > $1.seen }.prefix(max(0, room)))
            }
            return all.map(\.key).sorted().compactMap { key in
                let kind = key.prefix(3), rest = String(key.dropFirst(4))
                return Self.endpoint(rest).map { ($0.address, $0.port, kind == "udp") }
            }
        }
    }

    /// The filter started (again, in the same process): the endpoints ruled are those learned by now.
    func startedAgain() {
        lock.withLock { endpointsAtStart = nil }
    }

    /// Web ports: a VPN client dials sites on them too, directly, for the programs it carries.
    static let webPorts: Set<String> = ["80", "443", "8080", "8443"]

    /// The ports of public services any program reaches over UDP: time (NTP, 123) and external
    /// address discovery for calls and browsers (STUN and TURN: 3478–3481, 5349–5350, and a public
    /// service's 19302–19309). A VPN client's UDP there is not its tunnel's server: a system rule for
    /// it would let every program's UDP to that service past the filter, a browser's WebRTC through
    /// Wi-Fi included, which tells sites the device's real address.
    static let publicUDPPorts: Set<String> = {
        let ranges: [ClosedRange<Int>] = [123...123, 3478...3481, 5349...5350, 19302...19309]
        return Set(ranges.flatMap { $0.map { String($0) } })
    }()
}
