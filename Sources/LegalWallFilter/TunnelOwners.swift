// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Darwin
import Foundation
import LegalWallRules

/// The programs that hold a tunnel interface right now. On macOS a tunnel interface (utun, ipsec)
/// is a kernel control socket of the tunnel driver, held only by the program that builds the tunnel,
/// never by an updater or a remote desktop service that merely runs as root. Found from the sockets
/// of every process. macOS's own programs aren't counted: NetworkExtension VPNs are told by their
/// providers' signatures, macOS's built-in VPN by its protocol.
final class TunnelOwners: @unchecked Sendable {
    static let shared = TunnelOwners()

    struct Owner: Hashable {
        let pid: pid_t
        /// The app the program lies in, if its developer signed the app (`AppIdentity.bundle`).
        let bundle: String?
        let team: String?
        /// The program's signing identifier and file, and who signed it (`Signer`).
        var identifier: String? = nil
        var path: String? = nil
        var signer: String? = nil

        init(pid: pid_t, bundle: String?, team: String?, identifier: String? = nil, path: String? = nil, signer: String? = nil) {
            self.pid = pid
            self.bundle = bundle
            self.team = team
            self.identifier = identifier
            self.path = path
            self.signer = signer
        }

        init(_ app: AppIdentity, pid: pid_t) {
            self.init(pid: pid, bundle: app.bundle, team: app.team, identifier: app.identifier, path: app.path, signer: app.signer)
        }

        /// The program as the filter remembers it, as `AppIdentity.key` says.
        var key: String? { bundle ?? identifier ?? path }
        /// One of the app's own programs (`AppIdentity.isOwn`).
        var isOwn: Bool { team != nil && team == AppIdentity.ownTeam }
    }

    private let lock = NSLock()
    private var owners: [Owner] = []
    /// Read once per process: a running program's signature doesn't change.
    private var identities: [TunnelGuard.Owner: AppIdentity] = [:]
    /// The processes looked again for (`holds`) since the tunnel interfaces last changed.
    private var lookedFor = Set<TunnelGuard.Owner>()

    /// Whether `app` builds a tunnel: it holds one, or another program of its app does, or, for a
    /// program outside any app, one of its developer's. A VPN client's programs share the work: one
    /// talks to the server while another holds the interface. The developer (the signature's team)
    /// counts only outside apps: a VPN client's developer may make other apps that aren't the tunnel's.
    func holds(_ app: AppIdentity) -> Bool {
        let matches = { (owners: [Owner]) in
            owners.contains { o in
                o.pid == app.pid
                    || (o.bundle != nil && o.bundle == app.bundle)
                    || (app.bundle == nil && o.team != nil && o.team == app.team)
            }
        }
        if matches(current()) { return true }
        // Another program may hold an interface that kept its name and index (one client after
        // another on the same utunN). Look again, at most every ten seconds and once per process
        // until the interfaces change: a look reads every process's sockets, and a root program
        // that builds no tunnel asks at each of its connections.
        guard let process = app.pid.flatMap(ProcessSockets.owner), lock.withLock({ !lookedFor.contains(process) })
        else { return false }
        return matches(current(missedBy: process))
    }

    /// The owners, looked up again when the tunnel interfaces changed (one came up, went down or was
    /// made anew, or a holder quit) or the last look is older than `maxAge`. A look reads every
    /// process's sockets, so the interfaces are compared at most once a second and a look under way
    /// is waited for, not repeated. `missedBy`: the process didn't find what it looked for; looked
    /// again if the last look is ten seconds old. Timed by the uptime clock.
    @discardableResult
    func current(maxAge: TimeInterval = 300, missedBy: TunnelGuard.Owner? = nil) -> [Owner] {
        scanning.withLock { look(maxAge: maxAge, missedBy: missedBy) }
        return lock.withLock { owners }
    }

    /// As `current`, but never waits: a look under way updates the owners anyway. Called for each
    /// connection into a tunnel, which doesn't need the result.
    func refresh() {
        guard scanning.try() else { return }
        defer { scanning.unlock() }
        look(maxAge: 300, missedBy: nil)
    }

    /// Under `scanning`.
    private func look(maxAge: TimeInterval, missedBy: TunnelGuard.Owner?) {
        let now = ProcessInfo.processInfo.systemUptime
        let last = lock.withLock { scannedAt }
        let again = missedBy != nil && now - last > 10
        guard again || now - compared >= 1 else { return }
        compared = now
        let seen = Self.tunnelInterfaces()
        let gone = !again && lock.withLock { owners.contains { kill($0.pid, 0) != 0 && errno == ESRCH } }
        guard again || seen != interfaces || gone || now - last > maxAge else { return }
        lock.withLock {
            if seen != interfaces || gone { lookedFor.removeAll() }
            if again, let missedBy, lookedFor.count < 1024 { lookedFor.insert(missedBy) }
        }
        interfaces = seen
        scan(at: now)
    }

    private let scanning = NSLock()
    /// When the owners were last looked up, by the uptime clock.
    private(set) var scannedAt: TimeInterval = -.infinity
    /// The tunnel interfaces at the last comparison, with their indexes. One made anew may keep both
    /// (macOS reuses the record): its holder having quit tells it then.
    private var interfaces = ""
    private var compared: TimeInterval = -.infinity

    private static func tunnelInterfaces() -> String {
        guard let list = if_nameindex() else { return "" }
        defer { if_freenameindex(list) }
        var found: [String] = []
        var i = 0
        while list[i].if_index != 0, let name = list[i].if_name.map({ String(cString: $0) }) {
            if name.hasPrefix("utun") || name.hasPrefix("ipsec") { found.append("\(name)#\(list[i].if_index)") }
            i += 1
        }
        return found.joined(separator: " ")
    }

    private func scan(at now: TimeInterval) {
        var found: [Owner] = []
        var read: [TunnelGuard.Owner: AppIdentity] = [:]
        let look = Self.look(for: FilterState.shared.transportTargets)
        for pid in look.holders {
            guard let process = ProcessSockets.owner(pid) else { continue }
            let app = lock.withLock { identities[process] } ?? AppIdentity(pid: pid)
            // Not kept while its signature can't be read: a program being updated in place.
            if app.signer != nil { read[process] = app }
            guard app.path != nil, !app.isApple else { continue }
            found.append(Owner(app, pid: pid))
        }
        lock.withLock {
            owners = found
            identities = read
            scannedAt = now
        }
        if !found.isEmpty { FilterState.shared.sawTunnelOwners(found) }
        // VPN servers still in use, which system rules keep out of the filter's sight: those a
        // socket is connected to, and all UDP ones of a holder with an unconnected UDP socket.
        let udpPrograms = Set(found.filter { look.unconnectedUDP.contains($0.pid) }.compactMap(\.key))
        FilterState.shared.sweepTransports(inUse: look.inUse, udpPrograms: udpPrograms)
    }

    /// What one look at every process's sockets finds.
    private struct Look {
        /// The processes with a kernel control socket of the tunnel drivers.
        var holders = Set<pid_t>()
        /// Of `targets`, those a socket is connected to ("address port").
        var inUse = Set<String>()
        /// The processes with a UDP socket connected to no peer.
        var unconnectedUDP = Set<pid_t>()
    }

    private static func look(for targets: Set<String>) -> Look {
        var look = Look()
        for pid in ProcessSockets.allPIDs() where pid > 1 {
            for info in ProcessSockets.socketInfos(pid) {
                switch Int(info.psi.soi_kind) {
                case Int(SOCKINFO_KERN_CTL):
                    let ctl = info.psi.soi_proto.pri_kern_ctl
                    let name = withUnsafeBytes(of: ctl.kcsi_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
                    if name.contains("utun") || name.contains("ipsec") { look.holders.insert(pid) }
                case Int(SOCKINFO_TCP) where !targets.isEmpty:
                    if let peer = ProcessSockets.peer(info.psi.soi_proto.pri_tcp.tcpsi_ini), targets.contains(peer) { look.inUse.insert(peer) }
                case Int(SOCKINFO_IN) where info.psi.soi_protocol == IPPROTO_UDP:
                    if let peer = ProcessSockets.peer(info.psi.soi_proto.pri_in) {
                        if targets.contains(peer) { look.inUse.insert(peer) }
                    } else {
                        look.unconnectedUDP.insert(pid)
                    }
                default:
                    break
                }
            }
        }
        return look
    }
}
