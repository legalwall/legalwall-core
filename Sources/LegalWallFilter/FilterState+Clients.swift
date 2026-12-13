// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// What the filter learns of the VPN clients: which programs build tunnels, macOS's own VPN, and
/// the clients' own connections.
extension FilterState {
    /// A tunnel is up: who holds it is learned, and macOS's own VPN is chosen as a secure connection.
    func sawTunnel() {
        // While a tunnel is up, who holds it: its client is learned even if it sends nothing past it.
        if !FilterEnvironment.current.sandboxed { TunnelOwners.shared.refresh() }
        sawNativeVPN()
    }

    /// macOS's own VPN carries the default route: allowed without asking, under its name in System
    /// Settings, unless the user ignored it. Forgotten, it is allowed again at its next connection.
    /// Looked at again only when the route changes, or after 30 seconds.
    func sawNativeVPN() {
        let route = RouteProbe.defaultRoute()
        let due = lock.withLock { () -> Bool in
            if let last = nativeLook, last.route == route, -last.at.timeIntervalSinceNow < 30 { return false }
            nativeLook = (route, Date())
            return true
        }
        guard due, let service = NativeVPN.current() else { return }
        let (added, waitFlipped) = lock.withLock { () -> (Bool, Bool) in
            let waited = waits
            var changed = false
            if memory.nativeNames?[service.id] != service.name {
                memory.nativeNames = (memory.nativeNames ?? [:]).merging([service.id: service.name]) { $1 }
                changed = true
            }
            if memory.clientDecisions?[service.id] == nil {
                memory.clientDecisions = (memory.clientDecisions ?? [:]).merging([service.id: .allowed]) { $1 }
                changed = true
            }
            return (changed, waits != waited)
        }
        guard added else { return }
        saveMemory()
        FilterLog.main.notice("macOS's own VPN \(service.name, privacy: .public) is a secure connection")
        // The first secure connection: the white list waits for it no more.
        if waitFlipped { waitingChanged() } else if TunnelGuard.shared.hasAddresses { onRulesChange?() }
    }

    /// The programs holding tunnel interfaces: their apps (or, outside any app, their teams) are VPN clients.
    func sawTunnelOwners(_ owners: [TunnelOwners.Owner]) {
        // A program holding a tunnel is offered at once, not only once its connection is held back,
        // so its client is allowed before it connects again. It is the one connecting now: asked
        // about before the programs merely found on the disk. While another filter is active, this
        // one asks about nothing.
        if !yields {
            for o in owners where !o.isOwn {
                guard let key = o.key else { continue }
                propose(key, signer: o.signer, path: o.bundle == nil ? o.path : nil, outsideApp: o.bundle == nil, connecting: true)
            }
        }
        var added: [String] = []
        lock.withLock {
            for o in owners where !o.isOwn {
                if let bundle = o.bundle {
                    if memory.tunnelApps == nil { memory.tunnelApps = [] }
                    if memory.tunnelApps!.insert(bundle).inserted { added.append(bundle) }
                } else if let team = o.team {
                    if memory.tunnelTeams == nil { memory.tunnelTeams = [] }
                    if memory.tunnelTeams!.insert(team).inserted { added.append("team \(team)") }
                }
            }
        }
        guard !added.isEmpty else { return }
        saveMemory()
        FilterLog.main.notice("VPN client holding a tunnel: \(added.joined(separator: ", "), privacy: .public)")
    }

    /// A program that builds tunnels: its app (or, outside any app, its team) is a VPN client. An app
    /// with a NetworkExtension VPN inside gives its team too: its service outside the app belongs
    /// to the same client.
    func sawTunnelBuilder(_ app: AppIdentity) {
        guard !app.isApple, !app.isOwn else { return }
        if app.bundle != nil, let team = app.team, app.isTunnelProvider || app.appCarriesTunnelProvider {
            let added = lock.withLock { () -> Bool in
                if memory.tunnelTeams == nil { memory.tunnelTeams = [] }
                return memory.tunnelTeams!.insert(team).inserted
            }
            if added { saveMemory(); FilterLog.main.notice("VPN client team \(team, privacy: .public)") }
        }
        let added: String? = lock.withLock {
            if let bundle = app.bundle {
                var apps = memory.tunnelApps ?? []
                defer { memory.tunnelApps = apps }
                return apps.insert(bundle).inserted ? bundle : nil
            }
            if let team = app.team {
                var teams = memory.tunnelTeams ?? []
                defer { memory.tunnelTeams = teams }
                return teams.insert(team).inserted ? "team \(team)" : nil
            }
            return nil
        }
        guard let added else { return }
        saveMemory()
        FilterLog.main.notice("VPN client: \(added, privacy: .public)")
    }

    /// A program recognised by its server's route, to any server.
    func isVPNClient(program: String) -> Bool {
        let prefix = program + " "
        return lock.withLock { memory.vpnTransports?.keys.contains { $0.hasPrefix(prefix) } == true }
    }

    /// Part of a VPN client: an app a program that builds tunnels has been seen in, or, outside any
    /// app, a program of its team. Apps aren't trusted by team: the developer of a VPN client may
    /// make other apps too.
    func isTunnelApp(_ app: AppIdentity) -> Bool {
        lock.withLock {
            if let bundle = app.bundle { return memory.tunnelApps?.contains(bundle) == true }
            if let team = app.team, memory.tunnelTeams?.contains(team) == true { return true }
            return false
        }
    }

    /// Names a listed site's lookup led to (CNAME).
    func rememberAliases(_ names: [String]) {
        lock.withLock {
            let now = Date()
            for name in names { aliases[name] = now }
            if aliases.count > 4096 { aliases = aliases.filter { now.timeIntervalSince($0.value) < 3600 } }
            if aliases.count > 4096 { aliases = aliases.newest(2048) }
        }
    }

    func isAlias(_ name: String) -> Bool {
        lock.withLock { aliases[name].map { -$0.timeIntervalSinceNow < 3600 } ?? false }
    }

    /// How long the client's own connection under a name counts.
    static let clientOwnMemory: TimeInterval = 600

    /// The client went to this address and port under this name carrying no program's connection:
    /// noted. At most 256 kept, the old ones swept as one comes.
    func noteClientOwn(_ address: String, port: String, host: String, now: Date = Date()) {
        let key = address + " " + port + " " + host
        intoTunnelLock.withLock {
            if clientOwnNamed.count >= 256 {
                clientOwnNamed = clientOwnNamed.filter { now.timeIntervalSince($0.value) < Self.clientOwnMemory }
                if clientOwnNamed.count >= 256 { clientOwnNamed.removeAll() }
            }
            clientOwnNamed[key] = now
        }
    }

    /// The client lately went to this address and port under this name on its own: a server of its
    /// own under a site's name.
    func clientWentOwn(_ address: String, port: String, host: String, now: Date = Date()) -> Bool {
        intoTunnelLock.withLock {
            clientOwnNamed[address + " " + port + " " + host].map { now.timeIntervalSince($0) < Self.clientOwnMemory } ?? false
        }
    }
}
