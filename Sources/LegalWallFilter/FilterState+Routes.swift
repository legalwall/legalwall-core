// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// Routes the VPN client gave watched sites, through its server or past it, remembered on the same
/// default route and tunnel (`RouteMark`).
extension FilterState {
    /// How long a watched site's observed route applies to its next connections, where it may close
    /// them or show them the device's own address: a client whose rules changed meanwhile is noticed
    /// by then.
    static let routeMemory: TimeInterval = 30
    /// The same for one sent through a server whose exit the site's condition allows
    /// (`knownViaServer`): a day, so the names of a long run don't pile up.
    static let viaServerMemory: TimeInterval = 86_400

    /// Records sites whose connection the client took through its server.
    func markViaServer(_ keys: [String]) {
        let now = Date(), route = RouteProbe.defaultRoute(), epoch = TunnelGuard.shared.tunnelEpoch
        intoTunnelLock.withLock {
            for key in keys {
                viaServerAt[key] = RouteMark(at: now, route: route, epoch: epoch)
                directAt[key] = nil
            }
            sweepRoutes(now, route, epoch)
        }
    }

    /// Records sites the client sent directly.
    func sentDirectly(_ keys: [String]) {
        let now = Date(), route = RouteProbe.defaultRoute(), epoch = TunnelGuard.shared.tunnelEpoch
        intoTunnelLock.withLock {
            for key in keys {
                directAt[key] = RouteMark(at: now, route: route, epoch: epoch)
                viaServerAt[key] = nil
            }
            sweepRoutes(now, route, epoch)
        }
    }

    /// Under `intoTunnelLock`: drops marks that hold no more, so a long run's sites don't pile up.
    private func sweepRoutes(_ now: Date, _ route: String?, _ epoch: Int) {
        guard now.timeIntervalSince(routesSwept) > Self.routeMemory else { return }
        routesSwept = now
        viaServerAt = viaServerAt.filter {
            $0.value.route == route && $0.value.epoch == epoch && now.timeIntervalSince($0.value.at) < Self.viaServerMemory
        }
        directAt = directAt.filter { now.timeIntervalSince($0.value.at) < Self.routeMemory }
    }

    /// Drops the learned routes after the lists, mode or allowed programs change, so each site's
    /// next connection is checked anew.
    func forgetRoutes() {
        intoTunnelLock.withLock {
            viaServerAt = [:]
            directAt = [:]
        }
    }

    /// Seen sent through the server on the same route and tunnel: lately, or, `lasting`, within
    /// `viaServerMemory`. Telling that a site goes through the server takes the whole `verifyWait`, as
    /// nothing is seen then: asked again after every `routeMemory`, it held up a site's first
    /// connection for two seconds each time (20.12.2026). Lasting only while the exit meets the
    /// site's condition: should the client begin to send the site directly, that connection is closed
    /// as it begins (`FilterProvider.carriedSite`) and the mark goes (`carriedDirectly`), so the
    /// site's next connection waits for its route again. A mark that closes the site doesn't last: the
    /// client may send it directly by now, and only a connection let on tells.
    func knownViaServer(_ keys: [String], lasting: Bool = false) -> Bool {
        remembered(keys, in: \.viaServerAt, for: lasting ? Self.viaServerMemory : Self.routeMemory)
    }

    /// Seen sent directly lately, on the same route and tunnel.
    func confirmedDirect(_ keys: [String]) -> Bool { remembered(keys, in: \.directAt, for: Self.routeMemory) }

    private func remembered(_ keys: [String], in table: ReferenceWritableKeyPath<FilterState, [String: RouteMark]>,
                            for term: TimeInterval) -> Bool {
        let marks = intoTunnelLock.withLock { keys.compactMap { self[keyPath: table][$0] } }
        guard !marks.isEmpty else { return false }
        let route = RouteProbe.defaultRoute(), epoch = TunnelGuard.shared.tunnelEpoch
        return marks.contains { -$0.at.timeIntervalSinceNow < term && $0.route == route && $0.epoch == epoch }
    }

    /// Whether the connections the secure connection's program sends directly are judged by the
    /// lists (`Policy.checksRoutes`).
    var checksRoutes: Bool { currentPolicy.checksRoutes }
}
