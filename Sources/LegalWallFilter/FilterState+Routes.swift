// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// Routes the VPN client gave watched sites, through its server or past it, remembered briefly.
extension FilterState {
    /// How long a watched site's observed route applies to its next connections.
    static let routeMemory: TimeInterval = 30

    /// Records sites whose connection the client took through its server.
    func markViaServer(_ keys: [String]) {
        let now = Date(), route = RouteProbe.defaultRoute(), epoch = TunnelGuard.shared.tunnelEpoch
        intoTunnelLock.withLock {
            for key in keys {
                viaServerAt[key] = RouteMark(at: now, route: route, epoch: epoch)
                directAt[key] = nil
            }
            sweepRoutes(now)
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
            sweepRoutes(now)
        }
    }

    /// Under `intoTunnelLock`: drops expired marks, so a long run's sites don't pile up.
    private func sweepRoutes(_ now: Date) {
        guard now.timeIntervalSince(routesSwept) > Self.routeMemory else { return }
        routesSwept = now
        viaServerAt = viaServerAt.filter { now.timeIntervalSince($0.value.at) < Self.routeMemory }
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

    /// Seen sent through the server lately, on the same route and tunnel.
    func knownViaServer(_ keys: [String]) -> Bool { remembered(keys, in: \.viaServerAt) }

    /// Seen sent directly lately, on the same route and tunnel.
    func confirmedDirect(_ keys: [String]) -> Bool { remembered(keys, in: \.directAt) }

    func remembered(_ keys: [String], in table: ReferenceWritableKeyPath<FilterState, [String: RouteMark]>) -> Bool {
        let route = RouteProbe.defaultRoute(), epoch = TunnelGuard.shared.tunnelEpoch
        return intoTunnelLock.withLock {
            keys.contains { key in
                self[keyPath: table][key].map { -$0.at.timeIntervalSinceNow < Self.routeMemory && $0.route == route && $0.epoch == epoch } ?? false
            }
        }
    }

    /// Whether the connections the secure connection's program sends directly are judged by the
    /// lists (`Policy.checksRoutes`).
    var checksRoutes: Bool { currentPolicy.checksRoutes }
}
