// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules

/// Where a connection goes, told from the interfaces alone: `en*` stand for real networks here.
final class PathTests: XCTestCase {
    func path(actual: String? = nil, routed: String? = nil, defaultRoute: String?, sniffed: Bool, builder: Bool = false) -> Policy.Path? {
        Policy.path(actual: actual, routed: routed, defaultRoute: defaultRoute, sniffed: sniffed, builder: builder) { !$0.hasPrefix("en") }
    }

    func testIntoAnyTunnel() {
        XCTAssertEqual(path(actual: "utun4", routed: "utun4", defaultRoute: "utun4", sniffed: true), .tunnel)
        XCTAssertEqual(path(actual: "ipsec0", defaultRoute: "ipsec0", sniffed: true), .tunnel)
        XCTAssertEqual(path(actual: "ppp0", routed: "ppp0", defaultRoute: "en0", sniffed: true), .tunnel, "split tunnel")
    }

    func testATunnelClientBoundToWiFiIsItsTransport() {
        // A VPN client's core running as root: the routes say utun4, the socket is bound to en0.
        XCTAssertEqual(path(actual: "en0", routed: "utun4", defaultRoute: "utun4", sniffed: true, builder: true), .transport)
        // By name, no address to route: the internet at large goes into the tunnel.
        XCTAssertEqual(path(actual: "en0", defaultRoute: "utun4", sniffed: true, builder: true), .transport)
    }

    func testATunnelClientsOwnRouteIsItsTransport() {
        // A VPN client that routes its server's address to the Wi-Fi gateway, the rest into the tunnel.
        XCTAssertEqual(path(routed: "en0", defaultRoute: "utun3", sniffed: false, builder: true), .transport)
    }

    func testAnyoneElsePastTheTunnelIsDirect() {
        // An exclusion route, or an app bound to Wi-Fi: the same as a tunnel's own by the routes, but
        // the program can't build tunnels.
        XCTAssertEqual(path(routed: "en0", defaultRoute: "utun3", sniffed: false), .direct)
        XCTAssertEqual(path(actual: "en0", routed: "utun4", defaultRoute: "utun4", sniffed: true), .direct)
    }

    func testATunnelClientReconnectsWhileTheTunnelIsDown() {
        XCTAssertEqual(path(routed: "en0", defaultRoute: "en0", sniffed: false, builder: true), .transport)
    }

    func testWithoutATunnelEverythingElseIsDirect() {
        XCTAssertEqual(path(routed: "en0", defaultRoute: "en0", sniffed: false), .direct)
        XCTAssertEqual(path(actual: "en0", routed: "en0", defaultRoute: "en0", sniffed: true), .direct)
        XCTAssertEqual(path(defaultRoute: nil, sniffed: true), .direct, "no network")
    }

    func testIntoTheTunnelIsConfirmedByTheFirstBytes() {
        XCTAssertNil(path(routed: "utun4", defaultRoute: "utun4", sniffed: false))
        XCTAssertNil(path(defaultRoute: "en0", sniffed: false), "by name, no address yet")
        XCTAssertEqual(path(routed: "utun4", defaultRoute: "utun4", sniffed: true), .tunnel)
    }
}
