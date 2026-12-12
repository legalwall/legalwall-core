// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// The proxies of the system's settings by place (`ProxyWatch`): who holds each, and the rules that
/// hand their connections to the filter. In the tests' sandbox no owner is looked for.
final class ProxyWatchTests: FilterTestCase {
    private func watch(_ pairs: [(String, String)], autoConfig: Bool = false) -> ProxyWatch {
        let w = ProxyWatch()
        w.update(ProxySettings(pairs: pairs.map { ProxyPair(host: $0.0, port: $0.1) }, autoConfig: autoConfig))
        return w
    }

    func testByPlace() {
        let w = watch([("127.0.0.1", "47890"), ("10.254.253.5", "3128"), ("203.0.113.7", "8080"), ("localhost", "41080")])
        XCTAssertEqual(w.found(ip: "10.254.253.5", host: nil, port: "3128")?.holder, .device)
        XCTAssertEqual(w.found(ip: "203.0.113.7", host: nil, port: "8080")?.holder, .internet)
        XCTAssertNil(w.found(ip: "10.254.253.5", host: nil, port: "80"), "another port of the same device")
        XCTAssertNil(w.found(ip: "10.254.253.6", host: nil, port: "3128"))
        XCTAssertEqual(w.found(ip: "127.0.0.1", host: nil, port: "47890")?.holder, .unknown, "no owner found: let through, as before")
        XCTAssertEqual(w.found(ip: nil, host: "LOCALHOST", port: "41080")?.pair, ProxyPair(host: "localhost", port: "41080"))
        XCTAssertEqual(w.found(ip: "::1", host: nil, port: "41080")?.pair, ProxyPair(host: "localhost", port: "41080"))
        XCTAssertEqual(w.names, ["127.0.0.1", "10.254.253.5", "203.0.113.7", "localhost", "::1"])
    }

    /// The loopback only in the extended version; another device's in both; the internet's in neither.
    /// In a steady order.
    func testRules() {
        let w = watch([("127.0.0.1", "47890"), ("10.254.253.5", "3128"), ("203.0.113.7", "8080"), ("localhost", "41080")])
        let full = w.ruleTargets(seesHolders: true).map { "\($0.address) \($0.port)" }
        XCTAssertEqual(full, ["10.254.253.5 3128", "127.0.0.1 41080", "127.0.0.1 47890", "::1 41080"])
        XCTAssertEqual(w.ruleTargets(seesHolders: false).map { "\($0.address) \($0.port)" }, ["10.254.253.5 3128"])
        XCTAssertTrue(watch([]).ruleTargets(seesHolders: true).isEmpty)
    }

    func testTheMenusState() {
        XCTAssertEqual(watch([], autoConfig: true).state(sandboxed: false).unchecked, "autoConfig")
        let device = watch([("10.254.253.5", "3128")])
        XCTAssertFalse(device.state().elsewhere, "configured, not used")
        device.carries(.device)
        XCTAssertTrue(device.state().elsewhere)
        XCTAssertFalse(device.state(now: Date().addingTimeInterval(700)).elsewhere)
    }

    /// A VPN client's proxy carried a program's connection: its direct connections are read for a while.
    func testClientLately() {
        let w = watch([])
        XCTAssertFalse(w.clientLately())
        w.carries(.client("com.example.vpn"))
        XCTAssertTrue(w.clientLately())
        XCTAssertFalse(w.clientLately(now: Date().addingTimeInterval(11)))
    }

    /// UDP a VPN client sends past any tunnel after a relay was asked of its proxy: not its server.
    func testUDPRelayed() {
        let w = watch([])
        XCTAssertFalse(w.udpMayBeRelayed(tunnel: true))
        w.sawUDPRelay()
        XCTAssertTrue(w.udpMayBeRelayed(tunnel: true))
        XCTAssertFalse(w.udpMayBeRelayed(tunnel: true, now: Date().addingTimeInterval(11)))
    }

    func testAddresses() {
        XCTAssertEqual(ProxyWatch.addresses(of: "localhost"), ["127.0.0.1", "::1"])
        XCTAssertEqual(ProxyWatch.addresses(of: "::ffff:127.0.0.1"), ["127.0.0.1"])
        XCTAssertEqual(ProxyWatch.addresses(of: "fe80::1%en0"), ["fe80::1"])
        XCTAssertTrue(ProxyWatch.isLoopback("127.0.0.2"))
        XCTAssertFalse(ProxyWatch.isLoopback("10.0.0.1"))
    }
}

/// The client's own server under a site's name (a mask): its connections there, carrying no
/// program's, are noted, and the user opening that site isn't taken for a carry of them.
final class ClientOwnNameTests: FilterTestCase {
    func testNotedForTenMinutes() {
        let state = FilterState.shared
        let host = "mask-\(UUID().uuidString.lowercased()).example"
        XCTAssertFalse(state.clientWentOwn("198.51.100.7", port: "443", host: host))
        state.noteClientOwn("198.51.100.7", port: "443", host: host)
        XCTAssertTrue(state.clientWentOwn("198.51.100.7", port: "443", host: host))
        XCTAssertFalse(state.clientWentOwn("198.51.100.8", port: "443", host: host), "another address: the site's own")
        XCTAssertFalse(state.clientWentOwn("198.51.100.7", port: "443", host: host, now: Date().addingTimeInterval(601)))
    }
}

/// Lookups refused past the secure connection (`refusedLookupPast`) tell the user only while the
/// filter of DNS queries refuses them: switched, the count starts anew, and the message the menu
/// shows with its button to turn the filter off goes at once.
final class LookupsPastTests: FilterTestCase {
    func testSwitchingTheFilterOfLookupsForgetsThem() {
        let state = FilterState.shared
        let before = state.snapshot()
        defer { state.apply(before) }
        var on = before
        on.checkLookups = true
        state.apply(on)
        for _ in 0..<3 { state.refusedLookupPast() }
        XCTAssertEqual(state.lock.withLock { state.lookupsPastAt.count }, 3)
        var off = on
        off.checkLookups = false
        state.apply(off)
        XCTAssertTrue(state.lock.withLock { state.lookupsPastAt.isEmpty })
        XCTAssertFalse(state.checksLookups)
    }
}
