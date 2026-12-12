// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// A site closed by the country it would see (`FilterProvider.siteGate`): which way's country
/// applies to a connection.
final class SiteGateTests: FilterTestCase {
    /// A connection let through is looked at again about every 10 seconds of its sending: a quiet
    /// one after a few kilobytes, a busy one after more, never more than twice as many as before.
    func testRecheckWindowFollowsThePace() {
        let window = FilterProvider.siteRecheckWindow
        XCTAssertEqual(window(4_096, 1.4), 8_192, "a burst at the start: doubled, not paced")
        XCTAssertEqual(window(4_096, 22), 4_096, "quiet: the least")
        XCTAssertEqual(window(1_000_000, 1), 2_000_000, "busy: doubled")
        XCTAssertEqual(window(5_000_000, 1), 8_388_608, "never more than the most")
        XCTAssertEqual(window(100_000, 10), 100_000, "steady: its pace")
        XCTAssertEqual(window(0, 10), 4_096, "nothing sent: the least")
    }

    private func gate(_ direct: SiteExit.Verdict, _ server: SiteExit.Verdict, tunnel: Bool = true,
                      seenDirect: Bool = false, seenServer: Bool = false) -> String {
        let exit = SiteExit(site: "bank.example", direct: direct, viaServer: server)
        switch FilterProvider.siteGate(exit, intoTunnel: tunnel, direct: seenDirect, viaServer: seenServer) {
        case .free: return "free"
        case .close(_, let v): return "close \(v)"
        case .wait: return "wait"
        case .byRoute: return "route"
        }
    }

    func testPastTheTunnelTheDevicesCountry() {
        XCTAssertEqual(gate(.met, .notMet(country: "NL"), tunnel: false), "free")
        XCTAssertEqual(gate(.notMet(country: "RU"), .met, tunnel: false), "close notMet(country: \"RU\")")
        XCTAssertEqual(gate(.pending, .met, tunnel: false), "wait")
    }

    func testIntoTheTunnelTheWayTheClientTakes() {
        XCTAssertEqual(gate(.met, .notMet(country: "NL"), seenDirect: true), "free")
        XCTAssertEqual(gate(.met, .notMet(country: "NL"), seenServer: true), "close notMet(country: \"NL\")")
        XCTAssertEqual(gate(.met, .unmeasurable, seenServer: true), "close unmeasurable")
        XCTAssertEqual(gate(.met, .notMet(country: "NL")), "route", "the client's route for this connection tells")
        XCTAssertEqual(gate(.met, .unmeasurable), "route")
    }

    func testBothWaysAgree() {
        XCTAssertEqual(gate(.met, .met), "free")
        XCTAssertEqual(gate(.notMet(country: "RU"), .notMet(country: "NL")), "close notMet(country: \"NL\")")
    }

    func testNotMeasuredYetWaits() {
        XCTAssertEqual(gate(.met, .pending), "wait")
        XCTAssertEqual(gate(.pending, .notMet(country: "NL")), "wait")
        XCTAssertEqual(gate(.pending, .met, seenServer: true), "free", "the way known: only its country matters")
    }
}
