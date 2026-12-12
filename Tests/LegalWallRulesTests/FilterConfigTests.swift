// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules

/// The settings the app sends, and the rules made of them.
final class FilterConfigTests: XCTestCase {
    /// The extended and the basic rules made from one reading of the lists are the ones made apart.
    func testBothRulesFromOneReading() {
        var c = FilterConfig()
        c.listText = "example.com\n10.0.0.0/8\n2001:db8::/32"
        c.linkListText = "example.org\n192.0.2.0/24\n2001:db8:1::/48"
        c.blockText = "example.net"
        c.linkBlockText = "example.edu"
        c.deniedApps = ["com.example.game"]
        c.closedText = "ads.example"
        c.linkClosedText = "tracker.example"
        let (extended, basic) = c.policies()
        XCTAssertEqual(extended, c.policy())
        XCTAssertEqual(basic, c.policy(extended: false))
        XCTAssertTrue(extended.closed.contains(host: "ads.example"))
        XCTAssertTrue(extended.closed.contains(host: "x.tracker.example"))
        XCTAssertTrue(basic.closed.isEmpty)
    }

    /// A setting changed beside the lists reads none of them again: the ones the same as before are
    /// taken from the rules in force; a list changed is read anew.
    func testUnchangedListsNotReadAgain() {
        var before = FilterConfig()
        before.listText = "example.com"
        before.blockText = "example.net"
        before.closedText = "ads.example"
        var kept = before.policies()
        // Rules in force that the texts alone couldn't give: taken, they show it.
        kept.basic.list = SiteList(text: "kept.example")
        kept.extended.closed = SiteList(text: "kept-closed.example")
        var c = before
        c.checkRoutes.toggle()
        let both = c.policies(before: before, kept: kept)
        XCTAssertTrue(both.basic.list.contains(host: "kept.example"), "the same list taken, not read")
        XCTAssertTrue(both.extended.closed.contains(host: "kept-closed.example"))
        XCTAssertEqual(both.basic.checksRoutes, c.checkRoutes)
        c.listText = "example.org"
        let changed = c.policies(before: before, kept: kept)
        XCTAssertTrue(changed.basic.list.contains(host: "example.org"), "a changed list read anew")
        XCTAssertFalse(changed.basic.list.contains(host: "kept.example"))
        XCTAssertTrue(changed.extended.closed.contains(host: "kept-closed.example"))
    }

    /// The lists' subscriptions count in both rules: without the licence they stay as last
    /// downloaded, and the sites they forbade don't open directly all of a sudden.
    func testSubscriptionsOutliveTheLicence() {
        var c = FilterConfig()
        c.listMode = .blocklist
        c.blockText = "own.example"
        c.linkBlockText = "linked.example"
        c.listText = "allowed.example"
        c.linkListText = "linked-allowed.example"
        let basic = c.policy(extended: false)
        XCTAssertTrue(basic.blockList.contains(host: "linked.example"))
        XCTAssertTrue(basic.blockList.contains(host: "own.example"))
        XCTAssertTrue(basic.list.contains(host: "allowed.example"))
        XCTAssertTrue(basic.list.contains(host: "linked-allowed.example"))
    }

    /// The programs with no access to the internet belong to the extended rules alone; the check
    /// of the routes counts in both.
    func testDeniedAppsAreExtendedRoutesCheckIsBasic() throws {
        var c = FilterConfig()
        c.listMode = .allowlist
        c.deniedApps = ["com.example.game"]
        c.checkRoutes = true
        let both = c.policies()
        XCTAssertEqual(both.extended.deniedApps, ["com.example.game"])
        XCTAssertTrue(both.basic.deniedApps.isEmpty)
        XCTAssertTrue(both.extended.checksRoutes)
        XCTAssertTrue(both.basic.checksRoutes)
        let again = try JSONDecoder().decode(FilterConfig.self, from: JSONEncoder().encode(c))
        XCTAssertEqual(again, c)
        let bare = try JSONDecoder().decode(FilterConfig.self, from: Data(#"{"mode":"enforce"}"#.utf8))
        XCTAssertTrue(bare.checkRoutes, "the route check on until the user turns it off")
        XCTAssertTrue(bare.deniedApps.isEmpty)
        var off = c
        off.checkRoutes = false
        XCTAssertFalse(try JSONDecoder().decode(FilterConfig.self, from: JSONEncoder().encode(off)).checkRoutes)
    }

    /// Keys this version doesn't know: passed over; Always Blocked's addresses written only when set.
    func testUnknownKeysArePassedOver() throws {
        let given = #"{"mode":"enforce","listMode":"allowlist","listText":"a.example","otherApps":["com.example.app"],"#
            + #""otherRule":{"kind":"only","items":["XX"]},"otherList":[{"id":"x","name":"Home"}],"otherChoice":"x"}"#
        let c = try JSONDecoder().decode(FilterConfig.self, from: Data(given.utf8))
        XCTAssertEqual(c.listText, "a.example")
        XCTAssertEqual(c.listMode, .allowlist)
        let keys = try JSONSerialization.jsonObject(with: JSONEncoder().encode(c)) as? [String: Any]
        XCTAssertNil(keys?["closedText"])
        XCTAssertNil(keys?["otherApps"])
        var closed = c
        closed.closedText = "ads.example"
        XCTAssertEqual(try JSONDecoder().decode(FilterConfig.self, from: JSONEncoder().encode(closed)), closed)
    }

    func testMissingKeysTakeTheirDefaults() throws {
        let given = #"{"mode":"enforce","listText":"example.com","otherPrefixes":["com.example."],"otherSwitch":false}"#
        let c = try JSONDecoder().decode(FilterConfig.self, from: Data(given.utf8))
        XCTAssertEqual(c.mode, .enforce)
        XCTAssertEqual(c.listText, "example.com")
        XCTAssertTrue(c.checkLookups)
        XCTAssertEqual(c.linkBlockText, "", "no lists by link")
        XCTAssertTrue(c.allowServer, "LegalWall reaches its own server until the user turns it off")
    }

    func testNothingIsFilteredUntilAModeIsChosen() throws {
        var p = Policy(mode: .enforce)
        p.listMode = nil
        XCTAssertEqual(p.decide(host: "example.com", ip: "192.0.2.1", path: .direct, canSniff: false), .allow(.unconfigured))
        let c = try JSONDecoder().decode(FilterConfig.self, from: Data(#"{"listText":"example.com"}"#.utf8))
        XCTAssertNil(c.listMode, "settings without a mode: none until the app sends one")
        XCTAssertNil(FilterConfig().listMode)
    }

    func testProgramsOfTheSecureConnectionFromEitherSide() throws {
        // An answer without a team and a file reads; one with them reads where those keys aren't known.
        let bare = try JSONDecoder().decode([SecureConnectionApp].self, from: Data(#"[{"id":"example-client","state":"allowed"}]"#.utf8))
        XCTAssertEqual(bare, [SecureConnectionApp(id: "example-client", state: .allowed)])
        XCTAssertNil(bare[0].path)
        let new = SecureConnectionApp(id: "ExampleVPN_root", state: .proposed, team: "ABCDE12345", path: "/Users/me/.examplevpn/ExampleVPN_root")
        let data = try JSONEncoder().encode([new])
        XCTAssertEqual(try JSONDecoder().decode([SecureConnectionApp].self, from: data), [new])
        struct Earlier: Decodable { var id: String; var state: SecureConnectionApp.State }
        XCTAssertEqual(try JSONDecoder().decode([Earlier].self, from: data).first?.id, "ExampleVPN_root")
    }

    func testBlocksKeepTheirReason() throws {
        let given = #"{"time":0,"host":"example.com","blocked":true,"count":2,"excluded":true}"#
        let e = try JSONDecoder().decode(FilterEvent.self, from: Data(given.utf8))
        XCTAssertEqual(e.excluded, true)
        XCTAssertNil(e.bypassed, "not told: none")
        var new = FilterEvent(time: Date(timeIntervalSinceReferenceDate: 0), host: "example.com", ip: nil, port: "443", app: "curl", blocked: true)
        new.excluded = true
        new.bypassed = true
        XCTAssertEqual(try JSONDecoder().decode(FilterEvent.self, from: JSONEncoder().encode(new)), new)
    }

    /// A block of an address closed always is told apart from the lists' (`closed`): the two
    /// don't merge as repeats (`why`). Keys of a reason this version doesn't know are passed over.
    func testClosedBlocksApartAndUnknownReasonsPassedOver() throws {
        let address = FilterEvent(time: Date(timeIntervalSinceReferenceDate: 0), host: "example.com", ip: nil, port: "443",
                                  app: "com.example.app", blocked: true, listMode: "allowlist")
        var closed = address
        closed.closed = true
        XCTAssertNotEqual(closed.why, address.why)
        XCTAssertEqual(try JSONDecoder().decode(FilterEvent.self, from: JSONEncoder().encode(closed)), closed)

        let given = #"{"time":0,"host":"example.com","port":"443","app":"com.example.app","blocked":true,"count":1,"listMode":"allowlist","otherReason":"x","otherFlag":true}"#
        let other = try JSONDecoder().decode(FilterEvent.self, from: Data(given.utf8))
        XCTAssertEqual(other.why, address.why)
    }
}
