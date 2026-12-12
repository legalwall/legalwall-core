// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules

/// A network with IPv6 alone: a site with only IPv4 comes at an IPv6 address carrying its IPv4 one.
final class NAT64Tests: XCTestCase {
    override func tearDown() { NAT64.readPrefixes { [] } }

    private func prefix(_ s: String, _ bits: Int) -> NAT64.Prefix { NAT64.Prefix(bytes: IPv6.parse(s)!, length: bits)! }
    private func v4(_ s: String) -> UInt32 { IPv4.parse(s)! }

    /// RFC 6052, 2.4: 192.0.2.33 behind a prefix of each length.
    func testEveryPrefixLengthOfTheStandard() {
        let cases: [(String, Int, String)] = [
            ("2001:db8::", 32, "2001:db8:c000:221::"),
            ("2001:db8:100::", 40, "2001:db8:1c0:2:21::"),
            ("2001:db8:122::", 48, "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::", 56, "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::", 64, "2001:db8:122:344:c0:2:2100:0"),
            ("2001:db8:122:344::", 96, "2001:db8:122:344::192.0.2.33"),
            ("64:ff9b::", 96, "64:ff9b::192.0.2.33"),
        ]
        for (p, bits, address) in cases {
            XCTAssertEqual(NAT64.embedded(IPv6.parse(address)!, in: prefix(p, bits)), v4("192.0.2.33"), "\(p)/\(bits)")
        }
    }

    func testOnlyBehindThePrefix() {
        XCTAssertNil(NAT64.embedded(IPv6.parse("2001:db8:122:345::192.0.2.33")!, in: prefix("2001:db8:122:344::", 96)))
        var u = IPv6.parse("2001:db8:122:344:c0:2:2100:0")!
        u[8] = 1
        XCTAssertNil(NAT64.embedded(u, in: prefix("2001:db8:122:344::", 64)), "bits 64 to 71 are zero")
        XCTAssertNil(NAT64.embedded(IPv6.parse("2001:db8::c000:221")!), "no translating network knows this prefix")
        XCTAssertEqual(NAT64.embedded(IPv6.parse("64:ff9b::c000:221")!), v4("192.0.2.33"))
    }

    func testListsSeeThroughTheWellKnownPrefix() {
        let list = SiteList(text: "192.0.2.0/24\n")
        XCTAssertTrue(list.contains(ip: "64:ff9b::192.0.2.33"))
        XCTAssertTrue(list.contains(ip: "64:ff9b::c000:2ff"))
        XCTAssertFalse(list.contains(ip: "64:ff9b::198.51.100.1"))
        XCTAssertFalse(list.contains(ip: "2001:db8::192.0.2.33"))
    }

    func testListsSeeThroughANetworksOwnPrefix() {
        let list = SiteList(text: "192.0.2.0/24\n")
        XCTAssertFalse(list.contains(ip: "2001:db8:122:344::192.0.2.33"), "no such network yet")
        NAT64.readPrefixes { [NAT64.Prefix(bytes: IPv6.parse("2001:db8:122:344::")!, length: 96)!] }
        XCTAssertTrue(list.contains(ip: "2001:db8:122:344::192.0.2.33"))
        XCTAssertFalse(list.contains(ip: "2001:db8:122:345::192.0.2.33"))
    }

    /// On a new network the new prefix counts at once, not two seconds later: a site in the blocklist
    /// would pass meanwhile.
    func testANewNetworksPrefixCountsAtOnce() {
        final class Box: @unchecked Sendable { var prefix = "2001:db8:aaaa::" }
        let box = Box()
        NAT64.readPrefixes { [NAT64.Prefix(bytes: IPv6.parse(box.prefix)!, length: 96)!] }
        var p = Policy(mode: .enforce, listMode: .blocklist)
        p.blockList = SiteList(text: "203.0.113.0/24\n")
        XCTAssertEqual(p.decide(host: nil, ip: "2001:db8:aaaa::203.0.113.7", path: .direct, canSniff: false), .block)
        box.prefix = "2001:db8:bbbb::"
        XCTAssertEqual(p.decide(host: nil, ip: "2001:db8:bbbb::203.0.113.7", path: .direct, canSniff: false),
                       .allow(.unlisted), "without word of the change the old reading stands for two seconds")
        NAT64.networkChanged()
        XCTAssertEqual(p.decide(host: nil, ip: "2001:db8:bbbb::203.0.113.7", path: .direct, canSniff: false), .block)
        // The prefix is learned a moment after the addresses: just after the change every question reads again.
        box.prefix = "2001:db8:cccc::"
        XCTAssertEqual(p.decide(host: nil, ip: "2001:db8:cccc::203.0.113.7", path: .direct, canSniff: false), .block)
    }

    func testTheBlockListCatchesASiteAtItsTranslatedAddress() {
        var p = Policy(mode: .enforce, listMode: .blocklist)
        p.blockList = SiteList(text: "203.0.113.0/24\n")
        XCTAssertEqual(p.decide(host: nil, ip: "64:ff9b::203.0.113.7", path: .direct, canSniff: false), .block)
        XCTAssertEqual(p.decide(host: nil, ip: "64:ff9b::203.0.113.7", path: .tunnel, canSniff: false), .allow(.tunnel))
        XCTAssertEqual(p.decide(host: nil, ip: "64:ff9b::198.51.100.7", path: .direct, canSniff: false), .allow(.unlisted))
    }

    func testTheAllowListLetsASiteGoAtItsTranslatedAddress() {
        let p = Policy(mode: .enforce, list: SiteList(text: "198.51.100.0/24\n"))
        XCTAssertEqual(p.decide(host: nil, ip: "64:ff9b::198.51.100.3", path: .direct, canSniff: false), .allow(.listed))
        XCTAssertEqual(p.decide(host: nil, ip: "64:ff9b::192.0.2.10", path: .direct, canSniff: false), .block)
    }
}
