// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

/// The white list: what goes past the secure connection.
final class PolicyTests: XCTestCase {
    /// example.com with its subdomains, and 198.51.100.0/24, may go directly. 192.0.2.0/24 is any
    /// other site; 203.0.113.10 a VPN server.
    let policy = Policy(mode: .enforce, list: SiteList(text: "example.com\n198.51.100.0/24\n"))

    func decide(_ host: String?, _ ip: String?, _ path: Policy.Path?, sniff: Bool = true) -> Policy.Decision {
        policy.decide(host: host, ip: ip, path: path, canSniff: sniff)
    }

    func testIntoTheTunnelEverythingGoes() {
        XCTAssertEqual(decide("example.net", "192.0.2.10", .tunnel), .allow(.tunnel))
        XCTAssertEqual(decide("www.example.com", "198.51.100.42", .tunnel), .allow(.listed))
    }

    func testDirectlyOnlyTheLists() {
        XCTAssertEqual(decide("example.net", "192.0.2.10", .direct), .block)
        XCTAssertEqual(decide("mail.example.com", "192.0.2.11", .direct), .allow(.listed))
        XCTAssertEqual(decide(nil, "198.51.100.3", .direct), .allow(.listed))
    }

    /// An address a site of the white list goes directly by takes every site it serves directly
    /// (one CDN address serving several sites): but never a site the user closed, a program
    /// without access, or a lookup; the name is read first where it can be.
    func testAnAddressOfAListedSiteTakesItsOtherSitesDirectly() {
        let shared: (String) -> Bool = { $0 == "192.0.2.20" }
        XCTAssertEqual(policy.decide(host: "video.example.net", ip: "192.0.2.20", path: .direct, canSniff: false, listedAt: shared),
                       .allow(.shared))
        XCTAssertEqual(policy.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: true, listedAt: shared), .wait,
                       "its name first, for the user to be told which site")
        XCTAssertEqual(policy.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false, listedAt: shared), .allow(.shared))
        XCTAssertEqual(policy.decide(host: "example.net", ip: "192.0.2.10", path: .direct, canSniff: false, listedAt: shared), .block,
                       "another address")
        // The tunnel's client sending it directly for the program (`FilterProvider.carriedDecision`):
        // as the program's own, HTTP/3 and a name the address was looked up for included.
        XCTAssertEqual(policy.decide(host: "video.example.net", ip: "192.0.2.20", path: .direct, canSniff: false, quic: true,
                                     listedAt: shared), .allow(.shared))
        XCTAssertEqual(policy.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false, hidden: true,
                                     lookedUp: ["video.example.net"], listedAt: shared), .allow(.shared))
        XCTAssertEqual(policy.decide(host: "video.example.net", ip: "192.0.2.20", path: .tunnel, canSniff: false, listedAt: shared),
                       .allow(.tunnel))
        XCTAssertEqual(policy.decide(host: "mail.example.com", ip: "192.0.2.20", path: .direct, canSniff: false, listedAt: shared),
                       .allow(.listed), "a listed site is listed")
        XCTAssertEqual(policy.decide(host: "video.example.net", ip: "192.0.2.20", path: .direct, canSniff: false, deniedApp: true,
                                     listedAt: shared), .block, "a program without access")
        XCTAssertEqual(policy.decide(host: nil, ip: "192.0.2.20", path: .direct, dns: true, canSniff: false, listedAt: shared), .block,
                       "a lookup is judged by its name")
        var closing = policy
        closing.closed = SiteList(text: "video.example.net")
        XCTAssertEqual(closing.decide(host: "video.example.net", ip: "192.0.2.20", path: .direct, canSniff: false, listedAt: shared),
                       .block, "a site the user closed")
        var black = policy
        black.listMode = .blocklist
        black.blockList = SiteList(text: "video.example.net")
        XCTAssertEqual(black.decide(host: "video.example.net", ip: "192.0.2.20", path: .direct, canSniff: false, listedAt: shared),
                       .block, "the black list's sites aren't the white list's")
    }

    func testUnknownNameIsReadFromTheFirstBytesWhenPossible() {
        XCTAssertEqual(decide(nil, "192.0.2.10", .direct), .wait)
        XCTAssertEqual(decide(nil, "192.0.2.10", .direct, sniff: false), .block)
    }

    func testUnknownPathWaitsForTheFirstBytes() {
        XCTAssertEqual(decide("example.net", nil, nil, sniff: false), .wait)
        XCTAssertEqual(decide("example.org", nil, nil, sniff: false), .wait, "not listed: example.org isn't example.com")
        XCTAssertEqual(decide("example.com", nil, nil, sniff: false), .allow(.listed))
    }

    func testTheTunnelReachesItsServerAndNobodyElseFollows() {
        // The VPN client's own connection (`Path.transport`), the tunnel up or down.
        XCTAssertEqual(decide(nil, "203.0.113.10", .transport, sniff: false), .allow(.transport))
        // Another program to the same address, past the tunnel: nothing special about it.
        XCTAssertEqual(decide(nil, "203.0.113.10", .direct, sniff: false), .block)
    }

    func testSystemRulesCoverTheLocalNetworksExactly() {
        for (address, prefix) in Policy.localNetworks {
            XCTAssertTrue(Policy.isLocal(address), address)
            XCTAssertTrue(prefix > 0, "no rule may cover all addresses")
            // Its last address local too, and the one after it not: the rule is no wider than that.
            if let a = IPv4.parse(address), prefix < 32 {
                let last = a | (UInt32.max >> prefix)
                XCTAssertTrue(Policy.isLocal(IPv4.string(last)), "\(address)/\(prefix)")
                if last < UInt32.max, prefix != 4 { XCTAssertFalse(Policy.isLocal(IPv4.string(last + 1)), "past \(address)/\(prefix)") }
            }
        }
        XCTAssertFalse(Policy.localNetworks.contains { $0.address == "0.0.0.0" }, "connections by name have no address yet")
    }

    func testLocalNetworkAlwaysPasses() {
        XCTAssertEqual(decide(nil, "192.168.1.1", .direct), .allow(.local))
        XCTAssertEqual(decide(nil, "fe80::1", .direct), .allow(.local))
        // The device's own address on an IPv6-only network (CLAT, 192.0.0.0/29); the rest of
        // 192.0.0.0/24 (the NAT64 discovery and anycast addresses) is public.
        XCTAssertEqual(decide(nil, "192.0.0.2", .direct), .allow(.local))
        XCTAssertFalse(Policy.isLocal("192.0.0.9"))
        XCTAssertFalse(Policy.isLocal("192.0.0.170"))
    }

    func testOffAllowsAll() {
        var p = policy
        p.mode = .off
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.10", path: .direct, canSniff: true), .allow(.off))
    }

    func testUncheckedLookupsPassWithoutTheTunnel() {
        var p = policy
        p.checkLookups = false
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.53", path: .direct, dns: true, canSniff: false), .allow(.dns))
        XCTAssertEqual(p.decideLookup(name: "example.net", path: .direct), .allow(.dns))
        // Checked: DNS over TLS can't be read, and is judged as a connection.
        XCTAssertEqual(policy.decide(host: nil, ip: "192.0.2.53", path: .direct, dns: true, canSniff: false), .block)
    }

    func testLookupsPastTheTunnelAskOnlyListedNames() {
        XCTAssertEqual(policy.decideLookup(name: "example.com", path: .direct), .allow(.listed))
        XCTAssertEqual(policy.decideLookup(name: "Mail.Example.COM.", path: .direct), .allow(.listed))
        XCTAssertEqual(policy.decideLookup(name: "_443._https.example.com", path: .direct), .allow(.listed))
        XCTAssertEqual(policy.decideLookup(name: "example.net", path: .direct), .block)
        XCTAssertEqual(policy.decideLookup(name: nil, path: .direct), .block)
        // Into the tunnel, and a VPN client asking for its server: whatever the name.
        XCTAssertEqual(policy.decideLookup(name: "example.net", path: .tunnel), .allow(.tunnel))
        XCTAssertEqual(policy.decideLookup(name: "vpn.example.net", path: .direct, builder: true), .allow(.transport))
        XCTAssertEqual(policy.freeLookup(path: .direct), nil)
        XCTAssertEqual(policy.decideLookup(name: "example.net", path: nil), .wait)
        // Where a listed site's name leads: the resolver asks for the end of the chain itself.
        XCTAssertEqual(policy.decideLookup(name: "edge.cdn.example.net", path: .direct, alias: true), .allow(.listed))
        // The black list: only its names are kept in.
        var p = policy
        p.listMode = .blocklist
        p.blockList = SiteList(text: "example.net")
        XCTAssertEqual(p.decideLookup(name: "www.example.net", path: .direct), .block)
        XCTAssertEqual(p.decideLookup(name: "example.org", path: .direct), .allow(.unlisted))
        XCTAssertEqual(p.decideLookup(name: "www.example.net", path: .tunnel), .allow(.tunnel))
        // Nothing chosen or filtered yet.
        p.listMode = nil
        XCTAssertEqual(p.decideLookup(name: "example.net", path: .direct), .allow(.unconfigured))
        p.listMode = .allowlist
        p.mode = .off
        XCTAssertEqual(p.decideLookup(name: "example.net", path: .direct), .allow(.off))
    }

    func testLookupsOfLocalNamesAndAddressesPass() {
        // "ipv4only.arpa": the system learns there how an IPv6-only network reaches IPv4.
        for name in ["printer", "laptop.local", "router.lan", "nas.home.arpa", "_dns.resolver.arpa", "gateway.box.internal",
                     "ipv4only.arpa"] {
            XCTAssertEqual(policy.decideLookup(name: name, path: .direct), .allow(.local), name)
        }
        XCTAssertEqual(policy.decideLookup(name: "1.1.168.192.in-addr.arpa", path: .direct), .allow(.local))
        XCTAssertEqual(policy.decideLookup(name: "b._dns-sd._udp.0.1.168.192.in-addr.arpa", path: .direct), .allow(.local))
        XCTAssertEqual(policy.decideLookup(name: "lb._dns-sd._udp.168.192.in-addr.arpa", path: .direct), .allow(.local))
        // A public address: by the list's addresses (198.51.100.0/24 is on it).
        XCTAssertEqual(policy.decideLookup(name: "10.2.0.192.in-addr.arpa", path: .direct), .block)
        XCTAssertEqual(policy.decideLookup(name: "3.100.51.198.in-addr.arpa", path: .direct), .allow(.listed))
        let fe80 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa"
        XCTAssertEqual(policy.decideLookup(name: fe80, path: .direct), .allow(.local))
        XCTAssertEqual(Policy.reverseAddress(fe80)?.whole, true)
        XCTAssertEqual(Policy.reverseAddress("34.113.0.203.in-addr.arpa")?.ip, "203.0.113.34")
        XCTAssertNil(Policy.reverseAddress("example.com"))
    }

    /// The app's servers are reached directly, by any program, only with the user's leave, and only
    /// by name: an address alone follows the list.
    func testOwnServersOnlyWhenAllowed() {
        var c = FilterConfig()
        c.mode = .enforce
        c.listMode = .allowlist
        c.listText = "example.com"
        func policy() -> Policy {
            var p = c.policy(extended: false)
            p.ownServers = ["example.app"]
            return p
        }
        var p = policy()
        func server(_ host: String?, _ ip: String? = "203.0.113.7") -> Policy.Decision {
            p.decide(host: host, ip: ip, path: .direct, canSniff: false)
        }
        XCTAssertEqual(server("example.app"), .allow(.server), "on by default")
        c.allowServer = false
        p = policy()
        XCTAssertEqual(server("example.app"), .block, "turned off by the user")
        XCTAssertEqual(p.decideLookup(name: "example.app", path: .direct), .block)
        c.allowServer = true
        p = policy()
        XCTAssertEqual(server("example.app"), .allow(.server))
        XCTAssertEqual(server("api.example.app"), .allow(.server))
        XCTAssertEqual(server("notexample.app"), .block)
        XCTAssertEqual(server("example.net"), .block, "other sites follow the list")
        XCTAssertEqual(server(nil), .block, "an address alone isn't the server")
        XCTAssertEqual(server("www.example.app"), .allow(.server), "the site in a browser too")
        XCTAssertEqual(p.decideLookup(name: "example.app", path: .direct), .allow(.server))
        XCTAssertEqual(p.decideLookup(name: "lite.example.app", path: .direct), .allow(.server))
        c.listMode = .blocklist
        c.blockText = "example.app"
        p = policy()
        XCTAssertEqual(server("example.app"), .allow(.server), "in either mode")
    }
}

/// The black list, and the programs of either list.
final class ListModeAndAppTests: XCTestCase {
    /// example.net and 203.0.113.0/24 may go only through the secure connection.
    var blocklist: Policy {
        var p = Policy(mode: .enforce, list: SiteList(text: "example.com\n"))
        p.listMode = .blocklist
        p.blockList = SiteList(text: "example.net\n203.0.113.0/24\n")
        return p
    }

    func testBlocklistProtectsOnlyItsSites() {
        let p = blocklist
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.34", path: .direct, canSniff: false), .block)
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.34", path: .tunnel, canSniff: false), .allow(.tunnel))
        XCTAssertEqual(p.decide(host: nil, ip: "203.0.113.1", path: .direct, canSniff: false), .block, "by address")
        XCTAssertEqual(p.decide(host: "example.org", ip: "192.0.2.35", path: .direct, canSniff: false), .allow(.unlisted))
    }

    /// A hidden name (ECH): the site is told by the names the system's lookups gave its address.
    func testBehindAHiddenNameTheBlackListGoesByTheLookedUpNames() {
        let p = blocklist
        func decide(_ host: String?, _ lookedUp: [String], _ path: Policy.Path = .direct) -> Policy.Decision {
            p.decide(host: host, ip: "192.0.2.40", path: path, canSniff: false, hidden: true, lookedUp: lookedUp)
        }
        XCTAssertEqual(decide("front.example", ["www.example.net"]), .block, "a listed site behind it")
        XCTAssertEqual(decide("front.example", ["www.example.net"], .tunnel), .allow(.tunnel))
        XCTAssertEqual(decide("front.example", ["example.org"]), .allow(.unlisted))
        XCTAssertEqual(decide("front.example", ["example.org", "example.net"]), .block, "one address, many sites")
        // The name read was itself looked up for the address: it is the site's own.
        XCTAssertEqual(decide("example.org", ["example.org", "example.net"]), .allow(.unlisted))
        XCTAssertEqual(decide("Example.NET", ["example.net"]), .block)
        // Looked up by none of the system's lookups: the program's own DNS; the site can't be told.
        XCTAssertEqual(decide("example.org", []), .block)
        XCTAssertEqual(decide("example.org", [], .tunnel), .allow(.unlisted))
        var addressesOnly = p
        addressesOnly.blockList = SiteList(text: "203.0.113.0/24")
        XCTAssertEqual(addressesOnly.decide(host: "example.org", ip: "192.0.2.40", path: .direct, canSniff: false, hidden: true),
                       .allow(.unlisted), "a list of addresses alone needs no name")
        XCTAssertEqual(p.decide(host: "example.org", ip: "192.0.2.40", path: .direct, canSniff: false), .allow(.unlisted), "not hidden")
    }

    func testBehindAHiddenNameTheWhiteListLetsGoOnlyListedSites() {
        var p = Policy(mode: .enforce, list: SiteList(text: "example.com\n"))
        p.listMode = .allowlist
        func decide(_ host: String?, _ lookedUp: [String]) -> Policy.Decision {
            p.decide(host: host, ip: "192.0.2.40", path: .direct, canSniff: false, hidden: true, lookedUp: lookedUp)
        }
        XCTAssertEqual(decide("front.example", ["www.example.com"]), .allow(.listed))
        XCTAssertEqual(decide("front.example", ["www.example.com", "example.org"]), .block, "maybe the other")
        XCTAssertEqual(decide("front.example", []), .block)
        XCTAssertEqual(decide("example.com", []), .allow(.listed), "a listed name read stays listed")
        XCTAssertEqual(decide("example.org", ["example.org", "example.com"]), .block, "the name read is the site's own")
    }

    func testBlocklistReadsTheSiteNameBeforeLettingItGo() {
        let p = blocklist
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: true), .wait)
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false), .allow(.unlisted))
        XCTAssertEqual(p.decide(host: "example.net", ip: nil, path: nil, canSniff: false), .wait, "where it goes is not known yet")
    }

    /// A connection that names no site and can't any more (by address, off the web's ports, or TLS
    /// with no name) is judged by the names the address was looked up for, as the same connection
    /// the tunnel's client sends is: any on the black list keeps it from going directly.
    func testANamelessConnectionIsJudgedByItsLookups() {
        let p = blocklist
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false, lookedUp: ["example.net"]), .block)
        XCTAssertEqual(p.decide(host: "192.0.2.20", ip: "192.0.2.20", path: .direct, canSniff: false, lookedUp: ["example.net"]), .block,
                       "an address written as its name")
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false, lookedUp: ["example.org"]), .allow(.unlisted))
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: true, lookedUp: ["example.net"]), .wait,
                       "its first bytes name it")
        XCTAssertEqual(p.decide(host: "example.org", ip: "192.0.2.20", path: .direct, canSniff: false, lookedUp: ["example.net"]),
                       .allow(.unlisted), "a name read is the site's own")
        let white = Policy(mode: .enforce, list: SiteList(text: "example.com\n"))
        XCTAssertEqual(white.decide(host: nil, ip: "192.0.2.40", path: .direct, canSniff: false, lookedUp: ["www.example.com"]),
                       .allow(.listed), "the white list: every site of the address listed")
        XCTAssertEqual(white.decide(host: nil, ip: "192.0.2.40", path: .direct, canSniff: false, lookedUp: ["www.example.com", "example.org"]),
                       .block)
    }

    func testBlocklistRefusesUnnamedQUICPastTheTunnel() {
        let p = blocklist
        // The browser falls back to TCP, whose first bytes name the site.
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false, quic: true), .refuse)
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.20", path: .tunnel, canSniff: false, quic: true), .allow(.unlisted))
        XCTAssertEqual(p.decide(host: "example.org", ip: "192.0.2.35", path: .direct, canSniff: false, quic: true), .allow(.unlisted))
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.34", path: .direct, canSniff: false, quic: true), .block)
        var byAddress = p
        byAddress.blockList = SiteList(text: "203.0.113.0/24\n")
        XCTAssertEqual(byAddress.decide(host: nil, ip: "192.0.2.20", path: .direct, canSniff: false, quic: true), .allow(.unlisted),
                       "a list of addresses alone is matched by address")
    }

    /// No access to the internet: neither directly nor into the tunnel, in either mode, whoever
    /// signed it; the local networks stay open.
    func testDeniedAppsReachNothingButTheLocalNetwork() {
        for mode in [Policy.ListMode.allowlist, .blocklist] {
            var p = Policy(mode: .enforce, listMode: mode, list: SiteList(text: "example.com\n"), blockList: SiteList(text: "example.net\n"))
            p.deniedApps = ["com.example.Game"]
            XCTAssertTrue(p.isDeniedApp(identifier: "com.example.Game", bundle: nil))
            XCTAssertTrue(p.isDeniedApp(identifier: "helper", bundle: "com.example.Game"))
            XCTAssertTrue(p.isDeniedApp(identifier: "com.example.Game.helper", bundle: nil))
            XCTAssertFalse(p.isDeniedApp(identifier: "com.example.GameX", bundle: nil))
            for path in [Policy.Path.direct, .tunnel] {
                XCTAssertEqual(p.decide(host: "example.com", ip: "192.0.2.35", path: path, canSniff: false, deniedApp: true), .block)
                XCTAssertEqual(p.decide(host: "example.org", ip: "192.0.2.36", path: path, canSniff: false, deniedApp: true), .block)
            }
            XCTAssertEqual(p.decide(host: nil, ip: "192.168.1.10", path: .direct, canSniff: false, deniedApp: true), .allow(.local))
            XCTAssertEqual(p.decideLookup(name: "example.com", path: .tunnel, deniedApp: true), .block)
            XCTAssertEqual(p.decideLookup(name: "printer.local", path: .direct, deniedApp: true), .allow(.local))
        }
        var unchosen = Policy(mode: .enforce, listMode: nil)
        unchosen.deniedApps = ["com.example.Game"]
        XCTAssertFalse(unchosen.isDeniedApp(identifier: "com.example.Game", bundle: nil), "nothing is filtered before a mode is chosen")
    }

    /// No secure connection chosen yet: the white list closes nothing, whatever the way, and waits
    /// neither for a name nor for the way; lookups go too. Always Blocked closes all the same,
    /// programs and addresses. The black list never waits: it closes the same either way.
    func testTheWhiteListWaitingForASecureConnectionClosesOnlyWhatIsClosedAlways() {
        var p = Policy(mode: .enforce, list: SiteList(text: "example.com\n"))
        p.listWaits = true
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.10", path: .direct, canSniff: false), .allow(.unlisted))
        XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.10", path: .direct, canSniff: true), .allow(.unlisted), "no name waited for")
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.10", path: nil, canSniff: false), .allow(.unlisted), "nor the way")
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.10", path: .tunnel, canSniff: false), .allow(.tunnel))
        XCTAssertEqual(p.decide(host: "mail.example.com", ip: "192.0.2.11", path: .direct, canSniff: false), .allow(.listed))
        XCTAssertEqual(p.decideLookup(name: "example.net", path: .direct), .allow(.unlisted))
        XCTAssertEqual(p.decideLookup(name: "example.com", path: .direct), .allow(.listed))
        p.closed = SiteList(text: "ads.example\n")
        p.deniedApps = ["com.example.Game"]
        XCTAssertEqual(p.decide(host: "pixel.ads.example", ip: "192.0.2.35", path: .direct, canSniff: false), .block)
        XCTAssertEqual(p.decide(host: "pixel.ads.example", ip: "192.0.2.35", path: .tunnel, canSniff: false), .block)
        XCTAssertEqual(p.decide(host: "example.net", ip: "192.0.2.10", path: .direct, canSniff: false, deniedApp: true), .block)
        XCTAssertEqual(p.decideLookup(name: "example.net", path: .direct, deniedApp: true), .block)
        var black = blocklist
        let closing = black.decide(host: "example.net", ip: "192.0.2.10", path: .direct, canSniff: false)
        black.listWaits = true
        XCTAssertEqual(black.decide(host: "example.net", ip: "192.0.2.10", path: .direct, canSniff: false), closing)
        XCTAssertEqual(closing, .block)
    }

    func testTheTunnelsOwnConnectionPassesEvenIfItsAddressIsClosed() {
        var p = blocklist
        p.closed = SiteList(text: "203.0.113.0/24")
        XCTAssertEqual(p.decide(host: nil, ip: "203.0.113.10", path: .transport, canSniff: false), .allow(.transport))
    }

    /// Always Blocked: closed whatever the way and the mode, the secure connection's too; the local
    /// network stays open. A connection that names no site yet waits for its first bytes; one behind
    /// a hidden name, or with none, is closed only if every name its address was looked up for is.
    func testClosedAddressesAreClosedEverywhere() {
        for mode in [Policy.ListMode.allowlist, .blocklist] {
            var p = Policy(mode: .enforce, listMode: mode, list: SiteList(text: "ads.example\n"), blockList: SiteList(text: "x.example\n"))
            p.closed = SiteList(text: "ads.example\n.xyz\n198.51.100.0/24")
            for path in [Policy.Path.direct, .tunnel] {
                XCTAssertEqual(p.decide(host: "pixel.ads.example", ip: "192.0.2.35", path: path, canSniff: false), .block)
                XCTAssertEqual(p.decide(host: "site.xyz", ip: "192.0.2.36", path: path, canSniff: false), .block, "a zone")
                XCTAssertEqual(p.decide(host: nil, ip: "198.51.100.7", path: path, canSniff: false), .block)
                XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.37", path: path, canSniff: true), .wait)
                // A shared address whose names looked up lately are all closed: the site of this
                // connection may be another one, which its first bytes tell.
                XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.41", path: path, canSniff: true, lookedUp: ["ads.example"]), .wait)
                XCTAssertEqual(p.decide(host: nil, ip: "192.0.2.38", path: path, canSniff: false, lookedUp: ["ads.example"]), .block)
            }
            XCTAssertNotEqual(p.decide(host: nil, ip: "192.0.2.39", path: .tunnel, canSniff: false,
                                       lookedUp: ["ads.example", "news.example"]), .block, "an address shared with a site not closed")
            XCTAssertEqual(p.decide(host: nil, ip: "192.168.1.10", path: .direct, canSniff: false), .allow(.local))
            XCTAssertTrue(p.closes(host: "ads.example", ip: nil))
            XCTAssertFalse(p.closes(host: "example.org", ip: "192.0.2.1"))
        }
        // Nothing closed: a connection into the tunnel is let on at once, its bytes unread.
        let open = Policy(mode: .enforce, listMode: .allowlist)
        XCTAssertEqual(open.decide(host: nil, ip: "192.0.2.37", path: .tunnel, canSniff: true), .allow(.tunnel))
    }

    /// With the white list port 53 is a lookup only to the system's name servers and the local
    /// network: to another server it is a connection like any other, judged by its address.
    func testWithTheWhiteListOnlyTheSystemsServersAreAskedByName() {
        let policy = Policy(mode: .enforce, list: SiteList(text: "example.com\n198.51.100.0/24\n"))
        XCTAssertTrue(policy.isLookup(server: "192.168.1.1", systemServer: false))
        XCTAssertTrue(policy.isLookup(server: "198.51.100.53", systemServer: true))
        XCTAssertFalse(policy.isLookup(server: "203.0.113.5", systemServer: false))
        // Judged by its address, it goes out directly only if the list has it.
        XCTAssertEqual(policy.decide(host: nil, ip: "203.0.113.5", path: .direct, dns: true, canSniff: false), .block)
        XCTAssertEqual(policy.decide(host: nil, ip: "198.51.100.7", path: .direct, dns: true, canSniff: false), .allow(.listed))
    }

    /// With the black list any server is asked by name, but one on the list: that is judged by its address.
    func testWithTheBlackListAListedServerIsJudgedByItsAddress() {
        var p = Policy(mode: .enforce, listMode: .blocklist)
        p.blockList = SiteList(text: "203.0.113.0/24\n")
        XCTAssertTrue(p.isLookup(server: "198.51.100.7", systemServer: false))
        XCTAssertFalse(p.isLookup(server: "203.0.113.5", systemServer: true))
        XCTAssertEqual(p.decide(host: nil, ip: "203.0.113.5", path: .direct, dns: true, canSniff: false), .block)
    }
}
