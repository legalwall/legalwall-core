// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

final class SiteListTests: XCTestCase {
    func testDomainsWithSubdomainsInAnyNotation() {
        let list = SiteList(text: """
            # comment
            example.com
            .example.org
            *.example.net
            domain:example.edu   # trailing comment
            full:example.info
            not a domain
            """)
        XCTAssertEqual(list.domains, ["example.com", "example.org", "example.net", "example.edu", "example.info"])
        XCTAssertTrue(list.contains(host: "example.com"))
        XCTAssertTrue(list.contains(host: "mail.example.com"))
        XCTAssertTrue(list.contains(host: "a.b.c.example.org."))
        XCTAssertTrue(list.contains(host: "WWW.EXAMPLE.NET"))
        XCTAssertFalse(list.contains(host: "notexample.com"))
        XCTAssertFalse(list.contains(host: "example.com.attacker.test"))
        XCTAssertFalse(list.contains(host: "com"))
    }

    func testEntriesAsTheFilterReadsThem() {
        XCTAssertEqual(SiteList.entries(in: "# list\n*.EXAMPLE.com\nexample.com\ndomain:example.org # comment\nexample,net\n203.0.113.0/24\n"),
                       ["example.com", "example.org", "203.0.113.0/24"])
        XCTAssertEqual(SiteList.entry("  Full:Mail.Example.COM "), "mail.example.com")
        XCTAssertNil(SiteList.entry("example,net"))
        XCTAssertNil(SiteList.entry("# only a comment"))
    }

    /// One reading for typing, import and subscriptions: entries parted by new lines, spaces, tabs,
    /// commas and semicolons in any mix.
    func testEntriesPartedAnyWay() {
        let parted = ["a.test\nb.test", "a.test b.test", "a.test,b.test", "a.test, b.test", "a.test;b.test", "a.test\tb.test",
                      "a.test ,\r\n b.test"]
        for text in parted {
            XCTAssertEqual(SiteList.entries(in: text), ["a.test", "b.test"], text)
            XCTAssertEqual(SiteList(text: text).domains, ["a.test", "b.test"], text)
        }
        XCTAssertEqual(SiteList.entries(in: "a.test # b.test, c.test\n! [Adblock] https://filters.example/\nd.test"), ["a.test", "d.test"])
    }

    /// An ad blocker's rules for a page's look name where they apply, not sites to close.
    func testRulesForAPagesLookHaveNoEntries() {
        let text = "a.test##.banner\nb.test,c.test#@#.ad\nd.test#?#div:has(.x)\ne.test#$#body { x }\nf.test#%#//js\n##.generic\ng.test ## a comment\nh.test"
        XCTAssertEqual(SiteList.entries(in: text), ["g.test", "h.test"])
    }

    func testEntriesInTheNotationsOfOtherLists() {
        let cases: [(String, String?)] = [
            ("https://www.Example.com/watch?v=1", "www.example.com"),
            ("http://user:pw@example.com:8080/x#y", "example.com"),
            ("example.com/path", "example.com"),
            ("example.com:443", "example.com"),
            ("example.com.", "example.com"),
            ("\"example.com\"", "example.com"),
            ("'+.example.com'", "example.com"),
            ("«example.com»", "example.com"),
            ("||ads.example.com^$third-party", "ads.example.com"),
            ("||example.com/", "example.com"),
            ("||example.com/ads/", nil),
            ("||example.com/pagead/*", nil),
            ("|https://example.com^", "example.com"),
            ("|https://example.com/|", "example.com"),
            ("|https://example.com/ads|", nil),
            ("example.com/go?u=https://other.example", "example.com"),
            ("@@||example.com^", nil),
            ("http://203.0.113.7:8080/path", "203.0.113.7"),
            ("http://[2001:db8::1]:443/", "2001:db8::1"),
            ("user@example.com", nil),
            ("server=/example.com/192.0.2.53", nil),
            ("DOMAIN-SUFFIX", nil),
        ]
        for (word, entry) in cases { XCTAssertEqual(SiteList.entry(Substring(word)), entry, word) }
        XCTAssertEqual(SiteList.entries(in: "payload:\n  - DOMAIN-SUFFIX,example.org,PROXY\n  - IP-CIDR,203.0.113.0/24,no-resolve"),
                       ["example.org", "203.0.113.0/24"])
    }

    /// Hosts files point names to "this computer" or to nowhere: those addresses aren't entries.
    func testAddressesThatAreNoSite() {
        XCTAssertEqual(SiteList.entries(in: "0.0.0.0 ads.example.com\n127.0.0.1 localhost\n::1 localhost\n:: x\n127.0.0.0/8"),
                       ["ads.example.com"])
        XCTAssertEqual(SiteList.entry("10.0.0.0/8"), "10.0.0.0/8")
        XCTAssertEqual(SiteList.entry("192.0.2.1"), "192.0.2.1")
    }

    /// A wrong address is no entry at all: neither a name nor another address.
    func testWrongAddresses() {
        for word in ["192.0.2.400", "+192.0.2.1", "192.0.+2.1", "192.0.2", "192.0.2.1.5"] {
            XCTAssertNil(SiteList.entry(Substring(word)), word)
        }
        XCTAssertNil(IPv4.parse("+192.0.2.1"))
        XCTAssertNil(IPv4.parse("1.2.3.-0"))
        XCTAssertEqual(IPv4.parse("1.2.3.004"), 0x0102_0304)
        XCTAssertEqual(SiteList.entry("4.example"), "4.example")
        XCTAssertEqual(SiteList.entry("1.2.3.example"), "1.2.3.example")
    }

    func testRangesWiderThanASiteAreNotEntries() {
        XCTAssertNil(SiteList.entry("0.0.0.0/0"))
        XCTAssertNil(SiteList.entry("128.0.0.0/1"))
        XCTAssertNil(SiteList.entry("::/0"))
        XCTAssertNil(SiteList.entry("2000::/3"))
        XCTAssertEqual(SiteList.entry("10.0.0.0/8"), "10.0.0.0/8")
        XCTAssertEqual(SiteList.entry("2001:db8::/32"), "2001:db8::/32")
        XCTAssertFalse(SiteList(text: "0.0.0.0/0\n").contains(ip: "192.0.2.1"))
    }

    /// A name in its own script is kept as connections name it (IDNA), and shown in its script.
    func testNamesInTheirOwnScript() {
        XCTAssertEqual(SiteList.entry("ПРИМЕР.РФ"), "xn--e1afmkfd.xn--p1ai")
        XCTAssertEqual(SiteList.entry("https://почта.пример.рф/путь"), "xn--80a1acny.xn--e1afmkfd.xn--p1ai")
        XCTAssertEqual(SiteList.entry("bücher.example"), "xn--bcher-kva.example")
        XCTAssertTrue(SiteList(text: "пример.рф").contains(host: "www.xn--e1afmkfd.xn--p1ai"))
        XCTAssertTrue(SiteList(text: "пример.рф").contains(host: "www.Пример.рф"), "a proxy's request names it in its script")
        XCTAssertEqual(SiteList.readable("xn--80a1acny.xn--e1afmkfd.xn--p1ai"), "почта.пример.рф")
        XCTAssertEqual(SiteList.readable("example.com"), "example.com")
        XCTAssertEqual(SiteList.readable("xn--zz"), "xn--zz", "not Punycode: left as it is")
        for label in ["пример", "bücher", "münchen", "例え", "ドメイン名例", "ab-cd-ё"] {
            XCTAssertEqual(Punycode.encode(label).flatMap(Punycode.decode), label)
        }
    }

    /// A name copied from a page may carry invisible marks (of direction, a zero-width space, a
    /// soft hyphen): left out, not encoded into the name unseen.
    func testInvisibleMarksAreNoPartOfAName() {
        XCTAssertEqual(SiteList.entry("example.com\u{200E}"), "example.com")
        XCTAssertEqual(SiteList.entry("\u{FEFF}exam\u{00AD}ple.com"), "example.com")
        XCTAssertEqual(SiteList.entry("при\u{200B}мер.рф"), "xn--e1afmkfd.xn--p1ai")
        XCTAssertTrue(SiteList(text: "example.com\u{2060}\n").contains(host: "example.com"))
    }

    func testIPv4NetworksMergedAndSearched() {
        let list = SiteList(text: "203.0.113.0/25\n203.0.113.128/25\n198.51.100.7\n10.0.0.0/8\n0.0.0.0/33\n")
        XCTAssertTrue(list.contains(ip: "203.0.113.200"))
        XCTAssertTrue(list.contains(ip: "198.51.100.7"))
        XCTAssertFalse(list.contains(ip: "198.51.100.8"))
        XCTAssertTrue(list.contains(ip: "10.255.255.255"))
        XCTAssertFalse(list.contains(ip: "11.0.0.0"))
        XCTAssertFalse(list.contains(ip: "not an ip"))
    }

    func testIPv6Networks() {
        let list = SiteList(text: "2001:db8::/32\n3fff:1::1\n")
        XCTAssertTrue(list.contains(ip: "2001:db8:1234::5"))
        XCTAssertFalse(list.contains(ip: "2001:db9::1"))
        XCTAssertTrue(list.contains(ip: "3fff:1::1"))
        XCTAssertFalse(list.contains(ip: "3fff:1::2"))
    }

    func testIPv6NetworksMergedAndSearched() {
        // Overlapping and touching networks become one range; the search finds each edge.
        let list = SiteList(text: "2001:db8:1::/48 2001:db8::/48 2001:db8::5 3fff:1::/32 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 3fff:2::1")
        XCTAssertEqual(list.count, 4)
        for inside in ["2001:db8::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff", "3fff:1:ffff::", "3fff:2::1",
                       "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"] {
            XCTAssertTrue(list.contains(ip: inside), inside)
        }
        for outside in ["2001:db8:2::", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:2::", "3fff:2::2", "::2"] {
            XCTAssertFalse(list.contains(ip: outside), outside)
        }
        // A merged range that isn't one network comes back as the fewest that cover it.
        XCTAssertEqual(list.networks.map { "\($0.address)/\($0.prefix)" },
                       ["2001:db8::/47", "3fff:1::/32", "3fff:2::1/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"])
        let odd = SiteList(text: "3fff:1::/32 3fff:2::/32")
        XCTAssertEqual(odd.networks.map { "\($0.address)/\($0.prefix)" }, ["3fff:1::/32", "3fff:2::/32"])
        XCTAssertEqual(SiteList(text: "3fff::/32 3fff:1::/32").networks.map { "\($0.address)/\($0.prefix)" }, ["3fff::/31"])
        XCTAssertEqual(list, SiteList(text: "2001:db8::/47 3fff:1::/32 3fff:2::1 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"))
    }

    func testAddressesAsNetworksForSystemRules() {
        let list = SiteList(text: "example.com 203.0.113.7 198.51.100.0/24 198.51.101.0/24 10.0.0.1/8 192.0.2.4/30 192.0.2.8/31 2001:db8::/32 2001:db8::1 2001:db8::/32")
        let networks = list.networks.map { "\($0.address)/\($0.prefix)" }
        // An IPv6 address inside a listed network needs no rule of its own.
        XCTAssertEqual(networks, ["10.0.0.0/8", "192.0.2.4/30", "192.0.2.8/31", "198.51.100.0/23", "203.0.113.7/32",
                                  "2001:db8::/32"])
        // A merged range that isn't one network comes back as the fewest that cover it.
        let odd = SiteList(text: "192.0.2.1 192.0.2.2/31 192.0.2.4/30")
        XCTAssertEqual(odd.networks.map { "\($0.address)/\($0.prefix)" }, ["192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/30"])
        XCTAssertTrue(SiteList(text: "example.com").networks.isEmpty)
    }

    /// A zone: one label marked as a zone by a dot, "*.", "+." or "domain:" before it, every site in
    /// it; a bare word stays no entry, and an address is no zone.
    func testZones() {
        XCTAssertEqual(SiteList.entry(".ru"), ".ru")
        XCTAssertEqual(SiteList.entry("*.RU"), ".ru")
        XCTAssertEqual(SiteList.entry("domain:su"), ".su")
        XCTAssertEqual(SiteList.entry(".рф"), ".xn--p1ai")
        XCTAssertNil(SiteList.entry("ru"), "a bare word")
        XCTAssertNil(SiteList.entry("full:ru"), "an exact name of one label")
        XCTAssertNil(SiteList.entry(".1"))
        XCTAssertNil(SiteList.entry(".r"))
        let list = SiteList(text: ".ru\n.рф\nexample.com")
        XCTAssertTrue(list.contains(host: "example.ru"))
        XCTAssertTrue(list.contains(host: "a.b.ru"))
        XCTAssertTrue(list.contains(host: "xn--e1afmkfd.xn--p1ai"))
        XCTAssertFalse(list.contains(host: "ru.example.org"))
        XCTAssertFalse(list.contains(host: "example.rus"))
        XCTAssertTrue(list.hasNames)
        XCTAssertEqual(list.count, 3)
        XCTAssertEqual(SiteList.entries(in: ".ru *.ru .рф"), [".ru", ".xn--p1ai"])
        XCTAssertEqual(SiteList.readable(".xn--p1ai"), ".рф")
    }

    /// An exception takes a site and its subdomains off a wider entry; the nearest name decides.
    func testExceptions() {
        let list = SiteList(text: ".ru\nexample.com\n!shop.example.com\n!example.ru\nnews.example.ru\n!пример.рф .рф")
        for host in ["other.ru", "example.com", "www.example.com", "news.example.ru", "a.news.example.ru", "notexample.ru"] {
            XCTAssertTrue(list.contains(host: host), host)
        }
        for host in ["example.ru", "www.example.ru", "WWW.Example.RU.", "shop.example.com", "a.shop.example.com", "xn--e1afmkfd.xn--p1ai"] {
            XCTAssertFalse(list.contains(host: host), host)
        }
        XCTAssertEqual(list.count, 7)
        XCTAssertFalse(list.isEmpty)
        XCTAssertNotEqual(list, SiteList(text: ".ru example.com news.example.ru .рф"))
        // Exceptions alone put nothing on a list.
        let alone = SiteList(text: "!example.com")
        XCTAssertTrue(alone.isEmpty)
        XCTAssertFalse(alone.hasNames)
        XCTAssertEqual(alone.count, 1)
    }

    /// The same name on the list and an exception: the first stands, the user's own before a
    /// subscription's.
    func testTheFirstOfASiteAndItsExceptionStands() {
        XCTAssertFalse(SiteList(text: "!example.com\nexample.com").contains(host: "example.com"))
        XCTAssertTrue(SiteList(text: "example.com\n!example.com").contains(host: "www.example.com"))
        var config = FilterConfig()
        config.listText = "example.ru"
        config.linkListText = ".ru\n!example.ru\n!example.su\n.su"
        XCTAssertTrue(config.policy().list.contains(host: "example.ru"))
        XCTAssertFalse(config.policy().list.contains(host: "example.su"))
        config.listText = "!other.ru"
        config.linkListText = ".ru\nother.ru"
        XCTAssertFalse(config.policy().list.contains(host: "other.ru"))
    }

    func testExceptionsAsEntries() {
        XCTAssertEqual(SiteList.entries(in: "!example.com\n!*.Example.ORG, !.ru # why\na.test !b.test\n!c.test d.test\n\t!пример.рф"),
                       ["!example.com", "!example.org", "!.ru", "a.test", "!b.test", "!c.test", "d.test", "!xn--e1afmkfd.xn--p1ai"])
        XCTAssertEqual(SiteList.readable("!xn--e1afmkfd.xn--p1ai"), "!пример.рф")
        XCTAssertEqual(SiteList.entries(in: SiteList.entries(in: "!example.com\n.ru").joined(separator: "\n")), ["!example.com", ".ru"])
        for word in ["!", "!!example.com", "!203.0.113.7", "!203.0.113.0/24", "!2001:db8::1", "!example", "!https://example.com",
                     "!example.com/path", "!||example.com^", "!@@||example.com^", "!+example.com", "!*"] {
            XCTAssertNil(SiteList.entry(Substring(word)), word)
        }
        XCTAssertEqual(SiteList.opposite("example.com"), "!example.com")
        XCTAssertEqual(SiteList.opposite("!example.com"), "example.com")
        XCTAssertEqual(SiteList.opposite(".ru"), "!.ru")
        XCTAssertNil(SiteList.opposite("203.0.113.0/24"))
        XCTAssertNil(SiteList.opposite("2001:db8::/32"))
    }

    /// The comments of ad-blocking lists stay comments, whatever they name.
    func testCommentsOfAdBlockingListsAreNoExceptions() {
        for line in ["! example.com", "!Title: example.com", "!||example.com^", "!https://example.com/list.txt", "!#include example.com",
                     "!example.com is gone", "!+ example.com", "!---------", "!##.example.com", "!"] {
            XCTAssertEqual(SiteList.entries(in: line + "\nnext.test"), ["next.test"], line)
        }
    }

    /// Rules: an exception is judged as any site off the list, in each list.
    func testExceptionsInTheRules() {
        func decide(_ p: Policy, _ host: String, _ path: Policy.Path = .direct) -> Policy.Decision {
            p.decide(host: host, ip: "203.0.113.9", path: path, canSniff: false)
        }
        let list = SiteList(text: ".ru\n!example.ru")
        let white = Policy(mode: .enforce, listMode: .allowlist, list: list)
        XCTAssertEqual(decide(white, "other.ru"), .allow(.listed))
        XCTAssertEqual(decide(white, "www.example.ru"), .block)
        XCTAssertEqual(decide(white, "www.example.ru", .tunnel), .allow(.tunnel))
        XCTAssertEqual(white.decideLookup(name: "example.ru", path: .direct), .block)
        let black = Policy(mode: .enforce, listMode: .blocklist, blockList: list)
        XCTAssertEqual(decide(black, "other.ru"), .block)
        XCTAssertEqual(decide(black, "example.ru"), .allow(.unlisted))
        let closed = Policy(mode: .enforce, listMode: .blocklist, closed: list)
        XCTAssertEqual(decide(closed, "other.ru", .tunnel), .block)
        XCTAssertEqual(decide(closed, "example.ru", .tunnel), .allow(.unlisted))
    }
}
