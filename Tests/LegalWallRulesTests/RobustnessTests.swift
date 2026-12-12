// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

/// Every parser reads bytes and text from the network and from files the filter doesn't control:
/// anything, cut off anywhere, is read to an answer or to nil, and never past its end.
final class RobustnessTests: XCTestCase {
    /// The same bytes on every run: a failure can be reproduced.
    struct Seeded: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {            // SplitMix64
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    var random = Seeded(state: 0x4C57_2026)

    func bytes(_ count: Int) -> [UInt8] { (0..<count).map { _ in UInt8.random(in: 0...255, using: &random) } }

    /// Every prefix of a valid message, and the message with one byte changed at every place.
    func damaged(_ valid: Data) -> [Data] {
        var all = (0..<valid.count).map { valid.prefix($0) }
        for i in valid.indices {
            var copy = valid
            copy[i] ^= 0xFF
            all.append(copy)
        }
        return all
    }

    func testDNSMessages() {
        for sample in damaged(Samples.dnsResponse()) + damaged(Samples.dnsQuery("www.example.com")) {
            if let m = DNSMessage(sample) {
                XCTAssertLessThanOrEqual(m.addresses.count, 16)
            }
        }
        for _ in 0..<5_000 {
            let b = bytes(Int.random(in: 0...600, using: &random))
            _ = DNSMessage(Data(b))
            if !b.isEmpty { _ = DNSMessage.readName(b, Int.random(in: 0..<b.count, using: &random)) }
        }
    }

    /// A header that claims more records than there are bytes.
    func testDNSCountsThatLie() {
        var b: [UInt8] = [0, 1, 0x81, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        b += Samples.label("example") + [0, 0, 1, 0, 1]
        // Counts of 65 535 records over none: read to the end of the bytes, no more.
        let m = DNSMessage(Data(b))
        XCTAssertTrue(m?.addresses.isEmpty ?? true, "no record made up of the counts")
    }

    func testFirstBytes() {
        let http = Data("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
        for sample in damaged(Samples.clientHello("www.example.com")) + damaged(http) {
            _ = HostSniffer.host(in: sample)
            _ = HostSniffer.needsMore(sample)
        }
        for _ in 0..<5_000 {
            var b = bytes(Int.random(in: 0...700, using: &random))
            // Half of them look like TLS handshakes, to get past the first check.
            if b.count > 5, Bool.random(using: &random) { b[0] = 0x16; b[1] = 0x03; b[5] = 0x01 }
            _ = HostSniffer.host(in: Data(b))
            _ = HostSniffer.needsMore(Data(b))
        }
    }

    /// A server name is taken only as a name: no control characters, no spaces, no path.
    func testFirstBytesNameOnlyNames() {
        for name in ["a b.example", "a/b.example", "a\u{0}b.example", String(repeating: "a", count: 300)] {
            XCTAssertNil(HostSniffer.host(in: Samples.clientHello(name)), name)
        }
    }

    /// A word of a list made of 200 000 prefixes is read at once, to no entry. The bound is loose:
    /// tests run side by side, on slow machines and in debug builds.
    func testLongWordOfPrefixes() {
        let started = Date()
        XCTAssertNil(SiteList.entry(Substring(String(repeating: ".", count: 200_000))))
        XCTAssertNil(SiteList.entry(Substring(String(repeating: "*.", count: 100_000))))
        XCTAssertEqual(SiteList.entry("domain:full:*..example.com"), "example.com")
        XCTAssertEqual(SiteList.entry("*.рф"), ".xn--p1ai")
        XCTAssertLessThan(Date().timeIntervalSince(started), 20)
    }

    func testListText() {
        let alphabet = Array("abcxyz0129.-_:/*|^@#;, \t\r\n[]%пример€\u{0}\u{FEFF}")
        for _ in 0..<2_000 {
            let text = String((0..<Int.random(in: 0...200, using: &random)).map { _ in alphabet.randomElement(using: &random)! })
            let list = SiteList(text: text)
            for entry in SiteList.entries(in: text) { XCTAssertNotNil(SiteList.entry(Substring(entry)), entry) }
            _ = list.contains(host: text)
            _ = list.contains(ip: text)
        }
    }

    func testPunycode() {
        let alphabet = Array("abz09-xn--пример例")
        for _ in 0..<5_000 {
            let label = String((0..<Int.random(in: 0...70, using: &random)).map { _ in alphabet.randomElement(using: &random)! })
            _ = Punycode.decode(label)
            if let code = Punycode.encode(label) { XCTAssertEqual(Punycode.decode(code), label) }
        }
        XCTAssertNil(Punycode.decode("999999999999999999999"), "a number past the code points")
        // Digits chosen to sum to just under Int.max: the code point itself would overflow (RFC 3492, 6.4).
        XCTAssertNil(Punycode.decode("1x767205604493046e"), "a code point made to overflow")
        XCTAssertEqual(SiteList.readable("xn--1x767205604493046e.com"), "xn--1x767205604493046e.com", "shown as it is")
    }

    func testReverseAddresses() {
        let alphabet = Array("0123456789abcdef.in-addr.arpaip6")
        for _ in 0..<5_000 {
            let name = String((0..<Int.random(in: 0...90, using: &random)).map { _ in alphabet.randomElement(using: &random)! })
            if let found = Policy.reverseAddress(name) { XCTAssertTrue(IPv4.parse(found.ip) != nil || IPv6.parse(found.ip) != nil, name) }
        }
    }
}
