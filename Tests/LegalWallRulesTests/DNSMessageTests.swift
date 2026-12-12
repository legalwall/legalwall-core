// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

final class DNSMessageTests: XCTestCase {
    func testNameAndAddressesThroughACNAME() {
        let m = DNSMessage(Samples.dnsResponse())
        XCTAssertEqual(m?.id, 0x1234)
        XCTAssertEqual(m?.isResponse, true)
        XCTAssertEqual(m?.name, "www.example.org")
        XCTAssertEqual(m?.addresses, ["192.0.2.34", "2001:db8::1"])
        XCTAssertEqual(m?.aliases, ["cdn.example.net"])
    }

    /// A record of a name off the chain from the name asked counts for nothing: neither its
    /// address nor the name its CNAME leads to.
    func testRecordsOffTheChainAreLeftOut() {
        var b: [UInt8] = [0, 7, 0x81, 0x80, 0, 1, 0, 4, 0, 0, 0, 0]
        b += Samples.label("listed"); b += Samples.label("ru"); b += [0, 0, 1, 0, 1]
        // Out of order: the chain's A first, then its CNAME; then an A and a CNAME of other names.
        func name(_ s: String) -> [UInt8] { s.split(separator: ".").flatMap { Samples.label(String($0)) } + [0] }
        b += name("edge.listed.ru") + [0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]
        let target = name("edge.listed.ru")
        b += [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(target.count)] + target
        b += name("other.org") + [0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]
        let elsewhere = name("web.other.org")
        b += name("other.org") + [0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(elsewhere.count)] + elsewhere
        let m = DNSMessage(Data(b))
        XCTAssertEqual(m?.name, "listed.ru")
        XCTAssertEqual(m?.aliases, ["edge.listed.ru"])
        XCTAssertEqual(m?.addresses, ["198.51.100.7"])
    }

    func testACNAMELoopEnds() {
        var b: [UInt8] = [0, 8, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]
        b += Samples.label("a"); b += Samples.label("ru"); b += [0, 0, 1, 0, 1]
        func name(_ s: String) -> [UInt8] { s.split(separator: ".").flatMap { Samples.label(String($0)) } + [0] }
        b += [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(name("b.ru").count)] + name("b.ru")
        b += name("b.ru") + [0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(name("a.ru").count)] + name("a.ru")
        XCTAssertEqual(DNSMessage(Data(b))?.aliases, ["b.ru"])
    }

    func testAQueryHasANameAndNoAddresses() {
        let m = DNSMessage(Samples.dnsQuery("example"))
        XCTAssertEqual(m?.isResponse, false)
        XCTAssertEqual(m?.name, "example")
        XCTAssertEqual(m?.addresses, [])
    }

    func testGarbageIsNotAMessage() {
        XCTAssertNil(DNSMessage(Data([1, 2, 3])))
        XCTAssertNil(DNSMessage(Data([0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0])))
    }

    /// Compression pointers that point at each other end, not loop.
    func testALoopOfPointersEnds() {
        var b: [UInt8] = [0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]
        b += [0xC0, 14, 0xC0, 12, 0, 1, 0, 1]
        XCTAssertNil(DNSMessage.readName(b, 12))
        XCTAssertNil(DNSMessage(Data(b))?.name)
    }

    /// Only a plain question is taken for a lookup: an answer, another kind of message, several
    /// questions or records riding along are not.
    func testOnlyAPlainQuestionIsAQuery() {
        XCTAssertEqual(DNSMessage(Samples.dnsQuery("example.com"))?.isQuery, true)
        XCTAssertEqual(DNSMessage(Samples.dnsResponse())?.isQuery, false)
        var update = [UInt8](Samples.dnsQuery("example.com"))
        update[2] = 0x28                                     // opcode 5, UPDATE
        XCTAssertEqual(DNSMessage(Data(update))?.isQuery, false)
        var two = [UInt8](Samples.dnsQuery("example.com"))
        two[5] = 2
        two += Samples.label("other") + Samples.label("net") + [0, 0, 1, 0, 1]
        XCTAssertEqual(DNSMessage(Data(two))?.name, "example.com")
        XCTAssertEqual(DNSMessage(Data(two))?.isQuery, false)
        var answered = [UInt8](Samples.dnsQuery("example.com"))
        answered[7] = 1
        XCTAssertEqual(DNSMessage(Data(answered))?.isQuery, false)
        // EDNS (one OPT record among the additional ones) is a plain question still.
        var edns = [UInt8](Samples.dnsQuery("example.com"))
        edns[11] = 1
        edns += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]
        XCTAssertEqual(DNSMessage(Data(edns))?.isQuery, true)
    }
}
