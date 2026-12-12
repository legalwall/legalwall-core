// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules

/// The site's name in a connection's first bytes: TLS's server name, or HTTP's Host.
final class HostSnifferTests: XCTestCase {
    func testTLSServerName() {
        XCTAssertEqual(HostSniffer.host(in: Samples.clientHello("www.Example.com")), "www.example.com")
        XCTAssertNil(HostSniffer.host(in: Samples.clientHello("www.example.com").prefix(40)), "cut off")
    }

    /// A ClientHello split into several records, as some programs send it for its name not to be read.
    func testTLSServerNameAcrossRecords() {
        let hello = [UInt8](Samples.clientHello("www.example.com"))
        let message = Array(hello[5...])
        for size in [1, 7, 50] {
            let records = stride(from: 0, to: message.count, by: size).flatMap { start -> [UInt8] in
                let chunk = message[start..<min(message.count, start + size)]
                return [0x16, 0x03, 0x01] + Samples.be16(chunk.count) + chunk
            }
            XCTAssertEqual(HostSniffer.host(in: Data(records)), "www.example.com", "records of \(size)")
            XCTAssertFalse(HostSniffer.needsMore(Data(records)), "whole, in records of \(size)")
            XCTAssertTrue(HostSniffer.needsMore(Data(records.prefix(records.count / 2))), "half, in records of \(size)")
        }
        // Another record after the first part: the rest of the message never comes.
        let cut = [0x16, 0x03, 0x01] + Samples.be16(20) + message.prefix(20) + [0x17, 0x03, 0x03, 0x00, 0x01, 0x00]
        XCTAssertFalse(HostSniffer.needsMore(Data(cut)))
        XCTAssertNil(HostSniffer.host(in: Data(cut)))
        XCTAssertFalse(HostSniffer.needsMore(Data([0x16, 0x03, 0x01, 0x00, 0x00])), "an empty record: no TLS")
    }

    func testHTTPHost() {
        XCTAssertEqual(HostSniffer.host(in: Data("GET / HTTP/1.1\r\nHost: Example.org:8080\r\nAccept: */*\r\n\r\n".utf8)), "example.org")
        XCTAssertEqual(HostSniffer.host(in: Data("GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n".utf8)), "2001:db8::1")
        XCTAssertNil(HostSniffer.host(in: Data("GET / HTTP/1.1\r\nHost: a b.example\r\n\r\n".utf8)))
        XCTAssertNil(HostSniffer.host(in: Data("POST / HTTP/1.1\r\nAccept: */*\r\n\r\nHost: body.example\r\n".utf8)), "not in the body")
        XCTAssertNil(HostSniffer.host(in: Data("hello".utf8)))
    }

    /// An encrypted ClientHello: its server name may be the name of whoever serves the site.
    func testAHiddenNameIsNoticed() {
        let hidden = Samples.clientHello("front.example", encrypted: true)
        XCTAssertTrue(HostSniffer.hidesName(in: hidden))
        XCTAssertEqual(HostSniffer.host(in: hidden), "front.example")
        XCTAssertFalse(HostSniffer.hidesName(in: Samples.clientHello("example.org")))
        XCTAssertFalse(HostSniffer.hidesName(in: Data("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)))
    }

    func testWhetherMoreBytesCanNameTheSite() {
        let hello = Samples.clientHello("example.org")
        XCTAssertTrue(HostSniffer.needsMore(hello.prefix(40)), "a ClientHello cut off")
        XCTAssertFalse(HostSniffer.needsMore(hello), "whole")
        XCTAssertTrue(HostSniffer.needsMore(Data("GET / HTTP/1.1\r\nAccept: */*\r\n".utf8)), "headers not ended")
        XCTAssertFalse(HostSniffer.needsMore(Data("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n".utf8)), "ended without a Host")
        XCTAssertFalse(HostSniffer.needsMore(Data("SSH-2.0-Example_1.0\r\n".utf8)), "neither TLS nor HTTP")
        XCTAssertFalse(HostSniffer.needsMore(Data("CAP LS 302\r\nNICK user\r\n".utf8)), "a command in capitals, waiting for the server")
        XCTAssertFalse(HostSniffer.needsMore(Data("GET /\r\n".utf8)), "HTTP/0.9: no headers to come")
        XCTAssertTrue(HostSniffer.needsMore(Data("GET /index.html HTTP/1.0\r\n".utf8)), "HTTP/1.0, headers to come")
        XCTAssertTrue(HostSniffer.needsMore(Data("GET /index.ht".utf8)), "its first line not ended")
        XCTAssertFalse(HostSniffer.needsMore(Data()))
    }
}

/// Messages built byte by byte, as they come over the network.
enum Samples {
    static func be16(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)] }

    /// A minimal TLS 1.2 ClientHello for `name`, with one cipher suite and the SNI extension.
    /// With `encrypted`, an Encrypted Client Hello extension after the SNI.
    static func clientHello(_ name: String, encrypted: Bool = false) -> Data {
        let n = Array(name.utf8)
        let sniEntry: [UInt8] = [0x00] + be16(n.count) + n
        let sniExt: [UInt8] = be16(0x0000) + be16(sniEntry.count + 2) + be16(sniEntry.count) + sniEntry
        let other: [UInt8] = be16(0x000b) + be16(2) + [0x01, 0x00]                    // ec_point_formats
        // Outer, a cipher suite, a configuration id, no key, a payload of two bytes.
        let echBody: [UInt8] = [0x00, 0x00, 0x01, 0x00, 0x01, 0x2a, 0x00, 0x00, 0x00, 0x02, 0x11, 0x22]
        let ech: [UInt8] = encrypted ? be16(0xfe0d) + be16(echBody.count) + echBody : []
        let exts = other + sniExt + ech
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 7, count: 32)          // version, random
        body += [0x00] + be16(2) + [0x13, 0x01] + [0x01, 0x00]                       // session id, suites, compression
        body += be16(exts.count) + exts
        let hs: [UInt8] = [0x01] + [0x00] + be16(body.count) + body
        return Data([0x16, 0x03, 0x01] + be16(hs.count) + hs)
    }

    static func label(_ s: String) -> [UInt8] { [UInt8(s.utf8.count)] + Array(s.utf8) }

    /// A response for "www.Example.org": a CNAME to "cdn.example.net", then an A and an AAAA for it,
    /// names compressed the way servers do.
    static func dnsResponse() -> Data {
        var b: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0]
        b += label("www"); b += label("Example"); b += label("org"); b += [0, 0, 1, 0, 1]
        // CNAME: its name is a pointer to the question (offset 12).
        var cname: [UInt8] = label("cdn"); cname += label("example"); cname += label("net"); cname += [0]
        let cnameAt = UInt8(b.count + 12)
        b += [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(cname.count)]; b += cname
        b += [0xC0, cnameAt, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 34]
        b += [0xC0, cnameAt, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]
        b += [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        return Data(b)
    }

    /// A query for `name`, type A.
    static func dnsQuery(_ name: String, id: UInt16 = 0xabcd) -> Data {
        var q: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for part in name.split(separator: ".") { q += label(String(part)) }
        q += [0, 0, 1, 0, 1]
        return Data(q)
    }
}
