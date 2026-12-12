// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

/// The proxies of the system's settings (`ProxySettings`) and a program's first message to one
/// (`ProxyRequest`).
final class ProxySettingsTests: XCTestCase {
    func testOnlyThoseSwitchedOn() {
        let s = ProxySettings.parse([
            "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890,
            "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": 7890,
            "SOCKSEnable": 0, "SOCKSProxy": "127.0.0.1", "SOCKSPort": 7891,
            "FTPEnable": 1, "FTPProxy": "", "FTPPort": 21,
            "RTSPEnable": 1, "RTSPProxy": "10.0.0.2", "RTSPPort": 0,
            "GopherEnable": 1, "GopherProxy": "Router.LAN", "GopherPort": 70,
        ], liveInterfaces: [])
        XCTAssertEqual(s.pairs, [ProxyPair(host: "127.0.0.1", port: "7890"), ProxyPair(host: "router.lan", port: "70")])
        XCTAssertFalse(s.autoConfig)
    }

    func testAutomaticSetup() {
        XCTAssertTrue(ProxySettings.parse(["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://x/p.pac"], liveInterfaces: []).autoConfig)
        XCTAssertTrue(ProxySettings.parse(["ProxyAutoDiscoveryEnable": NSNumber(value: 1)], liveInterfaces: []).autoConfig)
        let none = ProxySettings.parse([:], liveInterfaces: [])
        XCTAssertTrue(none.pairs.isEmpty && !none.autoConfig)
    }

    /// A network's own settings count only while its interface is up.
    func testScopedOnlyForLiveInterfaces() {
        let values: [String: Any] = ["__SCOPED__": [
            "en0": ["SOCKSEnable": 1, "SOCKSProxy": "192.168.1.5", "SOCKSPort": 1080],
            "en7": ["HTTPEnable": 1, "HTTPProxy": "192.168.9.9", "HTTPPort": 3128],
        ]]
        XCTAssertEqual(ProxySettings.parse(values, liveInterfaces: ["en0"]).pairs, [ProxyPair(host: "192.168.1.5", port: "1080")])
        XCTAssertEqual(ProxySettings.parse(values, liveInterfaces: []).pairs, [])
    }

    func testAllOfThem() {
        var values: [String: Any] = [:]
        var scoped: [String: Any] = [:]
        for i in 0..<5 {
            scoped["en\(i)"] = ["HTTPEnable": 1, "HTTPProxy": "10.0.0.\(i)", "HTTPPort": 3128,
                                "HTTPSEnable": 1, "HTTPSProxy": "10.0.1.\(i)", "HTTPSPort": 3128]
        }
        values["__SCOPED__"] = scoped
        let s = ProxySettings.parse(values, liveInterfaces: Set((0..<5).map { "en\($0)" }))
        XCTAssertEqual(s.pairs.count, 10, "every network's own")
        XCTAssertEqual(s, ProxySettings.parse(values, liveInterfaces: Set((0..<5).map { "en\($0)" })), "the same settings, the same order")
    }
}

final class ProxyRequestTests: XCTestCase {
    private func read(_ s: String, proxy: Set<String> = ["127.0.0.1"]) -> ProxyRequest {
        ProxyRequest.read(Data(s.utf8), stage: .first, proxy: proxy)
    }

    func testConnect() {
        let request = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        XCTAssertEqual(read(request), .target(host: "example.com", port: "443", length: request.utf8.count, connect: true))
        let v4 = "CONNECT 203.0.113.34:443 HTTP/1.1\r\n\r\n", v6 = "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n"
        XCTAssertEqual(read(v4), .target(host: "203.0.113.34", port: "443", length: v4.utf8.count, connect: true))
        XCTAssertEqual(read(v6), .target(host: "2001:db8::1", port: "8443", length: v6.utf8.count, connect: true))
        XCTAssertEqual(read("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com"), .more, "its headers whole first")
        XCTAssertEqual(read("CONNECT example.com HTTP/1.1\r\n\r\n"), .malformed, "no port")
        // Against the grammar: a bare LF, two Hosts, a length with chunks.
        XCTAssertEqual(read("GET http://a.example/ HTTP/1.1\nHost: a.example\r\n\r\n"), .malformed)
        XCTAssertEqual(read("GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"), .malformed)
        XCTAssertEqual(read("POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"), .malformed)
        // Any scheme, by its authority.
        XCTAssertEqual(read("GET ws://chat.example/socket HTTP/1.1\r\n\r\n"), .target(host: "chat.example", port: "80", length: 41, connect: false))
        XCTAssertEqual(read("GET gopher://g.example:70/ HTTP/1.1\r\n\r\n"), .target(host: "g.example", port: "70", length: 39, connect: false))
        // The site's bytes right behind it: the request's own length.
        let ahead = "CONNECT a.example:443 HTTP/1.1\r\n\r\n"
        XCTAssertEqual(ProxyRequest.read(Data(ahead.utf8) + Data([0x16, 0x03, 0x01]), stage: .first),
                       .target(host: "a.example", port: "443", length: ahead.utf8.count, connect: true))
        // A header byte that is no text counts as one byte, not as the three of its stand-in.
        let odd = Data("CONNECT a.example:443 HTTP/1.1\r\nX: ".utf8) + Data([0xFF]) + Data("\r\n\r\n".utf8)
        XCTAssertEqual(ProxyRequest.read(odd, stage: .first), .target(host: "a.example", port: "443", length: odd.count, connect: true))
        XCTAssertEqual(read("CONNECT  a.example:443 HTTP/1.1\r\n\r\n"),
                       .target(host: "a.example", port: "443", length: 35, connect: true), "named past two spaces too")
    }

    func testPlainHTTP() {
        let get = "GET http://Example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
        XCTAssertEqual(read(get), .target(host: "example.com", port: "80", length: get.utf8.count, connect: false))
        let user = "GET http://user:pw@example.com:8080/ HTTP/1.1\r\n\r\n"
        XCTAssertEqual(read(user), .target(host: "example.com", port: "8080", length: user.utf8.count, connect: false))
    }

    /// A path: the device's own, unless its Host names a site out there.
    func testPathByHost() {
        XCTAssertEqual(read("GET /ui HTTP/1.1\r\n\r\n"), .device)
        XCTAssertEqual(read("GET /ui HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n\r\n"), .device)
        XCTAssertEqual(read("GET / HTTP/1.1\r\nHost: router\r\n\r\n"), .device)
        XCTAssertEqual(read("GET / HTTP/1.1\r\nHost: printer.local\r\n\r\n"), .device)
        let out = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        XCTAssertEqual(read(out), .target(host: "example.com", port: "80", length: out.utf8.count, connect: false))
        XCTAssertEqual(read("GET / HTTP/1.1\r\nHost: example.com\r\n"), .more)
    }

    func testTLSIsTheDevice() {
        XCTAssertEqual(ProxyRequest.read(Data([0x16, 0x03, 0x01, 0x02, 0x00]), stage: .first), .device)
        XCTAssertEqual(ProxyRequest.read(Data([0x16]), stage: .first), .more)
    }

    func testSOCKS5() {
        // Greeting with two methods, the login, then CONNECT by name.
        XCTAssertEqual(ProxyRequest.read(Data([0x05, 0x02, 0x00, 0x02]), stage: .first), .skip(4, then: .socks5))
        XCTAssertEqual(ProxyRequest.read(Data([0x05, 0x02, 0x00]), stage: .first), .more)
        let login: [UInt8] = [0x01, 0x03] + Array("bob".utf8) + [0x04] + Array("pass".utf8)
        XCTAssertEqual(ProxyRequest.read(Data(login), stage: .socks5), .skip(login.count, then: .socks5))
        let name: [UInt8] = [0x05, 0x01, 0x00, 0x03, 11] + Array("Example.COM".utf8) + [0x01, 0xBB]
        XCTAssertEqual(ProxyRequest.read(Data(name), stage: .socks5), .target(host: "example.com", port: "443", length: name.count, connect: true))
        let v4: [UInt8] = [0x05, 0x01, 0x00, 0x01, 203, 0, 113, 34, 0x00, 0x50]
        XCTAssertEqual(ProxyRequest.read(Data(v4), stage: .socks5), .target(host: "203.0.113.34", port: "80", length: 10, connect: true))
        let v6: [UInt8] = [0x05, 0x01, 0x00, 0x04, 0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [1, 0x01, 0xBB]
        XCTAssertEqual(ProxyRequest.read(Data(v6), stage: .socks5), .target(host: "2001:db8::1", port: "443", length: 22, connect: true))
        XCTAssertEqual(ProxyRequest.read(Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), stage: .socks5), .udp)
        XCTAssertEqual(ProxyRequest.read(Data([0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 80]), stage: .socks5), .bind)
        XCTAssertEqual(ProxyRequest.read(Data([0x05, 0x01, 0x00, 0x03, 11, 0x65]), stage: .socks5), .more)
        XCTAssertEqual(ProxyRequest.read(Data([0x05, 0x01, 0x00, 0x09, 0]), stage: .socks5), .malformed)
    }

    func testSOCKS4() {
        let v4: [UInt8] = [0x04, 0x01, 0x01, 0xBB, 203, 0, 113, 34] + Array("me".utf8) + [0]
        XCTAssertEqual(ProxyRequest.read(Data(v4), stage: .first), .target(host: "203.0.113.34", port: "443", length: v4.count, connect: true))
        let a: [UInt8] = [0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0] + Array("example.com".utf8) + [0]
        XCTAssertEqual(ProxyRequest.read(Data(a), stage: .first), .target(host: "example.com", port: "80", length: a.count, connect: true))
        XCTAssertEqual(ProxyRequest.read(Data([0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0, 0x65]), stage: .first), .more)
        XCTAssertEqual(ProxyRequest.read(Data([0x04, 0x02, 0x00, 0x50, 1, 2, 3, 4, 0]), stage: .first), .bind)
    }

    func testGarbage() {
        XCTAssertEqual(ProxyRequest.read(Data([0x00, 0xFF, 0x13, 0x37]), stage: .first), .unreadable)
        XCTAssertEqual(read("hello world\r\n"), .unreadable)
        XCTAssertEqual(read("GET / HTTP/1.1"), .more)
        XCTAssertEqual(ProxyRequest.read(Data(repeating: 0x41, count: ProxyRequest.most + 10), stage: .first), .unreadable, "no more than 8 KB")
        XCTAssertEqual(ProxyRequest.read(Data(), stage: .first), .more)
    }

    func testLocalPlaces() {
        for host in ["localhost", "router", "printer.local", "192.168.1.1", "127.0.0.1", "::1", "fe80::1", "a.localhost", "router.lan", "nas.home.arpa", "Printer.Local."] {
            XCTAssertTrue(ProxyRequest.isLocal(host), host)
        }
        // A number alone is an address to the system, not a name of the local network.
        for host in ["example.com", "203.0.113.34", "2001:db8::1", "3405803810", "0xcb007122"] {
            XCTAssertFalse(ProxyRequest.isLocal(host), host)
        }
    }

    func testMappedAddresses() {
        XCTAssertEqual(IPv6.mapped("::ffff:127.0.0.1"), "127.0.0.1")
        XCTAssertEqual(IPv6.mapped("::ffff:192.168.1.1"), "192.168.1.1")
        XCTAssertNil(IPv6.mapped("::1"))
        XCTAssertNil(IPv6.mapped("2001:db8::1"))
        XCTAssertNil(IPv6.mapped("127.0.0.1"))
    }
}

/// A connection to a proxy of the local network or of this device: a way to the internet, closed to
/// a program without access to it; anything else there stays open.
final class ProxyPolicyTests: XCTestCase {
    func testTheProxyClosedWithoutAccess() {
        for listMode in [Policy.ListMode.allowlist, .blocklist] {
            let p = Policy(mode: .enforce, listMode: listMode)
            XCTAssertEqual(p.decide(host: nil, ip: "127.0.0.1", path: .tunnel, canSniff: false, deniedApp: true, proxy: true), .block)
            XCTAssertEqual(p.decide(host: nil, ip: "192.168.1.5", path: .direct, canSniff: false, deniedApp: true, proxy: true), .block)
            XCTAssertEqual(p.decide(host: nil, ip: "127.0.0.1", path: .tunnel, canSniff: false, proxy: true), .allow(.proxy))
            XCTAssertEqual(p.decide(host: nil, ip: "192.168.1.9", path: .direct, canSniff: false, deniedApp: true), .allow(.local),
                           "a printer, the router's page")
        }
        XCTAssertEqual(Policy(mode: .off, listMode: .allowlist).decide(host: nil, ip: "127.0.0.1", path: .tunnel, canSniff: false,
                                                                       deniedApp: true, proxy: true), .allow(.off))
    }

    /// The site through another device's proxy, judged as a direct connection.
    func testTheSiteAsDirect() {
        let white = Policy(mode: .enforce, listMode: .allowlist, list: SiteList(text: "bank.example"))
        XCTAssertEqual(white.decide(host: "other.example", ip: nil, path: .direct, canSniff: false), .block)
        XCTAssertEqual(white.decide(host: "bank.example", ip: nil, path: .direct, canSniff: false), .allow(.listed))
        XCTAssertEqual(white.decide(host: nil, ip: nil, path: .direct, canSniff: false), .block, "nothing to name it by")
        let black = Policy(mode: .enforce, listMode: .blocklist, blockList: SiteList(text: "blocked.example"))
        XCTAssertEqual(black.decide(host: "blocked.example", ip: nil, path: .direct, canSniff: false), .block)
        XCTAssertEqual(black.decide(host: "other.example", ip: nil, path: .direct, canSniff: false), .allow(.unlisted))
        XCTAssertEqual(black.decide(host: "blocked.example", ip: nil, path: .tunnel, canSniff: false), .allow(.tunnel))
    }

    func testTheEventTellsTheProxy() {
        var a = FilterEvent(time: Date(), host: "x.example", ip: nil, port: "443", app: "com.example", blocked: true)
        let b = a
        a.viaProxy = "device"
        XCTAssertNotEqual(a.why, b.why)
        var c = a
        c.viaProxy = "program"
        c.proxyOwner = "com.example.proxy"
        XCTAssertNotEqual(a.why, c.why)
        let plain = #"{"time":0,"host":"x.example","blocked":true,"count":1}"#
        XCTAssertNil(try JSONDecoder().decode(FilterEvent.self, from: Data(plain.utf8)).viaProxy)
    }
}
