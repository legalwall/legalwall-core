// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// The client's connection to the place of another program's is paired with it by the TLS
/// ClientHello random too (`FilterState.relayed`, `differs`, `isOwnConnection`): a client that
/// carries a connection directly relays its bytes as they are, while its own connection to its
/// server, under the site's name and at the site's address, has a ClientHello of its own.
/// Also what confirms a white list route (`FilterState.wasCarried`) and the names a carry marks
/// (`FilterProvider.markNames`).
final class HelloPairingTests: FilterTestCase {
    private var state: FilterState { .shared }
    private let t0 = Date()

    /// An address no other test uses (IPv6, documentation range).
    private func address() -> String {
        let b = withUnsafeBytes(of: UUID().uuid) { Array($0) }
        return "2001:db8:" + stride(from: 0, to: 12, by: 2).map { String(Int(b[$0]) << 8 | Int(b[$0 + 1]), radix: 16) }.joined(separator: ":")
    }

    private func name() -> String { "hello-\(UUID().uuidString.lowercased()).example" }

    private func random() -> Data { Data((0..<32).map { _ in UInt8.random(in: 0...255) }) }

    /// The start of a ClientHello: the record's header, the handshake's, the version, the random,
    /// and some of the rest.
    private func clientHello(_ random: Data, recordLength: Int = 512) -> Data {
        var bytes: [UInt8] = [0x16, 0x03, 0x01, UInt8(recordLength >> 8), UInt8(recordLength & 0xFF)]
        bytes += [0x01, 0x00, 0x01, 0xFC, 0x03, 0x03]
        bytes += random
        bytes += [UInt8](repeating: 0x20, count: 40)
        return Data(bytes)
    }

    /// A ClientHello naming `name`, with this random, and the extension of an encrypted one
    /// (`ech`): as browsers send it with no key to encrypt with (GREASE), or a real one.
    private func namedHello(_ name: String, random: Data, ech: Bool) -> Data {
        func be16(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)] }
        let n = Array(name.utf8)
        let entry: [UInt8] = [0x00] + be16(n.count) + n
        var exts: [UInt8] = be16(0x0000) + be16(entry.count + 2) + be16(entry.count) + entry
        let echBody: [UInt8] = [0x00, 0x00, 0x01, 0x00, 0x01, 0x2a, 0x00, 0x00, 0x00, 0x02, 0x11, 0x22]
        if ech { exts += be16(0xfe0d) + be16(echBody.count) + echBody }
        var body: [UInt8] = [0x03, 0x03] + random
        body += [0x00] + be16(2) + [0x13, 0x01] + [0x01, 0x00]
        body += be16(exts.count) + exts
        let hs: [UInt8] = [0x01, 0x00] + be16(body.count) + body
        return Data([0x16, 0x03, 0x01] + be16(hs.count) + hs)
    }

    private func into(_ ip: String?, host: String? = nil, hello: Data? = nil, read: Bool = false, flow: UUID = UUID(),
                      at seconds: TimeInterval) -> UUID {
        state.wentIntoTunnel(ip, port: "443", udp: false, host: host, hello: hello, read: read || hello != nil, flow: flow,
                             now: t0.addingTimeInterval(seconds))
        return flow
    }

    private func own(_ site: String?, _ ip: String?, _ hello: Data, found: FilterState.Carrier? = nil, at seconds: TimeInterval) -> Bool {
        state.isOwnConnection(host: site, address: ip, port: "443", hello: hello, found: found, now: t0.addingTimeInterval(seconds))
    }

    // MARK: The random

    func testRandomReadFromTheClientHello() {
        let r = random()
        XCTAssertEqual(TLSRecord.helloRandom(clientHello(r)), r)
    }

    func testNoRandomWithoutAWholeEnoughClientHello() {
        let r = random()
        let hello = clientHello(r)
        XCTAssertNil(TLSRecord.helloRandom(hello.prefix(42)), "cut before the random's end")
        XCTAssertNil(TLSRecord.helloRandom(clientHello(r, recordLength: 20)), "a ClientHello cut into tiny records")
        var notHandshake = hello
        notHandshake[0] = 0x17
        XCTAssertNil(TLSRecord.helloRandom(notHandshake))
        var serverHello = hello
        serverHello[5] = 0x02
        XCTAssertNil(TLSRecord.helloRandom(serverHello), "not a ClientHello")
        XCTAssertNil(TLSRecord.helloRandom(Data("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)))
    }

    // MARK: Pairing

    /// The server's name and address are a site's too. The browser's connection went into the
    /// tunnel; the client's own one to its server has a ClientHello of its own and carries none of them.
    func testTheClientsOwnConnectionAtTheSitesNameAndAddressCarriesNothing() {
        let ip = address(), site = name(), browser = random(), own = random()
        let flow = into(ip, host: site, hello: browser, at: 0)
        let now = t0.addingTimeInterval(0.2)
        XCTAssertNil(state.carrier(host: site, address: ip, port: "443", hello: own, now: now))
        XCTAssertNil(state.claim(host: site, address: ip, port: "443", udp: false, hello: own, now: now))
        XCTAssertNil(state.relayed(hello: own, now: now))
        XCTAssertTrue(self.own(site, ip, own, at: 0.2))
        // The browser's own bytes, relayed by the client: that connection.
        XCTAssertFalse(self.own(site, ip, browser, at: 0.2))
        XCTAssertEqual(state.relayed(hello: browser, now: now)?.flow, flow)
    }

    /// A borrowed name (a mask) before the server is known: the site's own connection elsewhere had
    /// another ClientHello.
    func testABorrowedNameIsntTheSitesConnection() {
        let site = name(), browser = random(), own = random()
        _ = into(address(), host: site, hello: browser, at: 0)
        let now = t0.addingTimeInterval(0.1)
        XCTAssertNil(state.carrier(host: site, hello: own, now: now))
        XCTAssertNotNil(state.carrier(host: site, hello: browser, now: now))
    }

    /// Either random unknown (no TLS, a ClientHello in tiny records, the program's bytes not read):
    /// paired by the name and the address alone.
    func testAnUnknownRandomPairsAsBefore() {
        let ip = address(), site = name()
        let flow = into(ip, host: site, at: 0)
        let now = t0.addingTimeInterval(0.1)
        XCTAssertFalse(own(site, ip, random(), at: 0.1))
        XCTAssertEqual(state.claim(host: site, address: ip, port: "443", udp: false, hello: random(), now: now)?.flow, flow)
        let other = name()
        let known = into(address(), host: other, hello: random(), at: 0)
        XCTAssertEqual(state.claim(host: other, address: nil, port: "443", udp: false, hello: nil, now: now)?.flow, known)
    }

    /// The connection found at the client's start, gone from the queues since: as it was then. Its
    /// bytes gone on unread, it may be the one; with a ClientHello of its own, or yet to send one, not.
    func testTheConnectionFoundAtTheStartCountsAsItWas() {
        var found = FilterState.Carrier(at: t0, flow: UUID(), key: FilterState.routeKey(address(), port: "443", udp: false))
        XCTAssertFalse(own(name(), address(), random(), found: found, at: 0.1), "its bytes went on unread")
        found.awaitsHello = true
        XCTAssertTrue(own(name(), address(), random(), found: found, at: 0.1))
        found.awaitsHello = false
        found.hello = random()
        XCTAssertTrue(own(name(), address(), random(), found: found, at: 0.1))
    }

    func testOneUnknownAmongThemMayBeTheOne() {
        let ip = address(), site = name()
        _ = into(ip, host: site, hello: random(), at: 0)
        let unknown = into(ip, host: site, at: 0.05)
        let now = t0.addingTimeInterval(0.1)
        let mine = random()
        XCTAssertFalse(own(site, ip, mine, at: 0.1))
        XCTAssertEqual(state.claim(host: site, address: ip, port: "443", udp: false, hello: mine, now: now)?.flow, unknown)
    }

    /// Two connections of the browser to the site: the client's relays one of them, which it takes,
    /// whatever their order.
    func testTheRandomTellsWhichConnection() {
        let ip = address(), site = name(), first = random(), second = random()
        let a = into(ip, host: site, hello: first, at: 0)
        _ = into(ip, host: site, hello: second, at: 0.01)
        XCTAssertEqual(state.claim(host: site, address: ip, port: "443", udp: false, hello: first, now: t0.addingTimeInterval(0.1))?.flow, a,
                       "not the newest, the one whose bytes it relays")
    }

    /// The random comes with the program's first bytes, after its start: added to its record.
    func testTheRandomAddedAtTheFirstBytes() {
        let ip = address(), site = name(), browser = random()
        let flow = into(ip, at: 0)
        _ = into(ip, host: site, hello: browser, flow: flow, at: 0.05)
        let key = FilterState.routeKey(ip, port: "443", udp: false)
        state.intoTunnelLock.withLock {
            XCTAssertEqual(state.intoTunnel[key]?.count, 1)
            XCTAssertEqual(state.intoTunnel[key]?.first?.hello, browser)
            XCTAssertEqual(state.intoTunnelHosts[site]?.first?.hello, browser)
        }
        XCTAssertTrue(own(site, ip, random(), at: 0.1))
    }

    // MARK: Pairing by the random alone

    /// More connections of a page to one site than the queues keep: the one the client relays was
    /// pushed out of both, and is still known by its random, not taken for the client's own connection.
    func testATrueCarryPushedOutOfTheQueuesIsKnownByItsRandom() {
        let ip = address(), site = name()
        let flows = (0..<12).map { i in into(ip, at: Double(i) * 0.001) }
        let randoms = (0..<12).map { _ in random() }
        for i in 0..<12 { _ = into(ip, host: site, hello: randoms[i], flow: flows[i], at: 0.05 + Double(i) * 0.001) }
        state.intoTunnelLock.withLock {
            XCTAssertFalse(state.intoTunnelHosts[site]?.contains { $0.flow == flows[0] } ?? false, "out of the queue by name")
            XCTAssertFalse(state.intoTunnel[FilterState.routeKey(ip, port: "443", udp: false)]?.contains { $0.flow == flows[0] } ?? false)
        }
        XCTAssertFalse(own(site, ip, randoms[0], at: 0.2))
        XCTAssertEqual(state.relayed(hello: randoms[0], now: t0.addingTimeInterval(0.2))?.flow, flows[0])
    }

    /// The program sent its ClientHello more than the window after it opened (a preconnection): its
    /// record is old by its start, its random fresh from the moment it was read.
    func testFirstBytesLongAfterTheStartStillPair() {
        let ip = address(), site = name(), a = UUID(), b = UUID(), ra = random(), rb = random()
        _ = into(ip, flow: a, at: 0)
        _ = into(ip, flow: b, at: 9)
        _ = into(ip, host: site, hello: rb, flow: b, at: 9.01)
        _ = into(ip, host: site, hello: ra, flow: a, at: 11)
        XCTAssertFalse(own(site, ip, ra, at: 11.1))
        XCTAssertEqual(state.relayed(hello: ra, now: t0.addingTimeInterval(11.1))?.flow, a)
        XCTAssertNil(state.relayed(hello: ra, now: t0.addingTimeInterval(21.1)), "the window from the moment it was read")
    }

    /// A connection whose first bytes are to be read and haven't come (a browser's connection just
    /// opened) relays nothing yet: the client's own connection there is its own. Once they went on
    /// unread (a ClientHello in tiny records), it may be the one.
    func testAConnectionYetToSendItsClientHelloIsntTheOne() {
        let ip = address(), site = name(), a = UUID(), b = UUID(), mine = random()
        _ = into(ip, flow: a, at: 0)
        _ = into(ip, host: site, hello: random(), flow: a, at: 0.01)
        _ = into(ip, flow: b, at: 0.1)
        XCTAssertFalse(own(site, ip, mine, at: 0.12), "not read, not to be read: it may be")
        state.awaitHello(b, address: ip, port: "443", udp: false, host: nil)
        XCTAssertTrue(own(site, ip, mine, at: 0.12))
        XCTAssertNil(state.claim(host: site, address: ip, port: "443", udp: false, hello: mine, now: t0.addingTimeInterval(0.12)),
                     "paired with neither")
        _ = into(ip, read: true, flow: b, at: 0.2)
        XCTAssertFalse(own(site, ip, mine, at: 0.25), "its bytes went on unread")
    }

    /// The queue full: first out go those whose ClientHello was read (kept by the random) or is yet
    /// to come; one whose bytes went on unread stays, a client may be relaying it.
    func testTheQueueKeepsConnectionsReadByNoOne() {
        let ip = address(), site = name()
        let unread = into(ip, host: site, at: 0)
        for i in 1...10 { _ = into(ip, host: site, hello: random(), at: Double(i) * 0.01) }
        state.intoTunnelLock.withLock {
            XCTAssertEqual(state.intoTunnelHosts[site]?.count, FilterState.carriersPerKey)
            XCTAssertTrue(state.intoTunnelHosts[site]?.contains { $0.flow == unread } ?? false)
        }
        XCTAssertFalse(own(site, ip, random(), at: 0.2))
    }

    /// ClientHellos lost to the bound of their table lately: no connection is taken for the client's
    /// own until they would have gone anyway.
    func testNothingIsOwnWhileHellosWereLost() {
        let ip = address(), site = name()
        _ = into(ip, host: site, hello: random(), at: 0)
        XCTAssertTrue(own(site, ip, random(), at: 0.1))
        state.intoTunnelLock.withLock { state.helloOverflowAt = t0 }
        defer { state.intoTunnelLock.withLock { state.helloOverflowAt = .distantPast } }
        XCTAssertFalse(own(site, ip, random(), at: 0.1))
        XCTAssertTrue(own(site, ip, random(), at: FilterState.carrierWindow + 0.1))
    }

    // MARK: What a carry marks

    /// Browsers carry the extension of an encrypted name with the site's own (GREASE): the
    /// carry marks that name, which the program's connection has too. A front's name (a real ECH),
    /// where the program's connection had another, marks the program's name when the connection is
    /// known by its random, else none (the address).
    func testTheNamesACarryMarks() {
        let site = name(), r = random()
        let grease = namedHello(site, random: r, ech: true)
        XCTAssertTrue(HostSniffer.hidesName(in: grease))
        XCTAssertEqual(TLSRecord.helloRandom(grease), r)
        let program = FilterState.Carrier(at: t0, host: site)
        XCTAssertEqual(FilterProvider.markNames(site, grease, carrying: program, exact: false), [site])
        XCTAssertEqual(FilterProvider.markNames(site, grease, carrying: nil, exact: false), [site])
        let front = namedHello("front.example", random: r, ech: true)
        XCTAssertEqual(FilterProvider.markNames("front.example", front, carrying: program, exact: true), [site])
        XCTAssertEqual(FilterProvider.markNames("front.example", front, carrying: program, exact: false), [])
        let plain = namedHello(site, random: r, ech: false)
        XCTAssertEqual(FilterProvider.markNames(site, plain, carrying: FilterState.Carrier(at: t0, host: name()), exact: false), [site])
        XCTAssertEqual(FilterProvider.markNames(nil, plain, carrying: program, exact: true), [])
    }

    /// A white list site a browser opens, dialled by the client by its name at another address: the
    /// name marks it, not the client's address. Another site's carry at the same CDN address
    /// confirms only its own name.
    func testAGreaseCarryConfirmsTheSiteByName() {
        let pendingAt = address(), clientAt = address(), site = name(), other = name()
        let grease = namedHello(site, random: random(), ech: true)
        state.carriedDirectly(clientAt, port: "443", udp: false, hosts: FilterProvider.markNames(site, grease, carrying: nil, exact: false), now: t0.addingTimeInterval(0.1))
        XCTAssertTrue(state.wasCarried(pendingAt, port: "443", udp: false, host: site, since: t0))
        let edge = address()
        state.carriedDirectly(edge, port: "443", udp: false, hosts: FilterProvider.markNames(other, namedHello(other, random: random(), ech: true),
                                                                                             carrying: nil, exact: false), now: t0.addingTimeInterval(0.1))
        XCTAssertFalse(state.wasCarried(edge, port: "443", udp: false, host: name(), since: t0), "a site sent through the server at the edge")
    }

    // MARK: Lookups, and the client's own UDP

    /// A lookup to a DNS port never goes into the queue: otherwise the client's own lookups to the
    /// same resolver, sent directly from a socket of no address, would be taken for its carry by the
    /// resolver's address and dropped.
    func testLookupsDontWaitForTheirCarrier() {
        XCTAssertFalse(FilterProvider.queuesIntoTunnel(port: "53"))
        XCTAssertFalse(FilterProvider.queuesIntoTunnel(port: "853"))
        XCTAssertTrue(FilterProvider.queuesIntoTunnel(port: "443"))
        XCTAssertTrue(FilterProvider.queuesIntoTunnel(port: "5353"))
    }

    /// The client reaching an address as its server by any port: its UDP to a web port there may be
    /// its own transport, never known as a server there.
    func testAServerOfTheClientAtAnAddressByAnyPort() {
        let ip = address(), program = "com.example.client.\(UUID().uuidString)"
        XCTAssertFalse(state.holdsTransport(program: program, ip))
        state.sawTCPTransport(program: program, ip, port: "8443")
        XCTAssertTrue(state.holdsTransport(program: program, ip))
        XCTAssertFalse(state.holdsTransport(program: "com.example.other", ip))
        XCTAssertFalse(state.holdsTransport(program: program, address()))
        XCTAssertFalse(state.isServer(program: program, ip, port: "443", udp: true))
    }

    /// A new server of the client: what the route check learned of its routes goes, the same server
    /// again keeps it.
    func testANewServerForgetsTheRoutes() {
        let program = "com.example.client.\(UUID().uuidString)", ip = address(), keys = [name()]
        state.sawTCPTransport(program: program, ip, port: "9443")
        state.markViaServer(keys)
        XCTAssertTrue(state.knownViaServer(keys))
        state.sawTCPTransport(program: program, ip, port: "9443")
        XCTAssertTrue(state.knownViaServer(keys), "the same server")
        state.sawTCPTransport(program: program, address(), port: "9443")
        XCTAssertFalse(state.knownViaServer(keys), "another server")
    }

    /// "Uses its own DNS" only where the hidden name is what blocks: not a site or an address the
    /// black list names, nor a program without access, nor the white list.
    func testOnlyTheHiddenNameBlocksForOwnDNS() {
        var policy = Policy(mode: .enforce, listMode: .blocklist, blockList: SiteList(text: "blocked.example\n203.0.113.0/24"))
        XCTAssertTrue(FilterProvider.hiddenNameBlocks(policy, host: "site.example", ip: "198.51.100.7", path: .direct, denied: false))
        XCTAssertFalse(FilterProvider.hiddenNameBlocks(policy, host: "www.blocked.example", ip: "198.51.100.7", path: .direct,
                                                       denied: false))
        XCTAssertFalse(FilterProvider.hiddenNameBlocks(policy, host: "site.example", ip: "203.0.113.9", path: .direct, denied: false))
        XCTAssertFalse(FilterProvider.hiddenNameBlocks(policy, host: "site.example", ip: "198.51.100.7", path: .direct, denied: true))
        policy.listMode = .allowlist
        XCTAssertFalse(FilterProvider.hiddenNameBlocks(policy, host: "site.example", ip: "198.51.100.7", path: .direct, denied: false))
    }

    // MARK: What confirms a route

    /// A carried connection that named its site confirms that site only: another site behind the
    /// same CDN address, sent through the server, isn't confirmed by it.
    func testANamedCarryConfirmsItsSiteOnly() {
        let edge = address(), a = name(), b = name()
        state.carriedDirectly(edge, port: "443", udp: false, hosts: [a], now: t0.addingTimeInterval(0.1))
        XCTAssertTrue(state.wasCarried(edge, port: "443", udp: false, host: a, since: t0))
        XCTAssertFalse(state.wasCarried(edge, port: "443", udp: false, host: b, since: t0), "the other site at the edge")
        XCTAssertTrue(state.wasCarried(nil, port: "443", udp: false, host: a, since: t0), "by name, with no address")
        // One that named none (a port the client's bytes aren't read on): by the address, for any.
        let plain = address()
        state.carriedDirectly(plain, port: "993", udp: false, now: t0.addingTimeInterval(0.1))
        XCTAssertTrue(state.wasCarried(plain, port: "993", udp: false, host: b, since: t0))
    }
}
