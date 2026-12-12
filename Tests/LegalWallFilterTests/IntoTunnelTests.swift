// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// Other programs' connections into the tunnel, and the client's direct connections that carry
/// them (`FilterState.claim`): each paired once, by the name first, never with one the filter
/// closed, never across protocols, and only within the window. The state is shared by all tests:
/// each takes addresses and names of its own, and its own clock (`now:`).
final class IntoTunnelTests: FilterTestCase {
    private var state: FilterState { .shared }
    private let t0 = Date()

    /// An address no other test uses (IPv6, documentation range).
    private func address() -> String {
        let b = withUnsafeBytes(of: UUID().uuid) { Array($0) }
        return "2001:db8:" + stride(from: 0, to: 12, by: 2).map { String(Int(b[$0]) << 8 | Int(b[$0 + 1]), radix: 16) }.joined(separator: ":")
    }

    private func name() -> String { "site-\(UUID().uuidString.lowercased()).example" }

    private func into(_ ip: String?, _ port: String = "443", udp: Bool = false, host: String? = nil, at seconds: TimeInterval) -> UUID {
        let flow = UUID()
        state.wentIntoTunnel(ip, port: port, udp: udp, host: host, flow: flow, now: t0.addingTimeInterval(seconds))
        return flow
    }

    private func claim(_ ip: String?, _ port: String = "443", udp: Bool = false, host: String? = nil,
                       at seconds: TimeInterval) -> FilterState.Carrier? {
        state.claim(host: host, address: ip, port: port, udp: udp, now: t0.addingTimeInterval(seconds))
    }

    /// Three connections to one address, three of the client's: all three paired, each once.
    func testEachOfParallelConnectionsPaired() {
        let ip = address()
        let flows = [into(ip, at: 0), into(ip, at: 0.01), into(ip, at: 0.02)]
        let paired = (0..<3).compactMap { claim(ip, at: 0.1 + Double($0) * 0.01)?.flow }
        XCTAssertEqual(Set(paired), Set(flows))
        XCTAssertEqual(paired.count, 3)
        let fourth = claim(ip, at: 0.2)
        XCTAssertNotNil(fourth, "the fact stays, for judging")
        XCTAssertNil(fourth?.flow, "nothing left to mark")
    }

    /// A connection the client sent through its server stays unpaired: the newer ones are taken
    /// first, not it.
    func testNewestUnpairedFirst() {
        let ip = address()
        let viaServer = into(ip, at: 0)
        let first = into(ip, at: 5)
        XCTAssertEqual(claim(ip, at: 5.05)?.flow, first)
        let second = into(ip, at: 6)
        XCTAssertEqual(claim(ip, at: 6.05)?.flow, second)
        XCTAssertEqual(claim(ip, at: 6.1)?.flow, viaServer, "only once nothing newer waits")
    }

    /// A connection the filter closed (a program without access to the internet) is out of the
    /// queue: the client's direct connection is the browser's, older as it is.
    func testClosedConnectionNotPaired() {
        let ip = address()
        let browser = into(ip, at: 0)
        let denied = into(ip, at: 0.5)
        state.forget(denied, address: ip, port: "443", udp: false, host: nil)
        XCTAssertEqual(state.carrier(ip, port: "443", udp: false, now: t0.addingTimeInterval(1))?.flow, browser)
        XCTAssertEqual(claim(ip, at: 1)?.flow, browser)
        XCTAssertEqual(claim(ip, at: 1.1)?.flow, nil)
        XCTAssertNotEqual(claim(ip, at: 1.2)?.flow, denied)
    }

    func testForgottenByAddressLeavesTheNameToo() {
        let ip = address(), site = name()
        let flow = into(ip, host: site, at: 0)
        state.forget(flow, address: ip, port: "443", udp: false, host: nil)
        XCTAssertNil(state.carrier(host: site, now: t0.addingTimeInterval(0.1)))
        XCTAssertNil(claim(nil, host: site, at: 0.1))
    }

    /// QUIC left in the queue (the client lets no UDP through) isn't paired with the browser's TCP
    /// to the same address and port.
    func testProtocolsDontMix() {
        let ip = address(), site = name()
        let quic = into(ip, udp: true, host: site, at: 0)
        XCTAssertNil(state.carrier(ip, port: "443", udp: false, now: t0.addingTimeInterval(0.1)))
        XCTAssertNil(claim(ip, at: 0.1))
        XCTAssertNil(claim(ip, host: site, at: 0.1)?.flow, "nor by the name")
        XCTAssertEqual(claim(ip, udp: true, at: 0.2)?.flow, quic)
    }

    /// Two sites at one address: their names tell which connection the client sends directly.
    func testOneAddressTwoNames() {
        let ip = address(), a = name(), b = name()
        let toA = into(ip, host: a, at: 0)
        let toB = into(ip, host: b, at: 0.1)
        XCTAssertTrue(state.ambiguous(ip, port: "443", udp: false, now: t0.addingTimeInterval(0.2)))
        XCTAssertEqual(claim(ip, host: a, at: 0.2)?.flow, toA, "the older one, by its name")
        XCTAssertFalse(state.ambiguous(ip, port: "443", udp: false, now: t0.addingTimeInterval(0.3)), "one name left")
        XCTAssertEqual(claim(ip, host: b, at: 0.3)?.flow, toB)
    }

    func testOneNameNotAmbiguous() {
        let ip = address(), site = name()
        _ = into(ip, host: site, at: 0)
        _ = into(ip, host: site, at: 0.1)
        _ = into(ip, at: 0.2)
        XCTAssertFalse(state.ambiguous(ip, port: "443", udp: false, now: t0.addingTimeInterval(0.3)))
    }

    func testPairedOnceByAddressAndName() {
        let ip = address(), site = name()
        let flow = into(ip, host: site, at: 0)
        XCTAssertEqual(claim(nil, host: site, at: 0.1)?.flow, flow)
        XCTAssertNil(claim(ip, at: 0.2)?.flow)
        XCTAssertNil(claim(ip, host: site, at: 0.3)?.flow)
    }

    /// A connection by name with no address (a browser's) is paired by its name, whatever address the
    /// client reaches.
    func testByNameWithoutAddress() {
        let site = name()
        let flow = into(nil, host: site, at: 0)
        XCTAssertEqual(state.carrier(host: site, now: t0.addingTimeInterval(0.1))?.flow, flow)
        XCTAssertEqual(claim(address(), host: site, at: 0.1)?.flow, flow)
    }

    /// The client's connection comes more than ten seconds later: it carries none of them.
    func testWindow() {
        let ip = address(), site = name()
        _ = into(ip, host: site, at: 0)
        XCTAssertNil(state.carrier(ip, port: "443", udp: false, now: t0.addingTimeInterval(11)))
        XCTAssertNil(state.carrier(host: site, now: t0.addingTimeInterval(11)))
        XCTAssertNil(claim(ip, host: site, at: 11))
        XCTAssertNotNil(claim(ip, host: site, at: 9.9))
    }

    /// Nothing left unpaired: the program is given all the same, for judging, with no connection.
    func testClaimWithoutFreeGivesTheFact() {
        let ip = address()
        let flow = into(ip, at: 0)
        XCTAssertEqual(claim(ip, at: 0.1)?.flow, flow)
        let fact = claim(ip, at: 0.2)
        XCTAssertNotNil(fact)
        XCTAssertNil(fact?.flow)
        XCTAssertEqual(fact?.key, FilterState.routeKey(ip, port: "443", udp: false))
    }

    /// The fact alone: the last connection, paired or not.
    func testCarrierIsTheLast() {
        let ip = address()
        _ = into(ip, at: 0)
        let last = into(ip, at: 1)
        XCTAssertEqual(claim(ip, at: 1.1)?.flow, last)
        XCTAssertEqual(state.carrier(ip, port: "443", udp: false, now: t0.addingTimeInterval(1.2))?.flow, last)
    }

    /// Seen at its start and again at its first bytes, a connection has one record: the name and
    /// the address it shows then are added to it.
    func testSeenAgainDoesntGrowTheQueue() {
        let ip = address(), site = name()
        let flow = UUID()
        state.wentIntoTunnel(ip, port: "443", udp: false, flow: flow, now: t0)
        state.wentIntoTunnel(ip, port: "443", udp: false, flow: flow, now: t0.addingTimeInterval(0.1))
        state.wentIntoTunnel(ip, port: "443", udp: false, host: site, flow: flow, now: t0.addingTimeInterval(0.2))
        let key = FilterState.routeKey(ip, port: "443", udp: false)
        state.intoTunnelLock.withLock {
            XCTAssertEqual(state.intoTunnel[key]?.count, 1)
            XCTAssertEqual(state.intoTunnelHosts[site]?.count, 1)
            XCTAssertEqual(state.intoTunnel[key]?.first?.host, site, "the name added to its record by the address")
        }
        // A connection by name, its address known at its first bytes.
        let other = name(), byName = UUID()
        state.wentIntoTunnel(nil, port: "443", udp: false, host: other, flow: byName, now: t0)
        state.wentIntoTunnel(ip, port: "443", udp: false, host: other, flow: byName, now: t0.addingTimeInterval(0.1))
        state.intoTunnelLock.withLock {
            XCTAssertEqual(state.intoTunnelHosts[other]?.count, 1)
            XCTAssertEqual(state.intoTunnelHosts[other]?.first?.key, key)
            XCTAssertEqual(state.intoTunnel[key]?.count, 2)
        }
        XCTAssertEqual(claim(ip, host: other, at: 0.3)?.flow, byName)
        XCTAssertEqual(claim(ip, at: 0.4)?.flow, flow, "paired by its name, not again by its address")
    }

    /// At most eight wait at one address: the oldest go.
    func testAtMostEightPerKey() {
        let ip = address()
        let flows = (0..<12).map { into(ip, at: Double($0) * 0.01) }
        let key = FilterState.routeKey(ip, port: "443", udp: false)
        state.intoTunnelLock.withLock {
            XCTAssertEqual(state.intoTunnel[key]?.count, FilterState.carriersPerKey)
            XCTAssertEqual(state.intoTunnel[key]?.compactMap(\.flow), Array(flows.suffix(FilterState.carriersPerKey)))
        }
    }

    /// The client that routes by the address sends the connection directly as it opens, before the
    /// program's first bytes: counted from the connection's start, not from them.
    func testCarriedSinceTheConnectionBegan() {
        let ip = address(), site = name()
        state.carriedDirectly(ip, port: "443", udp: false, now: t0.addingTimeInterval(0.2))
        XCTAssertTrue(state.wasCarried(ip, port: "443", udp: false, host: nil, since: t0))
        XCTAssertFalse(state.wasCarried(ip, port: "443", udp: false, host: nil, since: t0.addingTimeInterval(0.5)),
                       "from its first bytes it wasn't")
        XCTAssertFalse(state.wasCarried(ip, port: "443", udp: true, host: nil, since: t0), "not QUIC's")
        // A connection by name: by the name alone.
        state.carriedDirectly(address(), port: "443", udp: false, hosts: [site], now: t0.addingTimeInterval(0.2))
        XCTAssertTrue(state.wasCarried(nil, port: "443", udp: false, host: site, since: t0))
    }

    /// The client's connection to its own server carries nothing of another program's.
    func testOwnServerKnown() {
        let ip = address(), program = "com.example.client.\(UUID().uuidString)"
        XCTAssertFalse(state.isServer(program: program, ip, port: "8443", udp: false))
        state.sawTCPTransport(program: program, ip, port: "8443")
        XCTAssertTrue(state.isServer(program: program, ip, port: "8443", udp: false))
        XCTAssertFalse(state.isServer(program: "com.example.other", ip, port: "8443", udp: false), "another program's")
        XCTAssertFalse(state.isServer(program: program, ip, port: "8443", udp: true), "UDP isn't that server")
    }

    /// At the client's own server, by the name only a connection that went to that very address:
    /// a site behind the same CDN the client sends directly names itself there, while a borrowed
    /// name (a mask) is a site at an address of its own.
    func testByNameAtTheServerOnlyAtItsAddress() {
        let edge = address(), elsewhere = address(), site = name(), borrowed = name()
        _ = into(edge, host: site, at: 0)
        _ = into(elsewhere, host: borrowed, at: 0)
        let now = t0.addingTimeInterval(0.1)
        XCTAssertNotNil(state.carrier(host: site, address: edge, port: "443", now: now), "the site at the edge")
        XCTAssertNil(state.carrier(host: borrowed, address: edge, port: "443", now: now), "the borrowed name went elsewhere")
        XCTAssertNotNil(state.carrier(host: borrowed, now: now), "by the name alone it is there")
        XCTAssertNil(state.carrier(host: site, address: edge, port: "8443", now: now), "another port")
    }

    /// Whether any tunnel has an address: none, a connection with no route can only go out directly.
    func testHasTunnel() {
        let guard_ = TunnelGuard()
        guard_.tunnelsUp([])
        XCTAssertFalse(guard_.hasTunnel)
        guard_.tunnelsUp(["10.8.0.2"], real: ["192.168.1.10"])
        XCTAssertTrue(guard_.hasTunnel)
    }

    /// A client's own connection, queued before the user allowed it (its UDP to its server while
    /// the routes sent that address into the tunnel): its direct one there since carries nothing
    /// (`carrier(notOf:)`). Another program's connection there is carried still.
    func testClientsOwnConnectionCarriesNothing() {
        let ip = address()
        let client = AppIdentity(file: "/usr/bin/true"), other = AppIdentity(file: "/usr/bin/false")
        XCTAssertNotNil(client.program)
        XCTAssertNotEqual(client.program, other.program)
        state.wentIntoTunnel(ip, port: "51820", udp: true, app: client, flow: UUID(), now: t0)
        XCTAssertNil(state.carrier(ip, port: "51820", udp: true, notOf: client.program, now: t0.addingTimeInterval(1)))
        XCTAssertEqual(state.carrier(ip, port: "51820", udp: true, now: t0.addingTimeInterval(1))?.program, client.program)
        state.wentIntoTunnel(ip, port: "51820", udp: true, app: other, flow: UUID(), now: t0.addingTimeInterval(2))
        XCTAssertEqual(state.carrier(ip, port: "51820", udp: true, notOf: client.program, now: t0.addingTimeInterval(3))?.program,
                       other.program)
    }
}

/// The site watch's own checks into the tunnel (`FilterProvider.ownProbe`): queued as any
/// program's connection, marked as a check through its first bytes, so that the client's direct
/// connection carrying one is closed (`FilterProvider.carried`).
final class OwnProbeTests: FilterTestCase {
    private var state: FilterState { .shared }

    private func address() -> String {
        let b = withUnsafeBytes(of: UUID().uuid) { Array($0) }
        return "2001:db8:" + stride(from: 0, to: 12, by: 2).map { String(Int(b[$0]) << 8 | Int(b[$0 + 1]), radix: 16) }.joined(separator: ":")
    }

    /// Known by its address at its start, by the site its request names and its ClientHello after:
    /// a check all the way, whichever way the client's connection is paired with it.
    func testACheckStaysOneThroughItsFirstBytes() {
        let ip = address(), site = "probe-\(UUID().uuidString.lowercased()).example", flow = UUID()
        let hello = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        state.wentIntoTunnel(ip, port: "443", udp: false, flow: flow, probe: true)
        state.wentIntoTunnel(ip, port: "443", udp: false, host: site, hello: hello, read: true, flow: flow, probe: true)
        XCTAssertEqual(state.relayed(hello: hello)?.probe, true)
        // Plain HTTP, by the name in its request, the client dialling the site itself.
        let other = UUID()
        state.wentIntoTunnel(ip, port: "80", udp: false, flow: other, probe: true)
        state.wentIntoTunnel(ip, port: "80", udp: false, host: site, read: true, flow: other, probe: true)
        let byName = state.claim(host: site, address: address(), port: "80", udp: false)
        XCTAssertEqual(byName?.probe, true)
        XCTAssertEqual(byName?.flow, other)
    }

    func testAProgramsConnectionIsNone() {
        let ip = address()
        state.wentIntoTunnel(ip, port: "80", udp: false, flow: UUID())
        XCTAssertEqual(state.claim(host: nil, address: ip, port: "80", udp: false)?.probe, false)
    }

    func testFirstBytesReadOnce() {
        let flow = UUID()
        state.noteOwnProbe(flow)
        XCTAssertTrue(state.takeOwnProbe(flow))
        XCTAssertFalse(state.takeOwnProbe(flow))
        XCTAssertFalse(state.takeOwnProbe(UUID()))
    }

    func testTheWatchIsToldOfACarry() {
        let before = Date()
        state.ownProbeWasCarried(now: before.addingTimeInterval(1))
        XCTAssertTrue(state.ownProbeCarried(since: before))
        XCTAssertFalse(state.ownProbeCarried(since: before.addingTimeInterval(2)))
    }
}
