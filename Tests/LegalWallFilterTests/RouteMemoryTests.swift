// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// What the route check remembers of the client's routes, and for how long: by the site's name, on
/// one tunnel (`TunnelGuard.tunnelEpoch`), until the lists, the mode or the programs allowed change
/// (`FilterState.forgetRoutes`); LegalWall's own blocks out of the day's count.
final class RouteMemoryTests: FilterTestCase {
    private var state: FilterState { .shared }

    private func site() -> String { "route-\(UUID().uuidString.lowercased()).example" }

    // MARK: Route marks

    /// A new tunnel (the client reconnected, another took over): what was learned on the old one
    /// holds no more. The same tunnels seen again change nothing.
    func testTheTunnelsEpochChangesWithItsAddresses() {
        let guard_ = TunnelGuard()
        let start = guard_.tunnelEpoch
        guard_.tunnelsUp(["10.8.0.2"])
        XCTAssertEqual(guard_.tunnelEpoch, start + 1)
        guard_.tunnelsUp(["10.8.0.2"], real: ["192.168.1.10"])
        XCTAssertEqual(guard_.tunnelEpoch, start + 1, "the same tunnel")
        guard_.tunnelsUp(["10.8.0.3"])
        XCTAssertEqual(guard_.tunnelEpoch, start + 2)
        guard_.tunnelsUp([])
        XCTAssertEqual(guard_.tunnelEpoch, start + 3)
    }

    func testRouteMarksHoldOnTheirTunnelOnly() throws {
        let shared = TunnelGuard.shared
        try XCTSkipIf(shared.hasTunnel, "the shared guard watches the system's tunnels here")
        defer { shared.tunnelsUp([]) }
        let direct = [site()], viaServer = [site()]
        state.sentDirectly(direct)
        state.markViaServer(viaServer)
        XCTAssertTrue(state.confirmedDirect(direct))
        XCTAssertTrue(state.knownViaServer(viaServer))
        shared.tunnelsUp(["fd00:" + String(Int.random(in: 1...0xfff), radix: 16) + "::2"])
        XCTAssertFalse(state.confirmedDirect(direct), "learned on the tunnel before")
        XCTAssertFalse(state.knownViaServer(viaServer))
    }

    /// A site sent through a server whose exit its condition allows isn't held for its route again
    /// after a quiet half a minute, as long as the network and the tunnel are the same; a mark that
    /// would close the site holds briefly.
    func testAServersMarkLastsWhereItLetsTheSiteOn() throws {
        let keys = [site()]
        state.markViaServer(keys)
        state.intoTunnelLock.withLock { state.viaServerAt[keys[0]]?.at -= 3600 }
        XCTAssertTrue(state.knownViaServer(keys, lasting: true))
        XCTAssertFalse(state.knownViaServer(keys), "closing the site: asked anew")

        // Sweeping what expired leaves it, for a day.
        state.intoTunnelLock.withLock { state.routesSwept = .distantPast }
        state.markViaServer([site()])
        XCTAssertTrue(state.knownViaServer(keys, lasting: true))
        let old = [site()]
        state.markViaServer(old)
        state.intoTunnelLock.withLock {
            state.viaServerAt[old[0]]?.at -= FilterState.viaServerMemory
            state.routesSwept = .distantPast
        }
        XCTAssertFalse(state.knownViaServer(old, lasting: true))
        state.markViaServer([site()])
        XCTAssertNil(state.intoTunnelLock.withLock { state.viaServerAt[old[0]] }, "a long run's names don't pile up")

        let shared = TunnelGuard.shared
        try XCTSkipIf(shared.hasTunnel, "the shared guard watches the system's tunnels here")
        defer { shared.tunnelsUp([]) }
        shared.tunnelsUp(["fd00:" + String(Int.random(in: 1...0xfff), radix: 16) + "::2"])
        XCTAssertFalse(state.knownViaServer(keys, lasting: true), "learned on the tunnel before")
        state.intoTunnelLock.withLock { state.routesSwept = .distantPast }
        state.markViaServer([site()])
        XCTAssertNil(state.intoTunnelLock.withLock { state.viaServerAt[keys[0]] }, "swept with its tunnel")
    }

    /// The client seen sending the site directly: its mark goes at once, and no other site's, the
    /// address they share included. A connection that named no site speaks for its address.
    func testADirectConnectionEndsTheServersMark() {
        let sent = site(), other = site(), address = "198.51.100.\(Int.random(in: 1...254))"
        state.markViaServer([sent])
        state.markViaServer([other])
        state.markViaServer([address])
        state.carriedDirectly(address, port: "443", udp: false, hosts: [sent])
        XCTAssertFalse(state.knownViaServer([sent], lasting: true))
        XCTAssertTrue(state.knownViaServer([other], lasting: true))
        XCTAssertTrue(state.knownViaServer([address], lasting: true))
        state.carriedDirectly(address, port: "443", udp: true)
        XCTAssertFalse(state.knownViaServer([address], lasting: true))
        XCTAssertTrue(state.knownViaServer([other], lasting: true))
    }

    /// One mark replaces the other: the client's routes changed.
    func testTheNewerMarkReplacesTheOther() {
        let keys = [site()]
        state.markViaServer(keys)
        state.sentDirectly(keys)
        XCTAssertTrue(state.confirmedDirect(keys))
        XCTAssertFalse(state.knownViaServer(keys))
        state.markViaServer(keys)
        XCTAssertFalse(state.confirmedDirect(keys))
        XCTAssertTrue(state.knownViaServer(keys))
    }

    /// The lists, the mode or the programs allowed changed: every site is checked anew.
    func testRoutesForgottenWhenTheRulesChange() {
        let before = state.snapshot()
        defer { state.apply(before) }
        var config = before
        config.checkRoutes = true
        state.apply(config)

        var keys = [site()]
        state.sentDirectly(keys)
        state.apply(config)
        XCTAssertTrue(state.confirmedDirect(keys), "the same rules")
        config.listText += "\n" + site()
        state.apply(config)
        XCTAssertFalse(state.confirmedDirect(keys), "the lists changed")

        keys = [site()]
        state.markViaServer(keys)
        state.forgetRoutes()
        XCTAssertFalse(state.knownViaServer(keys))

        keys = [site()]
        state.sentDirectly(keys)
        let program = "com.example.vpn.\(UUID().uuidString)"
        state.propose(program, signer: "TEAMV", connecting: false)
        state.decide(program, .allowed)
        XCTAssertFalse(state.confirmedDirect(keys), "another program carries the tunnel")
    }

    // MARK: Held for the answer

    /// A program run as root whose file Lite's sandbox can't read is known by where it lies, unless
    /// only macOS can put it there: the sealed system volume, Apple's folder of the Library.
    func testOnlyMacOSPutsProgramsOnTheSystemVolume() {
        for file in ["/usr/libexec/mobileassetd", "/System/Library/CoreServices/x", "/sbin/launchd", "/bin/sh",
                     "/Library/Apple/usr/libexec/oah/x"] {
            XCTAssertTrue(AppIdentity.keptBySystem(file), file)
        }
        for file in ["/usr/local/bin/sing-box", "/Users/someone/.X-VPN/X-VPN_root", "/Library/PrivilegedHelperTools/x",
                     "/Applications/X.app/Contents/MacOS/x", "/usr2/x", "/Systems/x"] {
            XCTAssertFalse(AppIdentity.keptBySystem(file), file)
        }
    }

    /// No sign of a VPN client known (nothing of the program, an ordinary process here): its
    /// connections not held for the user's answer.
    func testNoStrongSignWithoutOne() {
        XCTAssertFalse(state.strongSign(AppIdentity(token: nil)))
        XCTAssertFalse(state.strongSign(AppIdentity(pid: getpid())))
    }

    // MARK: Name lookups past the tunnel

    /// Only a lookup through a real network, not refused for its program, can have gone past the
    /// tunnel; with no path known, nothing is said.
    func testLookupsPastTheTunnelNeedARealNetwork() {
        XCTAssertNil(Lookups.pastTunnel(server: "192.168.1.1", path: .tunnel, denied: false))
        XCTAssertNil(Lookups.pastTunnel(server: "192.168.1.1", path: nil, denied: false))
        XCTAssertNil(Lookups.pastTunnel(server: "192.168.1.1", path: .transport, denied: true))
    }

    /// A lookup to a server the routes send into the tunnel that went past it all the same was bound
    /// to the device's network by its sender: never the client leaving the device's lookups past it.
    func testLookupBoundPastATunnelServerIsNotTheClients() {
        XCTAssertNotEqual(Lookups.pastTunnel(server: "1.1.1.1", path: .direct, denied: false, serverInTunnel: true), .system)
    }

    // MARK: LegalWall's own blocks

    /// LegalWall's own checks the filter closed stay in the log, for them to read, but aren't
    /// counted among the day's blocks: kept as they come, and read from the file.
    func testOwnBlocksArentCounted() {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let log = BlockLog(folder: folder)
        XCTAssertEqual(log.today(), 0)
        let now = Date()
        log.append(FilterEvent(time: now, host: "a.example", ip: nil, port: "443", app: "com.example.browser", blocked: true))
        var own = FilterEvent(time: now, host: "legalwall.app", ip: nil, port: "443", app: "app.legalwall", blocked: true)
        own.own = true
        log.append(own)
        log.append(own)
        let records = log.records(limit: 10)
        XCTAssertEqual(records.first { $0.app == "app.legalwall" }?.count, 2, "in the log")
        XCTAssertEqual(log.today(), 1)
        XCTAssertEqual(BlockLog(folder: folder).today(), 1, "read from the file")
    }

    /// After a restart the menu's recent blocks come from the ends of the newest files, merged as in
    /// the window, oldest first, at most the limit; an older day's file is read only while short.
    func testLatestAfterARestart() {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let log = BlockLog(folder: folder)
        let now = Date()
        let yesterday = now.addingTimeInterval(-86_400)
        log.append(FilterEvent(time: yesterday, host: "old.example", ip: nil, port: "443", app: "com.example.a", blocked: true))
        for i in 0..<3 {
            log.append(FilterEvent(time: now.addingTimeInterval(Double(i)), host: "a.example", ip: nil, port: "443", app: "com.example.a", blocked: true))
        }
        log.append(FilterEvent(time: now.addingTimeInterval(5), host: "b.example", ip: nil, port: "443", app: "com.example.b", blocked: true))
        _ = log.records(limit: 1)       // written out
        let again = BlockLog(folder: folder)
        let two = again.latest(limit: 2)
        XCTAssertEqual(two.map(\.target), ["a.example", "b.example"])
        XCTAssertEqual(two.first?.count, 3, "repeats merged")
        XCTAssertEqual(again.latest(limit: 10).map(\.target), ["old.example", "a.example", "b.example"], "yesterday's too")
        XCTAssertEqual(BlockLog(folder: nil).latest(limit: 5).count, 0)
    }

    /// A record of an older version, with no `own`, is counted.
    func testOldRecordsDecode() throws {
        let line = #"{"time":786000000,"host":"a.example","port":"443","app":"com.example.browser","blocked":true,"count":3}"#
        let event = try JSONDecoder().decode(FilterEvent.self, from: Data(line.utf8))
        XCTAssertNil(event.own)
        XCTAssertEqual(event.count, 3)
    }
}
