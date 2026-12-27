// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import NetworkExtension
@testable import LegalWallFilter
import LegalWallRules

/// The guarded UDP: held flows let go once the rules cover them, a rule kept while a flow of it is
/// open, this device's networks read as networks.
final class TunnelGuardTests: FilterTestCase {
    let flow = NEFilterFlow()     // its identifier is nil: never read here
    let verdict = NEFilterDataVerdict.allow()

    func testHeldUntilCovered() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID(), c = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true)          // the rules made now cover the port
        XCTAssertEqual(guard_.admit(flow, id: b, target: .address("198.18.0.2"), verdict: verdict), .held)
        XCTAssertEqual(guard_.applied(true).free.map(\.target), [.port("50000")], "only what the rules in force cover")
        XCTAssertEqual(guard_.admit(flow, id: c, target: .port("50000"), verdict: verdict), .free, "another flow of the socket")
        _ = guard_.rules(policy: Policy(), active: true)
        XCTAssertEqual(guard_.applied(true).free.map(\.target), [.address("198.18.0.2")])
        XCTAssertEqual(guard_.counts.sockets, 1)
        XCTAssertEqual(guard_.counts.addresses, 1)
    }

    /// A VPN client's socket to its server, guarded as UDP into the tunnel before the user answered:
    /// "Allow" lets it go at once, its rule with it, with nothing left to linger; the flows held for
    /// the rules go free. Another program's flow of the same address keeps that address guarded.
    func testAnAllowedClientIsGuardedNoMore() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID(), c = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("51820"), program: "com.wireguard.macos", verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true)
        XCTAssertEqual(guard_.applied(true).free.map(\.target), [.port("51820")])
        XCTAssertEqual(guard_.admit(flow, id: b, target: .address("198.18.0.2"), program: "com.wireguard.macos", verdict: verdict), .held)
        XCTAssertEqual(guard_.admit(flow, id: c, target: .address("198.18.0.3"), program: "org.example.game", verdict: verdict), .held)
        XCTAssertEqual(guard_.counts.sockets, 1)

        let other = guard_.letGo(program: "org.example.other")
        XCTAssertFalse(other.rulesChange, "a program with nothing guarded")
        XCTAssertTrue(other.free.isEmpty)

        let (rulesChange, free) = guard_.letGo(program: "com.wireguard.macos")
        XCTAssertTrue(rulesChange)
        XCTAssertEqual(free.map(\.id), [b], "its flow held for the rules goes free")
        XCTAssertEqual(guard_.counts.sockets, 0, "no rule lingers for its socket")
        XCTAssertEqual(guard_.counts.addresses, 1, "the other program's address stays guarded")
        XCTAssertNil(guard_.nextExpiry)
        XCTAssertFalse(guard_.release(a), "its flows are no longer the guard's")
        let rules = guard_.rules(policy: Policy(), active: true)
        XCTAssertFalse(rules.contains { $0.localPort == "51820" }, "no rule for its port")
        XCTAssertEqual(guard_.applied(true).free.map(\.id), [c])
    }

    /// One flow of a socket the client opened again is guarded no more; another program's flow of
    /// the same address keeps the address's rule.
    func testAllowingKeepsWhatOthersHold() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID()
        _ = guard_.admit(flow, id: a, target: .address("198.18.0.2"), program: "com.wireguard.macos", verdict: verdict, hold: false)
        _ = guard_.admit(flow, id: b, target: .address("198.18.0.2"), program: "org.example.game", verdict: verdict, hold: false)
        XCTAssertFalse(guard_.letGo(program: "com.wireguard.macos").rulesChange, "the address is still another's")
        XCTAssertEqual(guard_.counts.addresses, 1)
        XCTAssertTrue(guard_.release(b), "its last flow now")
    }

    /// Its flow ended, the rule lingers a minute: "Allow" ends it at once, the client sending again
    /// from the same socket meanwhile.
    func testAnAllowedClientsLingeringRuleEnds() {
        let guard_ = TunnelGuard()
        let a = UUID()
        _ = guard_.admit(flow, id: a, target: .port("51820"), program: "com.wireguard.macos", verdict: verdict, hold: false)
        XCTAssertTrue(guard_.release(a))
        XCTAssertNotNil(guard_.nextExpiry, "lingering")
        XCTAssertTrue(guard_.letGo(program: "com.wireguard.macos").rulesChange)
        XCTAssertNil(guard_.nextExpiry)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true).isEmpty)
    }

    /// Guarded by the previous filter (an update or a restart): the file names the program, and
    /// "Allow" lets the inherited rule go as well. A file of an older version names none: its rule
    /// stays until the socket closes.
    func testAnAllowedClientsInheritedRuleEnds() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("guarded.json")
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let processes = Processes()
        let client = TunnelGuard.Owner(pid: 200, started: 1), game = TunnelGuard.Owner(pid: 300, started: 1)
        processes.running = [200: client, 300: game]
        processes.sockets[client] = TunnelGuard.Sockets(ports: ["51820"], unboundPorts: ["51820"])
        processes.sockets[game] = TunnelGuard.Sockets(ports: ["50000"], unboundPorts: ["50000"])
        let before = TunnelGuard(inheritance: processes.inheritance(file))
        _ = before.admit(flow, id: UUID(), target: .port("51820"), pid: 200, program: "com.wireguard.macos", verdict: verdict, hold: false)
        _ = before.admit(flow, id: UUID(), target: .port("50000"), pid: 300, program: "org.example.game", verdict: verdict, hold: false)
        before.save()

        let after = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(after.inherit(), 2)
        XCTAssertTrue(after.letGo(program: "com.wireguard.macos").rulesChange)
        XCTAssertEqual(after.counts.sockets, 1, "the game's socket stays guarded")
        XCTAssertFalse(after.rules(policy: Policy(), active: true).contains { $0.localPort == "51820" })
        after.save()
        let again = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(again.inherit(), 1, "nor does the next filter guard it")

        // A file of an older version: no programs in it.
        let old = try JSONSerialization.data(withJSONObject: [["port": "51820", "owners": [["pid": 200, "started": 1]]]])
        try old.write(to: file)
        let older = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(older.inherit(), 1)
        XCTAssertFalse(older.letGo(program: "com.wireguard.macos").rulesChange)
        XCTAssertEqual(older.counts.sockets, 1)
    }

    /// A target's last flow ends, rules without it are made; a new flow of it comes before they are in
    /// force. The rule in force covers it now, but not for long: it waits for rules that keep it.
    func testHeldWhenTheComingRulesDropItsRule() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .address("198.18.0.2"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
        XCTAssertTrue(guard_.release(a))
        let over = Date().addingTimeInterval(TunnelGuard.linger + 1)
        _ = guard_.rules(policy: Policy(), active: true, now: over)       // made without the address
        XCTAssertEqual(guard_.admit(flow, id: b, target: .address("198.18.0.2"), verdict: verdict), .held,
                       "covered now, not once the coming rules are in force")
        let none = guard_.applied(true)
        XCTAssertTrue(none.free.isEmpty && none.refused.isEmpty, "the rules in force don't cover it: still held")
        _ = guard_.rules(policy: Policy(), active: true)                  // asked for again: with it
        XCTAssertEqual(guard_.applied(true).free.map(\.target), [.address("198.18.0.2")])
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .address("198.18.0.2"), verdict: verdict), .free)
    }

    func testNothingCoveredWhileNotBlocking() {
        let guard_ = TunnelGuard()
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict, hold: false), .free)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: false).isEmpty)
        XCTAssertTrue(guard_.applied(true).free.isEmpty)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .held, "blocking now: held")
    }

    /// Blocking stops before the rules for a held flow come: it is let go, not kept paused while
    /// nothing is guarded.
    func testHeldFlowLetGoWhenBlockingStops() {
        let guard_ = TunnelGuard()
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .held)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: false).isEmpty)
        let done = guard_.applied(true)
        XCTAssertEqual(done.free.map(\.target), [.port("50000")])
        XCTAssertTrue(done.refused.isEmpty)
        XCTAssertTrue(guard_.applied(true).free.isEmpty, "nothing stays held")
    }

    /// macOS refuses the rules (over its limit of 1000): what the rules still in force cover goes,
    /// the rest is refused. Let go unguarded, its UDP would leave through Wi-Fi once the tunnel drops.
    func testFailedRulesRefuseWhatTheyDontCover() {
        let guard_ = TunnelGuard()
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .free, "covered")
        let a = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("50001"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true)
        let failed = guard_.applied(false)
        XCTAssertTrue(failed.free.isEmpty)
        XCTAssertEqual(failed.refused.map(\.target), [.port("50001")])
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .free, "the rules in force still cover it")
        guard_.refuse(a)
        let b = UUID()
        XCTAssertEqual(guard_.admit(flow, id: b, target: .port("50001"), verdict: verdict), .noRoom, "the socket's next flow too")
        guard_.refuse(b)
        XCTAssertEqual(guard_.counts.sockets, 1, "the refused socket is guarded no more")
    }

    /// A socket without room: its held flow is refused, and its next ones at once while the rules
    /// stay as they are. A refused flow ends there (`refuse`, as the filter does: macOS reports no
    /// end of a dropped flow) and leaves no rule to linger. Once the rules are made again, its next
    /// flow is held and may find room.
    func testRefusedUntilTheRulesAreMadeAgain() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict), .held)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true, room: 9).isEmpty, "a port takes ten")
        XCTAssertEqual(guard_.applied(true).refused.map(\.target), [.port("50000")])
        XCTAssertEqual(guard_.counts.refused, 1)
        guard_.refuse(a)
        XCTAssertEqual(guard_.admit(flow, id: b, target: .port("50000"), verdict: verdict), .noRoom, "refused at once")
        guard_.refuse(b)
        guard_.refuse(b)                                                      // twice: nothing more
        XCTAssertNil(guard_.nextExpiry, "no rule to linger")
        XCTAssertFalse(guard_.hasAddresses)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true).isEmpty, "nothing open")
        XCTAssertEqual(guard_.counts.refused, 0)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .held)
        XCTAssertEqual(guard_.rules(policy: Policy(), active: true).count, 10)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
    }

    /// A flow let go while the filter observed has no rule. Blocking with no room for one, it stays
    /// as it is (its socket's new flows are refused); once there is room, the rules come to cover it
    /// too, which cuts it off, as going from observing to blocking does anyway.
    func testAFlowLetGoUnguardedGetsItsRuleOnceThereIsRoom() {
        let guard_ = TunnelGuard()
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict, hold: false), .free)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true, room: 9).isEmpty)
        XCTAssertTrue(guard_.applied(true).refused.isEmpty, "nothing was held")
        XCTAssertEqual(guard_.counts.refused, 1, "left out")
        let b = UUID()
        XCTAssertEqual(guard_.admit(flow, id: b, target: .port("50000"), verdict: verdict), .held)
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true, room: 9).isEmpty)
        XCTAssertEqual(guard_.applied(true).refused.map(\.target), [.port("50000")])
        guard_.refuse(b)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .noRoom,
                       "the first flow still open: refused at once")
        XCTAssertEqual(guard_.rules(policy: Policy(), active: true).count, 10, "room now: the open flow gets its rule")
        XCTAssertEqual(guard_.counts.refused, 0)
    }

    /// A rule whose last flow has ended gives way to a new flow, rather than the flow being refused.
    func testAFlowOutranksALingeringRule() {
        let guard_ = TunnelGuard()
        let a = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true, room: 10)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
        XCTAssertTrue(guard_.release(a), "it lingers")
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50001"), verdict: verdict), .held)
        let rules = guard_.rules(policy: Policy(), active: true, room: 10)
        XCTAssertEqual(Set(rules.map(\.localPort)), ["50001"], "the lingering rule gives way")
        let done = guard_.applied(true)
        XCTAssertEqual(done.free.map(\.target), [.port("50001")])
        XCTAssertTrue(done.refused.isEmpty)
    }

    /// A rule starting to linger may leave room: a socket refused for want of it is held again.
    func testRoomFromALingeringRuleEndsTheRefusal() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true, room: 10)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
        XCTAssertEqual(guard_.admit(flow, id: b, target: .port("50001"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true, room: 10)
        XCTAssertEqual(guard_.applied(true).refused.map(\.target), [.port("50001")])
        guard_.refuse(b)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50001"), verdict: verdict), .noRoom)
        XCTAssertTrue(guard_.release(a))
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50001"), verdict: verdict), .held, "may find room now")
    }

    func testFreedWithItsLastFlow() {
        let guard_ = TunnelGuard()
        let a = UUID(), b = UUID()
        _ = guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict)
        _ = guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict)   // the same flow again
        _ = guard_.admit(flow, id: b, target: .port("50000"), verdict: verdict)
        XCTAssertFalse(guard_.release(a))
        XCTAssertFalse(guard_.release(a), "a flow released twice")
        XCTAssertTrue(guard_.release(b))
        XCTAssertTrue(guard_.hasAddresses, "its rule lingers")
        _ = guard_.rules(policy: Policy(), active: true, now: Date().addingTimeInterval(TunnelGuard.linger + 1))
        XCTAssertFalse(guard_.hasAddresses)
    }

    func testLingersAfterItsLastFlow() {
        let guard_ = TunnelGuard()
        let a = UUID()
        XCTAssertEqual(guard_.admit(flow, id: a, target: .port("50000"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
        XCTAssertTrue(guard_.release(a))
        let expiry = try! XCTUnwrap(guard_.nextExpiry)
        XCTAssertEqual(expiry.timeIntervalSinceNow, TunnelGuard.linger, accuracy: 1)
        XCTAssertFalse(guard_.rules(policy: Policy(), active: true).isEmpty, "a minute after its last flow")
        _ = guard_.applied(true)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .free,
                       "the socket speaks again: still covered, nothing held")
        XCTAssertNil(guard_.nextExpiry, "open again")
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true, now: expiry.addingTimeInterval(1)).count > 0,
                      "its flow open: no expiry")
    }

    func testOverLingeringLetGo() {
        let guard_ = TunnelGuard()
        let a = UUID()
        _ = guard_.admit(flow, id: a, target: .address("198.18.0.2"), verdict: verdict)
        XCTAssertTrue(guard_.release(a))
        XCTAssertTrue(guard_.rules(policy: Policy(), active: true, now: Date().addingTimeInterval(TunnelGuard.linger + 1)).isEmpty)
        XCTAssertNil(guard_.nextExpiry)
    }

    /// Processes as the next filter would read them.
    final class Processes: @unchecked Sendable {
        let lock = NSLock()
        var running: [Int32: TunnelGuard.Owner] = [:]
        var sockets: [TunnelGuard.Owner: TunnelGuard.Sockets] = [:]

        func inheritance(_ file: URL) -> TunnelGuard.Inheritance {
            TunnelGuard.Inheritance(file: file,
                                    owner: { pid in self.lock.withLock { self.running[pid] } },
                                    sockets: { o in self.lock.withLock { self.running[o.pid] == o ? self.sockets[o] : nil } })
        }
    }

    func testInheritedWhileItsProcessHoldsTheSocket() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("guarded.json")
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let processes = Processes()
        let torrent = TunnelGuard.Owner(pid: 100, started: 1)
        processes.running[100] = torrent
        let before = TunnelGuard(inheritance: processes.inheritance(file))
        processes.sockets[torrent] = TunnelGuard.Sockets(ports: [], unboundPorts: [])
        _ = before.admit(flow, id: UUID(), target: .port("50000"), pid: 100, verdict: verdict)
        // The socket's very first flow, before it has a port: it gets 50000 with its datagram.
        _ = before.admit(flow, id: UUID(), target: .address("198.18.0.9"), pid: 100, verdict: verdict)
        _ = before.admit(flow, id: UUID(), target: .port("50001"), verdict: verdict)     // no process known
        processes.sockets[torrent] = TunnelGuard.Sockets(ports: ["50000"], unboundPorts: ["50000"])
        before.save()
        let kept = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [Any]
        XCTAssertEqual(kept?.count, 2, "only what a known process holds")

        // The filter is updated; the torrent goes on.
        let after = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(after.inherit(), 2)
        XCTAssertEqual(after.rules(policy: Policy(), active: true).count, 10 + 8, "in the first rules")
        XCTAssertFalse(after.checkInherited(), "nothing ended")

        processes.sockets[torrent] = TunnelGuard.Sockets(ports: ["50002"], unboundPorts: ["50002"])
        XCTAssertTrue(after.checkInherited(), "its socket on 50000 closed")
        XCTAssertEqual(after.counts.sockets, 0)
        XCTAssertEqual(after.counts.addresses, 0, "another socket with no address of its own doesn't hold the address")
        XCTAssertFalse(after.hasAddresses)

        let again = TunnelGuard(inheritance: processes.inheritance(file))
        processes.sockets[torrent] = TunnelGuard.Sockets(ports: ["50000"], unboundPorts: ["50000"])
        XCTAssertEqual(again.inherit(), 2)
        processes.running[100] = TunnelGuard.Owner(pid: 100, started: 2)     // another process with its number
        XCTAssertTrue(again.checkInherited())
        XCTAssertFalse(again.hasAddresses)

        let restarted = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(restarted.inherit(), 0, "after a restart no process is the same")
    }

    /// A browser keeps a socket with no address of its own for its whole life (its mDNS on
    /// 5353): an address it sent to from another socket is inherited only while that one lives.
    func testInheritedAddressEndsWithItsSocket() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("guarded.json")
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let processes = Processes()
        let browser = TunnelGuard.Owner(pid: 200, started: 1)
        processes.running[200] = browser
        processes.sockets[browser] = TunnelGuard.Sockets(ports: ["5353", "52000"], unboundPorts: ["5353", "52000"])
        let before = TunnelGuard(inheritance: processes.inheritance(file))
        _ = before.admit(flow, id: UUID(), target: .address("198.18.0.20"), pid: 200, verdict: verdict)
        // With the black list a socket with a port is guarded by the address: its port is known.
        _ = before.admit(flow, id: UUID(), target: .address("198.18.0.21"), port: "52000", pid: 200, verdict: verdict)
        processes.sockets[browser] = TunnelGuard.Sockets(ports: ["5353", "61000", "52000"], unboundPorts: ["5353", "61000", "52000"])
        before.save()

        let after = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(after.inherit(), 2)
        processes.sockets[browser] = TunnelGuard.Sockets(ports: ["5353", "52000"], unboundPorts: ["5353", "52000"])
        XCTAssertTrue(after.checkInherited(), "the socket on 61000 closed")
        XCTAssertEqual(after.counts.addresses, 1)
        processes.sockets[browser] = TunnelGuard.Sockets(ports: ["5353"], unboundPorts: ["5353"])
        XCTAssertTrue(after.checkInherited(), "the socket on 52000 closed; 5353 holds nothing")
        XCTAssertFalse(after.hasAddresses)
    }

    /// macOS loses some reports of closed flows: an address whose socket is gone lingers and ends all
    /// the same, one still sent to stays, whether its socket is connected or found by its port.
    func testUnreportedEndLetsTheAddressGo() {
        let processes = Processes()
        let app = TunnelGuard.Owner(pid: 500, started: 1)
        processes.running[500] = app
        processes.sockets[app] = TunnelGuard.Sockets(ports: ["5353"], unboundPorts: ["5353"])
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).appendingPathComponent("guarded.json")
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let guard_ = TunnelGuard(inheritance: processes.inheritance(file))
        let now = Date()
        for (ip, pid) in [("198.18.0.50", Int32(500)), ("198.18.0.51", 500), ("198.18.0.52", 501)] {
            _ = guard_.admit(flow, id: UUID(), target: .address(ip), pid: pid, verdict: verdict, hold: false, uptime: 100)
        }
        func addresses(at uptime: TimeInterval, _ date: Date) -> Int {
            guard_.endUnreported(now: date, uptime: uptime)
            _ = guard_.rules(policy: Policy(), active: true, now: date, uptime: uptime)
            return guard_.counts.addresses
        }
        // A socket that gets a port may send to either address; another process is unknown.
        processes.sockets[app] = TunnelGuard.Sockets(ports: ["5353", "61000"], unboundPorts: ["5353", "61000"])
        XCTAssertEqual(addresses(at: 200, now), 3)
        XCTAssertNil(guard_.nextExpiry, "a newer unbound socket holds them")
        processes.sockets[app] = TunnelGuard.Sockets(ports: ["5353", "61001"], unboundPorts: ["5353"], peers: [[198, 18, 0, 51]])
        XCTAssertEqual(addresses(at: 210, now), 3, "the ended one lingers")
        XCTAssertNotNil(guard_.nextExpiry)
        XCTAssertEqual(addresses(at: 280, now.addingTimeInterval(TunnelGuard.linger + 1)), 2)
        // A new flow to the address that ended is guarded anew.
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .address("198.18.0.50"), pid: 500, verdict: verdict, uptime: 300), .held)
        XCTAssertEqual(addresses(at: 400, now.addingTimeInterval(200)), 3, "a held flow never ends so")
    }

    /// A flow just let go isn't ended: its socket may have no port yet.
    func testANewFlowIsNotEnded() {
        let processes = Processes()
        let app = TunnelGuard.Owner(pid: 510, started: 1)
        processes.running[510] = app
        processes.sockets[app] = TunnelGuard.Sockets(ports: [], unboundPorts: [])
        let guard_ = TunnelGuard(inheritance: processes.inheritance(FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)))
        _ = guard_.admit(flow, id: UUID(), target: .address("198.18.0.60"), pid: 510, verdict: verdict, hold: false, uptime: 100)
        guard_.endUnreported(uptime: 105)
        XCTAssertNil(guard_.nextExpiry)
        guard_.endUnreported(uptime: 111)
        XCTAssertNotNil(guard_.nextExpiry)
    }

    /// A flow handed over before its socket is connected: let go with no rule once it is.
    func testConnectedMeanwhileNeedsNoRule() {
        let processes = Processes()
        let guard_ = TunnelGuard(inheritance: processes.inheritance(FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)))
        let quic = UUID(), other = UUID()
        _ = guard_.admit(flow, id: quic, target: .address("198.18.0.70"), pid: 520, remote: .init(ip: "198.18.0.70", port: "443"), verdict: verdict)
        _ = guard_.admit(flow, id: other, target: .address("198.18.0.71"), pid: 520, remote: .init(ip: "198.18.0.71", port: "443"), verdict: verdict)
        XCTAssertEqual(guard_.connectedMeanwhile { _, remote, _ in remote.ip == "198.18.0.70" }.map(\.id), [quic])
        XCTAssertEqual(guard_.counts.addresses, 1)
        _ = guard_.rules(policy: Policy(), active: true)
        XCTAssertEqual(guard_.applied(true).free.map(\.id), [other])
    }

    /// A second socket to an address whose port is known already, with no port of its own at its
    /// first flow: its port is found all the same, and the address stays guarded by the next filter
    /// while it lives, after the first socket closed.
    func testSecondSocketToAKnownAddressKeepsItGuarded() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("guarded.json")
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let processes = Processes()
        let game = TunnelGuard.Owner(pid: 400, started: 1)
        processes.running[400] = game
        processes.sockets[game] = TunnelGuard.Sockets(ports: ["5353", "52000"], unboundPorts: ["5353", "52000"])
        let before = TunnelGuard(inheritance: processes.inheritance(file))
        _ = before.admit(flow, id: UUID(), target: .address("198.18.0.40"), port: "52000", pid: 400, verdict: verdict)
        _ = before.admit(flow, id: UUID(), target: .address("198.18.0.40"), pid: 400, verdict: verdict)
        processes.sockets[game] = TunnelGuard.Sockets(ports: ["5353", "52000", "63000"], unboundPorts: ["5353", "52000", "63000"])
        before.save()

        let after = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(after.inherit(), 1)
        processes.sockets[game] = TunnelGuard.Sockets(ports: ["5353", "63000"], unboundPorts: ["5353", "63000"])
        _ = after.checkInherited()
        XCTAssertEqual(after.counts.addresses, 1, "the second socket, on 63000, still sends to it")
        processes.sockets[game] = TunnelGuard.Sockets(ports: ["5353"], unboundPorts: ["5353"])
        XCTAssertTrue(after.checkInherited())
        XCTAssertFalse(after.hasAddresses)
    }

    /// A file of an older version keeps no ports of an address: such an address isn't inherited,
    /// a port is.
    func testOldFileAddressNotInherited() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("guarded.json")
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(#"[{"address":"198.18.0.30","owners":[{"pid":300,"started":1}]},{"port":"53000","owners":[{"pid":300,"started":1}]}]"#.utf8).write(to: file)
        let processes = Processes()
        let owner = TunnelGuard.Owner(pid: 300, started: 1)
        processes.running[300] = owner
        processes.sockets[owner] = TunnelGuard.Sockets(ports: ["53000", "5353"], unboundPorts: ["53000", "5353"])
        let after = TunnelGuard(inheritance: processes.inheritance(file))
        XCTAssertEqual(after.inherit(), 1)
        XCTAssertEqual(after.counts.sockets, 1)
        XCTAssertEqual(after.counts.addresses, 0)
    }

    func testSocketsOfThisProcessRead() throws {
        let fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }
        var address = sockaddr_in6()
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        _ = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
        var bound = sockaddr_in6()
        var length = socklen_t(MemoryLayout<sockaddr_in6>.size)
        _ = withUnsafeMutablePointer(to: &bound) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &length) } }
        let port = String(UInt16(bigEndian: bound.sin6_port))
        let me = try XCTUnwrap(ProcessSockets.owner(getpid()))
        let sockets = try XCTUnwrap(ProcessSockets.sockets(of: me))
        XCTAssertTrue(sockets.ports.contains(port), "\(port) in \(sockets.ports)")
        XCTAssertTrue(sockets.unbound)
        XCTAssertNil(ProcessSockets.sockets(of: TunnelGuard.Owner(pid: me.pid, started: me.started + 1)), "another process")
    }

    func testNothingInheritedWithoutTheFile() {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        XCTAssertEqual(TunnelGuard(inheritance: Processes().inheritance(file)).inherit(), 0)
        XCTAssertEqual(TunnelGuard().inherit(), 0, "a sandboxed filter")
    }

    /// Every address a datagram may leave from, in ten networks: IPv4 but 0.0.0.0/8 (an unbound
    /// socket's), IPv6 global and private. A tunnel's own address takes no network apart.
    func testSources() {
        let sources = TunnelGuard.sources
        func covered(_ ip: String) -> Bool { sources.contains { $0.contains(IPNetwork(address: ip)!) } }
        for ip in ["192.168.1.128", "10.0.0.5", "169.254.10.2", "203.0.113.1", "255.255.255.255", "fd00::2", "2001:db8:4860::1"] {
            XCTAssertTrue(covered(ip), ip)
        }
        XCTAssertFalse(covered("0.0.0.0"), "an unbound socket's")
        XCTAssertFalse(covered("fe80::1"))
        XCTAssertEqual(sources.filter { !$0.v6 }.count, 8)
        XCTAssertEqual(sources.filter(\.v6).map { "\($0.address)/\($0.prefix)" }, ["2000::/3", "fc00::/7"])
        XCTAssertEqual(Set(sources).count, sources.count)
        for (i, a) in sources.enumerated() {
            for b in sources[(i + 1)...] { XCTAssertFalse(a.contains(b) || b.contains(a), "\(a) \(b)") }
        }
    }

    func testRulesPerTarget() {
        let guard_ = TunnelGuard()
        _ = guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict)
        _ = guard_.admit(flow, id: UUID(), target: .address("198.18.0.1"), verdict: verdict)
        XCTAssertEqual(guard_.rules(policy: Policy(), active: true).count, 10 + 8,
                       "the port from every source; the IPv4 address from the IPv4 ones")
    }

    /// A guarded port's UDP from each tunnel's own address is let go ahead of its drops, a rule per
    /// tunnel and port: cut out of the sources, a tunnel with a private IPv6 address would take over
    /// a hundred networks, each a rule per port; left to the filter, the tunnel's own UDP is cut off.
    func testTunnelsLetPastAheadOfTheDrops() {
        let guard_ = TunnelGuard()
        guard_.sawTunnels(["169.254.10.2": 100, "fdfe:dcba:9876::1": 100, "10.66.67.2": 50])
        for port in 50000..<50005 { _ = guard_.admit(flow, id: UUID(), target: .port("\(port)"), verdict: verdict) }
        let rules = guard_.rules(policy: Policy(), active: true, uptime: 120)
        XCTAssertEqual(rules.count, 3 * 5 + 5 * 10)
        let passes = rules.prefix(15)
        XCTAssertEqual(passes.map { "\($0.local ?? "")/\($0.localPrefix):\($0.localPort)" }.prefix(6),
                       ["10.66.67.2/32:50000", "10.66.67.2/32:50001", "10.66.67.2/32:50002", "10.66.67.2/32:50003",
                        "10.66.67.2/32:50004", "169.254.10.2/32:50000"])
        XCTAssertTrue(passes.allSatisfy { $0.action == .allow && $0.proto == .UDP && $0.direction == .outbound })
        XCTAssertTrue(rules.dropFirst(15).allSatisfy { $0.action == .drop })
        XCTAssertEqual(guard_.rules(policy: Policy(), active: true, uptime: 50 + TunnelGuard.forgetTunnel + 1).count, 2 * 5 + 5 * 10,
                       "a tunnel gone long ago is forgotten")
    }

    /// A tunnel that is up is never forgotten, however long its address stays the same: its own
    /// guarded UDP would meet the drops.
    func testATunnelUpNowIsNeverForgotten() throws {
        let guard_ = TunnelGuard()
        guard_.sawTunnels(["169.254.10.2": 100])
        guard_.tunnelsUp(["169.254.10.2"])
        _ = guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict)
        _ = guard_.admit(flow, id: UUID(), target: .address("198.18.0.1"), verdict: verdict)
        let later = 100 + 10 * TunnelGuard.forgetTunnel
        let rules = guard_.rules(policy: Policy(), active: true, uptime: later)
        XCTAssertTrue(rules.contains { $0.action == .allow && $0.local == "169.254.10.2" && $0.localPort == "50000" },
                      "the port's UDP from the tunnel let past")
        let tunnel = IPNetwork(address: "169.254.10.2")!
        let addressDrops = rules.filter { $0.address == "198.18.0.1" }
        XCTAssertFalse(addressDrops.isEmpty)
        XCTAssertFalse(try addressDrops.contains { try XCTUnwrap(IPNetwork(bytes: IPNetwork(address: $0.local ?? "")!.bytes, prefix: $0.localPrefix)).contains(tunnel) },
                       "the address's drops leave the tunnel out")
        guard_.tunnelsUp([])
        XCTAssertFalse(guard_.rules(policy: Policy(), active: true, uptime: later + TunnelGuard.forgetTunnel + 1)
                        .contains { $0.local == "169.254.10.2" }, "gone, and long ago: forgotten")
    }

    /// An address may be any socket's: no rule lets UDP from a tunnel go to it, for macOS cuts off
    /// a flow open already that a new rule comes to cover. Its drops come from every source but the
    /// tunnels' addresses.
    func testAddressDroppedFromAllButTheTunnels() throws {
        let guard_ = TunnelGuard()
        guard_.sawTunnels(["10.66.67.2": 100, "fdfe:dcba:9876::1": 100])
        _ = guard_.admit(flow, id: UUID(), target: .address("198.18.0.1"), verdict: verdict)
        let rules = guard_.rules(policy: Policy(), active: true, uptime: 120)
        XCTAssertTrue(rules.allSatisfy { $0.action == .drop && $0.address == "198.18.0.1" && $0.prefix == 32 })
        let sources = try rules.map { try XCTUnwrap(IPNetwork(bytes: IPNetwork(address: $0.local ?? "")!.bytes, prefix: $0.localPrefix)) }
        let tunnel = IPNetwork(address: "10.66.67.2")!
        XCTAssertFalse(sources.contains { $0.contains(tunnel) }, "the tunnel's own address is no source")
        for real in ["10.66.67.3", "192.168.1.127", "100.64.0.5", "198.51.100.8"] {
            let p = IPNetwork(address: real)!
            XCTAssertEqual(sources.filter { $0.contains(p) }.count, 1, real)
        }
    }

    /// However much is guarded, the rules stay within the room; what finds none is refused, and an
    /// address is never merged into a wider network (that would drop UDP the lists let go directly
    /// to the addresses around it).
    func testRoomNeverExceeded() {
        let guard_ = TunnelGuard()
        var tunnels: [String: TimeInterval] = [:]
        for i in 0..<50 { tunnels["10.\(i).0.2"] = TimeInterval(i) }
        guard_.sawTunnels(tunnels)
        var flows: [(UUID, TunnelGuard.Target)] = []
        for i in 0..<300 { flows.append((UUID(), .address("198.\(i % 200).\(i % 7).\(i)"))) }
        for i in 0..<40 { flows.append((UUID(), .address("2001:db8:\(i)::1"))) }
        for port in 50000..<50120 { flows.append((UUID(), .port("\(port)"))) }
        for room in [950, 400, 100, 12, 0] {
            for (id, target) in flows { _ = guard_.admit(flow, id: id, target: target, verdict: verdict) }
            let rules = guard_.rules(policy: Policy(), active: true, room: room, uptime: 60)
            XCTAssertLessThanOrEqual(rules.count, room, "room \(room)")
            XCTAssertTrue(rules.allSatisfy { $0.prefix == 0 || $0.prefix == 32 || $0.prefix == 128 }, "no address merged")
            let done = guard_.applied(true)
            if room == 950 {
                XCTAssertEqual(Set(rules.prefix(while: { $0.action == .allow }).compactMap(\.local)),
                               Set((50 - TunnelGuard.mostTunnels..<50).map { "10.\($0).0.2" }), "the latest tunnels")
                XCTAssertGreaterThan(done.refused.count, 0, "what finds no room is refused")
            }
            let again = guard_.applied(true)
            XCTAssertTrue(again.free.isEmpty && again.refused.isEmpty, "nothing stays held, room \(room)")
            for (id, _) in flows { _ = guard_.release(id) }
        }
    }

    /// Room short: the targets the rules in force cover keep theirs (one leaving while a flow of it is
    /// open would leave the flow unguarded), then those with a flow open, sockets before addresses.
    func testWhatIsInForceKeepsItsRules() {
        let guard_ = TunnelGuard()
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .address("198.18.0.9"), verdict: verdict), .held)
        _ = guard_.rules(policy: Policy(), active: true, room: 8)
        XCTAssertEqual(guard_.applied(true).free.count, 1)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .port("50000"), verdict: verdict), .held)
        XCTAssertEqual(guard_.admit(flow, id: UUID(), target: .address("198.18.0.1"), verdict: verdict), .held)
        let rules = guard_.rules(policy: Policy(), active: true, room: 17)
        XCTAssertEqual(rules.count, 8 + 8, "the address in force and the new one; no room for the port's ten")
        XCTAssertEqual(Set(rules.map(\.address)), ["198.18.0.9", "198.18.0.1"])
        let done = guard_.applied(true)
        XCTAssertEqual(done.free.map(\.target), [.address("198.18.0.1")])
        XCTAssertEqual(done.refused.map(\.target), [.port("50000")])
        let more = guard_.rules(policy: Policy(), active: true, room: 18)
        XCTAssertEqual(Set(more.map(\.address)), ["198.18.0.9", "198.18.0.1"], "still no room for the socket")
    }

    /// An IPv6 tunnel's whole /64 is cut out of an address's sources, not its address alone: 57
    /// networks of fc00::/7 rather than 121, each a rule per guarded address. Unless a real network
    /// has an address in that /64.
    func testIPv6TunnelCutOutByItsNetwork() throws {
        let guard_ = TunnelGuard()
        guard_.sawTunnels(["fdfe:dcba:9876:1::2": 100])
        guard_.tunnelsUp(["fdfe:dcba:9876:1::2"])
        _ = guard_.admit(flow, id: UUID(), target: .address("2001:db8::1"), verdict: verdict)
        let rules = guard_.rules(policy: Policy(), active: true, uptime: 120)
        XCTAssertEqual(rules.count, 1 + 57, "2000::/3, and fc00::/7 but the /64")
        let tunnel = IPNetwork(address: "fdfe:dcba:9876:1::5")!
        let sources = try rules.map { try XCTUnwrap(IPNetwork(bytes: IPNetwork(address: $0.local ?? "")!.bytes, prefix: $0.localPrefix)) }
        XCTAssertFalse(sources.contains { $0.contains(tunnel) }, "no address of the tunnel's /64 is a source")
        for real in ["fdfe:dcba:9876:2::5", "fd00::1", "2001:db8:4860::1"] {
            XCTAssertEqual(sources.filter { $0.contains(IPNetwork(address: real)!) }.count, 1, real)
        }
        guard_.tunnelsUp(["fdfe:dcba:9876:1::2"], real: ["fdfe:dcba:9876:1::77"])
        XCTAssertEqual(guard_.rules(policy: Policy(), active: true, uptime: 121).count, 1 + 121, "a real network in the /64")
    }

    func testTunnelAddressesKeptWhileGuarding() {
        let up: (tunnels: Set<String>, real: Set<String>) = (["169.254.10.2"], ["192.168.1.128"])
        let down: (tunnels: Set<String>, real: Set<String>) = ([], ["192.168.1.128"])
        var tunnels = TunnelGuard.next([:], up, keep: true, at: 10)
        XCTAssertEqual(tunnels, ["169.254.10.2": 10])
        tunnels = TunnelGuard.next(tunnels, down, keep: true, at: 20)
        XCTAssertEqual(tunnels, ["169.254.10.2": 10], "the tunnel dropped: the rules stay")
        XCTAssertEqual(TunnelGuard.next(tunnels, ([], ["169.254.10.2"]), keep: true, at: 20), [:], "a real network has it now")
        XCTAssertEqual(TunnelGuard.next(tunnels, down, keep: false, at: 20), [:], "nothing guarded")
        XCTAssertEqual(TunnelGuard.next(tunnels, down, keep: true, at: 10 + TunnelGuard.forgetTunnel), [:], "gone for long")
    }

    /// The same targets make the same rules, in the same order: rules made anew are compared with
    /// those in force, and the same aren't applied again (`FilterProvider.updateRules`).
    func testTheSameTargetsMakeTheSameRules() {
        let guard_ = TunnelGuard()
        for i in 0..<40 { _ = guard_.admit(flow, id: UUID(), target: .address("198.18.\(i % 3).\(i)"), verdict: verdict) }
        for i in 0..<10 { _ = guard_.admit(flow, id: UUID(), target: .address("2001:db8::\(i)"), verdict: verdict) }
        for port in 50000..<50010 { _ = guard_.admit(flow, id: UUID(), target: .port("\(port)"), verdict: verdict) }
        let first = guard_.rules(policy: Policy(), active: true)
        for _ in 0..<5 { XCTAssertTrue(guard_.rules(policy: Policy(), active: true) == first) }
        _ = guard_.admit(flow, id: UUID(), target: .address("198.18.9.9"), verdict: verdict)
        XCTAssertFalse(guard_.rules(policy: Policy(), active: true) == first, "a new address")
    }

    /// The rules as macOS takes them are the ones `Flows.rule` makes: compared as macOS's own
    /// coding writes them, which holds every part of a rule.
    func testRulesAsMacOSTakesThem() throws {
        let rules = SystemRules(rules: [
            SystemRule(address: "10.0.0.0", prefix: 8, action: .allow),
            SystemRule(address: "0.0.0.0", prefix: 0, port: "53", direction: .outbound, action: .filterData),
            SystemRule(address: "203.0.113.5", prefix: 32, port: "51820", proto: .UDP, direction: .outbound, action: .allow),
            SystemRule(address: "::", prefix: 0, local: "fc00::", localPrefix: 7, localPort: "50000", proto: .UDP,
                       direction: .outbound, action: .drop),
        ], defaultAction: .filterData)
        let made = NEFilterSettings(rules: [
            NEFilterRule(networkRule: Flows.rule(address: "10.0.0.0", prefix: 8), action: .allow),
            NEFilterRule(networkRule: Flows.rule(address: "0.0.0.0", prefix: 0, port: "53", direction: .outbound), action: .filterData),
            NEFilterRule(networkRule: Flows.rule(address: "203.0.113.5", prefix: 32, port: "51820", protocol: .UDP, direction: .outbound),
                         action: .allow),
            NEFilterRule(networkRule: Flows.rule(address: "::", prefix: 0, local: "fc00::", localPrefix: 7, localPort: "50000",
                                                 protocol: .UDP, direction: .outbound), action: .drop),
        ], defaultAction: .filterData)
        func coded(_ settings: NEFilterSettings) throws -> Data {
            try NSKeyedArchiver.archivedData(withRootObject: settings, requiringSecureCoding: true)
        }
        XCTAssertEqual(try coded(Flows.settings(rules)), try coded(made))
        var other = rules
        other.rules[3].localPort = "50001"
        XCTAssertNotEqual(try coded(Flows.settings(other)), try coded(made), "the coding tells rules apart")
    }

    func testAddressesRead() {
        let (tunnels, real) = TunnelGuard.readAddresses()
        for address in tunnels.union(real) {
            XCTAssertFalse(address.hasPrefix("127.") || address.lowercased().hasPrefix("fe80"))
        }
    }
}
