// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// The user's answers about the programs of the secure connection, bound to who signed them.
final class ClientDecisionTests: FilterTestCase {
    private var state: FilterState { .shared }

    private func key() -> String { "com.example.client.\(UUID().uuidString)" }

    private func proposed(_ key: String) -> SecureConnectionApp? {
        state.secureConnectionApps().first { $0.id == key && $0.state == .proposed }
    }

    func testAllowedForTheSameDeveloperOnly() {
        let k = key()
        XCTAssertNil(state.propose(k, signer: "TEAMA", connecting: false))
        state.decide(k, .allowed)
        XCTAssertEqual(state.propose(k, signer: "TEAMA", connecting: false), .allowed)
        XCTAssertNil(state.propose(k, signer: "TEAMB", connecting: false), "another developer under the same name")
        XCTAssertNil(proposed(k), "and not proposed in its place")
        XCTAssertNil(state.propose(k, signer: nil, connecting: false), "its signature doesn't hold")
        XCTAssertEqual(state.propose(k, signer: "TEAMA", connecting: false), .allowed, "the answer stays")
    }

    /// "Forget": the answer goes and the program awaits one again at once, as it was known.
    func testForgottenProgramAwaitsAnAnswerAgain() {
        let k = key()
        XCTAssertNil(state.propose(k, signer: "TEAMA", path: "/Applications/Client.app", connecting: false))
        state.decide(k, .ignored)
        XCTAssertNil(proposed(k))
        state.forget(k)
        XCTAssertEqual(proposed(k)?.team, "TEAMA")
        XCTAssertEqual(proposed(k)?.path, "/Applications/Client.app")
        XCTAssertFalse(state.secureConnectionApps().contains { $0.id == k && $0.state != .proposed }, "no answer left")
        XCTAssertNil(state.propose(k, signer: "TEAMA", connecting: true), "its next connection is asked about")
    }

    func testProgramOfNoDeveloperAskedAboutAgainOnceChanged() {
        let k = "/Users/me/bin/client-\(UUID().uuidString)"
        XCTAssertNil(state.propose(k, signer: "code:aa", connecting: false))
        state.decide(k, .allowed)
        XCTAssertEqual(state.propose(k, signer: "code:aa", connecting: false), .allowed)
        XCTAssertNil(state.propose(k, signer: "code:bb", connecting: false))
        XCTAssertEqual(proposed(k)?.team, "code:bb", "proposed anew, as it is now")
        XCTAssertNil(state.propose(k, signer: "code:aa", connecting: false), "the old one isn't allowed either")
    }

    func testIgnoredProgramOfNoDeveloperStaysIgnored() {
        let k = "/Users/me/bin/client-\(UUID().uuidString)"
        state.propose(k, signer: "file:aa", connecting: false)
        state.decide(k, .ignored)
        XCTAssertEqual(state.propose(k, signer: "file:bb", connecting: false), .ignored)
        XCTAssertEqual(state.propose(k, signer: "file:bb", connecting: false), .ignored)
    }

    /// An answer kept with no signer takes the first signer seen after it.
    func testSignerKeptWithAnAnswerThatHadNone() {
        let k = key()
        state.decide(k, .allowed)
        XCTAssertEqual(state.propose(k, signer: "TEAMC", connecting: false), .allowed)
        XCTAssertNil(state.propose(k, signer: "TEAMD", connecting: false))
        XCTAssertEqual(state.propose(k, signer: "TEAMC", connecting: false), .allowed)
    }

    /// A program in no app takes the answer about an app of its developer, never of a code.
    func testProgramOutsideAnAppTakesItsDevelopersAnswerOnly() {
        let app = key(), code = "/Users/me/bin/a-\(UUID().uuidString)"
        state.propose(app, signer: "TEAME", connecting: false)
        state.decide(app, .allowed)
        XCTAssertEqual(state.propose("/Library/Example/core-\(UUID().uuidString)", signer: "TEAME", outsideApp: true, connecting: false), .allowed)
        state.propose(code, signer: "code:cc", connecting: false)
        state.decide(code, .allowed)
        XCTAssertNil(state.propose("/Users/me/bin/b-\(UUID().uuidString)", signer: "code:cc", outsideApp: true, connecting: false))
    }

    /// This process read by its running code: the test runner is macOS's own.
    func testThisProcessReadByItsRunningCode() throws {
        let me = AppIdentity(pid: getpid())
        let signer = try XCTUnwrap(me.signer)
        XCTAssertTrue(signer == Signer.apple || Signer.isFingerprint(signer) || Signer.isDeveloper(signer), signer)
        XCTAssertNotNil(me.path)
    }
}

/// A VPN client's endpoints, kept out of the filter's sight by system rules, are forgotten after
/// a month unused, and kept while a socket still uses them.
extension ClientDecisionTests {
    func testUnusedEndpointsGoAfterAMonth() {
        state.sawUDPTransport(program: "test.sweep.unused", "203.0.113.91", port: "51820")
        XCTAssertTrue(state.transportTargets.contains("203.0.113.91 51820"))
        let later = Date().addingTimeInterval(FilterState.transportLifetime + 60)
        // Not before the filter has run long enough to find the ones in use.
        state.sweepTransports(inUse: [], udpPrograms: [], now: later, settled: false)
        XCTAssertTrue(state.transportTargets.contains("203.0.113.91 51820"))
        state.sweepTransports(inUse: [], udpPrograms: [], now: later, settled: true)
        XCTAssertFalse(state.transportTargets.contains("203.0.113.91 51820"))
    }

    func testEndpointsInUseStay() {
        state.sawUDPTransport(program: "test.sweep.connected", "203.0.113.92", port: "443")
        state.sawUDPTransport(program: "test.sweep.client", "203.0.113.93", port: "51820")
        state.sawTCPTransport(program: "test.sweep.tcp", "203.0.113.94", port: "443")
        let later = Date().addingTimeInterval(FilterState.transportLifetime + 60)
        state.sweepTransports(inUse: ["203.0.113.94 443"], udpPrograms: ["test.sweep.client"], now: later, settled: true)
        let targets = state.transportTargets
        XCTAssertFalse(targets.contains("203.0.113.92 443"), "UDP 443 isn't kept at all")
        XCTAssertTrue(targets.contains("203.0.113.93 51820"))
        XCTAssertTrue(targets.contains("203.0.113.94 443"))
        // Marked seen then: a month on from there they are still kept.
        state.sweepTransports(inUse: [], udpPrograms: [], now: later.addingTimeInterval(86_400), settled: true)
        XCTAssertTrue(state.transportTargets.contains("203.0.113.93 51820"))
    }

    /// A VPN client dials sites directly for the programs it carries: a TCP endpoint on a web port
    /// may be one, and no system rule lets every program past the filter to it.
    func testNoSystemRuleForTCPOnWebPorts() {
        state.sawTCPTransport(program: "test.rules.site", "198.51.100.41", port: "443")
        state.sawTCPTransport(program: "test.rules.server", "198.51.100.43", port: "8388")
        state.sawUDPTransport(program: "test.rules.client", "198.51.100.44", port: "51820")
        let ruled = state.transports().map { "\($0.udp ? "udp" : "tcp") \($0.address) \($0.port)" }
        XCTAssertFalse(ruled.contains("tcp 198.51.100.41 443"))
        XCTAssertTrue(ruled.contains("tcp 198.51.100.43 8388"))
        XCTAssertTrue(ruled.contains("udp 198.51.100.44 51820"))
        XCTAssertTrue(state.transportTargets.contains("198.51.100.41 443"), "still found in use")
    }

    /// No count of servers kept: as many as macOS's rules have room for after the guard's, the
    /// ones used last, in a steady order.
    func testServersInTheRoomLeftUsedLastFirst() {
        let now = Date()
        state.lock.withLock {
            var udp: [String: Date] = [:]
            for i in 0..<120 { udp["test.rules.many 198.51.100.\(i) 51820"] = now.addingTimeInterval(Double(i)) }
            state.memory.udpTransports = udp
            state.endpointsAtStart = nil
        }
        XCTAssertEqual(state.transports().filter { $0.address.hasPrefix("198.51.100.") && $0.port == "51820" }.count, 120, "no count kept")
        let some = state.transports(room: 3).map(\.address)
        XCTAssertEqual(some, ["198.51.100.117", "198.51.100.118", "198.51.100.119"], "the ones used last, in order")
        XCTAssertTrue(state.transports(room: 0).isEmpty)
    }

    /// A VPN client's own UDP to a public service (a STUN server as it connects, the time) is no
    /// server of its tunnel: no system rule lets every program's UDP to it past the filter.
    func testNoSystemRuleForPublicServices() {
        for port in ["3478", "3479", "5349", "19302", "123"] {
            state.sawUDPTransport(program: "test.rules.stun", "198.51.100.45", port: port)
        }
        state.sawUDPTransport(program: "test.rules.quic", "198.51.100.46", port: "36712")
        XCTAssertFalse(state.transportTargets.contains { $0.hasPrefix("198.51.100.45 ") })
        XCTAssertFalse(state.isServer(program: "test.rules.stun", "198.51.100.45", port: "3478", udp: true))
        XCTAssertTrue(state.transportTargets.contains("198.51.100.46 36712"))
    }
}

/// The settings: the same again keep their rules, and another version's are kept as they are.
extension ClientDecisionTests {
    func testTheSameSettingsAgainKeepTheirRules() {
        let before = state.snapshot()
        defer {
            state.apply(before)
            state.setMode(before.mode, revertAfter: 0)
        }
        var config = FilterConfig()
        config.listMode = .allowlist
        config.listText = "example.com\n203.0.113.0/24"
        state.apply(config)
        let first = state.currentPolicy
        var parsed = FilterState.policies(config).1.with(mode: first.mode)
        parsed.listWaits = state.lock.withLock { state.waits }
        XCTAssertEqual(first, parsed, "parsed from the settings")
        state.setMode(.observe, revertAfter: 0)
        state.apply(config)
        XCTAssertEqual(state.currentPolicy, first.with(mode: .observe), "the same rules, the mode as it is now")
        config.listText += "\nexample.org"
        state.apply(config)
        XCTAssertTrue(state.currentPolicy.list.contains(host: "www.example.org"), "new lists parsed")
        XCTAssertEqual(state.currentPolicy.mode, .observe)
    }

    /// Without a secure connection chosen the white list waits (`Policy.listWaits`): it closes
    /// nothing, nor does what hangs on it (`listsClose`), while blocking goes on for what is closed
    /// always (`blocks`). The black list never waits. A program allowed, the white list closes; the
    /// last one forgotten, it waits again.
    func testTheWhiteListWaitsForASecureConnectionTheBlackListDoesNot() {
        let before = state.snapshot()
        let decisions = state.lock.withLock { state.memory.clientDecisions }
        defer {
            state.lock.withLock { state.memory.clientDecisions = decisions }
            state.apply(before)
            state.setMode(before.mode, revertAfter: 0)
        }
        state.lock.withLock { state.memory.clientDecisions = [:] }
        var config = FilterConfig()
        config.listMode = .allowlist
        config.listText = "example.com"
        state.apply(config)
        state.setMode(.enforce, revertAfter: 0)
        XCTAssertTrue(state.blocks)
        XCTAssertFalse(state.listsClose)
        XCTAssertTrue(state.currentPolicy.listWaits)
        config.listMode = .blocklist
        state.apply(config)
        XCTAssertTrue(state.listsClose, "the black list needs no secure connection")
        XCTAssertFalse(state.currentPolicy.listWaits)
        config.listMode = .allowlist
        state.apply(config)
        let k = "com.example.client.\(UUID().uuidString)"
        state.decide(k, .allowed)
        XCTAssertTrue(state.listsClose)
        XCTAssertFalse(state.currentPolicy.listWaits)
        state.decide(k, nil)
        XCTAssertFalse(state.listsClose, "the last one forgotten")
        XCTAssertTrue(state.currentPolicy.listWaits)
        state.setMode(.observe, revertAfter: 0)
        XCTAssertFalse(state.blocks)
    }

    /// Saved by a later version: settings it doesn't know, or a value it can't read. The file is
    /// taken as another version's, and kept as it is until the app sends its own.
    func testSettingsOfAnotherVersionTold() throws {
        var config = FilterConfig()
        config.listMode = .blocklist
        config.blockText = "example.com"
        let ours = try JSONEncoder().encode(config)
        XCTAssertEqual(FilterState.readConfig(ours).config, config)
        XCTAssertFalse(FilterState.readConfig(ours).foreign, "this version's own")
        XCTAssertFalse(FilterState.readConfig(try JSONEncoder().encode(FilterConfig())).foreign, "no list mode chosen")
        XCTAssertFalse(FilterState.readConfig(Data(#"{"mode":"observe"}"#.utf8)).foreign, "an earlier version's, with fewer keys")

        var later = try XCTUnwrap(JSONSerialization.jsonObject(with: ours) as? [String: Any])
        later["laterSetting"] = ["a": 1]
        let read = FilterState.readConfig(try JSONSerialization.data(withJSONObject: later))
        XCTAssertEqual(read.config, config, "what this version knows, read")
        XCTAssertTrue(read.foreign)

        // A value it doesn't know costs that setting alone: the lists still read.
        later["laterSetting"] = nil
        later["listMode"] = "laterMode"
        let laterMode = FilterState.readConfig(try JSONSerialization.data(withJSONObject: later))
        XCTAssertNil(laterMode.config?.listMode, "no list mode: nothing filtered")
        XCTAssertEqual(laterMode.config?.blockText, "example.com")
        XCTAssertTrue(laterMode.foreign)
        later["listMode"] = "blocklist"
        later["mode"] = "laterMode"
        let laterRule = FilterState.readConfig(try JSONSerialization.data(withJSONObject: later))
        XCTAssertEqual(laterRule.config?.listMode, .blocklist)
        XCTAssertEqual(laterRule.config?.mode, FilterConfig().mode)
        XCTAssertTrue(laterRule.foreign, "written back, the later mode would be lost")
        later["mode"] = "enforce"
        later["checkLookups"] = "yes"
        XCTAssertTrue(FilterState.readConfig(try JSONSerialization.data(withJSONObject: later)).foreign)
        XCTAssertTrue(FilterState.readConfig(Data("{".utf8)).foreign)
        XCTAssertNil(FilterState.readConfig(Data("{".utf8)).config)
    }

    /// A look made for a miss notes the interfaces: the comparison right after doesn't look again.
    func testALookForAMissIsntRepeated() {
        let owners = TunnelOwners()
        let me = ProcessSockets.owner(getpid())!
        owners.current(missedBy: me)
        let looked = owners.scannedAt
        XCTAssertTrue(looked.isFinite)
        owners.current()
        XCTAssertEqual(owners.scannedAt, looked)
        owners.current(missedBy: me)
        XCTAssertEqual(owners.scannedAt, looked, "not again within ten seconds")
        XCTAssertFalse(owners.holds(AppIdentity(token: nil)), "no process: nothing looked for")
    }
}

private extension Policy {
    func with(mode: Policy.Mode) -> Policy {
        var policy = self
        policy.mode = mode
        return policy
    }
}
