// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter
@testable import LegalWallRules

/// Who launched a program (`Lineage`), on a table of processes made up for the test.
final class LineageTests: FilterTestCase {
    final class Table: ProcessTable, @unchecked Sendable {
        struct Process { var parent: Int32; var started: UInt64; var version: UInt32; var id: String }
        let lock = NSLock()
        var processes: [Int32: Process] = [:]
        /// What a program is, where it is more than its name: an app's.
        var known: [String: Forebear] = [:]
        var reads = 0

        func set(_ pid: Int32, parent: Int32, started: UInt64, id: String, version: UInt32 = 1) {
            lock.withLock { processes[pid] = Process(parent: parent, started: started, version: version, id: id) }
        }
        func remove(_ pid: Int32) { lock.withLock { processes[pid] = nil } }

        func info(_ pid: Int32) -> (parent: Int32, started: UInt64)? {
            lock.withLock {
                reads += 1
                return processes[pid].map { ($0.parent, $0.started) }
            }
        }
        func version(_ pid: Int32) -> UInt32? { lock.withLock { processes[pid]?.version } }
        func identity(_ pid: Int32, version: UInt32?) -> Forebear? { nil }
        func file(_ pid: Int32, version: UInt32?) -> String? { lock.withLock { processes[pid].map { "/bin/" + $0.id } } }
        func identity(file: String) -> Forebear {
            let id = String(file.dropFirst(5))
            return lock.withLock { known[id] } ?? Forebear(identifier: id, bundle: nil)
        }
        func all() -> [Int32] { lock.withLock { Array(processes.keys) } }
    }

    private func ids(_ chain: [Forebear]) -> [String] { chain.compactMap(\.identifier) }

    func testUpToTheSystem() {
        let t = Table()
        t.set(1, parent: 0, started: 1, id: "launchd")
        t.set(100, parent: 1, started: 10, id: "terminal")
        t.set(200, parent: 100, started: 20, id: "zsh")
        t.set(300, parent: 200, started: 30, id: "node")
        let lineage = Lineage(table: t)
        XCTAssertEqual(ids(lineage.forebears(pid: 300, version: 1)), ["zsh", "terminal"])
        XCTAssertEqual(ids(lineage.forebears(pid: 100, version: 1)), [], "launched by the system")
        // The parent's own chain was learned on the way.
        t.reads = 0
        XCTAssertEqual(ids(lineage.forebears(pid: 200, version: 1)), ["terminal"])
        XCTAssertEqual(t.reads, 1, "the process alone is read")
    }

    func testTheAppThatLaunchedAProgram() {
        let t = Table()
        t.known["v2rayN"] = Forebear(identifier: nil, bundle: "2dust.v2rayN", signer: "cdhash:aa", macOS: false)
        t.known["terminal"] = Forebear(identifier: "com.apple.Terminal", bundle: "com.apple.Terminal", macOS: true)
        t.set(1, parent: 0, started: 1, id: "launchd")
        t.set(100, parent: 1, started: 10, id: "v2rayN")
        t.set(200, parent: 100, started: 20, id: "sudo")
        t.set(300, parent: 200, started: 30, id: "sing-box")
        t.set(400, parent: 100, started: 40, id: "xray")
        t.set(500, parent: 1, started: 50, id: "terminal")
        t.set(600, parent: 500, started: 60, id: "zsh")
        t.set(700, parent: 600, started: 70, id: "wget")
        let lineage = Lineage(table: t)
        XCTAssertEqual(lineage.launcher(pid: 300, version: 1)?.bundle, "2dust.v2rayN", "by way of sudo")
        XCTAssertEqual(lineage.launcher(pid: 400, version: 1)?.signer, "cdhash:aa", "the app's own signer")
        XCTAssertNil(lineage.launcher(pid: 700, version: 1), "what is run in Terminal is the user's")
        XCTAssertNil(lineage.launcher(pid: 100, version: 1), "launched by the system")
    }

    func testAnAppNotKnownToBeOtherThanMacOSsIsNoLauncher() {
        let tool = Forebear(identifier: "tool", bundle: nil)
        XCTAssertNil(Lineage.launcher(in: [tool, Forebear(identifier: nil, bundle: "com.example.app")]),
                     "kept before an app's facts were")
        XCTAssertEqual(Lineage.launcher(in: [tool, Forebear(identifier: nil, bundle: "com.example.app", macOS: false)])?.bundle,
                       "com.example.app")
        XCTAssertNil(Lineage.launcher(in: [Forebear(identifier: nil, bundle: "com.apple.Terminal", macOS: true),
                                           Forebear(identifier: nil, bundle: "com.example.app", macOS: false)]),
                     "the nearest app decides")
    }

    func testANumberTakenByAYoungerProcessEndsTheChain() {
        let t = Table()
        t.set(100, parent: 1, started: 10, id: "terminal")
        t.set(300, parent: 200, started: 30, id: "node")
        // 200 quit, and its number went to a process started after node.
        t.set(200, parent: 100, started: 40, id: "other")
        XCTAssertEqual(ids(Lineage(table: t).forebears(pid: 300, version: 1)), [])
    }

    func testTheLauncherQuittingAfterwardsChangesNothing() {
        let t = Table()
        t.set(100, parent: 1, started: 10, id: "terminal")
        t.set(300, parent: 100, started: 30, id: "curl")
        let lineage = Lineage(table: t)
        XCTAssertEqual(ids(lineage.forebears(pid: 300, version: 1)), ["terminal"])
        t.remove(100)
        t.set(300, parent: 1, started: 30, id: "curl")
        XCTAssertEqual(ids(lineage.forebears(pid: 300, version: 1)), ["terminal"])
        // Its own child, launched since: by way of it.
        t.set(400, parent: 300, started: 50, id: "sh")
        XCTAssertEqual(ids(lineage.forebears(pid: 400, version: 1)), ["curl", "terminal"])
    }

    func testANewProgramInTheSameProcessIsAnother() {
        let t = Table()
        t.set(100, parent: 1, started: 10, id: "terminal")
        t.set(300, parent: 100, started: 30, id: "sh")
        let lineage = Lineage(table: t)
        XCTAssertEqual(ids(lineage.forebears(pid: 300, version: 1)), ["terminal"])
        // The shell ran curl in its place (exec): the same number and start, another version.
        t.set(300, parent: 1, started: 30, id: "curl", version: 2)
        XCTAssertEqual(ids(lineage.forebears(pid: 300, version: 2)), [], "found anew: its launcher is gone")
    }

    func testDeepestIsSixteen() {
        let t = Table()
        for i in 1...30 { t.set(Int32(100 + i), parent: i == 1 ? 1 : Int32(99 + i), started: UInt64(i), id: "p\(i)") }
        XCTAssertEqual(Lineage(table: t).forebears(pid: 130, version: 1).count, Lineage.deepest)
    }

    func testKeptAcrossARestart() throws {
        let t = Table()
        t.set(100, parent: 1, started: 10, id: "terminal")
        t.set(300, parent: 100, started: 30, id: "curl")
        t.set(301, parent: 100, started: 31, id: "git")
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("lineage-\(UUID().uuidString).json")
        let before = Lineage(table: t)
        _ = before.forebears(pid: 300, version: 1)
        _ = before.forebears(pid: 301, version: 1)
        before.save(to: file)
        // The terminal quit; git too, and its number went to another process.
        t.remove(100)
        t.set(300, parent: 1, started: 30, id: "curl")
        t.set(301, parent: 1, started: 99, id: "other")
        let after = Lineage(table: t)
        after.restore(from: file)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path), "read once")
        XCTAssertEqual(ids(after.forebears(pid: 300, version: 1)), ["terminal"])
        XCTAssertEqual(ids(after.forebears(pid: 301, version: 1)), [])
    }

    func testTheRunningProgramsUnderARule() {
        let t = Table()
        t.set(100, parent: 1, started: 10, id: "com.apple.Terminal")
        t.set(200, parent: 100, started: 20, id: "zsh")
        t.set(300, parent: 200, started: 30, id: "node")
        t.set(301, parent: 200, started: 31, id: "com.example.Editor")
        t.set(302, parent: 200, started: 32, id: "client.core")
        t.set(400, parent: 1, started: 40, id: "other")
        let list = Lineage(table: t).launched(by: ["com.apple.Terminal"], except: ["com.apple.Terminal": ["com.example.Editor"]]) {
            $0.identifier == "client.core" ? "client" : nil
        }
        let byID = Dictionary(uniqueKeysWithValues: list.map { ($0.program.identifier ?? "", $0) })
        XCTAssertEqual(Set(byID.keys), ["zsh", "node", "com.example.Editor", "client.core"])
        XCTAssertNil(byID["node"]?.exempt)
        XCTAssertEqual(byID["com.example.Editor"]?.exempt, "excepted")
        XCTAssertEqual(byID["client.core"]?.exempt, "client")
        XCTAssertEqual(byID["node"]?.launchedBy.identifier, "com.apple.Terminal")
    }

    /// The program a connection is for: another than its process only when the process is part of
    /// macOS, and never for the resolver.
    func testTheProgramAServiceSpeaksFor() {
        func token(pid: UInt32, version: UInt32) -> Data {
            var t = [UInt32](repeating: 0, count: 8)
            t[5] = pid
            t[7] = version
            return t.withUnsafeBytes { Data($0) }
        }
        let browser = token(pid: 500, version: 3), webkit = token(pid: 600, version: 1)
        XCTAssertTrue(Connection.speaksFor(forApp: browser, process: webkit, resolver: false, processIsApple: { true }))
        XCTAssertFalse(Connection.speaksFor(forApp: browser, process: webkit, resolver: false, processIsApple: { false }),
                       "a root program of another developer's naming the browser")
        XCTAssertFalse(Connection.speaksFor(forApp: browser, process: webkit, resolver: true, processIsApple: { true }))
        XCTAssertFalse(Connection.speaksFor(forApp: webkit, process: webkit, resolver: false, processIsApple: { true }))
        XCTAssertFalse(Connection.speaksFor(forApp: nil, process: webkit, resolver: false, processIsApple: { true }))
    }
}
