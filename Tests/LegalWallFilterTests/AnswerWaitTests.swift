// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter

final class AnswerWaitTests: FilterTestCase {
    /// Counts what was let go, from any thread.
    final class Tally: @unchecked Sendable {
        private let lock = NSLock()
        private var settled: [String] = []
        func add(_ s: String) { lock.withLock { settled.append(s) } }
        var all: [String] { lock.withLock { settled } }
    }

    final class Flag: @unchecked Sendable {
        private let lock = NSLock()
        private var on = true
        var value: Bool { get { lock.withLock { on } } set { lock.withLock { on = newValue } } }
    }

    func testRoomPerProgramAndInAll() {
        let wait = AnswerWait()
        for _ in 0..<AnswerWait.mostPerProgram { XCTAssertTrue(wait.hold("a", waiting: { true }, settle: {})) }
        XCTAssertFalse(wait.hold("a", waiting: { true }, settle: {}), "one program can't take all the room")
        var i = 0
        while wait.count < AnswerWait.most {
            XCTAssertTrue(wait.hold("p\(i)", waiting: { true }, settle: {}))
            i += 1
        }
        XCTAssertFalse(wait.hold("other", waiting: { true }, settle: {}), "full: dropped as before")
    }

    func testAnswerLetsGoOnlyWhatItSettles() {
        let wait = AnswerWait(), tally = Tally(), a = Flag(), b = Flag()
        XCTAssertTrue(wait.hold("a", waiting: { a.value }, settle: { tally.add("a1") }))
        XCTAssertTrue(wait.hold("a", waiting: { a.value }, settle: { tally.add("a2") }))
        XCTAssertTrue(wait.hold("b", waiting: { b.value }, settle: { tally.add("b") }))
        wait.recheck()
        XCTAssertEqual(tally.all, [], "no answer yet: still held")
        a.value = false
        wait.recheck()
        XCTAssertEqual(tally.all, ["a1", "a2"])
        XCTAssertEqual(wait.count, 1)
        wait.recheck()
        XCTAssertEqual(tally.all, ["a1", "a2"], "each is let go once")
        // The room freed is the program's again.
        for _ in 0..<AnswerWait.mostPerProgram { XCTAssertTrue(wait.hold("a", waiting: { true }, settle: {})) }
    }

    func testNoAnswerInTimeLetsGo() {
        let wait = AnswerWait(), tally = Tally()
        XCTAssertTrue(wait.hold("a", at: 100, waiting: { true }, settle: { tally.add("old") }))
        XCTAssertTrue(wait.hold("a", at: 150, waiting: { true }, settle: { tally.add("new") }))
        wait.expire(at: 100 + AnswerWait.longest - 1)
        XCTAssertEqual(tally.all, [])
        wait.expire(at: 100 + AnswerWait.longest)
        XCTAssertEqual(tally.all, ["old"])
        wait.expire(at: 150 + AnswerWait.longest)
        XCTAssertEqual(tally.all, ["old", "new"])
        XCTAssertEqual(wait.count, 0)
    }
}
