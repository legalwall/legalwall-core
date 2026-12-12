// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter
import LegalWallRules

final class SignerTests: XCTestCase {
    func testTheDeveloperFirstThenAppleThenTheCode() {
        XCTAssertEqual(Signer.of(team: "ABCDE12345", apple: false, cdhash: Data([1, 2])), "ABCDE12345")
        XCTAssertEqual(Signer.of(team: nil, apple: true, cdhash: Data([1, 2])), Signer.apple)
        XCTAssertEqual(Signer.of(team: "", apple: false, cdhash: Data([0x0a, 0xff])), "code:0aff")
        XCTAssertNil(Signer.of(team: nil, apple: false, cdhash: nil))
        XCTAssertTrue(Signer.isFingerprint("code:0aff"))
        XCTAssertTrue(Signer.isFingerprint("file:0aff"))
        XCTAssertFalse(Signer.isFingerprint("ABCDE12345"))
        XCTAssertTrue(Signer.isDeveloper("ABCDE12345"))
        XCTAssertFalse(Signer.isDeveloper(Signer.apple))
        XCTAssertFalse(Signer.isDeveloper("code:0aff"))
    }

    func testMacOSOwnProgramSignedByApple() {
        XCTAssertEqual(Signer.ofFile(URL(fileURLWithPath: "/usr/bin/true")), Signer.apple)
    }

    /// This test's own program is signed by no developer: ad hoc (Apple silicon) or not at all (Intel).
    func testProgramOfNoDeveloperToldByItsCode() throws {
        let tests = try XCTUnwrap(Bundle(for: Self.self).bundleURL as URL?)
        let signer = try XCTUnwrap(Signer.ofFile(tests))
        XCTAssertTrue(Signer.isFingerprint(signer), signer)
        XCTAssertEqual(Signer.ofFile(tests), signer, "the same, read again")
    }

    /// A file signed by no one: the hash of its bytes, another once they change.
    func testUnsignedFileToldByItsBytes() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("signer-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("one".utf8).write(to: file)
        let first = try XCTUnwrap(Signer.ofFile(file))
        XCTAssertTrue(first.hasPrefix("file:"), first)
        try Data("two, longer".utf8).write(to: file)
        let second = try XCTUnwrap(Signer.ofFile(file))
        XCTAssertNotEqual(first, second)
    }
}
