// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules
@testable import LegalWallFilter

/// The names the system's lookups gave each address, for connections that hide theirs.
final class LookedUpNamesTests: FilterTestCase {
    func testAnAnswersAddressesAreForTheNameAsked() throws {
        let names = LookedUpNames(file: nil)
        // "www.Example.org", by way of a CNAME to cdn.example.net, at 192.0.2.34 and 2001:db8::1.
        var b: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]
        for label in ["www", "Example", "org"] { b += [UInt8(label.utf8.count)] + Array(label.utf8) }
        b += [0, 0, 1, 0, 1]
        b += [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 34]
        b += [0xC0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        names.learn(try XCTUnwrap(DNSMessage(Data(b))))
        XCTAssertEqual(names.names(of: "192.0.2.34"), ["www.example.org"])
        XCTAssertEqual(names.names(of: "2001:0db8:0:0::1"), ["www.example.org"], "in any writing")
        XCTAssertEqual(names.names(of: "192.0.2.35"), [])
    }

    func testOneAddressManySites() {
        let names = LookedUpNames(file: nil)
        for i in 0..<(LookedUpNames.perAddress + 3) { names.remember(["192.0.2.1"], for: "site\(i).example") }
        names.remember(["192.0.2.1"], for: "site5.example")
        let kept = names.names(of: "192.0.2.1")
        XCTAssertEqual(kept.count, LookedUpNames.perAddress, "the last ones")
        XCTAssertEqual(kept.last, "site5.example", "asked again: the latest")
        XCTAssertFalse(kept.contains("site0.example"))
        names.remember(["127.0.0.1", "10.0.0.1"], for: "local.example")
        XCTAssertEqual(names.names(of: "10.0.0.1"), [], "local addresses aren't sites")
    }

    func testTheMemoryStaysBounded() {
        let names = LookedUpNames(file: nil)
        let n = LookedUpNames.generation
        func address(_ i: Int) -> String { "45.\(i >> 8 & 255).\(i & 255).1" }
        for i in 0..<(2 * n + 1) { names.remember([address(i)], for: "s\(i).example") }
        // The first generation is gone, the second kept, the third begun.
        XCTAssertEqual(names.names(of: address(0)), [])
        XCTAssertEqual(names.names(of: address(n + 1)), ["s\(n + 1).example"])
        XCTAssertEqual(names.names(of: address(2 * n)), ["s\(2 * n).example"])
    }

    func testKeptAcrossRestarts() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("looked-up-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        let first = LookedUpNames(file: file)
        first.remember(["192.0.2.7"], for: "example.org")
        first.save()
        XCTAssertEqual(LookedUpNames(file: file).names(of: "192.0.2.7"), ["example.org"])
    }
}
