// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import LegalWallRules

/// The filter decides on every new connection while the program making it waits: the rules must
/// stay quick with the largest lists. The bounds are loose, for slow machines and debug builds.
final class PerformanceTests: XCTestCase {
    static let size = 200_000

    static let text: String = {
        var lines = (0..<size).map { "site\($0).example" }
        // Networks apart from one another (every other one), as a country's are: searched, not merged.
        lines += (0..<1_000).map { "45.\($0 / 128).\($0 % 128 * 2).0/24" }
        lines += (0..<1_000).map { "2001:db8:\(String($0 * 2, radix: 16))::/48" }
        return lines.joined(separator: "\n")
    }()

    func testALargeListReadsQuickly() {
        let start = Date()
        let list = SiteList(text: Self.text)
        XCTAssertEqual(list.domains.count, Self.size)
        XCTAssertLessThan(Date().timeIntervalSince(start), 60)
    }

    func testDecisionsStayQuickWithALargeList() {
        let policy = Policy(mode: .enforce, list: SiteList(text: Self.text))
        let hosts = (0..<20_000).map { $0 % 2 == 0 ? "www.site\($0).example" : "a.b.c.unlisted\($0).test" }
        let start = Date()
        var listed = 0, byAddress = 0
        for (i, host) in hosts.enumerated() {
            if case .allow(.listed) = policy.decide(host: host, ip: "192.0.2.\(i % 250)", path: .direct, canSniff: false) { listed += 1 }
            // By address alone, in IPv4 and IPv6: half of each in a network of the list.
            if case .allow(.listed) = policy.decide(host: nil, ip: "45.\(i % 8).\(i % 256).7", path: .direct, canSniff: false) { byAddress += 1 }
            if case .allow(.listed) = policy.decide(host: nil, ip: "2001:db8:\(String(i % 512, radix: 16))::7", path: .direct, canSniff: false) {
                byAddress += 1
            }
            _ = policy.decideLookup(name: host, path: .direct)
        }
        XCTAssertEqual(listed, hosts.count / 2)
        XCTAssertEqual(byAddress, hosts.count)
        XCTAssertLessThan(Date().timeIntervalSince(start), 30)
    }
}
