// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

/// Where plain-HTTP requests to a proxy end (`HTTPFraming`), for each on a connection to be read,
/// and the addresses a proxy may read otherwise (`ProxyRequest.isAmbiguousAddress`).
final class HTTPFramingTests: XCTestCase {
    private func data(_ s: String) -> Data { Data(s.utf8) }

    func testRequestWithoutBody() {
        let head = "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"
        XCTAssertEqual(HTTPFraming.request(data(head + "GET http://b.example/ HTTP/1.1\r\n")),
                       .request(headers: head.utf8.count, body: .length(0), upgrade: false))
    }

    func testRequestWithLength() {
        let head = "POST http://a.example/form HTTP/1.1\r\nHost: a.example\r\ncontent-length: 11\r\n\r\n"
        XCTAssertEqual(HTTPFraming.request(data(head + "hello world")), .request(headers: head.utf8.count, body: .length(11), upgrade: false))
    }

    func testLengthsThatDisagreeAreUnreadable() {
        let head = "POST http://a.example/ HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"
        XCTAssertEqual(HTTPFraming.request(data(head)), .unreadable)
        XCTAssertEqual(HTTPFraming.request(data("POST http://a.example/ HTTP/1.1\r\nContent-Length: -1\r\n\r\n")), .unreadable)
    }

    /// A bare LF or CR, a length with chunks: each proxy may end the request elsewhere.
    func testAgainstTheGrammarIsUnreadable() {
        XCTAssertEqual(HTTPFraming.request(data("GET http://a.example/ HTTP/1.1\nHost: a.example\r\n\r\n")), .unreadable)
        XCTAssertEqual(HTTPFraming.request(data("GET http://a.example/ HTTP/1.1\r\nX: a\rb\r\n\r\n")), .unreadable)
        XCTAssertEqual(HTTPFraming.request(data("POST http://a.example/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n")), .unreadable)
    }

    func testChunkedAndUpgrade() {
        let chunked = "POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        XCTAssertEqual(HTTPFraming.request(data(chunked)), .request(headers: chunked.utf8.count, body: .chunked, upgrade: false))
        let upgrade = "GET http://a.example/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        XCTAssertEqual(HTTPFraming.request(data(upgrade)), .request(headers: upgrade.utf8.count, body: .length(0), upgrade: true))
    }

    func testHeadersNotWholeYet() {
        XCTAssertEqual(HTTPFraming.request(data("GET http://a.example/ HTTP/1.1\r\nHost: a.ex")), .more)
        XCTAssertEqual(HTTPFraming.request(Data(repeating: 0x41, count: HTTPFraming.most)), .unreadable)
    }

    func testChunks() {
        XCTAssertEqual(HTTPFraming.chunk(data("5\r\nhello\r\n0\r\n\r\n")), .chunk(10))
        XCTAssertEqual(HTTPFraming.chunk(data("1a;ext=1\r\n")), .chunk(10 + 26 + 2))
        XCTAssertEqual(HTTPFraming.chunk(data("0\r\n\r\nGET")), .last(5))
        XCTAssertEqual(HTTPFraming.chunk(data("0\r\nX-Sum: 1\r\n\r\n")), .last(15))
        XCTAssertEqual(HTTPFraming.chunk(data("0\r\nX-Sum")), .more)
        XCTAssertEqual(HTTPFraming.chunk(data("5")), .more)
        XCTAssertEqual(HTTPFraming.chunk(data("zz\r\n")), .unreadable)
    }

    func testAddressesWithALeadingZero() {
        XCTAssertTrue(ProxyRequest.isAmbiguousAddress("010.010.010.010"))
        XCTAssertTrue(ProxyRequest.isAmbiguousAddress("192.168.01.1"))
        XCTAssertFalse(ProxyRequest.isAmbiguousAddress("10.10.10.10"))
        XCTAssertFalse(ProxyRequest.isAmbiguousAddress("0.0.0.0"))
        XCTAssertFalse(ProxyRequest.isAmbiguousAddress("site.example"))
        XCTAssertFalse(ProxyRequest.isAmbiguousAddress("01"))
    }
}
