// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import Darwin
@testable import LegalWallFilter

/// A UDP socket connected from an address of its own, told by the socket itself
/// (`ProcessSockets.connectedUDP`): QUIC needs no guard, a socket sending wherever it names does.
final class ConnectedUDPTests: XCTestCase {
    private func address(_ ip: String, _ port: UInt16) -> sockaddr_in {
        var to = sockaddr_in()
        to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        to.sin_family = sa_family_t(AF_INET)
        to.sin_port = port.bigEndian
        to.sin_addr.s_addr = inet_addr(ip)
        return to
    }

    func testConnectedSocketIsToldOnlyForItsPeerAndAddress() throws {
        let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        XCTAssertGreaterThanOrEqual(s, 0)
        defer { close(s) }
        var to = address("127.0.0.1", 9)
        let connected = withUnsafePointer(to: &to) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(connected, 0)
        let pid = getpid()
        XCTAssertTrue(ProcessSockets.connectedUDP(pid, to: "127.0.0.1", port: "9", from: ["127.0.0.1"]))
        XCTAssertEqual(ProcessSockets.owner(pid).flatMap(ProcessSockets.sockets(of:))?.peers.contains([127, 0, 0, 1]), true)
        XCTAssertFalse(ProcessSockets.connectedUDP(pid, to: "127.0.0.1", port: "10", from: ["127.0.0.1"]), "another peer")
        XCTAssertFalse(ProcessSockets.connectedUDP(pid, to: "127.0.0.2", port: "9", from: ["127.0.0.1"]), "another address")
        XCTAssertFalse(ProcessSockets.connectedUDP(pid, to: "127.0.0.1", port: "9", from: ["10.0.0.1"]), "not from a tunnel")
        XCTAssertFalse(ProcessSockets.connectedUDP(pid, to: "127.0.0.1", port: "9", from: []), "no tunnel")
    }

    func testSocketSendingWhereverItNamesIsNot() {
        let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        XCTAssertGreaterThanOrEqual(s, 0)
        defer { close(s) }
        var to = address("127.0.0.1", 9)
        let sent = withUnsafePointer(to: &to) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, "x", 1, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(sent, 1)
        XCTAssertFalse(ProcessSockets.connectedUDP(getpid(), to: "127.0.0.1", port: "9", from: ["127.0.0.1"]))
    }

    func testGoneProcessIsNot() {
        XCTAssertFalse(ProcessSockets.connectedUDP(999_999, to: "127.0.0.1", port: "9", from: ["127.0.0.1"]))
    }
}
