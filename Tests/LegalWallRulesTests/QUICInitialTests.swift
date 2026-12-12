// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
import CryptoKit
@testable import LegalWallRules

/// The site's name in a QUIC connection's first packets.
final class QUICInitialTests: XCTestCase {
    static let dcid: [UInt8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]

    /// The keys of the example in RFC 9001, Appendix A.1.
    func testKeysAreThoseOfTheStandard() throws {
        let k = try XCTUnwrap(QUICInitial.Keys(version: QUICInitial.version1, dcid: Self.dcid))
        XCTAssertEqual(QUICInitial.Keys.bytes(k.key), hex("1f369613dd76d5467730efcbe3b1a22d"))
        XCTAssertEqual(k.iv, hex("fa044b2f42a3fd3b46fb255c"))
        XCTAssertEqual(k.hp, hex("9f50449e04a0e810283a1e9933adedd2"))
        // Its header protection, Appendix A.2.
        let mask = try XCTUnwrap(QUICInitial.mask(k.hp, hex("d1b1c98dd7689fb8ec11d242b123dc9b")))
        XCTAssertEqual(Array(mask.prefix(5)), hex("437b9aec36"))
    }

    func testTheNameOfOnePacket() {
        let hello = Self.hello("www.example.org")
        let d = Self.initial(pn: 0, frames: Self.crypto(0, hello))
        XCTAssertEqual(QUICInitial.read(Data(d)), .hello(name: "www.example.org", hidden: false))
    }

    /// A ClientHello over two datagrams, its parts out of order, pings and padding between: the
    /// first datagram alone asks for more.
    func testAHelloOverTwoDatagramsInParts() {
        let hello = Self.hello("rr4---sn-example.video.example")
        let first = Self.initial(pn: 0, frames: [0x01] + Self.crypto(30, Array(hello[30..<50])) + [0x00, 0x00, 0x01]
                                     + Self.crypto(0, Array(hello[0..<30])))
        let second = Self.initial(pn: 1, frames: Self.crypto(50, Array(hello[50...])))
        XCTAssertEqual(QUICInitial.read(Data(first)), .partial)
        XCTAssertEqual(QUICInitial.read(Data(first + second)), .hello(name: "rr4---sn-example.video.example", hidden: false))
        // Zeros after the first datagram's packet, outside it.
        XCTAssertEqual(QUICInitial.read(Data(first + [UInt8](repeating: 0, count: 37) + second)),
                       .hello(name: "rr4---sn-example.video.example", hidden: false))
        // The stream's start missing: nothing to read yet.
        XCTAssertEqual(QUICInitial.read(Data(second)), .partial)
    }

    func testVersion2() {
        let d = Self.initial(version: QUICInitial.version2, pn: 0, frames: Self.crypto(0, Self.hello("example.com")))
        XCTAssertEqual(QUICInitial.read(Data(d)), .hello(name: "example.com", hidden: false))
    }

    func testAnEncryptedNameIsNoticed() {
        let d = Self.initial(pn: 0, frames: Self.crypto(0, Self.hello("public.example.net", encrypted: true)))
        XCTAssertEqual(QUICInitial.read(Data(d)), .hello(name: "public.example.net", hidden: true))
    }

    /// A 0-RTT packet after the Initial in the same datagram is passed over.
    func testAnotherPacketInTheDatagram() {
        let hello = Self.hello("example.com")
        var zeroRTT: [UInt8] = [0xD3] + Self.be32(1) + [UInt8(Self.dcid.count)] + Self.dcid + [0x00]
        zeroRTT += [0x40, 40] + [UInt8](repeating: 0xAB, count: 40)
        let first = Self.initial(pn: 0, frames: Self.crypto(0, Array(hello[0..<20])), pad: 600)
        let second = Self.initial(pn: 1, frames: Self.crypto(20, Array(hello[20...])))
        XCTAssertEqual(QUICInitial.read(Data(first + zeroRTT + second)), .hello(name: "example.com", hidden: false))
    }

    func testWhatIsNoQUIC() {
        XCTAssertEqual(QUICInitial.read(Samples.clientHello("example.com")), .none)
        XCTAssertEqual(QUICInitial.read(Data([UInt8](repeating: 0xC3, count: 1200))), .none)
        XCTAssertEqual(QUICInitial.read(Data()), .none)
        // A packet that doesn't open: its tag changed.
        var d = Self.initial(pn: 0, frames: Self.crypto(0, Self.hello("example.com")))
        d[d.count - 1] ^= 0xFF
        XCTAssertEqual(QUICInitial.read(Data(d)), .none)
        // Another version (a draft's): not read.
        var other = Self.initial(pn: 0, frames: Self.crypto(0, Self.hello("example.com")))
        other[4] = 0x1d
        XCTAssertEqual(QUICInitial.read(Data(other)), .none)
        // Cut short: the rest of the datagram never came.
        XCTAssertEqual(QUICInitial.read(Data(Self.initial(pn: 0, frames: Self.crypto(0, Self.hello("example.com"))).prefix(700))), .none)
    }

    // MARK: Packets built as a client sends them

    static func hello(_ name: String, encrypted: Bool = false) -> [UInt8] {
        Array(Samples.clientHello(name, encrypted: encrypted).dropFirst(5))      // the handshake message, no record
    }

    static func be32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8(v >> 16 & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)] }

    static func varint(_ v: Int) -> [UInt8] { v < 64 ? [UInt8(v)] : [UInt8(0x40 | v >> 8), UInt8(v & 0xFF)] }

    static func crypto(_ offset: Int, _ data: [UInt8]) -> [UInt8] { [0x06] + varint(offset) + varint(data.count) + data }

    /// A client's Initial packet, protected as RFC 9001 §5 says, padded inside to `pad` bytes.
    static func initial(version: UInt32 = QUICInitial.version1, pn: UInt32, frames: [UInt8], pad: Int = 1200) -> [UInt8] {
        let k = QUICInitial.Keys(version: version, dcid: dcid)!
        let type: UInt8 = version == QUICInitial.version2 ? 1 : 0
        var header: [UInt8] = [0xC0 | type << 4 | 0x03] + be32(version) + [UInt8(dcid.count)] + dcid + [0x00, 0x00]
        var payload = frames
        let room = pad - header.count - 2 - 4 - 16
        if payload.count < room { payload += [UInt8](repeating: 0, count: room - payload.count) }
        let length = 4 + payload.count + 16
        header += [UInt8(0x40 | length >> 8), UInt8(length & 0xFF)] + be32(pn)
        var nonce = k.iv
        for (i, b) in be32(pn).enumerated() { nonce[8 + i] ^= b }
        let sealed = try! AES.GCM.seal(payload, using: k.key, nonce: AES.GCM.Nonce(data: nonce), authenticating: header)
        var packet = header + Array(sealed.ciphertext) + Array(sealed.tag)
        let at = header.count - 4
        let mask = QUICInitial.mask(k.hp, Array(packet[(at + 4)..<(at + 20)]))!
        packet[0] ^= mask[0] & 0x0F
        for i in 0..<4 { packet[at + i] ^= mask[1 + i] }
        return packet
    }
}

private func hex(_ s: String) -> [UInt8] {
    var out: [UInt8] = []
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}
