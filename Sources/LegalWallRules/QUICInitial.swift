// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import CryptoKit
import CommonCrypto

/// The site's name the first packets of a QUIC connection carry (HTTP/3). The client's Initial
/// packets hold its TLS ClientHello, protected with keys anyone derives from the packet itself
/// (RFC 9001 §5, RFC 9369 for version 2): they guard its integrity, not its secrecy. The ClientHello
/// may run over several packets and datagrams (a post-quantum key share makes it longer than one
/// datagram holds), and a client may put its parts in any order, with padding and pings between.
/// Read only here: nothing is changed or answered.
public enum QUICInitial {
    public enum Reading: Equatable {
        /// The whole ClientHello: the name it gives (nil: none) and whether it carries an encrypted one.
        case hello(name: String?, hidden: Bool)
        /// Initial packets whose ClientHello isn't whole yet: more of them are to come.
        case partial
        /// No client's Initial packet, or none that opens: QUIC of another version, or no QUIC.
        case none
    }

    /// The most bytes read: a ClientHello fills two or three datagrams, never this many.
    public static let most = 16_384

    static let version1: UInt32 = 0x0000_0001
    static let version2: UInt32 = 0x6b33_43cf
    static let salt1: [UInt8] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a]
    static let salt2: [UInt8] = [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                                 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9]

    /// The bytes a connection sent first, one datagram after another.
    public static func read(_ data: Data) -> Reading {
        let b = [UInt8](data.prefix(most))
        var at = 0
        var keys: (cid: [UInt8], keys: Keys)?
        var stream = CryptoStream()
        var opened = false
        while at < b.count {
            // Zeros after a datagram's packets: padding some clients add outside them.
            if b[at] == 0 { at += 1; continue }
            guard let p = LongHeader(b, at) else { break }
            // Cut where the bytes read so far end: the rest of the datagram is to come.
            guard p.end <= b.count else { return opened ? .partial : .none }
            defer { at = p.end }
            guard p.initial else { continue }
            if keys?.cid != p.dcid { keys = Keys(version: p.version, dcid: p.dcid).map { (p.dcid, $0) } }
            guard let k = keys?.keys, let payload = open(b, p, k) else {
                if opened { continue }
                return .none
            }
            opened = true
            // A frame not understood ends the packet's reading: what came before it stays.
            stream.add(frames: payload)
            if let hello = stream.hello() {
                guard let found = HostSniffer.clientHello([0x16, 0x03, 0x01, UInt8(hello.count >> 8), UInt8(hello.count & 0xFF)] + hello)
                else { return .none }
                return .hello(name: found.name, hidden: found.hidden)
            }
        }
        return opened && stream.mayGrow ? .partial : .none
    }

    // MARK: Packets

    /// A long header packet (RFC 9000 §17.2) at `at`: where its packet number lies and where it ends.
    struct LongHeader {
        var first: UInt8
        var version: UInt32
        var dcid: [UInt8]
        var initial: Bool
        var start: Int
        /// Where the protected packet number begins.
        var numberAt: Int
        var end: Int

        init?(_ b: [UInt8], _ at: Int) {
            var r = Cursor(b, at)
            guard let first = r.byte(), first & 0x80 != 0, let version = r.u32(),
                  version == QUICInitial.version1 || version == QUICInitial.version2,
                  let dcidLength = r.byte(), dcidLength <= 20, let dcid = r.bytes(Int(dcidLength)),
                  let scidLength = r.byte(), scidLength <= 20, r.skip(Int(scidLength)) else { return nil }
            let type = (first >> 4) & 0x03
            // Retry has no length: a client never sends one. Initial is type 0 in version 1, 1 in 2.
            let retry = version == QUICInitial.version1 ? type == 3 : type == 0
            guard !retry else { return nil }
            initial = version == QUICInitial.version1 ? type == 0 : type == 1
            if initial {
                guard let token = r.varint(), token <= UInt64(b.count), r.skip(Int(token)) else { return nil }
            }
            guard let length = r.varint(), length >= 20, length <= UInt64(QUICInitial.most) else { return nil }
            self.first = first
            self.version = version
            self.dcid = dcid
            start = at
            numberAt = r.at
            end = r.at + Int(length)
        }
    }

    /// The keys a client protects its Initial packets with: derived from the destination connection
    /// id of its first one (RFC 9001 §5.2, RFC 9369 §3.3.1).
    struct Keys {
        var key: SymmetricKey
        var iv: [UInt8]
        var hp: [UInt8]

        init?(version: UInt32, dcid: [UInt8]) {
            let v2 = version == QUICInitial.version2
            let initial = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: dcid), salt: v2 ? QUICInitial.salt2 : QUICInitial.salt1)
            let client = Self.expand(SymmetricKey(data: Data(initial)), "client in", 32)
            let prefix = v2 ? "quicv2 " : "quic "
            key = Self.expand(client, prefix + "key", 16)
            iv = Self.bytes(Self.expand(client, prefix + "iv", 12))
            hp = Self.bytes(Self.expand(client, prefix + "hp", 16))
        }

        /// HKDF-Expand-Label of TLS 1.3 (RFC 8446 §7.1), with no context.
        static func expand(_ secret: SymmetricKey, _ label: String, _ length: Int) -> SymmetricKey {
            let full = Array("tls13 \(label)".utf8)
            let info: [UInt8] = [UInt8(length >> 8), UInt8(length & 0xFF), UInt8(full.count)] + full + [0]
            return HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        }

        static func bytes(_ key: SymmetricKey) -> [UInt8] { key.withUnsafeBytes { Array($0) } }
    }

    /// One AES block, enciphered alone: the mask of the header protection (RFC 9001 §5.4.3).
    static func mask(_ key: [UInt8], _ sample: [UInt8]) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: 32)
        var moved = 0
        let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                             key, key.count, nil, sample, sample.count, &out, out.count, &moved)
        guard status == CCCryptorStatus(kCCSuccess), moved == 16 else { return nil }
        return Array(out.prefix(16))
    }

    /// The packet's frames, its header protection removed and its payload deciphered.
    static func open(_ b: [UInt8], _ p: LongHeader, _ k: Keys) -> [UInt8]? {
        guard p.numberAt + 4 + 16 <= p.end, let mask = mask(k.hp, Array(b[(p.numberAt + 4)..<(p.numberAt + 20)])) else { return nil }
        let first = p.first ^ (mask[0] & 0x0F)
        let numberLength = Int(first & 0x03) + 1
        var header = Array(b[p.start..<(p.numberAt + numberLength)])
        header[0] = first
        var nonce = k.iv
        for i in 0..<numberLength {
            header[p.numberAt - p.start + i] ^= mask[1 + i]
            nonce[12 - numberLength + i] ^= header[p.numberAt - p.start + i]
        }
        let body = p.numberAt + numberLength
        guard p.end - body > 16,
              let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: b[body..<(p.end - 16)],
                                               tag: b[(p.end - 16)..<p.end]),
              let plain = try? AES.GCM.open(box, using: k.key, authenticating: header) else { return nil }
        return Array(plain)
    }

    // MARK: Frames

    /// The CRYPTO frames' data, by its offset in the stream, put together from its start.
    struct CryptoStream {
        var parts: [Int: [UInt8]] = [:]

        /// Read up to the first frame not understood: an Initial packet carries no others than these.
        mutating func add(frames: [UInt8]) {
            var r = Cursor(frames, 0)
            while r.at < frames.count {
                guard let type = r.varint() else { return }
                switch type {
                case 0x00, 0x01:                                                       // PADDING, PING
                    continue
                case 0x02, 0x03:                                                       // ACK
                    guard r.varint() != nil, r.varint() != nil, let ranges = r.varint(), ranges < 256, r.varint() != nil else { return }
                    for _ in 0..<ranges { guard r.varint() != nil, r.varint() != nil else { return } }
                    if type == 0x03 { for _ in 0..<3 { guard r.varint() != nil else { return } } }
                case 0x06:                                                             // CRYPTO
                    guard let offset = r.varint(), offset < UInt64(QUICInitial.most), let length = r.varint(),
                          let data = r.bytes(Int(clamping: length)) else { return }
                    let at = Int(offset)
                    if (parts[at]?.count ?? -1) < data.count { parts[at] = data }
                default:                                                               // CONNECTION_CLOSE, others
                    return
                }
            }
        }

        /// The stream from its start, as far as it runs without a gap.
        var contiguous: [UInt8] {
            var out: [UInt8] = []
            for (at, data) in parts.sorted(by: { $0.key < $1.key }) {
                guard at <= out.count else { break }
                if at + data.count > out.count { out += data[(out.count - at)...] }
            }
            return out
        }

        /// The ClientHello, once whole.
        func hello() -> [UInt8]? {
            let s = contiguous
            guard s.count >= 4, s[0] == 0x01 else { return nil }
            let length = 4 + (Int(s[1]) << 16 | Int(s[2]) << 8 | Int(s[3]))
            guard length <= 0xFFFF, s.count >= length else { return nil }
            return Array(s.prefix(length))
        }

        /// Not a ClientHello's start, or one too long to read: nothing more will make it one.
        var mayGrow: Bool {
            let s = contiguous
            guard s.count >= 4 else { return s.first.map { $0 == 0x01 } ?? true }
            return s[0] == 0x01 && 4 + (Int(s[1]) << 16 | Int(s[2]) << 8 | Int(s[3])) <= 0xFFFF
        }
    }

    /// Bytes read in order, with QUIC's variable-length integers (RFC 9000 §16).
    struct Cursor {
        let b: [UInt8]
        var at: Int

        init(_ b: [UInt8], _ at: Int) {
            self.b = b
            self.at = at
        }

        mutating func byte() -> UInt8? {
            guard at < b.count else { return nil }
            defer { at += 1 }
            return b[at]
        }

        mutating func u32() -> UInt32? {
            guard at + 4 <= b.count else { return nil }
            defer { at += 4 }
            return b[at..<(at + 4)].reduce(0) { $0 << 8 | UInt32($1) }
        }

        mutating func bytes(_ n: Int) -> [UInt8]? {
            guard n >= 0, at + n <= b.count else { return nil }
            defer { at += n }
            return Array(b[at..<(at + n)])
        }

        mutating func skip(_ n: Int) -> Bool { bytes(n) != nil }

        mutating func varint() -> UInt64? {
            guard let first = byte() else { return nil }
            let length = 1 << Int(first >> 6)
            var value = UInt64(first & 0x3F)
            for _ in 1..<length {
                guard let next = byte() else { return nil }
                value = value << 8 | UInt64(next)
            }
            return value
        }
    }
}
