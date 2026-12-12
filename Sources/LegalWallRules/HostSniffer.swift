// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// The site name a connection is for, read from its first bytes: the server name (SNI) of a TLS
/// ClientHello, or the `Host` header of plain HTTP. Nil when the bytes are neither, or too few.
public enum HostSniffer {
    public static func host(in data: Data) -> String? {
        let b = [UInt8](data.prefix(16_384))
        // A TLS record is no HTTP request: not read as text.
        if b.first == 0x16 { return tlsServerName(b) }
        return httpHost(b)
    }

    /// The first bytes so far may name the site once more of them come: a ClientHello not whole yet,
    /// or an HTTP request whose headers haven't ended. Anything else never will.
    public static func needsMore(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(16_384))
        guard !b.isEmpty, b.count < 16_384 else { return false }
        if b[0] == 0x16 { return handshake(b)?.more ?? false }
        // A request: a method in capitals, a space, …, then an empty line.
        let method = b.prefix { $0 >= 0x41 && $0 <= 0x5A }
        guard !method.isEmpty, method.count <= 7 else { return false }
        if method.count == b.count { return true }
        guard b[method.count] == 0x20, b.count < 8192 else { return false }
        // Its first line ended: an HTTP/1.x request's, or it is no such request (another protocol's
        // command in capitals, which waits for the server's answer, not for more of its own).
        if let end = b.indices.dropLast().first(where: { b[$0] == 0x0D && b[$0 + 1] == 0x0A }) {
            let version = Array(" HTTP/1.".utf8)
            guard end >= method.count + version.count + 3,
                  Array(b[(end - version.count - 1)..<(end - 1)]) == version,
                  b[end - 1] == UInt8(ascii: "0") || b[end - 1] == UInt8(ascii: "1") else { return false }
        }
        return !b.indices.dropLast(3).contains { b[$0] == 0x0D && b[$0 + 1] == 0x0A && b[$0 + 2] == 0x0D && b[$0 + 3] == 0x0A }
    }

    /// TLS record → handshake ClientHello → extensions → server_name (0) → host_name (0).
    static func tlsServerName(_ b: [UInt8]) -> String? { clientHello(b)?.name }

    /// Whether the first bytes may hide the site's name: the ClientHello carries an encrypted one
    /// (Encrypted Client Hello, extension 0xfe0d). Its server name is then either a delivery
    /// network's shared front, or the site's own, from a browser that sends the extension without a
    /// key: the two look alike.
    public static func hidesName(in data: Data) -> Bool {
        clientHello([UInt8](data.prefix(16_384)))?.hidden ?? false
    }

    /// The first handshake message of the TLS records `b` starts with, reassembled: a ClientHello
    /// may span several records. `more`: the bytes ended before the message did. Nil when `b`
    /// doesn't start with a handshake record.
    static func handshake(_ b: [UInt8]) -> (bytes: [UInt8], start: Int, more: Bool)? {
        guard b.first == 0x16 else { return nil }
        // The whole message in the first record, as nearly always: read where it lies.
        if b.count >= 9 {
            let length = Int(b[3]) << 8 | Int(b[4])
            let message = Int(b[6]) << 16 | Int(b[7]) << 8 | Int(b[8])
            guard length > 0 else { return nil }
            if 4 + message <= length { return (b, 5, b.count < 5 + 4 + message) }
        }
        var message: [UInt8] = []
        var at = 0
        while at < b.count, b[at] == 0x16 {
            guard at + 5 <= b.count else { return (message, 0, true) }
            let length = Int(b[at + 3]) << 8 | Int(b[at + 4])
            guard length > 0 else { return nil }
            let end = at + 5 + length
            message += b[(at + 5)..<min(b.count, end)]
            if message.count >= 4, message.count >= 4 + (Int(message[1]) << 16 | Int(message[2]) << 8 | Int(message[3])) {
                return (message, 0, false)
            }
            at = end
        }
        // Another record follows (none of the handshake): nothing more of it will come.
        return (message, 0, at >= b.count)
    }

    /// The server name of a ClientHello and whether it carries an encrypted one; nil when the bytes
    /// aren't one.
    static func clientHello(_ data: [UInt8]) -> (name: String?, hidden: Bool)? {
        guard let (b, start, _) = handshake(data) else { return nil }
        var r = Reader(b)
        r.pos = start
        guard r.u8() == 0x01, r.skip(3),                                             // ClientHello, its length
              r.skip(2 + 32),                                                        // version, random
              let sid = r.u8(), r.skip(Int(sid)),                                    // session id
              let suites = r.u16(), r.skip(Int(suites)),                             // cipher suites
              let comp = r.u8(), r.skip(Int(comp)),                                  // compression methods
              let extTotal = r.u16() else { return nil }
        let end = min(b.count, r.pos + Int(extTotal))
        var name: String?, hidden = false
        while r.pos + 4 <= end {
            guard let type = r.u16(), let len = r.u16() else { break }
            if type == 0 {
                var s = Reader(Array(b[r.pos..<min(b.count, r.pos + Int(len))]))
                guard s.u16() != nil else { return nil }                             // server name list length
                while let kind = s.u8(), let nameLen = s.u16() {
                    guard let bytes = s.bytes(Int(nameLen)) else { return nil }
                    if kind == 0 { name = validName(bytes); break }
                }
                if name == nil { return nil }
            } else if type == 0xfe0d {
                hidden = true
            }
            guard r.skip(Int(len)) else { break }
        }
        return (name, hidden)
    }

    /// `Host:` of an HTTP/1.x request, without the port.
    static func httpHost(_ b: [UInt8]) -> String? {
        guard let text = String(bytes: b.prefix(8192), encoding: .isoLatin1),
              text.range(of: #"^[A-Z]{3,7} [^ ]+ HTTP/1\.[01]\r\n"#, options: .regularExpression) != nil else { return nil }
        // The empty line kept: the headers end there, and the body is no header.
        for line in text.split(separator: "\r\n", omittingEmptySubsequences: false).dropFirst() {
            if line.isEmpty { break }
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2, parts[0].lowercased() == "host" {
                var host = parts[1].trimmingCharacters(in: .whitespaces)
                if host.hasPrefix("["), let close = host.firstIndex(of: "]") {
                    host = String(host[host.index(after: host.startIndex)..<close])        // an IPv6 address
                } else if let colon = host.lastIndex(of: ":") {
                    host = String(host[..<colon])
                }
                return validName(Array(host.utf8))
            }
        }
        return nil
    }

    /// A host name or an address, as connections give them: letters, digits, '-', '_', '.', and the
    /// ':' of an IPv6 address. Anything else (spaces, slashes, control characters) names no site.
    private static func validName(_ bytes: [UInt8]) -> String? {
        guard !bytes.isEmpty, bytes.count <= 253, bytes.allSatisfy(isNameByte) else { return nil }
        return String(decoding: bytes, as: UTF8.self).lowercased()
    }

    private static func isNameByte(_ b: UInt8) -> Bool {
        switch b {
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
             UInt8(ascii: "-"), UInt8(ascii: "_"), UInt8(ascii: "."), UInt8(ascii: ":"):
            return true
        default:
            return false
        }
    }

    private struct Reader {
        let b: [UInt8]
        var pos = 0
        init(_ b: [UInt8]) { self.b = b }
        mutating func u8() -> UInt8? { guard pos < b.count else { return nil }; defer { pos += 1 }; return b[pos] }
        mutating func u16() -> UInt16? { guard let hi = u8(), let lo = u8() else { return nil }; return UInt16(hi) << 8 | UInt16(lo) }
        mutating func skip(_ n: Int) -> Bool { guard n >= 0, pos + n <= b.count else { return false }; pos += n; return true }
        mutating func bytes(_ n: Int) -> [UInt8]? { guard pos + n <= b.count else { return nil }; defer { pos += n }; return Array(b[pos..<pos + n]) }
    }
}
