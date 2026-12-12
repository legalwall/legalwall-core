// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// Where a plain-HTTP request through a proxy ends, so that the next one on the same connection is
/// read too: a client keeps one connection to its proxy for requests to many sites. Its headers,
/// then its body: as long as Content-Length says, or in chunks.
public enum HTTPFraming: Equatable, Sendable {
    /// The headers aren't whole yet.
    case more
    /// Not a request's headers, or headers past `most`.
    case unreadable
    /// The headers end at `headers`, their empty line included; the body follows. `upgrade`: the
    /// request asks to turn the connection into another protocol, to the same site.
    case request(headers: Int, body: Body, upgrade: Bool)

    public enum Body: Equatable, Sendable {
        case length(Int)
        case chunked
    }

    /// A chunk of a chunked body, at its start.
    public enum Chunk: Equatable, Sendable {
        case more
        case unreadable
        /// Its size line, its data and the line end after them: that many bytes.
        case chunk(Int)
        /// The last chunk, with its trailer and the empty line ending the body.
        case last(Int)
    }

    /// Headers longer than this aren't taken by servers either.
    public static let most = 65_536

    /// The request at the start of `data`.
    public static func request(_ data: Data) -> HTTPFraming {
        let b = [UInt8](data.prefix(most))
        guard let end = headersEnd(b) else { return data.count < most ? .more : .unreadable }
        // Every line ends with CR LF: a bare one of either reads as a line's end to one proxy and
        // not to another.
        for i in 0..<end {
            if b[i] == 0x0A, i == 0 || b[i - 1] != 0x0D { return .unreadable }
            if b[i] == 0x0D, i + 1 < end, b[i + 1] != 0x0A { return .unreadable }
        }
        let lines = String(decoding: b[..<(end - 4)], as: UTF8.self).components(separatedBy: "\r\n")
        guard let first = lines.first, first.split(separator: " ").count == 3 else { return .unreadable }
        var length: Int?, chunked = false, upgrade = false, encoded = false
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return .unreadable }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
            switch name {
            case "content-length":
                // A length given twice differently: no proxy can know where the body ends either.
                guard value.count <= 18, !value.isEmpty, value.allSatisfy(\.isASCIIDigit), let n = Int(value),
                      length == nil || length == n else { return .unreadable }
                length = n
            case "transfer-encoding":
                encoded = true
                if value.contains("chunked") { chunked = true }
            case "upgrade":
                upgrade = true
            default:
                break
            }
        }
        // A length and an encoding both: proxies differ in which they follow.
        if encoded, length != nil { return .unreadable }
        return .request(headers: end, body: chunked ? .chunked : .length(length ?? 0), upgrade: upgrade)
    }

    /// The chunk at the start of `data`.
    public static func chunk(_ data: Data) -> Chunk {
        let b = [UInt8](data.prefix(most))
        guard let lineEnd = lineEnd(b, from: 0) else {
            // A size line holds a few hex digits and maybe extensions.
            return b.count < 1024 ? .more : .unreadable
        }
        let line = String(decoding: b[..<lineEnd], as: UTF8.self)
        let digits = line.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces)
        guard !digits.isEmpty, digits.count <= 15, digits.allSatisfy(\.isHexDigit), let size = Int(digits, radix: 16) else {
            return .unreadable
        }
        guard size == 0 else { return .chunk(lineEnd + 2 + size + 2) }
        // The trailer's lines, then an empty one: "0\r\n\r\n" without any.
        var at = lineEnd + 2
        while true {
            guard let end = Self.lineEnd(b, from: at) else { return data.count < most ? .more : .unreadable }
            if end == at { return .last(end + 2) }
            at = end + 2
        }
    }

    /// Where the headers end: past the empty line after them.
    static func headersEnd(_ b: [UInt8]) -> Int? {
        guard b.count >= 4 else { return nil }
        for i in 0...(b.count - 4) where b[i] == 0x0D && b[i + 1] == 0x0A && b[i + 2] == 0x0D && b[i + 3] == 0x0A { return i + 4 }
        return nil
    }

    /// Where the line from `start` ends: its CR.
    static func lineEnd(_ b: [UInt8], from start: Int) -> Int? {
        guard start + 1 < b.count else { return nil }
        for i in start..<(b.count - 1) where b[i] == 0x0D && b[i + 1] == 0x0A { return i }
        return nil
    }
}

private extension Character {
    var isASCIIDigit: Bool { isASCII && isNumber }
}
