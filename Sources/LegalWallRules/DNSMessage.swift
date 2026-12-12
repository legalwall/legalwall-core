// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// The parts of a DNS message the lookup check and the filter's learning from answers need: the
/// name asked for, the addresses in the answer (A and AAAA, whatever CNAMEs lead to them) and the
/// names those CNAMEs lead to. Only the chain from the name asked counts, as a resolver follows it:
/// a record of another name in the answer (a server's mistake, or one put there on the way) would
/// tie an address or a name to a site it isn't of.
public struct DNSMessage: Equatable {
    public var id: UInt16
    public var isResponse: Bool
    /// A plain question and nothing else: not an answer, of the standard kind (opcode 0), one
    /// name asked, no records of answer or authority. What resolvers send; any other message to
    /// port 53 the lookup check doesn't take for a lookup.
    public var isQuery: Bool
    public var name: String?
    /// The type asked for: 1 A, 28 AAAA, 65 HTTPS…
    public var type: Int?
    public var addresses: [String]
    /// The names the answer's CNAMEs lead to from the name asked, in order.
    public var aliases: [String] = []
    /// CNAMEs followed at most: a longer chain is cut there.
    static let mostAliases = 8

    /// nil if it isn't a DNS message.
    public init?(_ data: Data) {
        let b = [UInt8](data)
        guard b.count >= 12 else { return nil }
        id = UInt16(b[0]) << 8 | UInt16(b[1])
        isResponse = b[2] & 0x80 != 0
        let questions = Int(b[4]) << 8 | Int(b[5])
        let answers = Int(b[6]) << 8 | Int(b[7])
        let authority = Int(b[8]) << 8 | Int(b[9])
        isQuery = !isResponse && b[2] & 0x78 == 0 && questions == 1 && answers == 0 && authority == 0
        var at = 12
        name = nil
        type = nil
        addresses = []
        for i in 0..<questions {
            guard let (n, next) = Self.readName(b, at), next + 4 <= b.count else { return nil }
            if i == 0 { name = n; type = Int(b[next]) << 8 | Int(b[next + 1]) }
            at = next + 4                       // type, class
        }
        var targets: [String: String] = [:]
        var owned: [(owner: String, address: String)] = []
        defer { follow(targets, owned) }
        for _ in 0..<answers {
            guard let (owner, next) = Self.readName(b, at), next + 10 <= b.count else { return }
            let type = Int(b[next]) << 8 | Int(b[next + 1])
            let length = Int(b[next + 8]) << 8 | Int(b[next + 9])
            let rdata = next + 10
            guard rdata + length <= b.count else { return }
            if type == 1, length == 4 {
                owned.append((owner, b[rdata..<rdata + 4].map(String.init).joined(separator: ".")))
            } else if type == 5, let (target, _) = Self.readName(b, rdata) {
                if targets[owner] == nil { targets[owner] = target }
            } else if type == 28, length == 16 {
                var a = in6_addr()
                withUnsafeMutableBytes(of: &a) { $0.copyBytes(from: b[rdata..<rdata + 16]) }
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &a, &text, socklen_t(text.count)) != nil { owned.append((owner, String(cString: text))) }
            }
            at = rdata + length
        }
    }

    /// The chain from the name asked (`mostAliases` links at most), and the addresses of its names.
    private mutating func follow(_ targets: [String: String], _ owned: [(owner: String, address: String)]) {
        guard isResponse, var current = name.map(Self.bare) else { return }
        var chain: Set<String> = [current]
        while aliases.count < Self.mostAliases, let next = targets[current].map(Self.bare), !chain.contains(next) {
            aliases.append(next)
            chain.insert(next)
            current = next
        }
        addresses = owned.filter { chain.contains(Self.bare($0.owner)) }.map(\.address)
    }

    private static func bare(_ name: String) -> String {
        name.hasSuffix(".") ? String(name.dropLast()) : name
    }

    /// A name at `start`, following compression pointers (at most 16, so a loop of them ends);
    /// returns the name, lowercased, and where its field ends. nil when it runs past the message or
    /// is no name (over 255 bytes, a label type of no name).
    static func readName(_ b: [UInt8], _ start: Int) -> (String, Int)? {
        var labels: [String] = []
        var at = start
        var end: Int?
        var jumps = 0
        // 255 bytes at most in a name (RFC 1035, 2.3.4): the root's zero counted.
        var size = 1
        while at < b.count {
            let len = Int(b[at])
            if len == 0 { return (labels.joined(separator: ".").lowercased(), end ?? at + 1) }
            if len & 0xC0 == 0xC0 {
                guard at + 1 < b.count, jumps < 16 else { return nil }
                if end == nil { end = at + 2 }
                at = (len & 0x3F) << 8 | Int(b[at + 1])
                jumps += 1
                continue
            }
            // 64 to 191: label types no name uses.
            size += 1 + len
            guard len < 0x40, size <= 255, at + 1 + len <= b.count else { return nil }
            labels.append(String(decoding: b[at + 1..<at + 1 + len], as: UTF8.self))
            at += 1 + len
        }
        return nil
    }
}
