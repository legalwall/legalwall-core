// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// Addresses of a list: domains (each with all its subdomains), zones (every site of a top-level
/// domain) and IP networks, v4 and v6.
///
/// A list is plain text. Entries are parted by new lines, spaces, tabs, commas or semicolons, in
/// any mix; `#` starts a comment to the end of its line. Each entry may come in the forms other lists
/// and tools use (`entry(_:)`): `example.com`, `.example.com`, `*.example.com`, `domain:example.com`,
/// `||example.com^`, a link, `пример.рф`, a zone `.ru` (`*.ru`, `.рф`), `203.0.113.7`,
/// `203.0.113.0/24`, `2001:db8::/32`.
///
/// An exception is a name with `!` right before it (`!shop.example.com`): the site and its subdomains
/// are off the list although a wider entry, a domain above it or its zone, is on it.
public struct SiteList: Sendable, Equatable {
    /// The domains, lowercased, each standing for itself and all its subdomains; a zone by its one
    /// label ("ru"), standing for every site in it.
    public private(set) var domains: Set<String> = []
    /// The exceptions, kept as `domains` are: of the names above a host, the nearest one decides.
    public private(set) var exceptions: Set<String> = []
    private var v4: [ClosedRange<UInt32>] = []          // merged and sorted, for binary search
    private var v6: [ClosedRange<Address6>] = []        // the same

    public var count: Int { domains.count + exceptions.count + v4.count + v6.count }
    /// Nothing is on it: exceptions alone put nothing on a list.
    public var isEmpty: Bool { domains.isEmpty && v4.isEmpty && v6.isEmpty }

    /// The addresses on the list as networks, each an address and its prefix length: the form a
    /// system rule takes. Merged IPv4 ranges come back as the fewest networks that cover them.
    public var networks: [(address: String, prefix: Int)] {
        v4Nets.map { (IPv4.string(UInt32($0.hi >> 32)), $0.prefix) } + v6Nets.map { (IPv6.string($0.bytes), $0.prefix) }
    }

    /// The IPv4 ranges as the fewest networks, in order; the address in the top bits of `hi`.
    private var v4Nets: [Net] {
        var out: [Net] = []
        for r in v4 {
            var low = UInt64(r.lowerBound)
            let high = UInt64(r.upperBound)
            while low <= high {
                // The widest network starting at `low` that ends within the range.
                var size: UInt64 = low == 0 ? 1 << 32 : min(1 << 32, 1 << UInt64(low.trailingZeroBitCount))
                while low + size - 1 > high { size >>= 1 }
                out.append(Net(hi: low << 32, lo: 0, prefix: 32 - size.trailingZeroBitCount))
                low += size
            }
        }
        return out
    }

    /// The IPv6 ranges as the fewest networks, in order.
    private var v6Nets: [Net] {
        var out: [Net] = []
        for r in v6 {
            var low = r.lowerBound
            while true {
                // The widest network starting at `low` that ends within the range.
                var bits = low.trailingZeroBitCount
                while low.filled(bits) > r.upperBound { bits -= 1 }
                out.append(Net(hi: low.hi, lo: low.lo, prefix: 128 - bits))
                let last = low.filled(bits)
                guard last < r.upperBound else { break }
                low = last.next!
            }
        }
        return out
    }

    /// An IPv6 address as a number of 128 bits, for order and search.
    private struct Address6: Comparable, Sendable {
        var hi: UInt64, lo: UInt64

        init(hi: UInt64, lo: UInt64) { self.hi = hi; self.lo = lo }

        init(_ bytes: [UInt8]) {
            let word = { (i: Int) in bytes[i..<i + 8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) } }
            self.init(hi: word(0), lo: word(8))
        }

        static func < (a: Address6, b: Address6) -> Bool { (a.hi, a.lo) < (b.hi, b.lo) }

        /// The address after this one; nil after the last.
        var next: Address6? {
            if lo != .max { return Address6(hi: hi, lo: lo + 1) }
            return hi == .max ? nil : Address6(hi: hi + 1, lo: 0)
        }

        var trailingZeroBitCount: Int { lo != 0 ? lo.trailingZeroBitCount : 64 + hi.trailingZeroBitCount }

        /// The address with its last `bits` bits set: the last of a network that starts with it.
        func filled(_ bits: Int) -> Address6 {
            let ones = { (n: Int) -> UInt64 in n <= 0 ? 0 : n >= 64 ? .max : UInt64(1) << UInt64(n) - 1 }
            return Address6(hi: hi | ones(bits - 64), lo: lo | ones(bits))
        }
    }


    /// A network on a prefix boundary, the address as 128 bits (IPv4 in the top 32).
    private struct Net {
        var hi: UInt64, lo: UInt64, prefix: Int

        var bytes: [UInt8] { (0..<16).map { UInt8(truncatingIfNeeded: ($0 < 8 ? hi : lo) >> UInt64(56 - ($0 % 8) * 8)) } }
    }

    /// It lists sites by name, not only addresses.
    public var hasNames: Bool { !domains.isEmpty }

    public init() {}

    public init(text: String) {
        add(text: text)
    }

    /// Of a name both on the list and an exception, the first one met stands: the user's own entries
    /// come before the subscriptions' (`FilterConfig.joined`).
    public mutating func add(text: String) {
        var ranges4 = v4, ranges6 = v6
        for word in Self.words(in: text) {
            guard let entry = Self.entry(word) else { continue }
            // A name has a letter or a hyphen in its last label; an address never does.
            if entry.contains(":"), let r = Self.range6(entry) { ranges6.append(r) }
            else if entry.utf8.last.map({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }) == true, let r = Self.range4(entry) { ranges4.append(r) }
            else {
                let isException = entry.hasPrefix("!")
                var name = entry.dropFirst(isException ? 1 : 0)
                if name.hasPrefix(".") { name = name.dropFirst() }
                let key = String(name)
                if isException { if !domains.contains(key) { exceptions.insert(key) } }
                else if !exceptions.contains(key) { domains.insert(key) }
            }
        }
        v4 = Self.merge(ranges4) { $0 == .max ? nil : $0 + 1 }
        v6 = Self.merge(ranges6) { $0.next }
    }

    /// The entries of a list as the filter reads them (`*.example.com` → `example.com`), in order, without repeats.
    public static func entries(in text: String) -> [String] {
        var seen = Set<String>(), out: [String] = []
        for word in words(in: text) {
            if let e = entry(word), seen.insert(e).inserted { out.append(e) }
        }
        return out
    }

    /// The words of a text that may be entries: parted by new lines, spaces, tabs, commas and
    /// semicolons; "#" starts a comment to the end of its line. A line starting with "!" is a comment
    /// as a whole, as in ad-blocking lists, whose comments often hold links, unless it is a line of
    /// entries that starts with an exception (`startsWithException`). A line of an ad
    /// blocker's rule for a page's look (`example.com##.banner`, `a.com,b.com#@#.x`: "#" right after a
    /// word, followed by "#" or by "@", "?", "$", "%" and "#") has no entries: its sites are where the
    /// rule applies, not sites to close.
    public static func words(in text: String) -> [Substring] { words(in: text[...]) }

    public static func words(in text: Substring) -> [Substring] {
        var out: [Substring] = []
        let scalars = text.unicodeScalars
        var word: String.Index?
        var lineStart = true, comment = false, lineWords = 0
        var i = scalars.startIndex
        func end() {
            if let w = word { out.append(text[w..<i]) }
            word = nil
        }
        while i < scalars.endIndex {
            let c = scalars[i]
            if c == "\n" || c == "\r" || (c.value >= 0x0B && c.value <= 0x0C) || c == "\u{85}" || c == "\u{2028}" || c == "\u{2029}" {
                end()
                comment = false
                lineStart = true
                lineWords = out.count
            } else if comment {
            } else if c == "#" || (c == "!" && lineStart && !startsWithException(scalars[i...])) {
                let looks = c == "#" && word != nil && isLookRule(scalars, after: i)
                end()
                if looks { out.removeLast(out.count - lineWords) }
                comment = true
            } else if c == " " || c == "\t" || c == "," || c == ";" || (c.value >= 0x80 && c.properties.isWhitespace) {
                end()
            } else {
                if word == nil { word = i }
                lineStart = false
            }
            i = scalars.index(after: i)
        }
        end()
        return out
    }

    /// At a line's "!": the line is entries, an exception first (`!shop.example.com`), not a comment
    /// (`! Title: …`, `!||example.com^`, `!#include …`): every word of it is an entry.
    private static func startsWithException(_ rest: Substring.UnicodeScalarView) -> Bool {
        let line = rest.prefix { !($0 == "\n" || $0 == "\r" || $0.value >= 0x0B && $0.value <= 0x0C || $0 == "\u{85}" || $0 == "\u{2028}" || $0 == "\u{2029}") }
        let words = Substring(line).prefix { $0 != "#" }
            .split { $0 == " " || $0 == "\t" || $0 == "," || $0 == ";" || $0.isWhitespace }
        guard let first = words.first, entry(first) != nil else { return false }
        return words.dropFirst().allSatisfy { entry($0) != nil }
    }

    /// At a "#" right after a word: the marker of a rule for a page's look, "##", "#@#", "#?#",
    /// "#$#", "#%#".
    private static func isLookRule(_ scalars: Substring.UnicodeScalarView, after i: String.Index) -> Bool {
        let next = scalars.index(after: i)
        guard next < scalars.endIndex else { return false }
        if scalars[next] == "#" { return true }
        guard "@?$%".unicodeScalars.contains(scalars[next]) else { return false }
        let third = scalars.index(after: next)
        return third < scalars.endIndex && scalars[third] == "#"
    }

    /// A link's scheme: a letter, then letters, digits, "+", "-", ".".
    static func isScheme<S: StringProtocol>(_ s: S) -> Bool {
        guard let first = s.unicodeScalars.first, first.isASCII, first.properties.isAlphabetic else { return false }
        return s.unicodeScalars.allSatisfy { $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || "+-.".unicodeScalars.contains($0)) }
    }

    /// One word as an entry, the way the filter keeps it; nil if it names neither a site nor an
    /// address. Takes the notations of other lists and tools: `*.`, `+.`, `.`, `domain:` and `full:`
    /// before a name, `||example.com^`, quotes, a dot at the end, a link (`https://example.com/page`
    /// → `example.com`), a name with a path or a port. A name in its own script is kept the way
    /// connections name it (`пример.рф` → `xn--e1afmkfd.xn--p1ai`). Addresses that never are a site's
    /// (`0.0.0.0`, `127.0.0.1`, `::`, `::1`: what hosts files point names to) aren't entries.
    /// A zone is one label marked as a zone by `.`, `*.`, `+.` or `domain:` before it, and kept with
    /// its dot (`.ru`, `.рф` → `.xn--p1ai`): a bare word ("router") stays no entry.
    /// An exception keeps its "!"; it is a plain name or a zone, not an address nor any other notation.
    public static func entry(_ raw: Substring) -> String? {
        if raw.utf8.first == UInt8(ascii: "!") {
            let name = raw.dropFirst()
            guard name.unicodeScalars.allSatisfy({ $0.value >= 0x80 || $0.properties.isAlphabetic || "0"..."9" ~= $0 || "-_.*".unicodeScalars.contains($0) }),
                  let entry = entry(name), !isAddress(entry) else { return nil }
            return "!" + entry
        }
        // Most words of a list are plain names already.
        if raw.utf8.allSatisfy(isPlainNameByte), raw.utf8.first != UInt8(ascii: "."),
           raw.utf8.contains(where: { $0 >= UInt8(ascii: "a") || $0 == UInt8(ascii: "-") }), isDomain(raw) {
            return String(raw)
        }
        // Invisible marks a copied name may carry (of direction, a zero-width space, a soft hyphen):
        // no part of it, though they would be encoded into it unseen.
        let visible = raw.unicodeScalars.contains { $0.properties.generalCategory == .format }
            ? Substring(String(String.UnicodeScalarView(raw.unicodeScalars.filter { $0.properties.generalCategory != .format })))
            : raw
        var s = (visible.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'`«»“”‘’"))
        if s.hasPrefix("||") {
            // An ad blocker's rule for a site (`||example.com^`); for a path of it
            // (`||example.com/ads/`), not the whole site: no entry.
            let rest = s.dropFirst(2)
            let host = rest.prefix { $0 != "^" && $0 != "$" && $0 != "/" && $0 != "|" }
            let after = rest.dropFirst(host.count)
            if after.hasPrefix("/"), let next = after.dropFirst().first, !"^$|".contains(next) { return nil }
            s = String(host)
        } else if s.hasPrefix("|") {
            // An ad blocker's rule for addresses starting so (`|https://example.com^`): the whole
            // site only when it names no path (`|https://example.com/ads|` is none).
            var rule = Substring(s.dropFirst())
            while rule.hasSuffix("|") { rule = rule.dropLast() }
            rule = rule.prefix { $0 != "^" && $0 != "$" }
            guard let r = rule.range(of: "://"), isScheme(rule[..<r.lowerBound]) else { return nil }
            let rest = rule[r.upperBound...]
            if let slash = rest.firstIndex(of: "/"), rest.index(after: slash) < rest.endIndex { return nil }
            s = String(rule)
        }
        var link = false
        // A scheme only at the start: a link in a page's query (`example.com/go?u=https://…`) is not the site.
        if let r = s.range(of: "://"), isScheme(s[..<r.lowerBound]) { s = String(s[r.upperBound...]); link = true }
        // Prefixes are stripped by moving the start and copied once: removing them one by one would
        // take time quadratic in the length (a line of dots).
        let bytes = Array(s.utf8)
        var start = 0, zone = false
        func at(_ prefix: StaticString) -> Bool {
            let p = UnsafeBufferPointer(start: prefix.utf8Start, count: prefix.utf8CodeUnitCount)
            return bytes.count - start >= p.count && bytes[start..<start + p.count].elementsEqual(p)
        }
        while true {
            if at("domain:") { start += 7; zone = true }
            else if at("full:") { start += 5 }
            else if at("*.") || at("+.") { start += 2; zone = true }
            else if at(".") { start += 1; zone = true }
            else { break }
        }
        if start > 0 { s = String(decoding: bytes[start...], as: UTF8.self) }
        guard !s.isEmpty else { return nil }
        if isAddress(s) { return isNoSite(s) ? nil : s }
        // An address with a prefix too wide for a site (`128.0.0.0/1`) isn't the address alone.
        if !link, let slash = s.firstIndex(of: "/"), isAddress(String(s[..<slash])) { return nil }
        // A name followed by a path, a query or a port; in a link, also by a user.
        var host = Substring(s.prefix { $0 != "/" && $0 != "?" && $0 != "#" })
        if link, let at = host.lastIndex(of: "@") { host = host[host.index(after: at)...] }
        if host.hasPrefix("["), let end = host.firstIndex(of: "]") {
            host = host[host.index(after: host.startIndex)..<end]      // [2001:db8::1]:443
        } else if let colon = host.firstIndex(of: ":"),
                  host[host.index(after: colon)...].allSatisfy({ $0.isASCII && $0.isNumber }) {
            host = host[..<colon]
        }
        if host.hasSuffix(".") { host.removeLast() }
        let name = String(host)
        if isAddress(name) { return isNoSite(name) ? nil : name }
        guard let ascii = asciiName(name) else { return nil }
        if zone, isZone(ascii) { return "." + ascii }
        guard isDomain(ascii) else { return nil }
        return ascii
    }

    /// A top-level domain's one label: letters, or an internationalised one ("xn--p1ai"); 2 to 63
    /// characters. Never all digits: an address is no zone.
    static func isZone<S: StringProtocol>(_ s: S) -> Bool {
        let bytes = Array(s.utf8)
        guard (2...63).contains(bytes.count), !bytes.contains(UInt8(ascii: ".")) else { return false }
        if s.hasPrefix("xn--") { return bytes.count > 4 && bytes.allSatisfy(isPlainNameByte) && bytes.last != UInt8(ascii: "-") }
        return bytes.allSatisfy { $0 >= UInt8(ascii: "a") && $0 <= UInt8(ascii: "z") }
    }

    private static func isAddress(_ s: String) -> Bool { range4(s) != nil || range6(s) != nil }

    /// "This computer" and "no address": `0.0.0.0/8`, `127.0.0.0/8`, `::`, `::1`.
    private static func isNoSite(_ s: String) -> Bool {
        if let r = range4(s) { return r.lowerBound >> 24 == 0 || r.lowerBound >> 24 == 127 }
        guard let base = IPv6.parse(String(s.split(separator: "/").first ?? "")) else { return false }
        return base.dropLast().allSatisfy { $0 == 0 } && base[15] <= 1
    }

    /// A name with letters of its own script in the form connections use: each such label as
    /// Punycode with "xn--" (IDNA). Plain names stay as they are.
    public static func asciiName(_ name: String) -> String? {
        guard !name.allSatisfy(\.isASCII) else { return name }
        let labels = name.precomposedStringWithCanonicalMapping.split(separator: ".", omittingEmptySubsequences: false)
        let ascii = labels.map { label -> String? in
            label.allSatisfy(\.isASCII) ? String(label) : Punycode.encode(String(label)).map { "xn--" + $0 }
        }
        guard ascii.allSatisfy({ $0 != nil }) else { return nil }
        return ascii.map { $0! }.joined(separator: ".")
    }

    /// The entry that says the opposite of `entry`: of a site, its exception; of an exception, the
    /// site. Both on one list, the second would say nothing. nil for an address.
    public static func opposite(_ entry: String) -> String? {
        if entry.hasPrefix("!") { return String(entry.dropFirst()) }
        return isAddress(entry) ? nil : "!" + entry
    }

    /// An entry as people read it: labels in Punycode back in their own script (`xn--p1ai` → `рф`).
    public static func readable(_ entry: String) -> String {
        guard entry.contains("xn--") else { return entry }
        if entry.hasPrefix("!") { return "!" + readable(String(entry.dropFirst())) }
        return entry.split(separator: ".", omittingEmptySubsequences: false).map { label in
            label.hasPrefix("xn--") ? Punycode.decode(String(label.dropFirst(4))) ?? String(label) : String(label)
        }.joined(separator: ".")
    }

    /// The host or any of its parents is listed: `mail.example.com` matches `example.com`. Of the
    /// host and its parents, the nearest on the list or among its exceptions decides.
    public func contains(host: String) -> Bool {
        guard !domains.isEmpty else { return false }
        // Lower case already, as nearly always: not lowered again. A name in its own script (a
        // proxy's request carries it so) is converted to Punycode, as the entries are kept.
        var name = host.utf8.contains { $0 >= UInt8(ascii: "A") && $0 <= UInt8(ascii: "Z") || $0 >= 0x80 } ? host.lowercased() : host
        if name.utf8.contains(where: { $0 >= 0x80 }), let ascii = Self.asciiName(name) { name = ascii }
        if name.hasSuffix(".") { name.removeLast() }
        var rest = Substring(name)
        while true {
            let part = String(rest)
            if domains.contains(part) { return true }
            if !exceptions.isEmpty, exceptions.contains(part) { return false }
            guard let dot = rest.utf8.firstIndex(of: UInt8(ascii: ".")) else { return false }
            rest = rest[rest.utf8.index(after: dot)...]
        }
    }

    /// The address is on the list. On a network with IPv6 alone a site with only IPv4 comes at an
    /// IPv6 address that carries its IPv4 one (`NAT64`): that IPv4 address is checked too.
    public func contains(ip: String) -> Bool {
        if let a = IPv4.parse(ip) { return Self.find(a, in: v4) }
        if let a = IPv6.parse(ip) {
            if Self.find(Address6(a), in: v6) { return true }
            if !v4.isEmpty, let four = NAT64.embedded(a) { return Self.find(four, in: v4) }
        }
        return false
    }

    /// In one of the ranges, sorted and apart: by binary search.
    private static func find<A: Comparable>(_ a: A, in ranges: [ClosedRange<A>]) -> Bool {
        var lo = 0, hi = ranges.count - 1
        while lo <= hi {
            let mid = (lo + hi) / 2
            if ranges[mid].contains(a) { return true }
            if a < ranges[mid].lowerBound { hi = mid - 1 } else { lo = mid + 1 }
        }
        return false
    }

    // MARK: Parsing

    /// Labels of letters, digits and hyphens joined by dots, at least two: a hyphen neither starts
    /// nor ends a label but the last, which is two characters at least (`xn--p1ai`) and never all
    /// digits: `192.0.2.400` is a wrong address, not a name.
    static func isDomain<S: StringProtocol>(_ s: S) -> Bool {
        let bytes = s.utf8
        guard bytes.count <= 253 else { return false }
        var labels = 0, length = 0, last: UInt8 = 0, digitsOnly = true
        for b in bytes {
            if b == UInt8(ascii: ".") {
                guard length > 0, length <= 63, last != UInt8(ascii: "-") else { return false }
                labels += 1
                length = 0
                digitsOnly = true
            } else {
                guard isPlainNameByte(b) else { return false }
                if length == 0 && b == UInt8(ascii: "-") { return false }
                if b < UInt8(ascii: "0") || b > UInt8(ascii: "9") { digitsOnly = false }
                length += 1
            }
            last = b
        }
        return labels > 0 && (2...63).contains(length) && !digitsOnly
    }

    /// a–z, 0–9, "-" and ".".
    private static func isPlainNameByte(_ b: UInt8) -> Bool {
        (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z")) || (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
            || b == UInt8(ascii: "-") || b == UInt8(ascii: ".")
    }

    private static func range4(_ s: String) -> ClosedRange<UInt32>? {
        let parts = s.split(separator: "/", maxSplits: 1)
        // A line of slashes alone splits into nothing.
        guard let first = parts.first, let base = IPv4.parse(String(first)) else { return nil }
        let bits = parts.count == 2 ? Int(parts[1]) ?? -1 : 32
        // Wider than /8 is a good part of the internet, not a site's addresses: a list with 0.0.0.0/0
        // would let everything past the tunnel.
        guard (8...32).contains(bits) else { return nil }
        let mask = ~UInt32(0) << UInt32(32 - bits)
        return (base & mask)...((base & mask) | ~mask)
    }

    private static func range6(_ s: String) -> ClosedRange<Address6>? {
        let parts = s.split(separator: "/", maxSplits: 1)
        guard let first = parts.first, let base = IPv6.parse(String(first)) else { return nil }
        let bits = parts.count == 2 ? Int(parts[1]) ?? -1 : 128
        guard (16...128).contains(bits) else { return nil }
        var start = base, end = base
        for i in 0..<16 {
            let keep = max(0, min(8, bits - i * 8))
            let mask: UInt8 = keep == 0 ? 0 : UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
            start[i] = base[i] & mask
            end[i] = base[i] | ~mask
        }
        return Address6(start)...Address6(end)
    }

    /// The ranges sorted, those that overlap or touch made one. `next` is the address after one, nil after the last.
    private static func merge<A: Comparable>(_ ranges: [ClosedRange<A>], next: (A) -> A?) -> [ClosedRange<A>] {
        var out: [ClosedRange<A>] = []
        for r in ranges.sorted(by: { $0.lowerBound < $1.lowerBound }) {
            if let last = out.last, next(last.upperBound).map({ r.lowerBound <= $0 }) ?? true {
                out[out.count - 1] = last.lowerBound...max(last.upperBound, r.upperBound)   // overlapping or adjacent
            } else {
                out.append(r)
            }
        }
        return out
    }
}
