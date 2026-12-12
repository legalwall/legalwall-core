// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// A proxy macOS's network settings name: its address or name, and its port.
public struct ProxyPair: Hashable, Sendable, Codable {
    public var host: String
    public var port: String

    public init(host: String, port: String) {
        self.host = host
        self.port = port
    }
}

/// macOS's proxy settings as the filter needs them (State:/Network/Global/Proxies): the proxies
/// switched on, whatever program set them, a VPN client in proxy mode among them.
public struct ProxySettings: Equatable, Sendable {
    /// The proxies switched on, each once, in a steady order: the same settings make the same rules.
    public var pairs: [ProxyPair] = []
    /// A file of automatic setup (PAC) or its discovery (WPAD) is on: the proxies it names can't be
    /// known without fetching it, which the filter doesn't do.
    public var autoConfig = false
    public init(pairs: [ProxyPair] = [], autoConfig: Bool = false) {
        self.pairs = pairs
        self.autoConfig = autoConfig
    }

    /// The kinds of proxy macOS's settings have, each with its switch, address and port.
    static let kinds = ["HTTP", "HTTPS", "SOCKS", "FTP", "RTSP", "Gopher"]

    /// - Parameters:
    ///   - values: the settings, as macOS keeps them.
    ///   - liveInterfaces: the interfaces up and with an address: a network's own settings
    ///     (`__SCOPED__`) count only for those, not for a service switched off long ago.
    public static func parse(_ values: [String: Any], liveInterfaces: Set<String>) -> ProxySettings {
        var found: [ProxyPair] = []
        var auto = false
        func take(_ settings: [String: Any]) {
            for kind in kinds {
                guard flag(settings[kind + "Enable"]),
                      let host = (settings[kind + "Proxy"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty,
                      let port = number(settings[kind + "Port"]), (1...65535).contains(port) else { continue }
                let pair = ProxyPair(host: host.lowercased(), port: String(port))
                if !found.contains(pair) { found.append(pair) }
            }
            if flag(settings["ProxyAutoConfigEnable"]) || flag(settings["ProxyAutoDiscoveryEnable"]) { auto = true }
        }
        take(values)
        if let scoped = values["__SCOPED__"] as? [String: Any] {
            for name in scoped.keys.sorted() where liveInterfaces.contains(name) {
                if let settings = scoped[name] as? [String: Any] { take(settings) }
            }
        }
        // All of them: macOS's settings hold each kind once per network, two rules each, well within
        // the rules' room of a thousand.
        return ProxySettings(pairs: found, autoConfig: auto)
    }

    private static func flag(_ value: Any?) -> Bool { number(value) == 1 }

    private static func number(_ value: Any?) -> Int? {
        switch value {
        case let n as Int: return n
        case let n as NSNumber: return n.intValue
        case let s as String: return Int(s)
        default: return nil
        }
    }
}

/// What a program asks of a proxy in its first message: where it wants to go, or that it
/// talks to the proxy's device itself. HTTP (CONNECT, or a full address), SOCKS 4, 4a and 5.
/// Nothing of it is kept: a SOCKS password is stepped over by its length, never read.
public enum ProxyRequest: Equatable, Sendable {
    /// Not whole yet: more is to be read.
    case more
    /// The handshake of SOCKS 5 (its greeting, its login): so many bytes go on, then the next
    /// message is read at `then`.
    case skip(Int, then: Stage)
    /// A connection to a site: by its name, or by its address, and its port. `length`: the
    /// request's own bytes; `connect`: it asks for a connection, the site's own bytes coming after
    /// the proxy's answer (CONNECT, SOCKS), rather than being the site's data itself (plain HTTP).
    case target(host: String, port: String, length: Int, connect: Bool)
    /// A request to the proxy's own device: its settings page, a service on the same port, a TLS
    /// session with it (a proxy of the system's settings speaks only HTTP and SOCKS).
    case device
    /// SOCKS 5's relay of UDP (UDP ASSOCIATE).
    case udp
    /// SOCKS's connection coming in (BIND).
    case bind
    /// No request that can be read.
    case unreadable
    /// A request of HTTP or SOCKS by its start, but not by their grammar (a line ended with a bare
    /// LF, two Host headers, a length and chunks together): a proxy may read it otherwise than the
    /// filter does. Closed, and recorded.
    case malformed

    public enum Stage: Equatable, Sendable {
        /// The first message: HTTP, SOCKS 4 or the greeting of SOCKS 5.
        case first
        /// After SOCKS 5's greeting: its login, or its request.
        case socks5
    }

    /// No more than so much is waited for.
    public static let most = 8192

    /// - Parameter proxy: the proxy's own names and addresses: a request naming them is to the device.
    public static func read(_ bytes: Data, stage: Stage, proxy: Set<String> = []) -> ProxyRequest {
        let b = [UInt8](bytes.prefix(most))
        guard let first = b.first else { return .more }
        if stage == .socks5 {
            let r = socks5(b)
            return r == .unreadable ? .malformed : r
        }
        switch first {
        case 0x05:
            // The greeting: its version, the number of its methods, the methods.
            guard b.count >= 2 else { return .more }
            let length = 2 + Int(b[1])
            guard b[1] > 0 else { return .malformed }
            return b.count >= length ? .skip(length, then: .socks5) : .more
        case 0x04:
            let r = socks4(b)
            return r == .unreadable ? .malformed : r
        case 0x16:
            guard b.count >= 2 else { return .more }
            return b[1] == 0x03 ? .device : .unreadable
        default:
            return http(b, proxy: proxy, whole: bytes.count < most)
        }
    }

    /// SOCKS 5 after its greeting: the login (RFC 1929), stepped over; the request.
    private static func socks5(_ b: [UInt8]) -> ProxyRequest {
        switch b.first {
        case 0x01:
            guard b.count >= 2 else { return .more }
            let user = Int(b[1])
            guard b.count >= 3 + user else { return .more }
            let length = 3 + user + Int(b[2 + user])
            return b.count >= length ? .skip(length, then: .socks5) : .more
        case 0x05:
            guard b.count >= 5 else { return .more }
            let command = b[1]
            var host: String?
            var end = 0
            switch b[3] {
            case 0x01:
                end = 4 + 4
                if b.count >= end { host = IPv4.string(UInt32(b[4]) << 24 | UInt32(b[5]) << 16 | UInt32(b[6]) << 8 | UInt32(b[7])) }
            case 0x03:
                let length = Int(b[4])
                end = 5 + length
                if b.count >= end { host = String(decoding: b[5..<end], as: UTF8.self) }
            case 0x04:
                end = 4 + 16
                if b.count >= end { host = IPv6.string(Array(b[4..<end])) }
            default:
                return .unreadable
            }
            guard b.count >= end + 2 else { return .more }
            switch command {
            case 0x01:
                guard let host, !host.isEmpty else { return .unreadable }
                return .target(host: host.lowercased(), port: String(UInt16(b[end]) << 8 | UInt16(b[end + 1])), length: end + 2, connect: true)
            case 0x02: return .bind
            case 0x03: return .udp
            default: return .unreadable
            }
        case nil:
            return .more
        default:
            return .unreadable
        }
    }

    /// SOCKS 4 and 4a: the command, the port, the address, the user's identifier; 4a's name after
    /// it when the address is 0.0.0.x.
    private static func socks4(_ b: [UInt8]) -> ProxyRequest {
        guard b.count >= 9 else { return .more }
        guard let userEnd = b[8...].firstIndex(of: 0) else { return b.count < most ? .more : .unreadable }
        let port = String(UInt16(b[2]) << 8 | UInt16(b[3]))
        var host = IPv4.string(UInt32(b[4]) << 24 | UInt32(b[5]) << 16 | UInt32(b[6]) << 8 | UInt32(b[7]))
        var length = userEnd + 1
        if b[4] == 0, b[5] == 0, b[6] == 0, b[7] != 0 {
            guard let nameEnd = b[(userEnd + 1)...].firstIndex(of: 0) else { return b.count < most ? .more : .unreadable }
            host = String(decoding: b[(userEnd + 1)..<nameEnd], as: UTF8.self).lowercased()
            length = nameEnd + 1
        }
        switch b[1] {
        case 0x01: return host.isEmpty ? .unreadable : .target(host: host, port: port, length: length, connect: true)
        case 0x02: return .bind
        default: return .unreadable
        }
    }

    /// HTTP: CONNECT's authority; a full address; or a path, by the Host header, which names the
    /// device itself unless it names a site out there.
    /// - Parameter whole: all the bytes so far fit in `most`: more may yet come.
    private static func http(_ b: [UInt8], proxy: Set<String>, whole: Bool) -> ProxyRequest {
        let text = String(decoding: b, as: UTF8.self)
        // What starts as a request is held to its grammar: anything else is `malformed`, not
        // `unreadable`, which some proxies would let go on as a connection without a name.
        let request = looksLikeRequest(b)
        let wrong: ProxyRequest = request ? .malformed : .unreadable
        guard let lineEnd = text.range(of: "\r\n") else {
            // A request line can't hold anything but text: a byte out of it, and it is none.
            if b.contains(where: { $0 < 0x20 && $0 != 0x09 || $0 >= 0x80 }) { return wrong }
            return whole ? .more : wrong
        }
        // Every line ends with CR LF: a bare one of either reads as a line's end to one proxy and
        // not to another.
        let headEnd = HTTPFraming.headersEnd(b)
        let head = headEnd.map { Array(b[..<$0]) } ?? b
        for (i, byte) in head.enumerated() {
            if byte == 0x0A, i == 0 || head[i - 1] != 0x0D { return wrong }
            if byte == 0x0D, i + 1 < head.count, head[i + 1] != 0x0A { return wrong }
        }
        // Read as leniently as a proxy reads it: a site named past two spaces is still named.
        let parts = text[..<lineEnd.lowerBound].split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count == 3, parts[2].hasPrefix("HTTP/"), parts[0].allSatisfy({ $0.isLetter && $0.isUppercase }) else {
            return wrong
        }
        // One Host; a body's length told one way.
        if let end = headEnd {
            let names = String(decoding: b[..<end], as: UTF8.self).components(separatedBy: "\r\n").dropFirst()
                .map { $0.prefix { $0 != ":" }.trimmingCharacters(in: .whitespaces).lowercased() }
            if names.filter({ $0 == "host" }).count > 1 { return .malformed }
            if names.contains("content-length"), names.contains("transfer-encoding") { return .malformed }
        }
        let method = parts[0], target = String(parts[1])
        if method == "CONNECT" {
            guard let (host, port) = authority(target, defaultPort: nil) else { return .malformed }
            // Its headers whole: the proxy answers only then, and the site's bytes follow.
            // Counted in the bytes themselves: a byte that is no text would count otherwise in `text`.
            guard let end = headEnd else { return whole ? .more : .unreadable }
            return .target(host: host, port: port, length: end, connect: true)
        }
        // A full address, of any scheme: judged by its authority.
        if let r = target.range(of: "://"), isScheme(target[..<r.lowerBound]) {
            let scheme = target[..<r.lowerBound].lowercased()
            let known = ["http": "80", "ws": "80", "https": "443", "wss": "443", "ftp": "21"]
            let rest = target[r.upperBound...]
            let authorityPart = String(rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" })
            let bare = authorityPart.split(separator: "@").last.map(String.init) ?? authorityPart
            guard let (host, port) = authority(bare, defaultPort: known[scheme] ?? "80") else { return .malformed }
            return .target(host: host, port: port, length: b.count, connect: false)
        }
        // A path: the device's own, unless its Host names a site out there.
        guard headEnd != nil else { return whole ? .more : .unreadable }
        let header = text[lineEnd.upperBound...].components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix("host:") }
        guard let header, let (host, port) = authority(header.dropFirst(5).trimmingCharacters(in: .whitespaces), defaultPort: "80"),
              !proxy.contains(host), !isLocal(host) else { return .device }
        return .target(host: host, port: port, length: b.count, connect: false)
    }

    /// The start of an HTTP request: a method, in capitals, and a space.
    public static func looksLikeRequest(_ b: [UInt8]) -> Bool {
        let method = b.prefix { $0 >= 0x41 && $0 <= 0x5A }
        return (1...20).contains(method.count) && b.count > method.count && b[method.count] == 0x20
    }

    /// A URL's scheme, of a length a scheme has.
    static func isScheme(_ s: Substring) -> Bool { s.count <= 32 && SiteList.isScheme(s) }

    /// "name:port", "203.0.113.7:port", "[v6]:port"; the port given when there's none.
    static func authority(_ s: String, defaultPort: String?) -> (String, String)? {
        var host = s, port = defaultPort
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            if rest.hasPrefix(":") { port = String(rest.dropFirst()) } else if !rest.isEmpty { return nil }
        } else if let colon = s.lastIndex(of: ":"), s.filter({ $0 == ":" }).count == 1 {
            host = String(s[..<colon])
            port = String(s[s.index(after: colon)...])
        }
        guard !host.isEmpty, let port, let n = Int(port), (1...65535).contains(n) else { return nil }
        return (host.lowercased(), String(n))
    }

    /// An address written with a leading zero in a part (`010.010.010.010`): read as decimal here,
    /// as octal by many proxies (`inet_aton`), so another address than the one judged.
    public static func isAmbiguousAddress(_ host: String) -> Bool {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count > 1, parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isNumber } }) else { return false }
        return parts.contains { $0.count > 1 && $0.hasPrefix("0") }
    }

    /// A place of the local network or of the device itself, by its address or name: no site out
    /// there. The names lookups take for local (one label, a router's or a printer's, ".local",
    /// ".lan", ".home.arpa"…), but not a number alone: the system reads "16843009" or "0x01010101"
    /// as an address out there.
    public static func isLocal(_ host: String) -> Bool {
        if IPv4.parse(host) != nil || IPv6.parse(host) != nil { return Policy.isLocal(host) }
        let name = (host.hasSuffix(".") ? String(host.dropLast()) : host).lowercased()
        let digits = name.hasPrefix("0x") ? name.dropFirst(2) : Substring(name)
        let number = !digits.isEmpty && digits.allSatisfy { $0.isASCII && $0.isHexDigit }
            && (name.hasPrefix("0x") || digits.allSatisfy(\.isNumber))
        return !number && Policy.isLocalName(name)
    }
}
