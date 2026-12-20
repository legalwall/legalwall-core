// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// The connections programs sent into the tunnel, queued by route key until the VPN client's own
/// connection pairs with one: what the client carries and where it sends it.
extension FilterState {
    /// "protocol address port": QUIC and TCP to the same address and port are different
    /// connections, and a client that lets no UDP through sends the browser's TCP after its QUIC.
    static func routeKey(_ address: String, port: String, udp: Bool) -> String {
        "\(udp ? "udp" : "tcp") \(address) \(port)"
    }

    /// How long a connection into the tunnel waits for the client's direct one: the client follows
    /// within milliseconds, by the program's first bytes at most.
    static let carrierWindow: TimeInterval = 10

    /// How many connections into the tunnel wait at one address or name: a page opens a few to
    /// the same site at once. Past it the oldest go, first those whose ClientHello was read or is
    /// yet to come (`queue`).
    static let carriersPerKey = 8

    /// The most ClientHellos kept by their random (`helloSeen`).
    static let hellosMost = 8192

    /// Another program's connection let into the tunnel, by its address, its site's name, or both.
    /// Seen again with its first bytes (`read`), what it adds (the name, the address, its ClientHello
    /// random) goes into its existing record, so the queue doesn't grow. The random also goes into
    /// `helloSeen`.
    func wentIntoTunnel(_ address: String?, port: String?, udp: Bool, app: AppIdentity? = nil, host: String? = nil,
                        hello: Data? = nil, read: Bool = false, flow: UUID? = nil, now: Date = Date(),
                        forebears: [Forebear] = [], launchedBy: String? = nil, probe: Bool = false) {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: udp) } }
        guard key != nil || host != nil else { return }
        intoTunnelLock.withLock {
            // Swept at most once a second: a torrent opens thousands of connections, and sweeping at
            // each one is costly.
            if intoTunnel.count + intoTunnelHosts.count + helloSeen.count > 2000, now.timeIntervalSince(intoTunnelSwept) > 1 {
                func fresh(_ queue: [Carrier]) -> [Carrier]? {
                    let kept = queue.filter { now.timeIntervalSince($0.at) < Self.carrierWindow }
                    return kept.isEmpty ? nil : kept
                }
                intoTunnel = intoTunnel.compactMapValues(fresh)
                intoTunnelHosts = intoTunnelHosts.compactMapValues(fresh)
                carriedAt = carriedAt.filter { now.timeIntervalSince($0.value) < Self.carrierWindow }
                helloSeen = helloSeen.filter { now.timeIntervalSince($0.value.at) < Self.carrierWindow }
                if helloSeen.count > Self.hellosMost {
                    let kept = helloSeen.sorted { $0.value.at > $1.value.at }.prefix(Self.hellosMost / 2)
                    helloSeen = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
                    helloOverflowAt = now
                }
                intoTunnelSwept = now
            }
            var record: Carrier
            if let flow, let known = carrierRecord(flow, key: key, host: host) {
                record = known
                if record.key == nil, let key { record.key = key }
                if record.host == nil, let host { record.host = host }
                if record.hello == nil, let hello { record.hello = hello }
                if read { record.awaitsHello = false }
                if record.key != known.key || record.host != known.host || record.hello != known.hello
                    || record.awaitsHello != known.awaitsHello {
                    update(record, flow: flow)
                    if known.key == nil, let key = record.key { queue(record, in: \.intoTunnel, key) }
                    if known.host == nil, let host = record.host { queue(record, in: \.intoTunnelHosts, host) }
                }
            } else {
                record = Carrier(at: now, program: app?.program, bundle: app?.bundle, shown: app?.shown,
                                 flow: flow, host: host, key: key, udp: udp, hello: hello, own: app?.isOwn ?? false,
                                 forebears: forebears, launchedBy: launchedBy)
                record.probe = probe
                if let key { queue(record, in: \.intoTunnel, key) }
                if let host { queue(record, in: \.intoTunnelHosts, host) }
            }
            if let hello, helloSeen[hello] == nil { helloSeen[hello] = HelloSeen(at: now, record: record) }
        }
    }

    /// The first bytes of a connection into the tunnel are to be read before any of it goes on
    /// (`Carrier.awaitsHello`): until they come, no client relays it.
    func awaitHello(_ flow: UUID, address: String?, port: String?, udp: Bool, host: String?) {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: udp) } }
        intoTunnelLock.withLock {
            guard var record = carrierRecord(flow, key: key, host: host), record.hello == nil, !record.awaitsHello else { return }
            record.awaitsHello = true
            update(record, flow: flow)
        }
    }

    /// Removes a connection into the tunnel the filter closed after all (no room for its rule, the
    /// route check, its first bytes). Otherwise a client's direct connection paired with it would be
    /// judged as its program's and closed or let through for the wrong one.
    func forget(_ flow: UUID, address: String?, port: String?, udp: Bool, host: String?) {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: udp) } }
        intoTunnelLock.withLock {
            guard let record = carrierRecord(flow, key: key, host: host) else { return }
            for k in Set([key, record.key].compactMap { $0 }) { drop(flow, from: \.intoTunnel, k) }
            for h in Set([host, record.host].compactMap { $0 }) { drop(flow, from: \.intoTunnelHosts, h) }
        }
    }

    /// The program whose connection to this address and port went into the tunnel last, within the
    /// last seconds: a tunnel client reaching it past the tunnel carries a connection. The fact
    /// alone, paired or not; `claim` pairs.
    /// `within`: how long ago at most, if not `carrierWindow`.
    /// `notOf`: the client's own program. Its UDP to its server is queued only before the user allows
    /// it, while the routes send that address into the tunnel; its later direct connection there is
    /// its own transport, carrying nothing, and must not be judged as a carry.
    func carrier(_ address: String, port: String, udp: Bool, within: TimeInterval = carrierWindow, notOf program: String? = nil,
                 now: Date = Date()) -> Carrier? {
        let key = Self.routeKey(address, port: port, udp: udp)
        return intoTunnelLock.withLock {
            intoTunnel[key]?.last.flatMap { now.timeIntervalSince($0.at) < within && (program == nil || $0.program != program) ? $0 : nil }
        }
    }

    /// The same by the site's name, from the first bytes of the client's connection. With `address`
    /// and `port`: only a connection that went to that very place over TCP (the client's own server
    /// may share it with sites). With `hello`, the client's ClientHello random: not a connection whose
    /// own ClientHello had another (`differs`).
    func carrier(host: String, address: String? = nil, port: String? = nil, hello: Data? = nil, now: Date = Date()) -> Carrier? {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: false) } }
        return intoTunnelLock.withLock {
            intoTunnelHosts[host]?.last {
                now.timeIntervalSince($0.at) < Self.carrierWindow && (key == nil || $0.key == key) && !Self.differs($0, hello)
            }
        }
    }

    /// Whether the client's ClientHello with this random relays nothing of this connection: the
    /// connection's own ClientHello was read with another random, or its first bytes haven't come yet
    /// (`Carrier.awaitsHello`). A client carrying a connection directly relays its bytes as they are,
    /// while its own connection to the same place (its server under the site's name and address)
    /// has a ClientHello of its own. With the client's random unknown (no TLS, a split ClientHello),
    /// or the program's bytes gone on unread, it may relay it.
    static func differs(_ record: Carrier, _ hello: Data?) -> Bool {
        guard let hello else { return false }
        if let theirs = record.hello { return theirs != hello }
        return record.awaitsHello
    }

    /// The connection a client's direct one carries, paired with it: the newest unpaired one within
    /// the last seconds, by the site's name first, then by address. The newest, not the oldest: the
    /// connections the client sent through its server stay unpaired, and oldest first would take
    /// them every time; the client's own follows the program's within milliseconds. With none
    /// unpaired, the last one is returned without its flow: still judged by its program, nothing to
    /// mark. Nil: none at all. `hello`: the client's ClientHello random (`differs`).
    func claim(host: String?, address: String?, port: String?, udp: Bool, hello: Data? = nil, now: Date = Date()) -> Carrier? {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: udp) } }
        return intoTunnelLock.withLock {
            func fresh(_ c: Carrier) -> Bool { now.timeIntervalSince(c.at) < Self.carrierWindow && !Self.differs(c, hello) }
            if let host, let queue = intoTunnelHosts[host], let i = queue.lastIndex(where: { !$0.paired && $0.udp == udp && fresh($0) }) {
                return paired(queue[i], in: \.intoTunnelHosts, host, at: i)
            }
            if let key, let queue = intoTunnel[key], let i = queue.lastIndex(where: { !$0.paired && fresh($0) }) {
                return paired(queue[i], in: \.intoTunnel, key, at: i)
            }
            let last = host.flatMap { intoTunnelHosts[$0]?.last(where: fresh) } ?? key.flatMap { intoTunnel[$0]?.last(where: fresh) }
            return last?.unpaired
        }
    }

    /// The connection into the tunnel whose ClientHello had this random, read within the last
    /// seconds: the client's connection relays it, whatever the queues still hold (more connections
    /// to the site than they keep, a program's first bytes long after it opened). Marked paired, in
    /// the queues too.
    func relayed(hello: Data, now: Date = Date()) -> Carrier? {
        intoTunnelLock.withLock {
            guard var seen = helloSeen[hello], now.timeIntervalSince(seen.at) < Self.carrierWindow else { return nil }
            seen.record.paired = true
            helloSeen[hello] = seen
            if let flow = seen.record.flow, var live = carrierRecord(flow, key: seen.record.key, host: seen.record.host) {
                live.paired = true
                update(live, flow: flow)
            }
            return seen.record
        }
    }

    /// Whether the client's connection, with a ClientHello of this random, to where connections into
    /// the tunnel went, is its own (its server under a site's name and address) and relays none of
    /// them. True only when the random is no connection's (and `helloSeen` dropped none lately) and
    /// every connection waiting at the name or address, plus `found` whatever its age, had another
    /// random or is yet to send one (`differs`). One whose bytes went on unread may be the one.
    func isOwnConnection(host: String?, address: String?, port: String?, hello: Data, found: Carrier? = nil,
                         now: Date = Date()) -> Bool {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: false) } }
        return intoTunnelLock.withLock {
            guard now.timeIntervalSince(helloOverflowAt) >= Self.carrierWindow else { return false }
            if let seen = helloSeen[hello], now.timeIntervalSince(seen.at) < Self.carrierWindow { return false }
            let byName = host.flatMap { intoTunnelHosts[$0] }?.filter { !$0.udp } ?? []
            var waiting = (byName + (key.flatMap { intoTunnel[$0] } ?? [])).filter { now.timeIntervalSince($0.at) < Self.carrierWindow }
            // Gone from the queues since, as it was then: one whose bytes had gone on unread may be the one.
            if let found { waiting.append(found.flow.flatMap { carrierRecord($0, key: found.key, host: found.host) } ?? found) }
            return waiting.allSatisfy { Self.differs($0, hello) }
        }
    }

    /// Connections to sites of different names wait unpaired at this address and port: only the
    /// name in the client's first bytes tells which one it sends directly (a CDN serves many sites
    /// at one address, and the client may route them apart).
    func ambiguous(_ address: String, port: String, udp: Bool, now: Date = Date()) -> Bool {
        let key = Self.routeKey(address, port: port, udp: udp)
        return intoTunnelLock.withLock {
            let names = Set((intoTunnel[key] ?? []).filter { !$0.paired && now.timeIntervalSince($0.at) < Self.carrierWindow }.compactMap(\.host))
            return names.count > 1
        }
    }

    // The queues, under `intoTunnelLock`.

    /// The record of this connection, by its address or name.
    func carrierRecord(_ flow: UUID, key: String?, host: String?) -> Carrier? {
        key.flatMap { intoTunnel[$0]?.last { $0.flow == flow } } ?? host.flatMap { intoTunnelHosts[$0]?.last { $0.flow == flow } }
    }

    /// Appends to a queue, dropping the oldest past `carriersPerKey`: first one whose ClientHello was
    /// read (`helloSeen` keeps it) or is yet to come (it comes back with it). One whose bytes went on
    /// unread goes last: a client may be relaying it, and only the queue tells.
    func queue(_ record: Carrier, in table: ReferenceWritableKeyPath<FilterState, [String: [Carrier]]>, _ key: String) {
        var queue = self[keyPath: table][key] ?? []
        queue.append(record)
        while queue.count > Self.carriersPerKey {
            queue.remove(at: queue.firstIndex { $0.hello != nil || $0.awaitsHello } ?? 0)
        }
        self[keyPath: table][key] = queue
    }

    func drop(_ flow: UUID, from table: ReferenceWritableKeyPath<FilterState, [String: [Carrier]]>, _ key: String) {
        guard var queue = self[keyPath: table][key] else { return }
        queue.removeAll { $0.flow == flow }
        self[keyPath: table][key] = queue.isEmpty ? nil : queue
    }

    /// Replaces the connection's record in both its queues, by address and by name.
    func update(_ record: Carrier, flow: UUID) {
        for (table, key) in [(\FilterState.intoTunnel, record.key), (\FilterState.intoTunnelHosts, record.host)] {
            guard let key, var queue = self[keyPath: table][key], let i = queue.lastIndex(where: { $0.flow == flow }) else { continue }
            queue[i] = record
            self[keyPath: table][key] = queue
        }
    }

    /// Marks a record paired in both its queues, so one connection isn't paired twice, by name and
    /// by address.
    func paired(_ found: Carrier, in table: ReferenceWritableKeyPath<FilterState, [String: [Carrier]]>, _ key: String,
                        at index: Int) -> Carrier {
        var record = found
        record.paired = true
        if let flow = record.flow { update(record, flow: flow) } else { self[keyPath: table][key]?[index] = record }
        return record
    }

    func isCarried(_ address: String, port: String, udp: Bool) -> Bool {
        carrier(address, port: port, udp: udp) != nil
    }

    /// A tunnel client sent another program's connection directly by its own rules: marked by the
    /// site names its first bytes gave, else by the address. What was remembered as sent through its
    /// server under the same mark goes (`knownViaServer`).
    func carriedDirectly(_ address: String, port: String, udp: Bool, hosts: [String] = [], now: Date = Date()) {
        intoTunnelLock.withLock {
            let key = Self.routeKey(address, port: port, udp: udp)
            for mark in hosts.isEmpty ? [key] : hosts { carriedAt[mark] = now }
            for site in hosts.isEmpty ? [address] : hosts { viaServerAt[site] = nil }
        }
    }

    /// Whether the tunnel's client sent this connection directly since it began: by the site's name,
    /// or by address and port where the client's connection named no site. A connection by name may
    /// have no address.
    func wasCarried(_ address: String?, port: String?, udp: Bool, host: String?, since: Date) -> Bool {
        let key = address.flatMap { a in port.map { Self.routeKey(a, port: $0, udp: udp) } }
        let from = since.addingTimeInterval(-0.05)
        return intoTunnelLock.withLock {
            [key, host].contains { $0.flatMap { carriedAt[$0] }.map { $0 >= from } ?? false }
        }
    }
}
