// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// A site the filter blocked, or would have blocked while observing. Repeats within a minute are
/// counted on the same event.
public struct FilterEvent: Codable, Equatable, Sendable {
    public var time: Date
    public var host: String?
    public var ip: String?
    public var port: String?
    public var app: String?
    public var blocked: Bool          // false: observing, would have been blocked
    public var count = 1
    /// Blocked while the secure connection was up: its program excluded the address from its routes.
    public var excluded: Bool?
    /// Of those, sent past the secure connection by the program that opened it, bound to the
    /// device's network: the routes took the address through the secure connection.
    public var bypassed: Bool?
    /// The mode of the lists then ("allowlist", "blocklist").
    public var listMode: String?
    /// Blocked because its program has no access to the internet.
    public var denied: Bool?
    /// Blocked because its address is in Always Blocked, whatever the way.
    public var closed: Bool?
    /// Blocked for want of room in the system rules: macOS took no more, with so many connections
    /// into the secure connection guarded at once; the lists let it through.
    public var noRoom: Bool?
    /// A connection of LegalWall's own (its checks of the external address): kept in the log, which
    /// tells the checks what the filter closed, but not counted among the day's blocks.
    public var own: Bool?
    /// A site closed by its own condition of countries (extended version): its name as the user
    /// entered it, why ("notMet", "unverified", "unmeasurable"), and the country it would have seen.
    public var site: String?
    public var siteState: String?
    public var siteCountry: String?
    /// "notMet" for an exit that alternates between countries: `siteCountry` holds those the
    /// condition doesn't allow, comma-separated.
    public var siteInTurn: Bool?
    /// Blocked by the rule of the program that launched it, directly or further up: that program,
    /// as the lists name it.
    public var launchedBy: String?
    /// Through a system-settings proxy, by who holds it: "client" (a VPN client's), "unknown",
    /// "program" (another program's on this device), "device" (another device's), "internet".
    /// The site is the one the program asked the proxy for.
    public var viaProxy: String?
    /// The program holding the proxy, for "program".
    public var proxyOwner: String?
    /// A program of macOS itself, signed by Apple: one closed past the secure connection is shown
    /// among the system's services, its name meaning nothing to the user (airportd, wifivelocityd).
    /// Set only for such a block.
    public var macOS: Bool?

    public init(time: Date, host: String?, ip: String?, port: String?, app: String?, blocked: Bool, count: Int = 1,
                excluded: Bool? = nil, listMode: String? = nil) {
        self.time = time
        self.host = host
        self.ip = ip
        self.port = port
        self.app = app
        self.blocked = blocked
        self.count = count
        self.excluded = excluded
        self.listMode = listMode
    }

    public var target: String { host ?? ip ?? "?" }
    /// Why it was blocked, as far as the log tells reasons apart: repeats merge only with the same
    /// reason.
    public var why: String {
        var parts: [String?] = [excluded == true ? "excluded" : nil, bypassed == true ? "bypassed" : nil, listMode]
        parts += [denied == true ? "denied" : nil, closed == true ? "closed" : nil, noRoom == true ? "noRoom" : nil]
        parts.append(siteState.map { "site:" + $0 + (siteCountry.map { ":" + $0 } ?? "") })
        parts.append(launchedBy.map { "launchedBy:" + $0 })
        parts.append(viaProxy.map { "proxy:" + $0 + (proxyOwner.map { ":" + $0 } ?? "") })
        return parts.compactMap { $0 }.joined(separator: ",")
    }
}

/// The blocks of one site by one program for one reason over the days the log keeps.
public struct BlockGroup: Codable, Equatable, Sendable {
    /// The latest of them, with the count of them all.
    public var latest: FilterEvent
    /// How many records of the log they are: repeats within a minute are one.
    public var records: Int

    public init(latest: FilterEvent, records: Int) {
        self.latest = latest
        self.records = records
    }
}
