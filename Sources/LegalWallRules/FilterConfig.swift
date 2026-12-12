// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// What the app tells the filter: the mode and the lists. The lists hold addresses: a rule of an
/// address acts on every program alike. Programs are named only in Always Blocked.
public struct FilterConfig: Codable, Equatable, Sendable {
    /// On from the start: blocking begins once a tunnel has been seen.
    public var mode: Policy.Mode = .enforce
    /// Nil until the user chooses a mode: nothing is filtered until then, as with a filter that has
    /// never heard from the app.
    public var listMode: Policy.ListMode?
    /// White list mode: the user's own entries, one per line, that may go past the secure connection.
    public var listText: String = ""
    /// Black list mode: the addresses that may go only through the secure connection.
    public var blockText: String = ""
    /// Entries of the lists by link (subscriptions), apart from the user's own. They always count as
    /// last downloaded: what the user had doesn't end with the licence (the app then stops updating
    /// them and takes no new ones).
    public var linkListText: String = ""
    public var linkBlockText: String = ""
    /// Always Blocked, programs: apps with no access to the internet at all, in either mode
    /// (`Policy.deniedApps`). Extended version.
    public var deniedApps: [String] = []
    /// The entries of `deniedApps` whose rule acts on the programs they launch too, and by entry the
    /// programs taken out of it (`Policy.inheritDenied`). Extended version.
    public var deniedLaunched: [String] = []
    public var deniedLaunchedExcept: [String: [String]] = [:]
    /// Always Blocked, addresses: the user's own entries, and the subscriptions' as last
    /// downloaded (`Policy.closed`). Extended version: without the licence they don't act.
    public var closedText: String = ""
    public var linkClosedText: String = ""
    /// The route check (`Policy.checksRoutes`): on until the user turns it off.
    public var checkRoutes = true
    /// Plain name lookups judged by the name they ask for (`Policy.checkLookups`).
    public var checkLookups = true
    /// Connections to the app's own servers directly (`Policy.allowServer`): on until the user
    /// turns it off, so that updates, the licence, messages to the developers and the app's site
    /// work without the secure connection.
    public var allowServer = true
    /// The extended version's traffic statistics: each program's traffic counted and kept on disk
    /// and, with `addressStatistics`, the addresses each program reached. Off until the user turns
    /// them on; turning them off stops recording and keeps what was recorded. The rules don't use them.
    public var trafficStatistics = false
    public var addressStatistics = false
    /// Split routes: who chooses the route, LegalWall by the list (true) or the secure connection's
    /// program (false). With the white list its sites go directly and the rest into the tunnel; with
    /// the black list its sites go only into the tunnel and the rest directly. Extended version, with
    /// the licence; off until the user chooses it.
    public var splitRoutes = false

    public init() {}

    enum CodingKeys: String, CodingKey {
        case mode, listMode, listText, blockText, deniedApps, checkRoutes, linkListText, linkBlockText, checkLookups,
             allowServer, trafficStatistics, addressStatistics, deniedLaunched, deniedLaunchedExcept, closedText,
             linkClosedText, splitRoutes
    }

    /// Each key is read on its own: one missing, damaged or of a value this version doesn't know (a
    /// later version's mode) takes its default, and the rest still apply. Without a list mode nothing
    /// is filtered. Unknown keys are skipped.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func read<T: Decodable>(_ key: CodingKeys) -> T? { (try? c.decodeIfPresent(T.self, forKey: key)) ?? nil }
        let d = FilterConfig()
        mode = read(.mode) ?? d.mode
        listMode = read(.listMode) ?? d.listMode
        listText = read(.listText) ?? d.listText
        blockText = read(.blockText) ?? d.blockText
        deniedApps = read(.deniedApps) ?? d.deniedApps
        checkRoutes = read(.checkRoutes) ?? d.checkRoutes
        linkListText = read(.linkListText) ?? d.linkListText
        linkBlockText = read(.linkBlockText) ?? d.linkBlockText
        checkLookups = read(.checkLookups) ?? d.checkLookups
        allowServer = read(.allowServer) ?? d.allowServer
        trafficStatistics = read(.trafficStatistics) ?? d.trafficStatistics
        addressStatistics = read(.addressStatistics) ?? d.addressStatistics
        deniedLaunched = read(.deniedLaunched) ?? d.deniedLaunched
        deniedLaunchedExcept = read(.deniedLaunchedExcept) ?? d.deniedLaunchedExcept
        closedText = read(.closedText) ?? d.closedText
        linkClosedText = read(.linkClosedText) ?? d.linkClosedText
        splitRoutes = read(.splitRoutes) ?? d.splitRoutes
    }

    /// Newer settings are written only when set, so settings without them read the same in a
    /// version that doesn't know them.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(mode, forKey: .mode)
        try c.encodeIfPresent(listMode, forKey: .listMode)
        try c.encode(listText, forKey: .listText)
        try c.encode(blockText, forKey: .blockText)
        try c.encode(deniedApps, forKey: .deniedApps)
        try c.encode(checkRoutes, forKey: .checkRoutes)
        try c.encode(linkListText, forKey: .linkListText)
        try c.encode(linkBlockText, forKey: .linkBlockText)
        try c.encode(checkLookups, forKey: .checkLookups)
        try c.encode(allowServer, forKey: .allowServer)
        try c.encode(trafficStatistics, forKey: .trafficStatistics)
        try c.encode(addressStatistics, forKey: .addressStatistics)
        if !deniedLaunched.isEmpty { try c.encode(deniedLaunched, forKey: .deniedLaunched) }
        if !deniedLaunchedExcept.isEmpty { try c.encode(deniedLaunchedExcept, forKey: .deniedLaunchedExcept) }
        if !closedText.isEmpty { try c.encode(closedText, forKey: .closedText) }
        if !linkClosedText.isEmpty { try c.encode(linkClosedText, forKey: .linkClosedText) }
        if splitRoutes { try c.encode(splitRoutes, forKey: .splitRoutes) }
    }

    /// The rules. Without `extended` (Lite, no licence): the lists of addresses, the user's own and
    /// the subscriptions', and the switches; without Always Blocked.
    public func policy(extended: Bool = true) -> Policy {
        let (list, block) = siteLists()
        var p = Policy(mode: mode, listMode: listMode, list: list, blockList: block,
                       checksRoutes: checkRoutes, checkLookups: checkLookups, allowServer: allowServer)
        if extended { addClosed(to: &p) }
        return p
    }

    /// Always Blocked: its programs, with what they launch, and its addresses.
    func addClosed(to p: inout Policy, closed: SiteList? = nil) {
        p.deniedApps = Set(deniedApps)
        p.inheritDenied = Set(deniedLaunched)
        p.inheritDeniedExcept = deniedLaunchedExcept.mapValues(Set.init)
        p.closed = closed ?? SiteList(text: Self.joined(closedText, linkClosedText))
    }

    /// The white and the black site lists: the user's own entries and the subscriptions' together.
    func siteLists() -> (list: SiteList, block: SiteList) {
        (SiteList(text: Self.joined(listText, linkListText)), SiteList(text: Self.joined(blockText, linkBlockText)))
    }

    static func joined(_ own: String, _ linked: String) -> String { linked.isEmpty ? own : own + "\n" + linked }

    /// Both rule sets at once, the lists read once: the extended rules add Always Blocked to the
    /// basic ones. A list unchanged from `before` is taken from its rules (`kept`), not parsed again:
    /// toggling a switch beside a million-entry list reads none of it.
    public func policies(before: FilterConfig? = nil, kept: (extended: Policy, basic: Policy)? = nil) -> (extended: Policy, basic: Policy) {
        let old = before.flatMap { b in kept.map { (b, $0) } }
        let list = old.flatMap { $0.0.listText == listText && $0.0.linkListText == linkListText ? $0.1.basic.list : nil }
            ?? SiteList(text: Self.joined(listText, linkListText))
        let block = old.flatMap { $0.0.blockText == blockText && $0.0.linkBlockText == linkBlockText ? $0.1.basic.blockList : nil }
            ?? SiteList(text: Self.joined(blockText, linkBlockText))
        let basic = Policy(mode: mode, listMode: listMode, list: list, blockList: block,
                           checksRoutes: checkRoutes, checkLookups: checkLookups, allowServer: allowServer)
        var extended = basic
        addClosed(to: &extended, closed: old.flatMap {
            $0.0.closedText == closedText && $0.0.linkClosedText == linkClosedText ? $0.1.extended.closed : nil
        })
        return (extended, basic)
    }
}
