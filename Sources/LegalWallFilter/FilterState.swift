// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// The filter's state, shared by the provider (many threads) and the app's channel to it.
/// All stored state is here; behaviour is split by topic across the `FilterState+…` files.
public final class FilterState: @unchecked Sendable {
    public static let shared = FilterState()

    let lock = NSLock()
    var config: FilterConfig
    var policy: Policy
    /// The same without Always Blocked: what holds without the extended rules
    /// (`FilterAddOn.extendedRules`).
    var basicPolicy: Policy
    var memory: Memory
    var events: [FilterEvent] = []
    /// When each program of the secure connection was last held back by the lists, since the filter
    /// started: the menu asks about the one held back last (`Report.connectingApps`).
    var heldAt: [String: Date] = [:]
    /// Programs read again in a moment before they are asked about (`heldBack`).
    var lookingAgain: Set<TunnelGuard.Owner> = []
    var counts: [String: Int] = [:]
    let startedAt = Date()
    var revertAt: Date?
    var revertWork: DispatchWorkItem?
    /// What a pause or a trial changes back to: what is saved meanwhile, so a restart lands there.
    var revertBack: Policy.Mode?
    /// The settings on the disk are another version's, or can't be read at all: they stay there as
    /// they are, not overwritten by what this filter made of them, until the app sends its own
    /// (`apply`). Under `lock`.
    var keepsStoredConfig = false
    /// Called when the name lookup setting changes, for the system rules to follow. Under `lock`:
    /// set as the filter starts, while the control channel may already be read.
    var onRulesChange: (() -> Void)? {
        get { lock.withLock { rulesChange } }
        set { lock.withLock { rulesChange = newValue } }
    }
    private var rulesChange: (() -> Void)?
    /// Called when a program is allowed as one of the secure connection, to release what was
    /// guarded of it before the answer (`FilterProvider.unguard`). Under `lock`.
    var onClientAllowed: ((String) -> Void)? {
        get { lock.withLock { clientAllowed } }
        set { lock.withLock { clientAllowed = newValue } }
    }
    private var clientAllowed: ((String) -> Void)?

    // What the filter learns (`FilterState+Carriers`, `+Clients`, `+Transports`, `+Routes`).

    /// The default route the last look at macOS's own VPN was made for, and when: looked at again
    /// once the route changes, or after a while (the same interface may carry another service).
    var nativeLook: (route: String?, at: Date)?

    /// Other programs' connections let into the tunnel in the last seconds, by "protocol address
    /// port" (`routeKey`), newest last, at most `carriersPerKey` each. A tunnel client reaching one of
    /// them past its tunnel right after is carrying that connection directly by its own rules: it
    /// isn't the client's server, and no system rule is made for it. Each is paired with at most one
    /// of the client's connections (`claim`).
    var intoTunnel: [String: [Carrier]] = [:]
    var intoTunnelSwept = Date.distantPast
    let intoTunnelLock = NSLock()
    /// For `ownProbeFlows` alone: asked at each connection's bytes, seldom holding any.
    let ownProbeLock = NSLock()
    /// Connections into the tunnel whose ClientHello was read, by its random, for `carrierWindow`:
    /// a client carrying one directly relays its ClientHello unchanged (`relayed`). Not capped per
    /// key as the queues are, so a page opening many connections to one site loses none here. Past
    /// `hellosMost` the oldest go, and for a while no client connection is taken for its own
    /// (`isOwnConnection`).
    var helloSeen: [Data: HelloSeen] = [:]
    /// When `helloSeen` last lost records still in their window.
    var helloOverflowAt = Date.distantPast
    struct HelloSeen {
        /// When its ClientHello was read.
        var at: Date
        var record: Carrier
    }
    /// The same by the site's name, once known: a client that dials the site by its name may reach
    /// another of its addresses. A connection by name with no address yet is here alone.
    var intoTunnelHosts: [String: [Carrier]] = [:]
    /// When a tunnel client was last seen sending another program's connection directly: by the
    /// site's name when its first bytes named it, else by "protocol address port". Confirms a watched
    /// site is sent directly (`FilterProvider.siteGate`). A named site leaves no mark by address:
    /// another site on the same CDN address, sent through the server, would pass for it.
    var carriedAt: [String: Date] = [:]
    /// Watched sites the client was seen to send through its server, by name (or address, for a
    /// connection without one), with the route and tunnel then (`TunnelGuard.tunnelEpoch`): their
    /// next connections are judged by that route at once (`knownViaServer`).
    var viaServerAt: [String: RouteMark] = [:]
    /// The same for those confirmed sent directly, by the name and the address (`confirmedDirect`).
    var directAt: [String: RouteMark] = [:]

    /// When the two were last swept of stale entries (`routeMemory`).
    var routesSwept = Date.distantPast
    /// When a route was seen, on which default route and which tunnel.
    struct RouteMark {
        var at: Date
        var route: String?
        var epoch: Int
    }

    /// Another program's connection sent into a tunnel: who made it, for judging it should the
    /// tunnel's client send it directly (`FilterProvider.judgeCarried`), and which connection it is,
    /// for telling it went directly (`FilterAddOn.wentDirectly`).
    struct Carrier: Sendable {
        var at: Date
        var program: String?
        var bundle: String?
        var shown: String?
        /// The program's connection.
        var flow: UUID?
        /// The site's name, if known.
        var host: String?
        /// "protocol address port" (`routeKey`), once it has an address.
        var key: String?
        var udp = false
        /// Paired with a direct connection of the client's already (`claim`).
        var paired = false
        /// The random of the program's TLS ClientHello (`TLSRecord.helloRandom`), once its first
        /// bytes were read. A client that carries the connection directly relays them as they are,
        /// with the same random; its own connection to the same place has a random of its own.
        var hello: Data?
        /// Its first bytes are to be read before anything of it goes on (`FilterProvider.readsFirst`)
        /// and haven't come yet, so the client can't be relaying it. Cleared as they come.
        var awaitsHello = false
        /// A connection of LegalWall's own (`AppIdentity.isOwn`): its block doesn't count among the
        /// day's (`FilterEvent.own`).
        var own = false
        /// The programs that launched it, nearest first, and the one whose rule it is under
        /// (`Connection.forebears`, `launchedBy`).
        var forebears: [Forebear] = []
        var launchedBy: String?
        /// The extension's own check of a site's exit (`FilterProvider.ownProbe`): never let out
        /// directly, and no confirmation of any site's route.
        var probe = false

        /// The same program, for judging alone: no connection of it to mark (`claim`).
        var unpaired: Carrier {
            var fact = self
            fact.flow = nil
            return fact
        }
    }

    /// When this filter started, by the uptime clock.
    let startedUptime = ProcessInfo.processInfo.systemUptime

    /// The names listed sites' lookups led to (CNAME), when last seen: an hour each (`Lookups.learnAliases`).
    var aliases: [String: Date] = [:]

    /// "udp …" and "tcp …" keys of the endpoints known at the start.
    var endpointsAtStart: Set<String>?

    // The user's answers and the report (`FilterState+Answers`, `FilterState+Report`).

    /// When lookups were last refused past the secure connection while it was up, newest last.
    var lookupsPastAt: [Date] = []
    /// The programs whose connections hid their sites' names at addresses they found on their own,
    /// blocked, and when last (`blockedHiddenName`).
    var hiddenBlockedAt: [String: Date] = [:]
    /// The tunnel an answer last came back through (`tunnelAnswered`). Until one does, a tunnel
    /// that carries the default route only stands: a client lays its routes before its server
    /// answers, and the server may never answer.
    var answeredTunnel: String?
    /// The tunnel a connection or a lookup last went into while it awaited an answer
    /// (`tunnelTried`). With routes by the black list only the sites on it go there: until one
    /// does, nothing is known of the tunnel (`Report.tunnelWorks`).
    var triedTunnel: String?
    /// Programs whose sites Always Blocked couldn't tell, and when last (`unseenByClosed`).
    var unseenByClosedAt: [String: Date] = [:]
    /// Of the programs in these two, the process last seen at it, and how each asks the system's
    /// DNS since (`FilterState+OwnDNS`).
    var ownDNSProcess: [String: Int32] = [:]
    var systemAsked: [String: SystemAsked] = [:]
    /// The network's sign-in (`NetworkSignIn`): when its connections were last blocked, and the
    /// window's process then.
    var signInBlockedAt: Date?
    var signInBlockedWindow: TunnelGuard.Owner?
    /// The extension's own checks of sites' exits into a tunnel, whose first bytes are yet to be
    /// read (`FilterProvider.ownProbe`), and when the client last sent one directly.
    var ownProbeFlows: [UUID: Date] = [:]
    var ownProbeCarriedAt: Date?
    /// The client's own connections under a site's name, carrying no other program's: "address
    /// port name", and when last (`clientWentOwn`).
    var clientOwnNamed: [String: Date] = [:]

    /// The content filter runs (`setFiltering`).
    var filtering = false
    /// macOS refused the last system rules (`setRulesFailed`).
    var rulesFailed = false

    // Saving.

    let saving = DispatchQueue(label: "filter-memory", qos: .utility)
    private var savePending = false

    /// What the filter learns by itself, kept across restarts. Tunnel servers' addresses only as a
    /// pair with their port, for the system rules (`udpTransports`, `tcpTransports`): a whole
    /// address would let every program through to it.
    struct Memory: Codable {
        /// The names of macOS's own VPN services seen carrying the default route, by their key
        /// (`NativeVPN.Service.id`): such a service is a secure connection of its own, allowed
        /// without asking (`clientDecisions`), as macOS runs it.
        var nativeNames: [String: String]?
        /// VPN clients: the apps (bundle identifiers) a program that builds tunnels has been seen in,
        /// and the teams of such programs that lie in no app. Their other programs (a window that
        /// updates a subscription before connecting) count too.
        var tunnelApps: Set<String>?
        var tunnelTeams: Set<String>?
        /// The UDP endpoints VPN clients send their tunnels to ("program address port"), and when
        /// last seen. Kept out of the filter's hands by system rules: when the filter stops (an
        /// update) macOS drops the data of every UDP socket it watched, and a UDP tunnel would
        /// freeze. They go with their program once it is ignored or forgotten.
        var udpTransports: [String: Date]?
        /// The same for TCP: the servers VPN clients reach past their own tunnel once it is up.
        /// macOS drops the data of watched TCP connections too, freezing the tunnel at an update.
        /// Web ports are learned too, for telling the client's own connections, but get no system
        /// rule (`transports`).
        var tcpTransports: [String: Date]?
        /// VPN clients recognised by their server's route ("program address port"): a program run
        /// by the user that sends the tunnel itself, for its reconnects too. Only of the programs
        /// the user allowed.
        var vpnTransports: [String: Date]?
        /// The user's answers about the programs of the secure connection (`SecureConnectionApp`),
        /// by program (`AppIdentity.key`).
        var clientDecisions: [String: SecureConnectionApp.State]?
        /// Who signed each of those programs when it was found (`Signer`): the developer's team, or
        /// for a program no developer signed, its code. Another team's program under the same name
        /// isn't the one answered about; a program no developer signed, once changed, is asked
        /// about again.
        var clientTeams: [String: String]?
        /// The file of each of those programs that lies in no app, as last seen: for the user to
        /// know where it lies (`SecureConnectionApp.path`).
        var clientPaths: [String: String]?
        /// Programs of the secure connection found and not answered about yet, and when found.
        var proposedClients: [String: Date]?
        /// Of those, the ones found by their connections, not among the installed apps
        /// (`ClientScan`): the lists hold them back, and the user is told at once.
        var connectingClients: Set<String>?
        /// The programs with a DNS of their own (`hiddenBlockedAt`, `unseenByClosedAt`), and when
        /// last: kept through a restart of the filter, which would otherwise tell the user that the
        /// program stopped using it.
        var hiddenBlocked: [String: Date]?
        var unseenByClosed: [String: Date]?

        init() {}

        /// Field by field: one that can't be read (a later version's) doesn't take the rest with it.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            nativeNames = try? c.decodeIfPresent([String: String].self, forKey: .nativeNames)
            tunnelApps = try? c.decodeIfPresent(Set<String>.self, forKey: .tunnelApps)
            tunnelTeams = try? c.decodeIfPresent(Set<String>.self, forKey: .tunnelTeams)
            udpTransports = try? c.decodeIfPresent([String: Date].self, forKey: .udpTransports)
            tcpTransports = try? c.decodeIfPresent([String: Date].self, forKey: .tcpTransports)
            vpnTransports = try? c.decodeIfPresent([String: Date].self, forKey: .vpnTransports)
            clientDecisions = (try? c.decodeIfPresent([String: String].self, forKey: .clientDecisions))?
                .compactMapValues { SecureConnectionApp.State(rawValue: $0) }
            clientTeams = try? c.decodeIfPresent([String: String].self, forKey: .clientTeams)
            clientPaths = try? c.decodeIfPresent([String: String].self, forKey: .clientPaths)
            proposedClients = try? c.decodeIfPresent([String: Date].self, forKey: .proposedClients)
            connectingClients = try? c.decodeIfPresent(Set<String>.self, forKey: .connectingClients)
            hiddenBlocked = try? c.decodeIfPresent([String: Date].self, forKey: .hiddenBlocked)
            unseenByClosed = try? c.decodeIfPresent([String: Date].self, forKey: .unseenByClosed)
        }
    }

    /// The filter's files (`FilterEnvironment.folder`).
    public static let folderURL: URL? = {
        let folder = FilterEnvironment.current.folder
        if let folder { makeFolder(folder) }
        return folder
    }()

    /// The filter's own folder, closed to other users: blocked sites, lists and the licence are
    /// private. The permissions are set on an existing folder too.
    static func makeFolder(_ folder: URL) {
        let closed: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: closed)
        try? FileManager.default.setAttributes(closed, ofItemAtPath: folder.path)
    }
    static let configFile = folderURL?.appendingPathComponent("config.json")
    private static let memoryFile = folderURL?.appendingPathComponent("memory.json")
    /// While the filter filters, its process ID; removed when it stops. macOS keeps the process
    /// after the filter is turned off in System Settings, so the process alone doesn't tell.
    static let runningFile = folderURL?.appendingPathComponent("running")

    private init() {
        // No list until the app sends one, and no mode: nothing is filtered until the user chooses.
        var c = FilterConfig()
        var saved: (config: FilterConfig?, foreign: Bool) = (nil, false)
        if let file = Self.configFile, let data = try? Data(contentsOf: file) {
            saved = Self.readConfig(data)
            if let stored = saved.config { c = stored }     // the user's lists as the app last sent them, even if empty
        }
        var m = Memory()
        if let file = Self.memoryFile, let data = try? Data(contentsOf: file), let stored = try? JSONDecoder().decode(Memory.self, from: data) {
            m = stored
        }
        config = c
        memory = m
        // The latest blocks, from before the filter started again: the menu shows them under today's
        // count, which the log keeps too (`BlockLog.today`).
        events = BlockLog.shared.latest(limit: 50)
        (policy, basicPolicy) = Self.policies(c)
        keepsStoredConfig = saved.foreign
        hiddenBlockedAt = m.hiddenBlocked ?? [:]
        unseenByClosedAt = m.unseenByClosed ?? [:]
        if saved.foreign {
            let how = saved.config == nil ? "unreadable, nothing filtered" : "of another version, read in part"
            FilterLog.main.error("config: \(how, privacy: .public); the file kept as it is until the app sends settings")
        }
    }

    /// The saved settings (`configFile`), and whether they are another version's: with settings or
    /// values this one doesn't know (a later version's), or not readable at all (nil then). Such a
    /// file is kept as it is (`keepsStoredConfig`): written back, it would lose them.
    static func readConfig(_ data: Data) -> (config: FilterConfig?, foreign: Bool) {
        guard let stored = try? JSONDecoder().decode(FilterConfig.self, from: data),
              let found = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return (nil, true) }
        // What this version writes for these settings: the same without the lists, which would only
        // take long to write out and compare.
        var shape = stored
        let lists: [WritableKeyPath<FilterConfig, String>] = [\.listText, \.blockText, \.linkListText, \.linkBlockText,
                                                              \.closedText, \.linkClosedText]
        for list in lists where !shape[keyPath: list].isEmpty { shape[keyPath: list] = "-" }
        let listKeys: Set = ["listText", "blockText", "linkListText", "linkBlockText", "closedText", "linkClosedText"]
        guard let written = try? JSONEncoder().encode(shape),
              let known = (try? JSONSerialization.jsonObject(with: written)) as? [String: Any] else { return (stored, false) }
        // A key of the file's that this version writes otherwise, or doesn't write at all. A key the
        // file lacks is an earlier version's, its default taken.
        let foreign = found.contains { key, value in
            guard let mine = known[key] else { return true }
            if listKeys.contains(key), let text = value as? String { return (text.isEmpty ? "" : "-") != mine as? String }
            return !(value as AnyObject).isEqual(mine)
        }
        return (stored, foreign)
    }

    /// The rules of the settings, with the app's own servers (`FilterEnvironment.ownServers`).
    static func policies(_ config: FilterConfig, before: FilterConfig? = nil, kept: (Policy, Policy)? = nil) -> (Policy, Policy) {
        var (extended, basic) = config.policies(before: before, kept: kept.map { (extended: $0.0, basic: $0.1) })
        let servers = FilterEnvironment.current.ownServers
        extended.ownServers = servers
        basic.ownServers = servers
        return (extended, basic)
    }

    static func write<T: Encodable>(_ value: T, to file: URL?) {
        guard let file, let data = try? JSONEncoder().encode(value) else { return }
        writeFile(data, to: file)
    }

    /// Written shortly after, in order, as it is then: never on a connection's thread, a burst of
    /// changes once, and no older picture over a newer one.
    func saveMemory() {
        guard lock.withLock({ () -> Bool in defer { savePending = true }; return !savePending }) else { return }
        saving.asyncAfter(deadline: .now() + 0.5) { [self] in
            let m = lock.withLock { () -> Memory in
                savePending = false
                return memory
            }
            Self.write(m, to: Self.memoryFile)
        }
    }

    /// "program address port"; the program may have spaces in it (a file's path), or be empty.
    static func endpoint(_ key: String) -> (program: String, address: String, port: String)? {
        let parts = key.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count >= 3 else { return nil }
        return (parts.dropLast(2).joined(separator: " "), String(parts[parts.count - 2]), String(parts[parts.count - 1]))
    }
}

extension Dictionary where Value == Date {
    /// The `count` newest.
    func newest(_ count: Int) -> Self {
        Dictionary(uniqueKeysWithValues: sorted { $0.value > $1.value }.prefix(count).map { ($0.key, $0.value) })
    }
}
