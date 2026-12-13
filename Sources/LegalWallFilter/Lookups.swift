// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// Plain name lookups (DNS over port 53), judged by the name they ask for: a lookup tells the name
/// server, and the network on its way, which site a program is about to reach. The router's
/// lookups too: it passes them on to the provider's server.
///
/// macOS's resolver (mDNSResponder) asks on behalf of programs, and its connection carries the
/// program it asks for: the rules of programs apply to their lookups as well. DNS over TLS and
/// over HTTPS can't be read, and are judged as the connections they are.
public enum Lookups {
    /// A lookup in plain DNS, judged by its name. Not one to a resolver on this device: it asks on
    /// its own, and its own lookups come here in turn. With the white list, only one to a system
    /// name server; any other message to port 53 is judged by its address like any connection.
    static func isLookup(_ flow: NEFilterSocketFlow) -> Bool {
        guard let remote = Flows.remote(flow), remote.port == "53" else { return false }
        guard !(remote.host.hasPrefix("127.") || remote.host == "::1") else { return false }
        return FilterState.shared.currentPolicy.isLookup(server: remote.host,
                                                         systemServer: NetworkSettings.shared.isNameServer(remote.host) || sentByResolver(flow))
    }

    /// Sent by macOS's resolver, told by its signature: it asks only the servers macOS is set up
    /// with, some of them for a domain alone (/etc/resolver) and so in no list of the settings.
    /// Its encrypted lookups too (DNS over HTTPS), under the names of their servers.
    static func sentByResolver(_ flow: NEFilterSocketFlow) -> Bool {
        guard let token = flow.sourceProcessAuditToken else { return false }
        let sender = AppIdentity(token: token)
        return sender.identifier == "com.apple.mDNSResponder" && sender.isMacOS()
    }

    /// The program a lookup is for, and the programs that launched it.
    struct Asker: Sendable {
        public let app: AppIdentity
        /// The process that sends it: macOS's resolver, or the program itself.
        public let sender: AppIdentity
        /// Nearest first; read only while some rule acts on launched programs.
        let forebears: [Forebear]

        /// The rule they pass on under `policy`.
        func inherited(_ policy: Policy) -> InheritedRule? {
            policy.inheritedRule(program: Forebear(identifier: app.program, bundle: app.bundle), forebears: forebears)
        }
    }

    /// The program a lookup is for: the one that asked macOS's resolver, as its connection tells,
    /// else the sender. The resolver is believed, being part of macOS; any other sender naming
    /// another program isn't.
    static func asker(_ flow: NEFilterFlow) -> Asker {
        let senderToken = flow.sourceProcessAuditToken ?? flow.sourceAppAuditToken
        let sender = AppIdentity(token: senderToken)
        let forToken = Connection.programToken(flow, process: sender, resolver: false)
        let app = forToken.map { AppIdentity(token: $0) } ?? sender
        let state = FilterState.shared
        let inherits = !app.isOwn && !(app.key.map(state.isAllowedClient) ?? false) && state.inheritsAnywhere && !isVPNClient(app)
        let forebears = inherits ? (forToken ?? senderToken).map(Lineage.shared.forebears(token:)) ?? [] : []
        return Asker(app: app, sender: sender, forebears: forebears)
    }

    /// By the current policy, for the program and the name: its rules and its launchers'.
    static func decide(name: String?, path: Policy.Path?, asker: Asker) -> Policy.Decision {
        let policy = FilterState.shared.currentPolicy
        let app = asker.app
        let inherited = asker.inherited(policy)
        return policy.decideLookup(name: name, path: path,
                                   builder: isVPNClient(app),
                                   alias: name.map { FilterState.shared.isAlias(Policy.lookupName($0)) } ?? false,
                                   deniedApp: policy.isDeniedApp(identifier: app.program, bundle: app.bundle) || inherited != nil,
                                   signIn: { NetworkSignIn.letsOut(NetworkSignIn.found(program: app, process: asker.sender)) })
    }

    /// An answer that passes teaches the names its addresses are for, the aliases of a listed site,
    /// and the add-on. `flow`: the connection it came on, when the filter read its questions: then
    /// only an answer to one of them counts. The DNS proxy matches answers to questions itself.
    public static func learn(from bytes: Data, tcp: Bool, flow: UUID? = nil) {
        guard let m = message(bytes, tcp: tcp), m.isResponse else { return }
        if let flow, !AskedQuestions.shared.answers(m, on: flow) { return }
        LookedUpNames.shared.learn(m)
        learnAliases(m)
        FilterEnvironment.addOn?.answered(m)
    }

    /// Where a listed site's name leads (CNAME) is let through as well. The resolver asks for the
    /// last name of the chain on its own (www.example.com, by way of cdn.example.net, to
    /// edge.example.net), and the list names only the first.
    static func learnAliases(_ m: DNSMessage) {
        guard !m.aliases.isEmpty, let asked = m.name.map(Policy.lookupName) else { return }
        let state = FilterState.shared
        let policy = state.currentPolicy
        guard policy.listMode == .allowlist, policy.list.contains(host: asked) || state.isAlias(asked) else { return }
        state.rememberAliases(m.aliases.map(Policy.lookupName))
    }

    /// The system resolver asking a name server whether it also answers encrypted (Discovery of
    /// Designated Resolvers, RFC 9462: "_dns.resolver.arpa"), refused only for a server the add-on
    /// set up itself (split routes), so the resolver goes on asking it in plain DNS, which the
    /// filter reads. Other servers, the secure connection's included, are left as they are.
    public static func refusesDiscovery(_ name: String?, server: String?) -> Bool {
        guard let name, let server, let addOn = FilterEnvironment.addOn, addOn.readsAnswers else { return false }
        var asked = name.lowercased()
        if asked.hasSuffix(".") { asked.removeLast() }
        guard asked == "_dns.resolver.arpa", addOn.refusesDiscovery(server: server) else { return false }
        FilterLog.main.info("discovery of an encrypted resolver refused: its answers are read for the routes")
        return true
    }

    /// Decided whatever the name.
    static func free(path: Policy.Path?, app: AppIdentity) -> Policy.Decision? {
        FilterState.shared.currentPolicy.freeLookup(path: path, builder: isVPNClient(app))
    }

    /// A VPN client, which asks for its server's name before its tunnel is up: told by its signature
    /// or its server's route, and allowed by the user.
    static func isVPNClient(_ app: AppIdentity) -> Bool {
        FilterState.shared.letsClient(app, signal: signal(app))
    }

    /// Taken for a VPN client by its signs, allowed or not.
    private static func signal(_ app: AppIdentity) -> Bool {
        let state = FilterState.shared
        return app.buildsTunnels || app.appCarriesTunnelProvider || state.isTunnelApp(app)
            || app.key.map(state.isVPNClient(program:)) == true
            || app.mayBuildTunnels && app.key.map(state.knowsClient) == true
    }

    /// The name a query asks for; nil for any other message, which the white list lets out to no
    /// server.
    public static func name(in bytes: Data, tcp: Bool) -> String? {
        message(bytes, tcp: tcp).flatMap { $0.isQuery ? $0.name : nil }
    }

    /// How a refused lookup went past the secure connection while it was up.
    enum Past {
        /// To a server macOS asks by default: the VPN client didn't take the device's lookups in,
        /// and the user is told.
        case system
        /// To a server of one network or domain alone (a scoped resolver), which macOS asks past
        /// any tunnel by its own rule: like a connection its program sent past it itself.
        case scoped
    }

    /// Whether a refused lookup went past the secure connection while it was up, and how; nil when
    /// it didn't or can't be told. Not a lookup into the tunnel, nor one of a program without
    /// internet access (refused for that wherever it goes), nor one within `settling` of a tunnel
    /// coming or going, while the client sets up its DNS behind its routes.
    /// `serverInTunnel`: the routes send the server into the tunnel. A lookup to it that went past
    /// all the same was bound to the device's network by its sender (a system service after a wake,
    /// say), the network's scoped resolver having the same server: not the client leaving lookups
    /// to the device.
    static func pastTunnel(server: String?, path: Policy.Path?, denied: Bool, serverInTunnel: Bool = false) -> Past? {
        guard let path, path != .tunnel, !denied, RouteProbe.defaultIsTunnel,
              !TunnelGuard.shared.tunnelsJustChanged(within: settling) else { return nil }
        return !serverInTunnel && server.map(NetworkSettings.shared.isGlobalServer) == true ? .system : .scoped
    }

    /// How long after the tunnels change refused lookups past them don't count as the client leaving
    /// them to the device's network: after a reconnect, a client's DNS settings lag its routes.
    static let settling: TimeInterval = 10

    /// Over TCP a message starts with its length.
    private static func message(_ bytes: Data, tcp: Bool) -> DNSMessage? {
        DNSMessage(tcp ? Data(bytes.dropFirst(2)) : bytes)
    }

    /// A query let out on a connection: its answer will count.
    static func sent(_ bytes: Data, tcp: Bool, flow: UUID) {
        guard let m = message(bytes, tcp: tcp), m.isQuery else { return }
        AskedQuestions.shared.sent(m, on: flow)
    }

    /// A lookup to block: blocked when enforcing, otherwise let through; recorded either way, as a
    /// blocked connection to the site it asks for. Returns whether it is let through.
    /// `path`: where it goes, by the routes of this very moment.
    static func conclude(name: String?, server: String?, path: Policy.Path?, asker: Asker) -> Bool {
        let state = FilterState.shared
        let blocks = state.blocks
        let app = asker.app
        let policy = state.currentPolicy
        let ownDenied = policy.isDeniedApp(identifier: app.program, bundle: app.bundle)
        let inherited = ownDenied ? nil : asker.inherited(policy)
        // A VPN client the user hasn't answered about is reported as held back; not one in Always
        // Blocked itself, nor one under a launcher's rule without a VPN client's signs.
        let signs = signal(app)
        if blocks && (signs || app.mayBuildTunnels) && !ownDenied && !(inherited != nil && !signs) { state.heldBack(app) }
        // An unreadable message names nothing worth showing: dropped without a record.
        if let name {
            let denied = ownDenied || inherited != nil
            var event = FilterEvent(time: Date(), host: Policy.lookupName(name), ip: nil, port: "53",
                                    app: app.shown, blocked: blocks)
            // The network's sign-in, blocked: told as such, not as the secure connection leaving
            // lookups to the device (the system checks the network past it by its own rule).
            let signIn = NetworkSignIn.isPart(app)
            if signIn && blocks { state.signInBlocked(window: nil) }
            let serverInTunnel = server.flatMap { RouteProbe.routed($0) }.map(RouteProbe.isTunnel) ?? false
            switch pastTunnel(server: server, path: path, denied: denied, serverInTunnel: serverInTunnel) {
            case .system:
                event.excluded = true
                if blocks && !signIn { state.refusedLookupPast() }
            case .scoped:
                event.bypassed = true
            case nil:
                event.excluded = false
            }
            if blocks, event.excluded == true || event.bypassed == true, app.isMacOS() { event.macOS = true }
            let rules = state.currentPolicy
            event.listMode = rules.listMode?.rawValue
            if denied { event.denied = true }
            if let inherited { event.launchedBy = asker.forebears[inherited.depth - 1].key }
            if app.isOwn { event.own = true }
            state.record(event)
        }
        FilterLog.main.info("""
            lookup \(blocks ? "blocked" : "would block", privacy: .public) \(name ?? "?", privacy: .private(mask: .hash)) \
            via \(server ?? "-", privacy: .private(mask: .hash)) for \(app.key ?? "?", privacy: .private(mask: .hash))
            """)
        return !blocks
    }
}

/// The questions sent on each lookup's connection, until answered or `expiry` old: an answer
/// teaches the filter only for a question seen going out on the same connection. One the network
/// makes up, for a name nothing asked, teaches nothing.
final class AskedQuestions: @unchecked Sendable {
    static let shared = AskedQuestions()

    private struct Question: Hashable {
        var id: UInt16
        var name: String
        var type: Int?
        init(_ m: DNSMessage) { (id, name, type) = (m.id, m.name?.lowercased() ?? "", m.type) }
    }

    private let lock = NSLock()
    private var asked: [UUID: [Question: Date]] = [:]
    /// A resolver asks again by then.
    static let expiry: TimeInterval = 15

    func sent(_ m: DNSMessage, on flow: UUID) {
        let now = Date()
        lock.withLock {
            if asked.count >= 4096 {
                asked = asked.filter { $0.value.values.contains { now.timeIntervalSince($0) < Self.expiry } }
                if asked.count >= 4096 { asked.removeAll(keepingCapacity: true) }
            }
            var questions = asked[flow] ?? [:]
            if questions.count >= 64 { questions = questions.filter { now.timeIntervalSince($0.value) < Self.expiry } }
            if questions.count >= 64 { questions.removeAll() }
            questions[Question(m)] = now
            asked[flow] = questions
        }
    }

    /// Whether the answer is to a question sent on the connection; it is answered then.
    func answers(_ m: DNSMessage, on flow: UUID) -> Bool {
        lock.withLock {
            guard let sent = asked[flow]?.removeValue(forKey: Question(m)) else { return false }
            if asked[flow]?.isEmpty == true { asked[flow] = nil }
            return Date().timeIntervalSince(sent) < Self.expiry
        }
    }
}
