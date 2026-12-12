// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// What an edition of the app adds to the filter (`FilterEnvironment.configure`). Without one the
/// filter decides by the basic rules alone.
public protocol FilterAddOn: AnyObject, Sendable {
    /// The rules beyond the basic ones apply now: Always Blocked (`FilterConfig.policies`).
    var extendedRules: Bool { get }
    /// Another filter is active on this device: this one lets everything through meanwhile.
    var yields: Bool { get }
    /// Some sites are closed when they would see a country their condition doesn't allow
    /// (`siteExit`): every connection the lists let through is then asked about.
    var watchesSites: Bool { get }
    /// Sites may be closed so (`watchesSites`) once the user chooses one: web connections let
    /// through meanwhile are tracked (`FilterProvider.keptForSites`) so they can be closed then too.
    var keepsSiteFlows: Bool { get }
    /// The site of these names the user watches, and what each way would show it; nil when none of
    /// them is watched. `tunnel`: the tunnel the routes take the address into, if any.
    func siteExit(names: [String], tunnel: String?) -> SiteExit?
    /// Calls `done` once the site's countries are measured, or after `within` seconds, whichever is
    /// first: a connection waits for them (`SiteExit.Verdict.pending`).
    func whenExitSettled(_ site: String, within: TimeInterval, _ done: @escaping @Sendable () -> Void)
    /// The networks or the tunnels changed: what was measured may no longer hold. Told while the
    /// add-on watches sites or follows the networks (`followsNetwork`).
    func networkChanged()
    /// The add-on hears of every network change (`networkChanged`), whatever it does now: what it
    /// keeps in the system returns with a network after none.
    var followsNetwork: Bool { get }
    /// The settings changed.
    func rulesChanged()
    /// A connection let through: whether its traffic is followed, as macOS then reports it
    /// (`traffic(of:sent:received:closed:)`). Its route may not be known yet (`Connection.path`
    /// nil). One that goes into the tunnel may turn out sent directly by the VPN client (`wentDirectly`).
    func follows(_ connection: Connection, flow: UUID) -> Bool
    func traffic(of flow: UUID, sent: Int64, received: Int64, closed: Bool)
    /// The connection `flow`, followed as going into the tunnel, went out directly: the VPN client
    /// sent it by its own rules. `reason`: why the lists let it out directly (nil: they don't name
    /// one). May come before `follows` for it, and more than once.
    func wentDirectly(_ flow: UUID, reason: Policy.Reason?)
    /// The filter started, its first rules applied: what the add-on keeps in the system is settled.
    func started()
    /// The filter stops: turned off, or replaced by an update. What the add-on keeps in memory
    /// goes to the disk.
    func stopped()
    /// The answers of every plain lookup are to be read, into the tunnel too (`answered`), and the
    /// site names of connections told as the filter learns them (`named`).
    var readsAnswers: Bool { get }
    /// A lookup's answer, read before the program that asked gets it, so what the add-on does with
    /// its addresses is done before any connection to them starts. Called on the filter's own
    /// thread for every answer: must be quick.
    func answered(_ message: DNSMessage)
    /// The site names of web connections into the tunnel are to be read from their first bytes as
    /// well, when the system gives none (`named`).
    var readsNames: Bool { get }
    /// Whether the first bytes of a web connection into the tunnel to `address` are to be read for
    /// its name (`readsNames`): only where the add-on would do something with it.
    func wantsName(of address: String) -> Bool
    /// A connection's site name and address, as the filter learned them: given by the system, or
    /// read from its first bytes. Called on the filter's own thread: must be quick.
    func named(host: String, address: String)
    /// Whether the system's resolver asking `server` whether it answers encrypted too (Discovery
    /// of Designated Resolvers, RFC 9462) is refused: a server the add-on set up itself, whose
    /// answers it reads (`Lookups.refusesDiscovery`).
    func refusesDiscovery(server: String) -> Bool
    /// A connection let through that the routes send into the tunnel (`readsAnswers`): whether it
    /// is closed, being to a site the add-on sends past the tunnel. The add-on makes the route first,
    /// so the program's next attempt goes there. `host`: the site's name, from the system or the
    /// first bytes; nil when neither. Called on the filter's own thread: must be quick.
    func refusesIntoTunnel(host: String?, address: String) -> Bool
    /// The add-on made a route past the tunnel for `address` a moment ago: a connection to it whose
    /// source address isn't chosen yet may still have taken the tunnel, so its first bytes are read
    /// (`refusesIntoTunnel` then). Called on the filter's own thread: must be quick.
    func routeJustMade(at address: String) -> Bool
    /// With the white list, the site of the list `address` is known for from its lookups, while the
    /// add-on sends that site past the tunnel; nil for none. Another site's connection out directly
    /// to the address is let through then (`Policy.Reason.shared`): an address goes one way for
    /// every site it serves. Called on the filter's own thread: must be quick.
    func listedSite(at address: String) -> String?
    /// A connection let through by `listedSite(at:)`: its site's name (nil when the filter has none)
    /// and address.
    func wentShared(host: String?, address: String)
}

public extension FilterAddOn {
    var extendedRules: Bool { false }
    var yields: Bool { false }
    var watchesSites: Bool { false }
    var keepsSiteFlows: Bool { false }
    func siteExit(names: [String], tunnel: String?) -> SiteExit? { nil }
    func whenExitSettled(_ site: String, within: TimeInterval, _ done: @escaping @Sendable () -> Void) { done() }
    func networkChanged() {}
    var followsNetwork: Bool { false }
    func rulesChanged() {}
    func follows(_ connection: Connection, flow: UUID) -> Bool { false }
    func traffic(of flow: UUID, sent: Int64, received: Int64, closed: Bool) {}
    func wentDirectly(_ flow: UUID, reason: Policy.Reason?) {}
    func started() {}
    func stopped() {}
    var readsAnswers: Bool { false }
    func answered(_ message: DNSMessage) {}
    var readsNames: Bool { false }
    func wantsName(of address: String) -> Bool { false }
    func named(host: String, address: String) {}
    func refusesDiscovery(server: String) -> Bool { false }
    func refusesIntoTunnel(host: String?, address: String) -> Bool { false }
    func routeJustMade(at address: String) -> Bool { false }
    func listedSite(at address: String) -> String? { nil }
    func wentShared(host: String?, address: String) {}
}

/// A site the user closes when it would see a country its condition doesn't allow
/// (`FilterAddOn.siteExit`): the country it sees going directly (the device's own address) and
/// going through the secure connection's server (the server's exit). Which of them applies, the
/// connection's route tells (`FilterProvider.siteGate`). The add-on can only close: whatever the
/// lists close stays closed.
public struct SiteExit: Sendable, Equatable {
    public enum Verdict: Sendable, Equatable {
        /// The country is one the condition allows.
        case met
        /// It isn't: the site would see this country (ISO code).
        case notMet(country: String)
        /// The server's exit alternates between countries, and the condition doesn't allow these
        /// of them (ISO codes, comma-separated): the site sees each in turn.
        case notMetInTurn(countries: String)
        /// Not measured since the last change: the connection waits (`whenExitSettled`).
        case pending
        /// The server's exit can't be measured: the IP lookup services don't answer through the
        /// secure connection.
        case unmeasurable

        /// A country the condition doesn't allow, alone or in turn.
        public var refuses: Bool {
            switch self {
            case .notMet, .notMetInTurn: return true
            case .met, .pending, .unmeasurable: return false
            }
        }
    }

    /// The site's name as the user entered it.
    public var site: String
    public var direct: Verdict
    public var viaServer: Verdict

    public init(site: String, direct: Verdict, viaServer: Verdict) {
        self.site = site
        self.direct = direct
        self.viaServer = viaServer
    }
}
