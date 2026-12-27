// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// Guards UDP sockets without an address of their own (`sendto`). Such a socket takes the address of
/// whichever route is current, so after the tunnel drops it would go on through Wi-Fi past the
/// filter. A system rule makes macOS drop its datagrams from any address but the tunnels' own.
/// A flow is held until a rule covers it; with no room for a rule it is refused (`RuleLimit`).
/// A socket stays guarded while a flow of it is open and for `linger` after; what is guarded
/// outlives the filter (`Inheritance`), so an update leaves no socket unguarded. A flow whose port
/// isn't known yet, or whose address the black list keeps to the tunnel, is guarded by address.
///
/// Connected UDP (QUIC) and TCP need no guard: their source address is the tunnel's. A rule never
/// names what a socket itself is bound to: changing how macOS sees an open socket cuts it off.
public final class TunnelGuard: @unchecked Sendable {
    public static let shared = TunnelGuard(inheritance: FilterEnvironment.current.sandboxed ? nil
        : FilterState.folderURL.map { .system(file: $0.appendingPathComponent("guarded.json")) })

    init(inheritance: Inheritance? = nil) {
        self.inheritance = inheritance
    }

    /// A tunnel's address stays exempt from the rules after its tunnel goes (`tunnels`) for at most
    /// this long, and for at most `mostTunnels` latest tunnels: each takes a rule per guarded port,
    /// and some thirty networks more per guarded address (`carved`).
    static let forgetTunnel: TimeInterval = 600

    static let mostTunnels = 4

    /// What a rule guards: a socket, by its port, or one address.
    enum Target: Hashable {
        case port(String)
        case address(String)
    }

    /// How a flow is let go (`admit`).
    enum Admission: Equatable {
        /// Its own verdict: the rules in force cover it, or nothing is guarded now.
        case free
        /// Held until the rules cover it (`applied`).
        case held
        /// Its rules found no room: refused.
        case noRoom
    }

    /// How long a target stays guarded after its last flow ends. A socket that speaks again after a
    /// pause keeps its rule, and the rules don't change every few seconds: each change costs the
    /// system work, and a socket whose flows keep ending would go unguarded between them. A leftover
    /// rule harms nothing: a port is seldom reused so soon.
    static let linger: TimeInterval = 60

    /// A process, told apart from a later one with the same PID by its start time (microseconds
    /// since 1970).
    struct Owner: Hashable, Codable {
        let pid: Int32
        let started: UInt64
    }

    /// A process's UDP sockets: their ports, and the ports of those with no address of their own.
    struct Sockets: Equatable {
        var ports: Set<String>
        var unboundPorts: Set<String>
        /// The addresses its connected sockets send to, as bytes.
        var peers: Set<[UInt8]> = []

        var unbound: Bool { !unboundPorts.isEmpty }
    }

    let inheritance: Inheritance?

    /// The file is written on this queue; the inherited targets are looked at on it too.
    static let queue = DispatchQueue(label: "tunnel guard", qos: .utility)

    static let saveDelay: TimeInterval = 5

    static let checkEvery: TimeInterval = 30

    /// A flow let go this long ago has its socket's port or peer to be found by (`endUnreported`).
    static let settled: TimeInterval = 10

    let lock = NSLock()

    /// The guarded flows and what guards each; how many are open per target.
    var flows: [UUID: Target] = [:]

    /// The process of each guarded flow, if known, and when it came, by the uptime clock
    /// (`endUnreported`).
    var flowOwners: [UUID: (owner: Owner?, since: TimeInterval)] = [:]

    /// The program of each guarded flow, as the user is asked about it, and the programs whose flows
    /// each target guarded, inherited ones too (`letGo(program:)`).
    var flowPrograms: [UUID: String] = [:]

    var targetPrograms: [Target: Set<String>] = [:]

    var inheritedPrograms: [Target: Set<String>] = [:]

    var open: [Target: Int] = [:]

    /// Targets whose last flow ended, guarded until then (`linger`).
    var lingering: [Target: Date] = [:]

    /// The processes whose flows each target guards; targets the previous filter guarded, with the
    /// processes still holding them.
    var owners: [Target: Set<Owner>] = [:]

    var inherited: [Target: Set<Owner>] = [:]

    /// For a guarded address, the ports of the sockets sending to it, as far as known. A socket's
    /// first flow comes before it has a port; then the unbound ports its process had before
    /// (`unboundBefore`) single out the socket as a newer one. The next filter guards an inherited
    /// address only while its process holds one of these ports (`inheritedPorts`), not any unbound
    /// socket: browsers hold one for life (mDNS on 5353), which would pin addresses for hours.
    var addressPorts: [Target: Set<String>] = [:]

    var unboundBefore: [Target: [Owner: Set<String>]] = [:]

    var inheritedPorts: [Target: Set<String>] = [:]

    /// A write of the file is due; the inherited targets are being looked at.
    var saveDue = false

    var checking = false

    /// What the rules in force cover; what the rules on their way will, and what they leave out for
    /// want of room (`rules`).
    var ruled: Set<Target> = []

    var coming: Set<Target>?

    var leftOut: Set<Target> = []

    /// Targets the rules found no room for: their new flows are refused at once until room may have
    /// come: the rules made again or a rule starting to linger, which a flow outranks.
    var noRoom: Set<Target> = []

    /// Whether the rules made last were for blocking (`rules`): otherwise nothing is guarded, and a
    /// flow held meanwhile is let go (`applied`).
    var rulesActive = true

    /// Flows held until the rules cover them, with the verdict to let them go with.
    var held: [Held] = []

    /// The tunnels' own addresses as the rules were last made for them, with when each was last seen
    /// (uptime clock). One stays after its tunnel goes, so the rules don't change as a tunnel drops
    /// (a change would cut the sockets bound to its address, which revive with it), unless a real
    /// network gets the address, nothing is guarded any more, or it is gone for long (`forgetTunnel`).
    var tunnels: [String: TimeInterval] = [:]

    /// Who hears of the addresses changing (`watch`), and whether the routing socket is read yet.
    var listeners: (network: @Sendable () -> Void, changed: @Sendable () -> Void) = ({}, {})

    var watching = false

    /// The tunnels' own addresses at the last change, and when they changed, by the uptime clock; the
    /// real networks' addresses then.
    var tunnelAddresses: Set<String> = []

    var tunnelsChangedAt: TimeInterval = -.infinity

    var realAddresses: Set<String> = []

    /// How many times the tunnels' own addresses changed.
    var epoch = 0

    /// Grows each time the tunnels' own addresses change: another client's tunnel, or the same
    /// client reconnected. Routes learned before were of another tunnel, though the default route
    /// keeps the interface's name.
    var tunnelEpoch: Int { lock.withLock { epoch } }

    /// A tunnel came or went in the last seconds: the routes may not show it yet. Lookups refused
    /// past the tunnel then aren't the client leaving them to the device's network
    /// (`Lookups.conclude`).
    func tunnelsJustChanged(within seconds: TimeInterval) -> Bool {
        let at = lock.withLock { tunnelsChangedAt }
        return ProcessInfo.processInfo.systemUptime - at < seconds
    }

    /// Some tunnel has an address of its own now, whether or not the routes send anything into it.
    /// Without one, a connection with no route yet (by name, no address) can only go out through a
    /// real network.
    public var hasTunnel: Bool { lock.withLock { !tunnelAddresses.isEmpty } }

    /// The tunnels' own addresses now.
    var currentTunnels: Set<String> { lock.withLock { tunnelAddresses } }

    struct Held {
        var id: UUID
        var flow: NEFilterFlow
        var target: Target
        var verdict: NEFilterVerdict
        var since: Date
        /// Its process and where it sends, to see whether its socket is connected by now
        /// (`connectedMeanwhile`).
        var pid: pid_t?
        var remote: Remote?
    }

    struct Remote {
        var ip: String
        var port: String
    }

    var hasAddresses: Bool { lock.withLock { guarding } }

    /// Everything guarded now. Under `lock`.
    var covered: Set<Target> { Set(open.keys).union(lingering.keys).union(inherited.keys) }

    var guarding: Bool { !open.isEmpty || !lingering.isEmpty || !inherited.isEmpty }

    /// Guards the flow. Free when the rules in force and any on their way cover it; refused when the
    /// rules have no room for its target; otherwise, if `hold`, held until they cover it
    /// (`applied`). Rules made before this flow, while its target had none open, are about to drop
    /// its rule: let go now, it would be unguarded once they take effect, and nothing would ask for
    /// the rule again.
    /// `pid`: the flow's process, kept for the next filter (`Inheritance`).
    /// `program`: its program's key, for an answer that lets it go (`letGo(program:)`).
    func admit(_ flow: NEFilterFlow, id: UUID, target: Target, port: String? = nil, pid: pid_t? = nil,
               program: String? = nil, remote: Remote? = nil, verdict: NEFilterVerdict, hold: Bool = true,
               uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Admission {
        let owner = inheritance.flatMap { i in pid.flatMap(i.owner) }
        // An address's flow with no port yet: the unbound ports its process holds before the socket
        // gets one, read once per process (`addressPorts`).
        var before: Set<String>?
        if case .address = target, port == nil, let owner, let inheritance,
           lock.withLock({ unboundBefore[target]?[owner] == nil }) {
            before = inheritance.sockets(owner)?.unboundPorts ?? []
        }
        return lock.withLock {
            if case .address = target {
                if let port {
                    if addressPorts[target, default: []].insert(port).inserted { changed() }
                } else if let owner, let before, unboundBefore[target]?[owner] == nil {
                    unboundBefore[target, default: [:]][owner] = before
                }
            }
            if flows[id] == nil {
                flows[id] = target
                flowOwners[id] = (owner, uptime)
                if let program {
                    flowPrograms[id] = program
                    if targetPrograms[target, default: []].insert(program).inserted { changed() }
                }
                open[target, default: 0] += 1
                lingering[target] = nil
                if let owner, owners[target]?.contains(owner) != true {
                    owners[target, default: []].insert(owner)
                    changed()
                }
            }
            if !hold { return .free }
            if noRoom.contains(target) { return .noRoom }
            if ruled.contains(target) && coming?.contains(target) != false { return .free }
            held.append(Held(id: id, flow: flow, target: target, verdict: verdict, since: Date(), pid: pid, remote: remote))
            return .held
        }
    }

    /// A flow ended; true when it was the last its rule guarded: the rule lingers, and the rules
    /// change once it is over (`nextExpiry`). A refused target's last flow leaves no rule behind, so
    /// its next flow may find room. A lingering rule gives way to a flow, so targets refused for
    /// want of room may find it now.
    func release(_ id: UUID, now: Date = Date()) -> Bool {
        lock.withLock {
            flowPrograms[id] = nil
            flowOwners[id] = nil
            guard let target = flows.removeValue(forKey: id) else { return false }
            let left = (open[target] ?? 1) - 1
            guard left <= 0 else {
                open[target] = left
                return false
            }
            open[target] = nil
            if noRoom.remove(target) != nil {
                if !covered.contains(target) { targetPrograms[target] = nil }
                return false
            }
            lingering[target] = now.addingTimeInterval(Self.linger)
            noRoom = []
            return true
        }
    }

    /// A flow refused for want of room: macOS reports nothing of a dropped flow, so it ends here.
    /// It leaves no rule to linger: it had none.
    func refuse(_ id: UUID) {
        lock.withLock {
            flowPrograms[id] = nil
            flowOwners[id] = nil
            guard let target = flows.removeValue(forKey: id) else { return }
            let left = (open[target] ?? 1) - 1
            guard left <= 0 else {
                open[target] = left
                return
            }
            open[target] = nil
            guard !covered.contains(target) else { return }
            targetPrograms[target] = nil
            if owners.removeValue(forKey: target) != nil { changed() }
        }
    }

    /// The program was allowed as one of the secure connection. Before the answer its UDP was guarded
    /// like any program's the routes send into the tunnel, including its socket to its own server,
    /// which it sends past its own tunnel; the rule would keep it cut off from its server. Its flows
    /// are guarded no more, nor what it alone held: a lingering rule, or one the previous filter left.
    /// A target another program's flow holds keeps its rule. Returns whether the rules are to
    /// change, and its held flows to let go with their verdicts.
    func letGo(program: String) -> (rulesChange: Bool, free: [Held]) {
        lock.withLock {
            let ids = Set(flowPrograms.filter { $0.value == program }.keys)
            var touched = covered
            for id in ids {
                flowPrograms[id] = nil
                flowOwners[id] = nil
                guard let target = flows.removeValue(forKey: id) else { continue }
                touched.insert(target)
                let left = (open[target] ?? 1) - 1
                open[target] = left > 0 ? left : nil
            }
            var rulesChange = false
            for target in touched where targetPrograms[target]?.contains(program) == true
                || inheritedPrograms[target]?.contains(program) == true {
                targetPrograms[target]?.remove(program)
                inheritedPrograms[target]?.remove(program)
                // Still another's: a flow open (of an unknown program), or a program before it.
                // With its flows all closed, the rule lingers as after any flow's end.
                if open[target] != nil || targetPrograms[target]?.isEmpty == false
                    || inheritedPrograms[target]?.isEmpty == false {
                    if open[target] == nil, inherited[target] == nil, lingering[target] == nil {
                        lingering[target] = Date().addingTimeInterval(Self.linger)
                        rulesChange = true
                    }
                    continue
                }
                lingering[target] = nil
                inherited[target] = nil
                inheritedPorts[target] = nil
                targetPrograms[target] = nil
                inheritedPrograms[target] = nil
                owners[target] = nil
                addressPorts[target] = nil
                unboundBefore[target] = nil
                noRoom.remove(target)
                rulesChange = true
            }
            if rulesChange || !ids.isEmpty { changed() }
            let free = held.filter { ids.contains($0.id) }
            held.removeAll { ids.contains($0.id) }
            return (rulesChange, free)
        }
    }

    /// When the first lingering rule is over: the rules are made again then.
    var nextExpiry: Date? { lock.withLock { lingering.values.min() } }

    /// The rules made last came into force, or failed: the held flows to let go as they are (`free`)
    /// and those to refuse (`refused`): of targets the rules left out for want of room and, if the
    /// rules failed, of every target the rules still in force don't cover. A flow is never let go
    /// unguarded: its UDP would go out through Wi-Fi once the tunnel drops.
    func applied(_ ok: Bool) -> (free: [Held], refused: [Held]) {
        lock.withLock {
            if ok, let coming { ruled = coming }
            // What the rules left out stays counted (`counts`) until they are made again.
            let out = ok ? leftOut : nil
            coming = nil
            // Not blocking: nothing is guarded, and a flow held when blocking stopped goes as it is.
            if !rulesActive {
                defer { held = [] }
                return (held, [])
            }
            let free = held.filter { ruled.contains($0.target) }
            let unruled = held.filter { !ruled.contains($0.target) && out?.contains($0.target) != false }
            noRoom.formUnion(unruled.map(\.target))
            held.removeAll { ruled.contains($0.target) || out?.contains($0.target) != false }
            return (free, unruled)
        }
    }

    /// For the log: guarded sockets and addresses, and how many have no rule for want of room
    /// (refused, or left out by the rules made last).
    var counts: (sockets: Int, addresses: Int, refused: Int) {
        lock.withLock {
            let (sockets, addresses) = covered.reduce(into: (0, 0)) { if case .port = $1 { $0.0 += 1 } else { $0.1 += 1 } }
            return (sockets, addresses, noRoom.union(leftOut).count)
        }
    }
}
