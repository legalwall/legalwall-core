// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// Hands what is guarded over to the next filter (`Inheritance`).
extension TunnelGuard {
    /// The guarded sockets outlive the filter: an update replaces the extension, and sockets opened
    /// before it go on, unknown to the new filter (a system extension's update doesn't cut them).
    /// So what is guarded is written to a file, with the processes owning the sockets, a few seconds
    /// after it changes and as the filter stops. The next filter guards it from its first rules until
    /// those processes no longer hold such a socket, checked every half minute while anything is
    /// inherited. A filter that can't see other processes (a sandboxed one) inherits nothing.
    struct Inheritance: Sendable {
        var file: URL
        /// The process now; nil if it isn't running.
        var owner: @Sendable (pid_t) -> Owner?
        /// The process's UDP sockets; nil if it is gone.
        var sockets: @Sendable (Owner) -> Sockets?
        /// Writes the file: the filter's own files are held while it is being removed (`FilterState`).
        var write: @Sendable (Data, URL) -> Void = { data, file in
            try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? data.write(to: file, options: .atomic)
        }

        static func system(file: URL) -> Inheritance {
            Inheritance(file: file, owner: { ProcessSockets.owner($0) }, sockets: { ProcessSockets.sockets(of: $0) },
                        write: { FilterState.writeFile($0, to: $1) })
        }
    }

    /// What the file keeps of a target. For an address, the ports of the sockets that may send to
    /// it (`addressPorts`); nil in an older file, and then the address isn't inherited.
    struct Entry: Codable {
        var port: String?
        var address: String?
        var ports: [String]?
        var owners: [Owner]
        /// The programs whose flows it guarded (`letGo(program:)`); nil in an older file.
        var programs: [String]?

        var target: Target? { port.map(Target.port) ?? address.map(Target.address) }
    }

    /// Takes into the first rules what the previous filter guarded, for processes that still hold
    /// such sockets. Returns how many sockets and addresses.
    @discardableResult
    func inherit() -> Int {
        // A filter restarted in the same process: the previous one's flows are never reported
        // closed. What its rules guarded comes back through the file, as after an update.
        forgetFlows()
        guard let inheritance, let data = try? Data(contentsOf: inheritance.file),
              let entries = try? JSONDecoder().decode([Entry].self, from: data) else { return 0 }
        var found: [Target: Set<Owner>] = [:]
        var ports: [Target: Set<String>] = [:]
        var programs: [Target: Set<String>] = [:]
        for entry in entries {
            guard let target = entry.target else { continue }
            found[target, default: []].formUnion(entry.owners)
            if case .address = target { ports[target, default: []].formUnion(entry.ports ?? []) }
            if let named = entry.programs { programs[target, default: []].formUnion(named) }
        }
        found = Self.living(found, ports: ports, inheritance.sockets)
        lock.withLock {
            inherited = found
            inheritedPorts = ports.filter { found[$0.key] != nil }
            inheritedPrograms = programs.filter { found[$0.key] != nil }
        }
        if !found.isEmpty { checkLater() }
        return found.count
    }

    /// Everything learned from flows, as in a process just started.
    func forgetFlows() {
        lock.withLock {
            flows = [:]
            flowPrograms = [:]
            flowOwners = [:]
            targetPrograms = [:]
            inheritedPrograms = [:]
            open = [:]
            lingering = [:]
            owners = [:]
            inherited = [:]
            addressPorts = [:]
            unboundBefore = [:]
            inheritedPorts = [:]
            ruled = []
            coming = nil
            leftOut = []
            noRoom = []
            rulesActive = true
            held = []
        }
    }

    /// The targets some of whose processes still hold such a socket: the port, or for an address
    /// a socket with no address of its own on one of its `ports` (`addressPorts`). Each process is
    /// read once.
    static func living(_ targets: [Target: Set<Owner>], ports: [Target: Set<String>],
                       _ sockets: (Owner) -> Sockets?) -> [Target: Set<Owner>] {
        var read: [Owner: Sockets?] = [:]
        func of(_ owner: Owner) -> Sockets? {
            if let known = read[owner] { return known }
            let now = sockets(owner)
            read[owner] = now
            return now
        }
        var alive: [Target: Set<Owner>] = [:]
        for (target, owners) in targets {
            let holding = owners.filter { owner in
                guard let s = of(owner) else { return false }
                switch target {
                case .port(let port): return s.ports.contains(port)
                case .address: return !s.unboundPorts.isDisjoint(with: ports[target] ?? [])
                }
            }
            if !holding.isEmpty { alive[target] = holding }
        }
        return alive
    }

    /// The inherited targets looked at again in half a minute; those no process holds any more are
    /// let go, and the rules made again (`watch`'s listener).
    func checkLater() {
        guard lock.withLock({ () -> Bool in defer { checking = true }; return !checking }) else { return }
        Self.queue.asyncAfter(deadline: .now() + Self.checkEvery) { [self] in
            lock.withLock { checking = false }
            if checkInherited() { lock.withLock { listeners.changed }() }
            if lock.withLock({ !inherited.isEmpty }) { checkLater() }
        }
    }

    /// Lets go the inherited targets no process holds any more; true if any.
    func checkInherited() -> Bool {
        guard let inheritance else { return false }
        let (now, ports) = lock.withLock { (inherited, inheritedPorts) }
        guard !now.isEmpty else { return false }
        let alive = Self.living(now, ports: ports, inheritance.sockets)
        guard alive.count < now.count else { return false }
        lock.withLock {
            inherited = inherited.filter { alive[$0.key] != nil }
            inheritedPorts = inheritedPorts.filter { alive[$0.key] != nil }
            inheritedPrograms = inheritedPrograms.filter { alive[$0.key] != nil }
            changed()
        }
        return true
    }

    /// What is guarded changed: written in a few seconds, with what changes meanwhile. Under `lock`.
    func changed() {
        guard inheritance != nil, !saveDue else { return }
        saveDue = true
        Self.queue.asyncAfter(deadline: .now() + Self.saveDelay) { [self] in write() }
    }

    /// Writes at once, as the filter stops.
    func save() {
        guard inheritance != nil else { return }
        Self.queue.sync { write() }
    }

    /// On `queue`. Targets no known process holds aren't kept: the next filter couldn't tell when
    /// they end.
    func write() {
        guard let inheritance else { return }
        let kept = lock.withLock { () -> [(Target, Set<Owner>, Set<String>, [Owner: Set<String>], Set<String>)] in
            saveDue = false
            return covered.compactMap { target in
                let who = owners[target, default: []].union(inherited[target] ?? [])
                guard !who.isEmpty else { return nil }
                return (target, who, addressPorts[target, default: []].union(inheritedPorts[target] ?? []),
                        unboundBefore[target] ?? [:], targetPrograms[target, default: []].union(inheritedPrograms[target] ?? []))
            }
        }
        // An address's sockets with no port at its first flow: those its processes opened since
        // (`addressPorts`), read outside the lock.
        let entries = kept.map { target, who, known, before, programs -> Entry in
            let named = programs.isEmpty ? nil : programs.sorted()
            switch target {
            case .port(let port):
                return Entry(port: port, owners: Array(who), programs: named)
            case .address(let ip):
                var ports = known
                for (owner, had) in before {
                    if let now = inheritance.sockets(owner) { ports.formUnion(now.unboundPorts.subtracting(had)) }
                }
                return Entry(address: ip, ports: ports.sorted(), owners: Array(who), programs: named)
            }
        }
        guard let data = try? JSONEncoder().encode(entries) else { return }
        inheritance.write(data, inheritance.file)
    }
}
