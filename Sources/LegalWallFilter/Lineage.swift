// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// Who launched a program, up to the system: the forebears a program gets a rule from ("And the
/// programs it launches", `Policy.inheritedRule`).
///
/// Read while some rule has such an entry, and for a program in no app that isn't macOS's own
/// (`launcher`). Each parent, read by PID, must be older than its child and unchanged across the
/// read; a PID taken by a younger process ends the chain, so a rule is never passed on by mistake.
///
/// Facts are kept, not decisions. A program keeps the forebears found at its first connection after
/// its launcher quits; one whose launcher quit before that has none (launchd adopts it). Saved when
/// the filter stops and restored at start for the programs still running.
public final class Lineage: @unchecked Sendable {
    static let shared = Lineage(table: SystemProcesses())

    /// A process while it runs one program: its PID, start time and token version, which a new
    /// program run in the same process (exec) changes.
    struct Key: Hashable, Codable {
        var pid: Int32
        var started: UInt64
        var version: UInt32?
    }

    /// How far up the chain is read.
    static let deepest = 16
    /// At most so many processes are kept; past it, those that have exited go.
    static let most = 2000

    private let table: ProcessTable
    private let lock = NSLock()
    private var chains: [Key: [Forebear]] = [:]
    /// A file's identity by path and modification time: read once.
    private var files: [String: (changed: Date?, forebear: Forebear)] = [:]

    init(table: ProcessTable) {
        self.table = table
    }

    /// The forebears of the program whose token a connection carries, nearest first.
    func forebears(token: Data) -> [Forebear] {
        guard token.count == MemoryLayout<audit_token_t>.size else { return [] }
        let pid = token.withUnsafeBytes { $0.load(fromByteOffset: 20, as: Int32.self) }
        let version = token.withUnsafeBytes { $0.load(fromByteOffset: 28, as: UInt32.self) }
        return forebears(pid: pid, version: version)
    }

    func forebears(pid: Int32, version: UInt32?) -> [Forebear] {
        guard pid > 1, let me = table.info(pid) else { return [] }
        let key = Key(pid: pid, started: me.started, version: version)
        if let known = lock.withLock({ chains[key] }) { return known }
        // Up the chain: each parent checked to be the process that launched the one below it.
        var found: [(key: Key, forebear: Forebear)] = []
        var tail: [Forebear] = []
        var child = (started: me.started, parent: me.parent)
        while found.count < Self.deepest, child.parent > 1 {
            let ppid = child.parent
            guard let before = table.info(ppid), before.started <= child.started else { break }
            let version = table.version(ppid)
            let forebear = self.forebear(ppid, version: version)
            guard let after = table.info(ppid), after.started == before.started, let forebear else { break }
            let parentKey = Key(pid: ppid, started: before.started, version: version)
            found.append((parentKey, forebear))
            // The rest of the chain is known: the parent's own forebears.
            if let known = lock.withLock({ chains[parentKey] }) {
                tail = known
                break
            }
            child = (before.started, before.parent)
        }
        let chain = found.map(\.forebear) + tail
        lock.withLock {
            if chains.count > Self.most { evict() }
            chains[key] = chain
            // Each parent's own chain is known too: it is what follows it.
            for (index, item) in found.enumerated() where chains[item.key] == nil {
                chains[item.key] = Array(chain[(index + 1)...])
            }
        }
        return chain
    }

    /// The app that launched a program, directly or through programs in no app (an app may run its
    /// helper through sudo): the nearest forebear in an app. None when that app is macOS's own
    /// (Terminal: what runs there is the user's, not Terminal's) or LegalWall's, or isn't known to
    /// be neither (`Forebear.macOS`).
    func launcher(token: Data) -> Forebear? { Self.launcher(in: forebears(token: token)) }

    func launcher(pid: Int32, version: UInt32?) -> Forebear? { Self.launcher(in: forebears(pid: pid, version: version)) }

    static func launcher(in chain: [Forebear]) -> Forebear? {
        guard let app = chain.first(where: { $0.bundle != nil }), app.macOS == false,
              app.team == nil || app.team != AppIdentity.ownTeam else { return nil }
        return app
    }

    /// A process's identity: the one a connection of it already found, else its file's.
    private func forebear(_ pid: Int32, version: UInt32?) -> Forebear? {
        if let known = table.identity(pid, version: version) { return known }
        guard let file = table.file(pid, version: version) else { return nil }
        let changed = (try? FileManager.default.attributesOfItem(atPath: file))?[.modificationDate] as? Date
        if let known = lock.withLock({ files[file] }), known.changed == changed { return known.forebear }
        let forebear = table.identity(file: file)
        lock.withLock {
            if files.count > Self.most { files.removeAll(keepingCapacity: true) }
            files[file] = (changed, forebear)
        }
        return forebear
    }

    /// Under `lock`: drops exited processes; if most still run, the oldest half of the rest too.
    /// Never all at once.
    private func evict() {
        chains = chains.filter { key, _ in table.info(key.pid)?.started == key.started }
        if chains.count > Self.most * 3 / 4 {
            let kept = chains.sorted { $0.key.started > $1.key.started }.prefix(Self.most / 2)
            chains = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
        }
    }

    // MARK: Across a restart of the filter

    private struct Saved: Codable {
        var key: Key
        var chain: [Forebear]
    }

    /// Saves the chains of running processes for the next filter: an update must not free a program
    /// whose launcher has quit.
    func save(to file: URL?) {
        guard let file else { return }
        let saved = lock.withLock { chains.filter { !$0.value.isEmpty }.map { Saved(key: $0.key, chain: $0.value) } }
        guard !saved.isEmpty, let data = try? JSONEncoder().encode(saved) else { return }
        FilterState.writeFile(data, to: file)
    }

    /// Read once at start and the file removed; only processes still running as they were are kept.
    func restore(from file: URL?) {
        guard let file, let data = try? Data(contentsOf: file) else { return }
        try? FileManager.default.removeItem(at: file)
        guard let saved = try? JSONDecoder().decode([Saved].self, from: data) else { return }
        let alive = saved.filter { table.info($0.key.pid)?.started == $0.key.started }
        lock.withLock {
            for item in alive.prefix(Self.most) where chains[item.key] == nil { chains[item.key] = item.chain }
        }
    }

    static let file = FilterState.folderURL?.appendingPathComponent("lineage.json")

    // MARK: The programs under a rule now

    /// A running program and the rule it would get by one of `entries`, for the app's "Under the
    /// rule now" list.
    struct Launched: Codable, Equatable, Sendable {
        var pid: Int32
        var program: Forebear
        var file: String?
        /// The entry whose rule it is under, and the forebear it comes from.
        var entry: String
        var launchedBy: Forebear
        /// Why it isn't under the rule: "excepted" (taken out of it), "client" (an allowed program
        /// of the secure connection), "own" (LegalWall's). nil: under it.
        var exempt: String?
    }

    /// Every running program one of `entries` covers by inheritance; walked only on request.
    /// Programs of the entry's own app aren't listed: the rule covers them anyway. `except`: by
    /// entry, the programs taken out of its rule.
    func launched(by entries: Set<String>, except: [String: Set<String>],
                  exempt: (Forebear) -> String?) -> [Launched] {
        guard !entries.isEmpty else { return [] }
        var policy = Policy(mode: .enforce, listMode: .blocklist)
        policy.deniedApps = entries
        policy.inheritDenied = entries
        var out: [Launched] = []
        for pid in table.all() where pid > 1 {
            let version = table.version(pid)
            guard let program = forebear(pid, version: version) else { continue }
            if entries.contains(where: { Policy.fits(program, $0) }) { continue }
            let forebears = self.forebears(pid: pid, version: version)
            guard !forebears.isEmpty else { continue }
            // Under the rule without its exceptions, then with them.
            let plain = policy.inheritedRule(program: program, forebears: forebears)
            guard let plain else { continue }
            var excepted = policy
            excepted.inheritDeniedExcept = except
            let with = excepted.inheritedRule(program: program, forebears: forebears)
            let why = with == nil ? "excepted" : exempt(program)
            out.append(Launched(pid: pid, program: program, file: table.file(pid, version: version), entry: plain.entry,
                                launchedBy: forebears[plain.depth - 1], exempt: why))
        }
        return out
    }
}

/// What the filter reads of processes: the system's, or a table in the tests.
protocol ProcessTable: Sendable {
    /// Its parent's PID and its start time; nil once it is gone.
    func info(_ pid: Int32) -> (parent: Int32, started: UInt64)?
    /// Its token version, which exec changes. Nil out of reach.
    func version(_ pid: Int32) -> UInt32?
    /// The identity a connection of the process already found.
    func identity(_ pid: Int32, version: UInt32?) -> Forebear?
    /// Its program's file.
    func file(_ pid: Int32, version: UInt32?) -> String?
    /// A file's identity, by its signature.
    func identity(file: String) -> Forebear
    /// Every process ID.
    func all() -> [Int32]
}

/// The system's processes, read as root outside a sandbox.
struct SystemProcesses: ProcessTable {
    func info(_ pid: Int32) -> (parent: Int32, started: UInt64)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return (Int32(bitPattern: info.pbi_ppid), info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
    }

    func version(_ pid: Int32) -> UInt32? { token(pid).map { $0.val.7 } }

    func identity(_ pid: Int32, version: UInt32?) -> Forebear? {
        guard let token = token(pid), version == nil || token.val.7 == version else { return nil }
        let data = withUnsafeBytes(of: token) { Data($0) }
        return AppIdentity.known(token: data).map { $0.forebear(file: nil) }
    }

    func file(_ pid: Int32, version: UInt32?) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        // By the token where possible: the file of that very program, not of one run since.
        if var token = token(pid), version == nil || token.val.7 == version {
            guard proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count)) > 0 else { return nil }
            return String(cString: buffer)
        }
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    func identity(file: String) -> Forebear {
        AppIdentity(file: file).forebear(file: file)
    }

    func all() -> [Int32] { ProcessSockets.allPIDs() }

    /// The process's audit token, through its task name port (`TASK_AUDIT_TOKEN`).
    private func token(_ pid: Int32) -> audit_token_t? {
        var name: mach_port_t = 0
        guard task_name_for_pid(mach_task_self_, pid, &name) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, name) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(name, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count) }
        }
        return result == KERN_SUCCESS ? token : nil
    }
}

// MARK: For the app's window

extension Lineage {
    /// The running programs `entries` cover by inheritance now, `except` taken out of each entry's
    /// rule, judged as connections are. Walked only on the app's request.
    public static func programs(launchedBy entries: [String], except: [String: [String]]) -> [LaunchedProgram] {
        let state = FilterState.shared
        let found = shared.launched(by: Set(entries), except: except.mapValues(Set.init)) { program in
            program.key.map(state.isAllowedClient) == true ? "client" : nil
        }
        return found.map { l in
            // The app's own programs (its command-line tool too) are never under a rule; told by signature.
            let exempt = l.exempt ?? (AppIdentity(pid: l.pid).isOwn ? "own" : nil)
            return LaunchedProgram(program: l.program, file: l.file, entry: l.entry, launchedBy: l.launchedBy, exempt: exempt)
        }
    }
}
