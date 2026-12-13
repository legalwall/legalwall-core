// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

// MARK: Settings

extension FilterState {
    #if DEBUG
    /// On-device tests (app mode `rules-limit:N`, 0 for none): caps the system rules as if macOS
    /// took no more (`RuleLimit`).
    public func testRuleCeiling(_ most: Int?) {
        RuleLimit.testCeiling = most
        onRulesChange?()
    }
    #endif

    /// With `seconds`, the mode reverts on its own: a pause ("off") to blocking, a blocking trial to
    /// observing. A later call cancels or replaces it.
    public func setMode(_ mode: Policy.Mode, revertAfter seconds: Double) {
        // A time the clock can hold: an endless or absurd one would trap in the timer's sum.
        let seconds = seconds.isFinite ? min(max(seconds, 0), 366 * 86_400) : 0
        let back: Policy.Mode = mode == .off ? .enforce : .observe
        lock.withLock {
            revertWork?.cancel()
            revertWork = nil
            revertAt = nil
            revertBack = nil
            // Both rule sets: either may be the one in force (`currentPolicy`).
            config.mode = mode
            policy.mode = mode
            basicPolicy.mode = mode
            if seconds > 0 {
                let work = DispatchWorkItem { [weak self] in
                    self?.setMode(back, revertAfter: 0)
                    FilterLog.main.notice("\(mode == .off ? "pause over: blocking again" : "trial over: back to observing", privacy: .public)")
                }
                revertWork = work
                revertAt = Date().addingTimeInterval(seconds)
                revertBack = back
                // By the wall clock: an hour's pause ends an hour later, sleep or not.
                DispatchQueue.global().asyncAfter(wallDeadline: .now() + seconds, execute: work)
            }
        }
        saveConfig()
        // What the route check learned was judged under the previous mode.
        forgetRoutes()
        // Nothing blocked now: names refused before mustn't stay unfound in macOS's cache.
        if mode != .enforce { SystemDNSCache.shared.emptySoon() }
        FilterLog.main.notice("mode \(mode.rawValue, privacy: .public)\(seconds > 0 ? " for \(Int(seconds)) s" : "", privacy: .public)")
        // Blocking stops or starts: the guarded UDP follows, and flows held for an answer are let go
        // once nothing blocks them.
        if TunnelGuard.shared.hasAddresses { onRulesChange?() }
        AnswerWait.shared.recheck()
        // Paused or on again: the add-on's routes follow.
        FilterEnvironment.addOn?.rulesChanged()
    }

    /// New lists. The mode stays: it changes only through `setMode`, so a running trial goes on.
    public func apply(_ new: FilterConfig) {
        var new = new
        var dnsChanged = false
        // The lists are parsed outside the lock so connections aren't held up (a list by link can
        // bring thousands of entries). The app sends all settings at every change; lists equal to the
        // current ones aren't parsed again.
        let (current, rules, waited) = lock.withLock { (config, (policy, basicPolicy), waits) }
        var unchanged = new
        unchanged.mode = current.mode
        // The statistics aren't the rules: turning them on or off parses nothing.
        unchanged.trafficStatistics = current.trafficStatistics
        unchanged.addressStatistics = current.addressStatistics
        let rulesChanged = unchanged != current
        var (parsed, basic) = rulesChanged ? Self.policies(new, before: current, kept: rules) : rules
        var waitFlipped = false
        let summary: String = lock.withLock {
            dnsChanged = new.checkLookups != config.checkLookups
            // Lookups refused past the secure connection are counted anew: with DNS filtering off
            // none are refused, so the old ones tell nothing.
            if dnsChanged { lookupsPastAt.removeAll() }
            new.mode = config.mode
            parsed.mode = config.mode
            basic.mode = config.mode
            config = new
            policy = parsed
            basicPolicy = basic
            // The app's settings overwrite whatever another version left on disk.
            keepsStoredConfig = false
            waitFlipped = waits != waited
            return "\(policy.listMode?.rawValue ?? "no mode"), \(policy.list.count) allowed sites, \(policy.blockList.count) blocked sites, \(policy.closed.count) closed, \(policy.deniedApps.count) denied apps, routes \(policy.checksRoutes ? "checked" : "trusted"), lookups \(policy.checkLookups ? "checked" : "free")"
        }
        saveConfig()
        // The learned routes were judged by the previous lists: each site is checked anew. A site
        // the lists let through now may stay unfound in macOS's cache from its refused lookups.
        if rulesChanged {
            forgetRoutes()
            SystemDNSCache.shared.emptySoon()
        }
        FilterLog.main.notice("config: \(summary, privacy: .public)")
        // The white list starts or stops waiting: guarding, answers and the add-on's routes follow.
        if waitFlipped { return waitingChanged() }
        // System rules follow: the DNS filter, and guarded addresses the white list now lets go directly.
        if dnsChanged || TunnelGuard.shared.hasAddresses { onRulesChange?() }
        FilterEnvironment.addOn?.rulesChanged()
    }

    public func snapshot() -> FilterConfig { lock.withLock { config } }

    /// At start, writes the process ID (`runningFile`) and then the settings, so whoever watches the
    /// files learns the filter runs. A pause is saved as what it reverts to: none outlives a restart.
    func saveAtStart() {
        if let file = Self.runningFile { Self.writeFile(Data("\(getpid())".utf8), to: file) }
        saveConfig()
    }

    /// Saves the settings, a pause or trial as what it reverts to: after a restart in a pause the
    /// filter blocks, in a trial it observes. Serialized on one queue, so an older state never lands
    /// over a newer one. Another version's settings stay until the app sends its own
    /// (`keepsStoredConfig`).
    private func saveConfig() {
        saving.async { [self] in
            let stored = lock.withLock { () -> FilterConfig? in
                guard !keepsStoredConfig else { return nil }
                var c = config
                if let back = revertBack { c.mode = back }
                return c
            }
            if let stored { Self.write(stored, to: Self.configFile) }
        }
    }

    /// The filter stopped, turned off or replaced by an update. Only its own ID is removed: an
    /// update's new process may have started already.
    func saveAtStop() {
        guard let file = Self.runningFile, let data = try? Data(contentsOf: file),
              String(decoding: data, as: UTF8.self) == "\(getpid())" else { return }
        try? FileManager.default.removeItem(at: file)
    }

    /// For the system rules: whether plain name lookups are judged by their names, the router's too.
    var checksLookups: Bool { lock.withLock { config.checkLookups } }


    /// The rules in force: the extended ones with a licence, else the basic ones; none while another
    /// filter works (`yields`). The white list waits until a secure connection is chosen
    /// (`Policy.listWaits`).
    public var currentPolicy: Policy {
        let extended = FilterEnvironment.addOn?.extendedRules ?? false
        var current = lock.withLock { () -> Policy in
            var rules = extended ? policy : basicPolicy
            rules.listWaits = rules.listMode == .allowlist && waits
            return rules
        }
        if yields { current.mode = .off }
        return current
    }

    /// Whether a rule in force acts on launched programs (`Policy.inherits`); only then is a
    /// program's launcher read (`Lineage`). Never without the extended rules or while Lite works.
    var inheritsAnywhere: Bool {
        guard FilterEnvironment.addOn?.extendedRules == true, !yields else { return false }
        return lock.withLock { policy.inherits }
    }
    /// Enforcing: what the rules in force close is closed; with the white list waiting for a secure
    /// connection, only what is always closed (`Policy.listWaits`).
    public var blocks: Bool { !yields && lock.withLock { config.mode == .enforce } }

    /// Paused until a set time: what opens meanwhile is judged again when the pause ends
    /// (`FilterProvider.keptThroughPause`). False when turned off with no end.
    public var pausedForAWhile: Bool { !yields && lock.withLock { config.mode == .off && revertAt != nil } }

    /// The lists close what would go past the secure connection: enforcing, and the white list not
    /// waiting (`waits`). Until then nothing is guarded past a tunnel, held for an answer about a
    /// program, or routed by the add-on.
    public var listsClose: Bool { !yields && lock.withLock { config.mode == .enforce && !waits } }

    /// The user chose a secure connection: allowed one of its programs, or macOS's own VPN was seen
    /// (allowed without asking). Under `lock`.
    var chosen: Bool { memory.clientDecisions?.values.contains(.allowed) == true }

    /// No secure connection chosen while the lists need one: the white list, or no list chosen yet.
    /// The black list needs none: what it closes goes into a tunnel or nowhere. Without one, the
    /// white list would leave only the listed sites, give the secure connection's own first
    /// connection nowhere to go, and leave the user no clue why the network stopped. Under `lock`.
    var waits: Bool { config.listMode != .blocklist && !chosen }

    /// The white list started or stopped waiting (`waits`): what depends on the lists closing
    /// follows. Rare: when a secure connection is first chosen, or the list mode changes without one.
    func waitingChanged() {
        forgetRoutes()
        // Waiting, the white list closes nothing: names it refused mustn't stay unfound in macOS's cache.
        if lock.withLock({ waits }) { SystemDNSCache.shared.emptySoon() }
        onRulesChange?()
        AnswerWait.shared.recheck()
        FilterEnvironment.addOn?.rulesChanged()
    }

    /// Another filter protects this device (`FilterAddOn.yields`).
    public var yields: Bool { FilterEnvironment.addOn?.yields ?? false }
}
