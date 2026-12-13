// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// Finds installed apps that carry a VPN provider of their own and proposes them to the user, so a
/// VPN client can be allowed before its first connection meets the general restrictions. Runs a
/// minute after the filter starts, then about hourly. A client without such a provider (its service
/// builds the tunnel as root) is proposed once it holds a tunnel (`TunnelOwners`), or, in a sandbox,
/// once its connection is held back.
public enum ClientScan {
    private static let folders = ["/Applications", "/Applications/Utilities"]
    private static let queue = DispatchQueue(label: "client-scan", qos: .background)
    nonisolated(unsafe) private static var timer: DispatchSourceTimer?
    private static let lock = NSLock()
    nonisolated(unsafe) private static var scanned = false
    nonisolated(unsafe) private static var asked = false
    /// A look skipped while another filter was active: taken once this one filters again.
    nonisolated(unsafe) private static var owed = false

    /// The apps have been looked through once since the filter started; until then the user is
    /// told the search goes on, not that nothing was found.
    static var done: Bool { lock.withLock { scanned } }

    /// Takes the first look at once when the app asks for the programs (settings or setup open).
    static func scanNow() {
        guard lock.withLock({ () -> Bool in defer { asked = true }; return !asked && !scanned }) else { return }
        queue.async { if !done { run() } }
    }

    static func start() {
        queue.async {
            guard timer == nil else { return }
            let t = DispatchSource.makeTimerSource(queue: queue)
            // Clear of the busy start-up moment, with leeway for the system to batch it.
            t.schedule(deadline: .now() + 60, repeating: 3600, leeway: .seconds(600))
            t.setEventHandler { run() }
            t.resume()
            timer = t
        }
    }

    /// Another filter (LegalWall Lite) stopped filtering: the look skipped meanwhile is taken now,
    /// so the VPN clients installed are proposed without waiting for the next hour.
    public static func yieldEnded() {
        guard lock.withLock({ () -> Bool in defer { owed = false }; return owed }) else { return }
        queue.async { run() }
    }

    private static func run() {
        // While another filter is active this one proposes nothing; the search counts as done, and
        // is owed for when it ends (`yieldEnded`).
        guard !FilterState.shared.yields else { lock.withLock { scanned = true; owed = true }; return }
        let state = FilterState.shared
        var found: [String] = []
        for folder in folders {
            for item in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? [] where item.hasSuffix(".app") {
                let path = folder + "/" + item
                guard AppIdentity.carriesTunnelProvider(path), let bundle = Bundle(path: path)?.bundleIdentifier else { continue }
                // Known already: proposed, or answered about.
                if state.knowsClient(bundle) { found.append(bundle); continue }
                // Signer from the signature alone, not every file it covers. Skipped while the
                // signature is unreadable or invalid (an app still being written), and for Apple's
                // and our own apps. An unsigned client is proposed once it connects.
                guard bundle != AppIdentity.ownApp, let signer = Signer.ofFile(URL(fileURLWithPath: path)),
                      signer != Signer.apple, signer != AppIdentity.ownTeam else { continue }
                found.append(bundle)
                state.propose(bundle, signer: signer, connecting: false)
            }
        }
        FilterLog.main.info("apps carrying a VPN provider: \(found.joined(separator: ", "), privacy: .public)")
        lock.withLock { scanned = true }
        // Also the programs holding a tunnel now: finds clients without a provider of their own.
        // A sandbox hides other processes.
        if !FilterEnvironment.current.sandboxed { TunnelOwners.shared.current(maxAge: 0) }
    }
}
