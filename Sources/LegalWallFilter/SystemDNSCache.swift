// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Darwin
import Foundation

/// macOS's cache of looked-up names (mDNSResponder). A name whose lookups the filter refused stays
/// unfound there for minutes, though the lists or a pause let it through now: the cache is emptied
/// then, as `killall -HUP mDNSResponder` does. Only outside a sandbox: a sandboxed extension (Lite)
/// may not signal another process.
final class SystemDNSCache: @unchecked Sendable {
    static let shared = SystemDNSCache()

    private let queue = DispatchQueue(label: "system-dns-cache", qos: .utility)
    private let lock = NSLock()
    private var pending = false

    /// Empties it a second later: a burst of changes empties it once. Not while another filter
    /// (LegalWall Lite) filters instead: this one refused nothing meanwhile, and emptying it only
    /// sends every name to be looked up anew.
    func emptySoon() {
        guard !FilterEnvironment.current.sandboxed, !FilterState.shared.yields else { return }
        guard lock.withLock({ () -> Bool in defer { pending = true }; return !pending }) else { return }
        queue.asyncAfter(deadline: .now() + 1) { [self] in
            lock.withLock { pending = false }
            empty()
        }
    }

    private func empty() {
        for pid in ProcessSockets.allPIDs() where Self.name(pid) == "mDNSResponder" {
            if kill(pid, SIGHUP) == 0 {
                FilterLog.main.notice("system DNS cache emptied")
            } else {
                FilterLog.main.error("system DNS cache not emptied: \(String(cString: strerror(errno)), privacy: .public)")
            }
        }
    }

    private static func name(_ pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 64)
        guard proc_name(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }
}
