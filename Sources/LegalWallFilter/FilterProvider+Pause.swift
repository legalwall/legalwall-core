// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import NetworkExtension
import LegalWallRules

/// A timed pause (a network sign-in, the user's pause for an hour): a connection opened meanwhile
/// past the tunnel is let through, then judged again at its next outbound bytes once the filter
/// blocks again, and closed if the lists close it. Otherwise one opened in the pause's last seconds
/// would go on past the tunnel for hours. macOS lets a filter end only a connection it still reads,
/// so outbound bytes are read, ever fewer as it goes on. Its first bytes are kept for the site's
/// name, which a connection by address has nowhere else. A pause with no end keeps none.
extension FilterProvider {
    func keptThroughPause(_ c: Connection, _ socket: NEFilterSocketFlow, _ flow: NEFilterFlow) -> NEFilterNewFlowVerdict? {
        guard c.path != .tunnel, !c.app.isOwn, !c.dns, c.ip.map(Policy.isLocal) != true, state.pausedForAWhile else { return nil }
        let f = PausedFlow(host: socket.remoteHostname, at: ProcessInfo.processInfo.systemUptime, sent: 0)
        guard pausedFlowLock.withLock({ pausedFlows.insertIfRoom(f, for: flow.identifier) }) else { return nil }
        return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 16_384)
    }

    /// Such a connection's bytes: judged as new once the filter blocks again; let on for a while
    /// while the pause lasts; let go for good once there is no pause to end (turned off, observing).
    func afterPause(_ f: PausedFlow, _ socket: NEFilterSocketFlow, _ flow: NEFilterFlow, _ offset: Int, _ bytes: Data) -> NEFilterDataVerdict {
        var f = f
        if !f.read {
            let host = HostSniffer.host(in: bytes)
            // A ClientHello written in parts: the rest is waited for.
            if host == nil, HostSniffer.needsMore(bytes), bytes.count < 16_384 { return NEFilterDataVerdict(passBytes: 0, peekBytes: 16_384) }
            f.read = true
            f.named = host
            f.hides = host != nil && HostSniffer.hidesName(in: bytes)
            pausedFlowLock.withLock {
                pausedFlows[flow.identifier]?.read = true
                pausedFlows[flow.identifier]?.named = f.named
                pausedFlows[flow.identifier]?.hides = f.hides
            }
        }
        let end = offset + bytes.count
        guard state.blocks else {
            guard state.pausedForAWhile else {
                _ = pausedFlowLock.withLock { pausedFlows.removeValue(forKey: flow.identifier) }
                return .allow()
            }
            let now = ProcessInfo.processInfo.systemUptime
            let more = Self.siteRecheckWindow(sent: end - f.sent, over: now - f.at)
            pausedFlowLock.withLock {
                pausedFlows[flow.identifier]?.at = now
                pausedFlows[flow.identifier]?.sent = end
            }
            return NEFilterDataVerdict(passBytes: bytes.count + more, peekBytes: 1)
        }
        _ = pausedFlowLock.withLock { pausedFlows.removeValue(forKey: flow.identifier) }
        // Judged by its first bytes, as a new one is: a name hidden in them (ECH), the system's is the site's.
        let system = Self.givenName(socket)
        let c = Connection(socket, host: f.hides ? system ?? f.named : f.named ?? f.host, sniffed: true,
                           hidden: f.hides && system == nil)
        switch c.decision {
        case .allow(let reason):
            let names = c.hidden ? hiddenSiteNames(c) : siteNames(c)
            return keptForSites(c, reason, names: names, flow, end: end, count: bytes.count) ?? .allow()
        // Nothing more to read for it: closed, never let through unjudged.
        case .wait, .block, .refuse:
            FilterLog.main.info("pause over: a connection opened in it closed")
            return conclude(c) ? .allow() : .drop()
        }
    }
}
