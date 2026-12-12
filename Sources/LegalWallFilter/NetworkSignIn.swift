// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import LegalWallRules

/// The network's sign-in (`SignIn`): a connection or lookup by the system's network check or its
/// sign-in window, program and process both signed by Apple. Asked only of what would otherwise be
/// blocked.
///
/// The check goes out directly: a few short requests on joining a network, after sleep and on
/// recheck. The window's connections come from WebKit's networking, shared by every program's web
/// view, so they follow the lists; when blocked, the user is told.
public enum NetworkSignIn {
    public struct Found: Sendable {
        var part: SignIn.Part
        /// The sign-in window's process, while it is open.
        var window: TunnelGuard.Owner?
    }

    /// The sign-in part, by the program a connection is for and the process that opened it. Names
    /// are checked first, as they cost nothing, then both signatures.
    static func found(program: AppIdentity, process: AppIdentity) -> Found? {
        guard let part = SignIn.part(program: program.identifier, process: process.identifier),
              program.isMacOS(), process.isMacOS() else { return nil }
        return Found(part: part, window: part == .window ? program.pid.flatMap(ProcessSockets.owner) : nil)
    }

    /// Only the system's network check goes out directly.
    static func letsOut(_ found: Found?) -> Bool { found?.part == .check }

    /// A sign-in program signed by Apple, whatever process opened its connection; its blocks are
    /// reported to the user.
    static func isPart(_ program: AppIdentity) -> Bool { SignIn.isPart(program.identifier) && program.isMacOS() }
}

extension FilterState {
    /// Records a blocked sign-in connection or lookup, so the user learns why the network's page
    /// doesn't load (`Report.signInBlocked`). `window` is the window's process, if the block was its.
    func signInBlocked(window: TunnelGuard.Owner?) {
        lock.withLock {
            signInBlockedAt = Date()
            if let window { signInBlockedWindow = window }
        }
    }

    /// For the report: a sign-in block counts while its window is open, or for two minutes where
    /// the window's process can't be read (Lite's sandbox, or a block of the check alone).
    func signInBlockedNow() -> Bool {
        let (blockedAt, blockedWindow) = lock.withLock { (signInBlockedAt, signInBlockedWindow) }
        var blocked = false
        if let blockedAt {
            if let blockedWindow, !FilterEnvironment.current.sandboxed {
                blocked = ProcessSockets.owner(blockedWindow.pid) == blockedWindow
            } else {
                blocked = -blockedAt.timeIntervalSinceNow <= 120
            }
            if !blocked { lock.withLock { if signInBlockedAt == blockedAt { signInBlockedAt = nil; signInBlockedWindow = nil } } }
        }
        return blocked
    }
}
