// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// A network's captive-portal sign-in: the system checks the network and, finding a sign-in page,
/// opens its sign-in window. Both are Apple programs, told by the program a connection is for and
/// the process that opened it. The caller checks both are signed by Apple (`NetworkSignIn`); the
/// names alone prove nothing.
enum SignIn {
    public enum Part: String, Sendable {
        /// The system's check of the network, its automatic sign-in and its lookups.
        case check
        /// The sign-in window and whatever it loads.
        case window
    }

    static let check = "com.apple.captiveagent"
    static let window = "com.apple.CaptiveNetworkAssistant"
    static let resolver = "com.apple.mDNSResponder"
    static let webKit = "com.apple.WebKit.Networking"

    /// The sign-in part a connection or lookup belongs to, by exact program and process.
    public static func part(program: String?, process: String?) -> Part? {
        guard let program, let process else { return nil }
        switch program {
        case check where process == check || process == resolver:
            return .check
        case window where process == window || process == webKit || process == resolver:
            return .window
        default:
            return nil
        }
    }

    /// Whether a program belongs to the sign-in, whatever process opened its connection; for
    /// reporting a blocked sign-in.
    static func isPart(_ program: String?) -> Bool { program == check || program == window }
}
