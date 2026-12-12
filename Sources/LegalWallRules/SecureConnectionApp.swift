// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// A program that may set up the secure connection, by its signs: let past the lists only once the
/// user allows it. In a sandbox the signs take in programs that don't (updaters running as root):
/// the user tells them apart.
public struct SecureConnectionApp: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable {
        case allowed
        case ignored
        /// Found, not answered yet: the lists decide meanwhile.
        case proposed
    }
    /// Its app's bundle identifier, else its signing identifier, else its file.
    public var id: String
    public var state: State
    /// The developer's team that signed it, if any.
    public var team: String?
    /// For a program in no app: its file, as last seen. For the user to know where it lies.
    public var path: String?
    /// For macOS's own VPN: its name in System Settings.
    public var name: String?

    /// What begins the `id` of macOS's own VPN: no program's identifier does.
    public static let nativePrefix = "macos:"
    /// macOS's own VPN, set up in System Settings, not a program.
    public static func isNative(_ id: String) -> Bool { id.hasPrefix(nativePrefix) }

    public init(id: String, state: State, team: String? = nil, path: String? = nil, name: String? = nil) {
        self.id = id
        self.state = state
        self.team = team
        self.path = path
        self.name = name
    }
}
