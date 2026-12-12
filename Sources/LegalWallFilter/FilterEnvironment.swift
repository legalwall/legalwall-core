// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import os.log
import LegalWallRules

/// What the app carrying the filter tells it before anything runs (`configure`): the core holds no
/// names, folders or servers of its own.
public struct FilterEnvironment: Sendable {
    /// The subsystem of the filter's entries in the unified log.
    public var logSubsystem: String
    /// Where the filter keeps its files: the settings, what it has learned, the log of blocked
    /// connections. nil: nothing is kept across restarts.
    public var folder: URL?
    /// The app's own servers, each with its subdomains: with the user's leave any program reaches
    /// them directly.
    public var ownServers: [String]
    /// The filter runs in an App Sandbox, which hides other processes and their sockets: a root
    /// program that isn't part of macOS counts as able to build tunnels, since it can't be seen
    /// whether it holds one.
    public var sandboxed: Bool
    /// The code signing requirement a program must meet to control the filter.
    public var controllers: String

    public init(logSubsystem: String, folder: URL?, ownServers: [String], sandboxed: Bool, controllers: String) {
        self.logSubsystem = logSubsystem
        self.folder = folder
        self.ownServers = ownServers
        self.sandboxed = sandboxed
        self.controllers = controllers
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var configured: FilterEnvironment?
    nonisolated(unsafe) private static var installed: FilterAddOn?

    /// Once, at the start of the process, before the filter or anything of it runs.
    public static func configure(_ environment: FilterEnvironment, addOn: FilterAddOn? = nil) {
        lock.withLock {
            precondition(configured == nil, "the filter's environment is set once")
            configured = environment
            installed = addOn
        }
    }

    public static var current: FilterEnvironment {
        guard let environment = lock.withLock({ configured }) else {
            preconditionFailure("FilterEnvironment.configure must come first")
        }
        return environment
    }

    /// What the edition adds to the filter, if anything.
    public static var addOn: FilterAddOn? { lock.withLock { installed } }
}
