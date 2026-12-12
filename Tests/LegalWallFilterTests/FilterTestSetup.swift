// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import XCTest
@testable import LegalWallFilter

/// The filter's environment for the tests (`FilterState.shared` and the services that read it). It
/// may be set once a process (`FilterEnvironment.configure`): every class of these tests derives
/// from `FilterTestCase`, which sets it first, so any class may run alone, first, or in parallel.
enum FilterTestSetup {
    /// Nothing kept on the disk; no processes looked at.
    private static let configured: Void = {
        FilterEnvironment.configure(FilterEnvironment(logSubsystem: "test", folder: nil, ownServers: [],
                                                      sandboxed: true, controllers: ""))
    }()

    static func once() { _ = configured }
}

/// The base of the filter's tests: the environment is set before any of their tests runs.
class FilterTestCase: XCTestCase {
    override class func setUp() {
        super.setUp()
        FilterTestSetup.once()
    }
}
