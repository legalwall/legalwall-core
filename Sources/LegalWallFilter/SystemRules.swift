// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import NetworkExtension

/// The filter's system rules as plain values: rules made anew are compared with the ones in force,
/// and macOS is asked to apply them only if they differ.
struct SystemRules: Equatable {
    var rules: [SystemRule]
    /// What macOS does with what no rule covers.
    var defaultAction: NEFilterAction
}

/// One rule: traffic to an address or a network, from a local one if `local` is given; port "0"
/// for any.
struct SystemRule: Hashable {
    var address: String
    var prefix: Int
    var port = "0"
    var local: String?
    var localPrefix = 0
    var localPort = "0"
    var proto: NENetworkRule.`Protocol` = .any
    var direction: NETrafficDirection = .any
    var action: NEFilterAction
}
