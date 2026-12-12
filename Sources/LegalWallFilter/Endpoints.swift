// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import Network
import NetworkExtension
import LegalWallRules

/// A flow's address as text, the way the filter uses it.
///
/// macOS 15 replaced NetworkExtension's `NWHostEndpoint` with the Network framework's endpoint.
/// On macOS 15 and later only the new calls are made; the old ones, the only kind macOS 13 and 14
/// have, are kept to `Legacy` below.
struct Endpoint: Hashable, Sendable {
    public let host: String
    public let port: String

    public init(host: String, port: String) {
        self.host = host
        self.port = port
    }

    /// From the Network framework's endpoint, the form flows have on macOS 15 and later.
    public init?(_ endpoint: Network.NWEndpoint?) {
        guard case let .hostPort(host, port)? = endpoint else { return nil }
        switch host {
        case .ipv4(let address): self.host = "\(address)"
        case .ipv6(let address):
            let text = "\(address)".split(separator: "%").first.map(String.init) ?? "\(address)"
            // Dual-stack socket: an IPv4-mapped IPv6 address is the IPv4 one.
            self.host = IPv6.mapped(text) ?? text
        case .name(let name, _): self.host = name
        @unknown default: return nil
        }
        self.port = String(port.rawValue)
    }

    public var network: Network.NWEndpoint {
        .hostPort(host: Network.NWEndpoint.Host(host), port: Network.NWEndpoint.Port(port) ?? .any)
    }
}

/// Every call whose form changed in macOS 15, made the way the running system has it.
enum Flows {
    // MARK: Rules

    /// Traffic to (or from) an address or a network.
    public static func rule(address: String, prefix: Int, port: String = "0", protocol proto: NENetworkRule.`Protocol` = .any,
                                   direction: NETrafficDirection = .any) -> NENetworkRule {
        if #available(macOS 15, *) {
            return NENetworkRule(remoteNetworkEndpoint: Endpoint(host: address, port: port).network, remotePrefix: prefix,
                                 localNetworkEndpoint: nil, localPrefix: 0, protocol: proto, direction: direction)
        }
        return Legacy.rule(address: address, prefix: prefix, port: port, protocol: proto, direction: direction)
    }

    /// Traffic to a network from a local one (`TunnelGuard`).
    public static func rule(address: String, prefix: Int, port: String = "0", local: String, localPrefix: Int,
                            localPort: String = "0", protocol proto: NENetworkRule.`Protocol`,
                            direction: NETrafficDirection) -> NENetworkRule {
        if #available(macOS 15, *) {
            return NENetworkRule(remoteNetworkEndpoint: Endpoint(host: address, port: port).network, remotePrefix: prefix,
                                 localNetworkEndpoint: Endpoint(host: local, port: localPort).network, localPrefix: localPrefix,
                                 protocol: proto, direction: direction)
        }
        return Legacy.rule(address: address, prefix: prefix, port: port, local: local, localPrefix: localPrefix,
                           localPort: localPort, protocol: proto, direction: direction)
    }

    /// The rules as macOS takes them.
    static func settings(_ rules: SystemRules) -> NEFilterSettings {
        NEFilterSettings(rules: rules.rules.map { rule in
            let network = rule.local.map {
                Flows.rule(address: rule.address, prefix: rule.prefix, port: rule.port, local: $0, localPrefix: rule.localPrefix,
                           localPort: rule.localPort, protocol: rule.proto, direction: rule.direction)
            } ?? Flows.rule(address: rule.address, prefix: rule.prefix, port: rule.port, protocol: rule.proto, direction: rule.direction)
            return NEFilterRule(networkRule: network, action: rule.action)
        }, defaultAction: rules.defaultAction)
    }

    // MARK: Endpoints of flows

    public static func remote(_ flow: NEFilterSocketFlow) -> Endpoint? {
        if #available(macOS 15, *) { return Endpoint(flow.remoteFlowEndpoint) }
        return Legacy.remote(flow)
    }

    public static func local(_ flow: NEFilterSocketFlow) -> Endpoint? {
        if #available(macOS 15, *) { return Endpoint(flow.localFlowEndpoint) }
        return Legacy.local(flow)
    }
}

/// The calls of macOS 13 and 14, deprecated in macOS 15 and made only before it.
@available(macOS, deprecated: 15)
private enum Legacy {
    static func rule(address: String, prefix: Int, port: String, protocol proto: NENetworkRule.`Protocol`,
                     direction: NETrafficDirection) -> NENetworkRule {
        NENetworkRule(remoteNetwork: NWHostEndpoint(hostname: address, port: port), remotePrefix: prefix,
                      localNetwork: nil, localPrefix: 0, protocol: proto, direction: direction)
    }

    static func rule(address: String, prefix: Int, port: String, local: String, localPrefix: Int, localPort: String,
                     protocol proto: NENetworkRule.`Protocol`, direction: NETrafficDirection) -> NENetworkRule {
        NENetworkRule(remoteNetwork: NWHostEndpoint(hostname: address, port: port), remotePrefix: prefix,
                      localNetwork: NWHostEndpoint(hostname: local, port: localPort), localPrefix: localPrefix,
                      protocol: proto, direction: direction)
    }

    static func endpoint(_ endpoint: NSObject?) -> Endpoint? {
        (endpoint as? NWHostEndpoint).map { Endpoint(host: IPv6.mapped($0.hostname) ?? $0.hostname, port: $0.port) }
    }

    static func remote(_ flow: NEFilterSocketFlow) -> Endpoint? { endpoint(flow.remoteEndpoint) }
    static func local(_ flow: NEFilterSocketFlow) -> Endpoint? { endpoint(flow.localEndpoint) }
}
