// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import SystemConfiguration
import LegalWallRules

/// What macOS's network settings say, as the filter needs it: the name servers the system asks,
/// whether a VPN of macOS's own is set up, and the proxies in force (`ProxyWatch`). Kept current by
/// the system's change notifications, so nothing is polled.
final class NetworkSettings: @unchecked Sendable {
    public static let shared = NetworkSettings()

    /// One of the name servers macOS is set up to ask: the default ones, every network's and every
    /// tunnel's, and those set by hand (`Lookups.isLookup`).
    func isNameServer(_ address: String) -> Bool {
        guard let address = Self.canonical(address) else { return false }
        return lock.withLock { servers.contains(address) }
    }

    /// One of the name servers macOS asks by default (State:/Network/Global/DNS): those of the
    /// network or the tunnel that carries the default route, or set by hand. Not those of one
    /// network or one domain alone (scoped resolvers), which macOS asks past any tunnel by its own
    /// rule (`Lookups.pastTunnel`).
    func isGlobalServer(_ address: String) -> Bool {
        guard let address = Self.canonical(address) else { return false }
        return lock.withLock { globalServers.contains(address) }
    }

    /// A VPN of macOS's own that uses the UDP ports of IKE and L2TP is set up, connected or not
    /// (`NativeVPN.usesUDPPorts`). Its ports are kept out of the filter's hands then (`FilterProvider.rules`).
    var hasNativeVPN: Bool { lock.withLock { native } }

    /// Called when `hasNativeVPN` changes. One listener: the latest filter start's.
    func onNativeVPNChange(_ handler: @escaping @Sendable () -> Void) {
        lock.withLock { nativeChanged = handler }
    }

    private let lock = NSLock()
    private var servers: Set<String> = []
    private var globalServers: Set<String> = []
    private var native = false
    private var nativeChanged: @Sendable () -> Void = {}
    private var store: SCDynamicStore?
    private let queue = DispatchQueue(label: "network settings")

    private static let keys = ["State:/Network/Global/DNS", proxiesKey]
    /// The proxies in force: the main service's, a VPN client's in proxy mode among them (`ProxyWatch`).
    private static let proxiesKey = "State:/Network/Global/Proxies"
    private static let patterns = ["State:/Network/Service/[^/]+/DNS", "Setup:/Network/Service/[^/]+/DNS",
                                   "Setup:/Network/Service/[^/]+/Interface"]

    private init() {
        // Only ever called once `shared` is made, on the queue below.
        store = SCDynamicStoreCreate(nil, "LegalWall network settings" as CFString, { _, _, _ in
            NetworkSettings.shared.read()
        }, nil)
        if let store {
            SCDynamicStoreSetNotificationKeys(store, Self.keys as CFArray, Self.patterns as CFArray)
            SCDynamicStoreSetDispatchQueue(store, queue)
        }
        read()
    }

    private func read() {
        guard let store else { return }
        let values = SCDynamicStoreCopyMultiple(store, Self.keys as CFArray, Self.patterns as CFArray) as? [String: Any] ?? [:]
        var servers = Set<String>(), global = Set<String>()
        var native = false
        // On every change; `ProxyWatch` tells whether the proxies themselves changed.
        ProxyWatch.shared.update(ProxySettings.parse(values[Self.proxiesKey] as? [String: Any] ?? [:],
                                                     liveInterfaces: ProxyWatch.liveInterfaces()))
        for (key, value) in values {
            guard key != Self.proxiesKey, let value = value as? [String: Any] else { continue }
            if key.hasSuffix("/DNS") {
                for address in value["ServerAddresses"] as? [String] ?? [] {
                    guard let address = Self.canonical(address) else { continue }
                    servers.insert(address)
                    if Self.keys.contains(key) { global.insert(address) }
                }
            } else if let type = value["Type"] as? String, NativeVPN.usesUDPPorts(type: type, subtype: value["SubType"] as? String) {
                native = true
            }
        }
        let (changed, handler) = lock.withLock { () -> (Bool, @Sendable () -> Void) in
            self.servers = servers
            globalServers = global
            defer { self.native = native }
            return (self.native != native, nativeChanged)
        }
        if changed {
            FilterLog.main.notice("macOS's own VPN \(native ? "set up" : "removed", privacy: .public)")
            handler()
        }
    }

    /// An address in one form whatever its writing: "192.0.2.1", "2001:db8::1"; a zone ("%en0") dropped.
    static func canonical(_ address: String) -> String? {
        let bare = address.split(separator: "%").first.map(String.init) ?? address
        if let v4 = IPv4.parse(bare) { return IPv4.string(v4) }
        if let v6 = IPv6.parse(bare) { return IPv6.string(v6) }
        return nil
    }
}
