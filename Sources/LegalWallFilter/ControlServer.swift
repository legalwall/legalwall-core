// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// The filter's control channel: an XPC service under the extension's Mach name, open only to
/// programs that meet the code signing requirement (`FilterEnvironment.controllers`). macOS checks
/// the requirement against the connecting process before any message is read.
public final class ControlServer: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let interface: NSXPCInterface
    private let object: AnyObject
    private let lock = NSLock()
    private var listener: NSXPCListener?

    /// `object` answers the messages of `interface` for every accepted connection.
    public init(interface: NSXPCInterface, object: AnyObject) {
        self.interface = interface
        self.object = object
    }

    /// Opens the channel under the extension's `NEMachServiceName`. Without that name or a
    /// requirement to check, nothing is opened.
    public func start() {
        lock.withLock {
            let requirement = FilterEnvironment.current.controllers
            guard listener == nil, !requirement.isEmpty,
                  let extensionInfo = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any],
                  let name = extensionInfo["NEMachServiceName"] as? String else { return }
            let listener = NSXPCListener(machServiceName: name)
            listener.setConnectionCodeSigningRequirement(requirement)
            listener.delegate = self
            listener.resume()
            self.listener = listener
        }
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = interface
        connection.exportedObject = object
        connection.resume()
        return true
    }
}
