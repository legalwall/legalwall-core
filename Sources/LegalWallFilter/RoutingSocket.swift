// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import os

/// The kernel's routing socket, read on one thread for the whole process: each listener hears of
/// every message, and takes the ones it follows (`TunnelGuard`: addresses; an add-on: routes).
public final class RoutingSocket: @unchecked Sendable {
    public static let shared = RoutingSocket()

    /// A message of the kernel's.
    public struct Message: Sendable {
        /// `RTM_ADD`, `RTM_NEWADDR`…
        public var type: Int32
        /// A route's flags (`RTF_*`) and error; zero for other messages.
        public var flags: Int32 = 0
        public var error: Int32 = 0
        /// Messages were lost, the socket's buffer full: anything may have changed. No type then.
        public var lost = false

        public var isRoute: Bool { type == RTM_ADD || type == RTM_DELETE || type == RTM_CHANGE }
        public var isAddress: Bool { type == RTM_NEWADDR || type == RTM_DELADDR || type == RTM_IFINFO }
    }

    private let lock = NSLock()
    private var listeners: [@Sendable (Message) -> Void] = []
    private var reading = false

    /// Called on the socket's thread, for as long as the process lives; the socket is opened at the
    /// first listener, and again whenever it fails: the listeners hear of that as of lost messages.
    public func listen(_ listener: @escaping @Sendable (Message) -> Void) {
        let first = lock.withLock { () -> Bool in
            listeners.append(listener)
            defer { reading = true }
            return !reading
        }
        guard first else { return }
        let thread = Thread { [self] in
            while true {
                read()
                tell(Message(type: 0, lost: true))
                Thread.sleep(forTimeInterval: 1)
            }
        }
        thread.name = "routing socket"
        thread.start()
    }

    /// Reads until the socket fails.
    private func read() {
        let fd = socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else { FilterLog.main.error("routing socket: \(errno)"); return }
        defer { close(fd) }
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n < 0 && errno == EINTR { continue }
            let lost = n < 0 && errno == ENOBUFS
            guard n > 0 || lost else { FilterLog.main.error("routing socket read: \(n < 0 ? errno : 0)"); return }
            var message = Message(type: 0, lost: lost)
            if !lost {
                // Every message starts with its length (2 bytes), version and type.
                guard n >= 4 else { continue }
                message.type = Int32(buffer[3])
                if message.isRoute, n >= MemoryLayout<rt_msghdr>.size {
                    let header = buffer.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr.self) }
                    message.flags = header.rtm_flags
                    message.error = header.rtm_errno
                }
            }
            tell(message)
        }
    }

    private func tell(_ message: Message) {
        for listener in lock.withLock({ listeners }) { listener(message) }
    }
}
