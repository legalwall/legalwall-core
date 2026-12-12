// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import SystemConfiguration
import LegalWallRules

/// macOS's own VPN: a service set up in System Settings (IPSec, L2TP, IKEv2) that carries the
/// default route. Recognised by the service's type in the system's record, not by any name: macOS
/// runs `IPSec`, `PPP` and VPNs of Apple's own plug-ins; another program's VPN is of type `VPN`
/// with that program's identifier.
enum NativeVPN {
    /// Prefixes the service's identifier in the lists of programs, so it never stands for a program.
    public static let prefix = SecureConnectionApp.nativePrefix

    public struct Service: Equatable, Sendable {
        /// `prefix` and the service's identifier in System Settings.
        public var id: String
        /// Its name in System Settings, as the user gave it.
        public var name: String
    }

    /// The service carrying the default route now, if it is macOS's own VPN.
    public static func current() -> Service? {
        guard let store = SCDynamicStoreCreate(nil, "LegalWall" as CFString, nil, nil),
              let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let service = global["PrimaryService"] as? String,
              let interface = SCDynamicStoreCopyValue(store, "Setup:/Network/Service/\(service)/Interface" as CFString) as? [String: Any],
              let type = interface["Type"] as? String, isNative(type: type, subtype: interface["SubType"] as? String)
        else { return nil }
        let setup = SCDynamicStoreCopyValue(store, "Setup:/Network/Service/\(service)" as CFString) as? [String: Any]
        let name = (setup?["UserDefinedName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? (interface["SubType"] as? String).map { $0.split(separator: ".").last.map(String.init) ?? $0 }
            ?? type
        return Service(id: prefix + service, name: name)
    }

    /// IPSec, L2TP and IKEv2, which use the UDP ports of IKE (500, 4500) and L2TP (1701). Not PPP
    /// over a modem or Ethernet (PPPoE), which macOS sets up for some devices on its own.
    static func usesUDPPorts(type: String, subtype: String?) -> Bool {
        isNative(type: type, subtype: subtype) && (type != "PPP" || subtype == "L2TP")
    }

    /// IPSec, PPP (L2TP, PPTP), and VPNs of Apple's own plug-ins (IKEv2).
    static func isNative(type: String, subtype: String?) -> Bool {
        switch type {
        case "IPSec", "PPP", "IKEv2": return true
        case "VPN": return subtype?.hasPrefix("com.apple.") == true
        default: return false
        }
    }
}
