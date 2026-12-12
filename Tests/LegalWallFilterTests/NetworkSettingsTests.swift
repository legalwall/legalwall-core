// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter

final class NetworkSettingsTests: FilterTestCase {
    func testAddressesInOneForm() {
        XCTAssertEqual(NetworkSettings.canonical("198.51.100.1"), "198.51.100.1")
        XCTAssertEqual(NetworkSettings.canonical("2606:4700:4700:0:0:0:0:1111"), "2606:4700:4700::1111")
        XCTAssertEqual(NetworkSettings.canonical("fe80::1%en0"), "fe80::1")
        XCTAssertNil(NetworkSettings.canonical("dns.example"))
    }

    /// The ports of IKE and L2TP for IPSec, L2TP and IKEv2; not for a modem or PPPoE, which
    /// macOS sets up on its own, nor for another program's VPN.
    func testVPNsThatUseTheUDPPorts() {
        XCTAssertTrue(NativeVPN.usesUDPPorts(type: "PPP", subtype: "L2TP"))
        XCTAssertTrue(NativeVPN.usesUDPPorts(type: "IPSec", subtype: nil))
        XCTAssertTrue(NativeVPN.usesUDPPorts(type: "IKEv2", subtype: nil))
        XCTAssertTrue(NativeVPN.usesUDPPorts(type: "VPN", subtype: "com.apple.neplugin.IKEv2"))
        XCTAssertFalse(NativeVPN.usesUDPPorts(type: "PPP", subtype: "PPPSerial"))
        XCTAssertFalse(NativeVPN.usesUDPPorts(type: "PPP", subtype: "PPPoE"))
        XCTAssertFalse(NativeVPN.usesUDPPorts(type: "VPN", subtype: "com.example.vpn"))
        XCTAssertFalse(NativeVPN.usesUDPPorts(type: "Ethernet", subtype: nil))
    }
}
