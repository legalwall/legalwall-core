// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallFilter
import LegalWallRules

/// The network's own sign-in goes out directly where only a default would block it.
final class SignInTests: XCTestCase {
    func testTheWhiteListYieldsToTheSignIn() {
        let p = Policy(mode: .enforce, listMode: .allowlist, list: SiteList(text: "example.com"))
        XCTAssertEqual(p.decide(host: "portal.example", ip: "203.0.113.9", path: .direct, canSniff: false, signIn: { true }), .allow(.signIn))
        XCTAssertEqual(p.decide(host: "portal.example", ip: "203.0.113.9", path: .direct, canSniff: false, signIn: { false }), .block)
        XCTAssertEqual(p.decideLookup(name: "portal.example", path: .direct, signIn: { true }), .allow(.signIn))
        XCTAssertEqual(p.decideLookup(name: "portal.example", path: .direct, signIn: { false }), .block)
    }

    /// What the user named is stronger, and the question isn't asked where nothing would block.
    func testAskedOnlyOfADefaultBlockOutDirectly() {
        var calls = 0
        let asked: () -> Bool = { calls += 1; return true }
        let white = Policy(mode: .enforce, listMode: .allowlist, list: SiteList(text: "example.com"), deniedApps: ["com.apple.CaptiveNetworkAssistant"])
        XCTAssertEqual(white.decide(host: "portal.example", ip: "203.0.113.9", path: .direct, canSniff: false, deniedApp: true, signIn: asked), .block)
        XCTAssertEqual(white.decideLookup(name: "portal.example", path: .direct, deniedApp: true, signIn: asked), .block)
        _ = white.decide(host: "example.com", ip: "203.0.113.9", path: .direct, canSniff: false, signIn: asked)
        _ = white.decide(host: "portal.example", ip: "203.0.113.9", path: .tunnel, canSniff: false, signIn: asked)
        _ = white.decide(host: "portal.example", ip: "203.0.113.9", path: nil, canSniff: false, signIn: asked)
        _ = white.decide(host: nil, ip: "192.168.1.1", path: .direct, canSniff: false, signIn: asked)
        XCTAssertEqual(calls, 0)
        let black = Policy(mode: .enforce, listMode: .blocklist, blockList: SiteList(text: "apple.com"))
        XCTAssertEqual(black.decide(host: "captive.apple.com", ip: "203.0.113.17", path: .direct, canSniff: false, signIn: asked), .block,
                       "named on the black list")
        XCTAssertEqual(black.decideLookup(name: "captive.apple.com", path: .direct, signIn: asked), .block)
        XCTAssertEqual(calls, 0)
        // A hidden name the black list can't tell: a default.
        XCTAssertEqual(black.decide(host: "cdn.example", ip: "203.0.113.9", path: .direct, canSniff: false, hidden: true, signIn: asked),
                       .allow(.signIn))
        XCTAssertEqual(black.decide(host: nil, ip: "203.0.113.9", path: .direct, canSniff: false, quic: true, signIn: asked), .refuse,
                       "the window tries again over TCP")
    }

    func testTheParts() {
        XCTAssertEqual(SignIn.part(program: "com.apple.captiveagent", process: "com.apple.captiveagent"), .check)
        XCTAssertEqual(SignIn.part(program: "com.apple.captiveagent", process: "com.apple.mDNSResponder"), .check)
        XCTAssertEqual(SignIn.part(program: "com.apple.CaptiveNetworkAssistant", process: "com.apple.WebKit.Networking"), .window)
        XCTAssertEqual(SignIn.part(program: "com.apple.CaptiveNetworkAssistant", process: "com.apple.mDNSResponder"), .window)
        XCTAssertNil(SignIn.part(program: "com.apple.Safari", process: "com.apple.WebKit.Networking"))
        XCTAssertNil(SignIn.part(program: "com.apple.CaptiveNetworkAssistant", process: "com.example.helper"))
        XCTAssertNil(SignIn.part(program: "com.apple.captiveagent", process: "com.apple.WebKit.Networking"))
        XCTAssertNil(SignIn.part(program: nil, process: "com.apple.captiveagent"))
        XCTAssertNil(SignIn.part(program: "com.apple.CAPTIVEAGENT", process: "com.apple.captiveagent"), "the case counts")
    }
}
