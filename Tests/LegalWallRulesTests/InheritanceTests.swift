// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import XCTest
@testable import LegalWallRules

/// The rules programs pass on to the programs they launch (the rules' "with the programs it launches").
final class InheritanceTests: XCTestCase {
    private let node = Forebear(identifier: "com.example.runtime", bundle: nil)
    private let shell = Forebear(identifier: "com.apple.zsh", bundle: nil)
    private let terminal = Forebear(identifier: "com.apple.Terminal", bundle: "com.apple.Terminal")
    private let editorHelper = Forebear(identifier: "com.example.editor.helper", bundle: "com.example.editor")
    private let code = Forebear(identifier: "com.example.Editor", bundle: "com.example.Editor")

    private func denying(_ entries: [String], ticked: [String], except: [String: Set<String>] = [:],
                         mode: Policy.ListMode = .allowlist) -> Policy {
        var p = Policy(mode: .enforce, listMode: mode, deniedApps: Set(entries))
        p.inheritDenied = Set(ticked)
        p.inheritDeniedExcept = except
        return p
    }

    func testTheLaunchersBlockPassesOn() {
        let p = denying(["com.apple.Terminal"], ticked: ["com.apple.Terminal"])
        let rule = p.inheritedRule(program: node, forebears: [shell, terminal])
        XCTAssertEqual(rule, InheritedRule(entry: "com.apple.Terminal", depth: 2))
        // Passed on as no access: blocked in either mode, the local network open.
        for mode in [Policy.ListMode.allowlist, .blocklist] {
            var q = p
            q.listMode = mode
            XCTAssertEqual(q.decide(host: "example.com", ip: "203.0.113.5", path: .tunnel, canSniff: false, deniedApp: true), .block)
            XCTAssertEqual(q.decide(host: nil, ip: "192.168.1.1", path: .direct, canSniff: false, deniedApp: true), .allow(.local))
            XCTAssertEqual(q.decideLookup(name: "example.com", path: .tunnel, deniedApp: true), .block)
        }
    }

    func testOnlyATickedEntryOnTheListPassesOn() {
        XCTAssertNil(denying(["com.apple.Terminal"], ticked: []).inheritedRule(program: node, forebears: [shell, terminal]))
        XCTAssertNil(denying([], ticked: ["com.apple.Terminal"]).inheritedRule(program: node, forebears: [shell, terminal]),
                     "a tick left over from an entry since removed")
        XCTAssertFalse(denying([], ticked: ["com.apple.Terminal"]).inherits)
        XCTAssertNil(denying(["com.apple.Terminal"], ticked: ["com.apple.Terminal"]).inheritedRule(program: node, forebears: []))
    }

    func testAnEntryFitsAsTheListsDo() {
        let p = denying(["com.example.editor"], ticked: ["com.example.editor"])
        XCTAssertEqual(p.inheritedRule(program: node, forebears: [shell, editorHelper])?.depth, 2, "by its app")
        let q = denying(["com.example"], ticked: ["com.example"])
        XCTAssertNotNil(q.inheritedRule(program: node, forebears: [editorHelper]), "as a start before a dot")
        let r = denying(["com.exam"], ticked: ["com.exam"])
        XCTAssertNil(r.inheritedRule(program: node, forebears: [editorHelper]), "not a start of a word")
    }

    /// Always Blocked acts in either mode; nothing else is passed on.
    func testOnlyClosedProgramsArePassedOn() {
        var p = denying(["com.apple.Terminal"], ticked: ["com.apple.Terminal"])
        p.listMode = .blocklist
        XCTAssertEqual(p.inheritedRule(program: node, forebears: [code, shell, terminal]),
                       InheritedRule(entry: "com.apple.Terminal", depth: 3))
        XCTAssertEqual(p.decide(host: "example.com", ip: "203.0.113.5", path: .tunnel, canSniff: false, deniedApp: true), .block)
    }

    /// An exception takes the program, and what it launches, out of that entry's rule alone.
    func testExceptions() {
        let p = denying(["com.apple.Terminal", "com.apple.zsh"], ticked: ["com.apple.Terminal", "com.apple.zsh"],
                        except: ["com.apple.Terminal": ["com.example.Editor"]])
        // An editor opened from the Terminal: out of the Terminal's rule, and so is the runtime it launches.
        XCTAssertNil(denying(["com.apple.Terminal"], ticked: ["com.apple.Terminal"],
                             except: ["com.apple.Terminal": ["com.example.Editor"]])
            .inheritedRule(program: code, forebears: [terminal]))
        XCTAssertNil(denying(["com.apple.Terminal"], ticked: ["com.apple.Terminal"],
                             except: ["com.apple.Terminal": ["com.example.Editor"]])
            .inheritedRule(program: node, forebears: [code, terminal]))
        // Another entry's rule still holds.
        XCTAssertEqual(p.inheritedRule(program: node, forebears: [code, shell, terminal])?.entry, "com.apple.zsh")
        // The exception of one entry is not another's.
        let q = denying(["com.apple.Terminal"], ticked: ["com.apple.Terminal"], except: ["com.apple.zsh": ["com.example.Editor"]])
        XCTAssertNotNil(q.inheritedRule(program: node, forebears: [code, terminal]))
    }

    /// Without the extended rules (no licence, Lite) nothing is passed on; the ticks are read with
    /// the lists, and written only when set.
    func testSettings() throws {
        var c = FilterConfig()
        c.listMode = .blocklist
        c.deniedApps = ["com.apple.Terminal"]
        c.deniedLaunched = ["com.apple.Terminal"]
        c.deniedLaunchedExcept = ["com.apple.Terminal": ["com.example.Editor"]]
        XCTAssertTrue(c.policy().inherits)
        XCTAssertEqual(c.policy().inheritDeniedExcept, ["com.apple.Terminal": ["com.example.Editor"]])
        XCTAssertEqual(c.policies().extended.inheritDenied, ["com.apple.Terminal"])
        XCTAssertFalse(c.policy(extended: false).inherits)
        XCTAssertFalse(c.policies().basic.inherits)
        let read = try JSONDecoder().decode(FilterConfig.self, from: JSONEncoder().encode(c))
        XCTAssertEqual(read, c)
        let plain = String(decoding: try JSONEncoder().encode(FilterConfig()), as: UTF8.self)
        XCTAssertFalse(plain.contains("Launched"), "not written while unset")
        // Off: nothing passed on.
        var off = c.policy()
        off.mode = .off
        XCTAssertFalse(off.inherits)
    }
}
