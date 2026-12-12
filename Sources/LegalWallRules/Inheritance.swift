// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// A program that launched another, or launched its launcher: what the rules of programs know of it.
public struct Forebear: Codable, Hashable, Sendable {
    public var identifier: String?
    public var bundle: String?
    /// Who signed it, its team, whether it is macOS's own, and whether its app carries a VPN
    /// provider: what a program it launches takes from it as its app (`AppIdentity.launcher`).
    /// Nil where not known; then it is no program's app.
    public var signer: String?
    public var team: String?
    public var macOS: Bool?
    public var provider: Bool?

    public init(identifier: String?, bundle: String?, signer: String? = nil, team: String? = nil,
                macOS: Bool? = nil, provider: Bool? = nil) {
        self.identifier = identifier
        self.bundle = bundle
        self.signer = signer
        self.team = team
        self.macOS = macOS
        self.provider = provider
    }

    /// As the lists and the log name it: its app, else the program.
    public var key: String? { bundle ?? identifier }
}

/// The rule a program gets from a program that launched it, directly or further up
/// (`Policy.inheritedRule`): no access to the internet (`Policy.deniedApps`).
public struct InheritedRule: Equatable, Sendable {
    /// The list's entry the rule comes from.
    public var entry: String
    /// The forebear it comes from: 1 for the program's launcher, 2 for the launcher's, and so on.
    public var depth: Int

    public init(entry: String, depth: Int) {
        self.entry = entry
        self.depth = depth
    }
}

extension Policy {
    /// Any rule here acts on launched programs: the filter reads who launched whom only then.
    public var inherits: Bool {
        guard listMode != nil, mode != .off else { return false }
        return !inheritDenied.isEmpty && !inheritDenied.isDisjoint(with: deniedApps)
    }

    /// The rule a program gets from its forebears, nearest first: an entry of `deniedApps`, ticked to
    /// act on launched programs, that fits a forebear as it would fit the program itself
    /// (`isDeniedApp`), unless the program or a forebear between them is taken out of that entry's
    /// rule.
    public func inheritedRule(program: Forebear, forebears: [Forebear]) -> InheritedRule? {
        guard inherits, !forebears.isEmpty,
              let denied = first(of: inheritDenied.intersection(deniedApps), except: inheritDeniedExcept,
                                 program: program, forebears: forebears) else { return nil }
        return InheritedRule(entry: denied.entry, depth: denied.depth)
    }

    /// The nearest forebear one of `entries` fits, with no exception of that entry's on the way.
    private func first(of entries: Set<String>, except: [String: Set<String>], program: Forebear,
                       forebears: [Forebear]) -> (entry: String, depth: Int)? {
        guard !entries.isEmpty else { return nil }
        for (index, forebear) in forebears.enumerated() {
            let passed = [program] + forebears[..<index]
            // The closer entry of two that fit ("com.a.b" before "com.a"), as the lists do.
            let fitting = entries.filter { Self.fits(forebear, $0) }.sorted { ($0.count, $1) > ($1.count, $0) }
            for entry in fitting {
                let excepted = except[entry] ?? []
                if excepted.isEmpty || !passed.contains(where: { one in excepted.contains { Self.fits(one, $0) } }) {
                    return (entry, index + 1)
                }
            }
        }
        return nil
    }

    /// An entry names a program by its identifier or its app's, exactly or as the start before a dot.
    public static func fits(_ program: Forebear, _ entry: String) -> Bool {
        [program.identifier, program.bundle].compactMap { $0 }.contains { $0 == entry || $0.hasPrefix(entry + ".") }
    }
}

/// A running program now under the rule of a program that launched it, as the app lists it under a
/// ticked program (`Lineage.programs(launchedBy:except:)` in the filter).
public struct LaunchedProgram: Codable, Equatable, Sendable {
    public var program: Forebear
    /// Its program's file.
    public var file: String?
    /// The ticked entry whose rule it is under, and the forebear of its chain that entry is.
    public var entry: String
    public var launchedBy: Forebear
    /// Why it isn't under the rule: "excepted" (taken out of it), "client" (an allowed program of
    /// the secure connection), "own" (LegalWall's). nil: under it.
    public var exempt: String?

    public init(program: Forebear, file: String?, entry: String, launchedBy: Forebear, exempt: String?) {
        self.program = program
        self.file = file
        self.entry = entry
        self.launchedBy = launchedBy
        self.exempt = exempt
    }
}

/// What the app asks the filter about: the ticked programs, and by each the programs taken out of
/// its rule (`LaunchedProgram`).
public struct LaunchedQuery: Codable, Equatable, Sendable {
    public var entries: [String]
    public var except: [String: [String]]

    public init(entries: [String], except: [String: [String]]) {
        self.entries = entries
        self.except = except
    }
}
