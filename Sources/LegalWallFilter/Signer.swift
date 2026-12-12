// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import CryptoKit
import Foundation
import Security

/// Who signed a program, as stored with the user's permissions: the developer's team, which no one
/// else can sign with; "apple" for macOS's own programs, signed by Apple without a team. A program
/// no developer signed is identified by its code: "code:" and its code directory hash if signed ad
/// hoc or with its own certificate, "file:" and the hash of its file if unsigned, so any change makes
/// it another program. Nil when the signature doesn't hold or can't be read.
enum Signer {
    public static let apple = "apple"

    public static func of(team: String?, apple: Bool, cdhash: Data?) -> String? {
        if let team, !team.isEmpty { return team }
        if apple { return Self.apple }
        return cdhash.map { "code:" + hex($0) }
    }

    /// Signed by no developer: identified by a hash of its code.
    static func isFingerprint(_ signer: String) -> Bool { signer.hasPrefix("code:") || signer.hasPrefix("file:") }

    /// A developer's team.
    static func isDeveloper(_ signer: String) -> Bool { signer != apple && !isFingerprint(signer) }

    /// The signer of a program file or an app on disk.
    static func ofFile(_ url: URL) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        return of(code)
    }

    /// Checks the signature, not the code pages: macOS checks those as they run, and hashing them
    /// takes up to seconds for a large program.
    static let signatureOnly = SecCSFlags(rawValue: kSecCSDoNotValidateResources | kSecCSDoNotValidateExecutable)

    public static func of(_ code: SecStaticCode) -> String? {
        let status = SecStaticCodeCheckValidity(code, signatureOnly, nil)
        if status == errSecCSUnsigned { return unsigned(code) }
        guard status == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        let team = dict[kSecCodeInfoTeamIdentifier as String] as? String
        return of(team: team, apple: team == nil && isApple(code), cdhash: dict[kSecCodeInfoUnique as String] as? Data)
    }

    static func isApple(_ code: SecStaticCode) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecStaticCodeCheckValidity(code, signatureOnly, requirement) == errSecSuccess
    }

    /// An unsigned program (only Intel code runs unsigned): the hash of its executable, the main one
    /// for an app. Cached per file until its date or size changes.
    static func unsigned(_ code: SecStaticCode) -> String? {
        var url: CFURL?
        guard SecCodeCopyPath(code, [], &url) == errSecSuccess, let url = url as URL? else { return nil }
        let file = Bundle(url: url)?.executableURL ?? url
        let attributes = try? FileManager.default.attributesOfItem(atPath: file.path)
        let stamp = "\((attributes?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0) \((attributes?[.size] as? NSNumber)?.int64Value ?? -1)"
        if let known = files.withLock({ fileCache[file.path] }), known.stamp == stamp { return known.signer }
        guard let handle = try? FileHandle(forReadingFrom: file) else { return nil }
        defer { try? handle.close() }
        var hash = SHA256()
        while let chunk = try? handle.read(upToCount: 1 << 20), !chunk.isEmpty { hash.update(data: chunk) }
        let signer = "file:" + hex(Data(hash.finalize()))
        files.withLock {
            if fileCache.count > 500 { fileCache.removeAll(keepingCapacity: true) }
            fileCache[file.path] = (stamp, signer)
        }
        return signer
    }

    private static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private static let files = NSLock()
    nonisolated(unsafe) private static var fileCache: [String: (stamp: String, signer: String)] = [:]
}
