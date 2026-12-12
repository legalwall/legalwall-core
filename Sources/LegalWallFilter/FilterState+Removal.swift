// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

// MARK: Removal

extension FilterState {
    /// While LegalWall is being removed, the filter's files by path in its folder: taken off the disk
    /// and held here, with anything written meanwhile. The system then asks for the password: given,
    /// the filter goes with nothing left on disk; refused, the files go back (`returnFiles`).
    nonisolated(unsafe) private static var held: [String: Data]?
    nonisolated(unsafe) private static var heldSince = 0
    /// Top-level names that stay on disk meanwhile.
    nonisolated(unsafe) private static var kept: Set<String> = []
    private static let filesLock = NSLock()

    /// True while the files are held for removal.
    static var filesHeld: Bool { filesLock.withLock { held != nil } }

    /// Writes a filter file to disk, or into memory while the files are held.
    public static func writeFile(_ data: Data, to file: URL) {
        if filesLock.withLock({ () -> Bool in
            guard held != nil, let path = relativePath(file),
                  !kept.contains(String(path.prefix { $0 != "/" })) else { return false }
            held?[path] = data
            return true
        }) { return }
        if let folder = folderURL, !FileManager.default.fileExists(atPath: folder.path) { makeFolder(folder) }
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: file, options: .atomic)
        // An atomic write makes a new file, so a history file is excluded from backups again.
        if let path = relativePath(file), history.contains(String(path.prefix { $0 != "/" })),
           let folder = folderURL {
            keepOutOfBackups(folder.appendingPathComponent(String(path.prefix { $0 != "/" })))
        }
    }

    /// Files recording where the device connected: kept out of backups, which would keep them for
    /// years past "Clear History…". Lists, settings and the licence are backed up.
    static let history: Set<String> = ["log", "traffic", "looked-up-names.json", "lineage.json", "site-watch.json"]

    /// Excludes a history file or folder from backups.
    public static func keepOutOfBackups(_ url: URL) {
        var url = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    /// The file's path in the filter's folder; nil for a file outside it.
    private static func relativePath(_ file: URL) -> String? {
        guard let folder = folderURL?.standardizedFileURL.path else { return nil }
        let path = file.standardizedFileURL.path
        return path.hasPrefix(folder + "/") ? String(path.dropFirst(folder.count + 1)) : nil
    }

    /// Takes the filter's files off the disk, except the top-level names in `keeping` (the licence,
    /// which outlives a removal). With no answer in ten minutes they come back, as if the password
    /// was refused.
    public func holdFiles(keeping: Set<String>) {
        guard let folder = Self.folderURL else { return }
        BlockLog.shared.closeFile()
        let fm = FileManager.default
        let since: Int? = Self.filesLock.withLock {
            guard Self.held == nil else { return nil }
            var files: [String: Data] = [:]
            // A file leaves the disk only once read, so nothing is lost if the password is refused.
            // A folder goes whole, or stays.
            func gather(_ dir: URL, _ prefix: String) -> Bool {
                guard let names = try? fm.contentsOfDirectory(atPath: dir.path) else { return false }
                var whole = true
                for name in names {
                    let url = dir.appendingPathComponent(name), path = prefix + name
                    var isDir: ObjCBool = false
                    guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { continue }
                    if isDir.boolValue { whole = gather(url, path + "/") && whole }
                    else if let data = try? Data(contentsOf: url) { files[path] = data }
                    else { whole = false }
                }
                return whole
            }
            for name in (try? fm.contentsOfDirectory(atPath: folder.path)) ?? [] where !keeping.contains(name) {
                let url = folder.appendingPathComponent(name)
                var isDir: ObjCBool = false
                let read: Bool
                if fm.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue { read = gather(url, name + "/") }
                else if let data = try? Data(contentsOf: url) { files[name] = data; read = true }
                else { read = false }
                if read { try? fm.removeItem(at: url) }
            }
            Self.held = files
            Self.kept = keeping
            Self.heldSince += 1
            return Self.heldSince
        }
        guard let since else { return }
        FilterLog.main.notice("removal: files held")
        DispatchQueue.global().asyncAfter(deadline: .now() + 600) { [self] in
            if Self.filesLock.withLock({ Self.held != nil && Self.heldSince == since }) { returnFiles() }
        }
    }

    /// The password was refused: puts the files back on disk, with what changed meanwhile.
    public func returnFiles() {
        guard let folder = Self.folderURL,
              let files = Self.filesLock.withLock({ () -> [String: Data]? in defer { Self.held = nil }; return Self.held }) else { return }
        Self.makeFolder(folder)
        for (path, data) in files {
            let file = folder.appendingPathComponent(path)
            try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? data.write(to: file, options: .atomic)
        }
        BlockLog.shared.flush()
        FilterLog.main.notice("removal refused: files back")
    }
}
