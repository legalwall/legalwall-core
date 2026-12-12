// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation
import Security
import LegalWallRules

/// Who opened a connection: the program's signing identifier, the app it belongs to, the user it
/// runs as, and whether it can build a tunnel. Never told by its name or folder: what it says of
/// itself counts only once its signature holds, and a program belongs to the app it lies in only if
/// the app's developer signed it (`signer`), since anyone may copy an app and put a program into it.
public struct AppIdentity: Sendable {
    public private(set) var identifier: String?
    /// The bundle identifier of the app the program lies in, if the app's developer signed it too:
    /// `/Applications/Example.app/Contents/MacOS/helper` belongs to Example then, whatever the program
    /// itself is signed as.
    public private(set) var bundle: String?
    public private(set) var euid: uid_t?
    public private(set) var pid: Int32?
    /// The developer's team, from the signature.
    public private(set) var team: String?
    /// Who signed it (`Signer`): what the user's answers and the white list's programs are bound to.
    /// Nil while its signature isn't checked, or doesn't hold.
    public private(set) var signer: String?
    /// The app carries a NetworkExtension VPN provider inside (`carriesTunnelProvider`): it is a
    /// VPN client, whichever of its programs this is.
    public private(set) var appCarriesTunnelProvider = false
    /// Part of macOS itself (signed by Apple).
    public private(set) var isApple = false
    /// A NetworkExtension VPN provider by its signature: a packet tunnel or an app proxy.
    public private(set) var isTunnelProvider = false
    /// The program's file.
    public private(set) var path: String?

    /// The team that signed the app the program lies in.
    public private(set) var appTeam: String?

    /// The signing identifier the system tells for a program whose code and file are both out of
    /// reach (`init`): shown, never trusted, as an ad hoc signature names itself freely. Such a
    /// program is neither remembered nor proposed.
    public private(set) var toldIdentifier: String?
    /// The program as the log shows it.
    public var shown: String? { key ?? toldIdentifier }
    /// Sent by the kernel itself: its token names process 0, or there is none.
    var isKernel: Bool { (pid ?? 0) == 0 }

    /// The program as the lists name it: its signing identifier, else its file (a program signed ad
    /// hoc or not at all has no identifier, see `signingIdentifier`).
    public var program: String? { identifier ?? path }
    /// The program as the filter remembers it: its app, else the program itself (`program`).
    public var key: String? { bundle ?? program }

    /// It builds a tunnel, so its connections past one are the secure connection's own. On macOS
    /// only two kinds of program can: a NetworkExtension provider Apple allowed to be one, and a
    /// program running as root that actually holds a tunnel interface, or whose app does
    /// (`TunnelOwners`). Running as root alone isn't enough: updaters and remote desktop services
    /// run as root too. macOS's own programs don't count (iCloud Private Relay is signed as an app
    /// proxy; the built-in VPN is told by its protocol). A sandboxed filter can't see other
    /// processes' sockets, so there any root program that isn't part of macOS counts.
    var buildsTunnels: Bool {
        if isTunnelProvider { return !isApple }
        guard euid == 0, !isApple else { return false }
        return FilterEnvironment.current.sandboxed || TunnelOwners.shared.holds(self)
    }

    /// Another developer's program run as root, which may build a tunnel once its server answers:
    /// until then it holds no tunnel interface (`buildsTunnels`), and its connection to the server
    /// would be blocked with nothing asked. So it is asked about when the lists hold it back; this
    /// alone never makes it a VPN client, and nothing passes the lists until the user allows it.
    var mayBuildTunnels: Bool { euid == 0 && !isApple && !isOwn }

    public init(token: Data?) {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return }
        // audit_token_t: auid, euid, egid, ruid, rgid, pid, asid, pidversion
        let euid = token.withUnsafeBytes { $0.load(fromByteOffset: 4, as: UInt32.self) }
        let key = Self.cacheKey(token)
        if let known = Self.cache.get(key) { self = known; return }
        self.euid = euid
        pid = token.withUnsafeBytes { $0.load(fromByteOffset: 20, as: Int32.self) }
        // Cached for the life of the process once its running code is checked and the signature
        // holds; otherwise for a few seconds only: right after a restart the system refuses for a
        // while (EPERM), and a program being updated in place fails its check until the update is
        // written. Checking at every connection would take most of the filter's time.
        var code: SecCode?
        if SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: token] as CFDictionary, [], &code) != errSecSuccess { code = nil }
        let resolved = read(code: code)
        // Nor its file: the signing identifier the system tells, for the log alone.
        if !resolved { toldIdentifier = Self.taskIdentifier(token) }
        let keep = resolved && signer != nil && code != nil
        joinLauncher { Lineage.shared.launcher(token: token) }
        // Known by its file rather than its running code: read again after 5 seconds, as the file
        // may change under the running process; `fileCheck` caches per file and change.
        Self.cache.put(key, self, for: keep ? nil : 5)
    }

    /// A process found otherwise than by a connection (`TunnelOwners`): by its number.
    init(pid: Int32) {
        self.pid = pid
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size { euid = info.pbi_uid }
        var code: SecCode?
        if SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) != errSecSuccess { code = nil }
        _ = read(code: code)
        joinLauncher { Lineage.shared.launcher(pid: pid, version: nil) }
    }

    /// For a program in no app that isn't macOS's own (a VPN client's core in its Library folder):
    /// the app that launched it (`Lineage.launcher`) becomes its app, as for one in its bundle, so
    /// the user's answer and Always Blocked hold for all the app launches. A program run in Terminal
    /// or launched by macOS stays itself. The app is told by its own signature and team (`Forebear`).
    private mutating func joinLauncher(_ find: () -> Forebear?) {
        guard bundle == nil, !isOwn, !isApple, !isKernel else { return }
        if let file = path ?? pid.flatMap(Self.file(of:)), Self.keptBySystem(file) { return }
        guard let app = find(), let id = app.bundle else { return }
        bundle = id
        signer = app.signer
        appTeam = app.team
        appCarriesTunnelProvider = app.provider == true
    }

    /// What it is as a program that launched another (`Lineage`): known by its file, if given, when
    /// it has no identifier.
    func forebear(file: String?) -> Forebear {
        Forebear(identifier: program ?? file, bundle: bundle, signer: signer, team: appTeam ?? team,
                 macOS: isApple || file.map(Self.keptBySystem) == true, provider: appCarriesTunnelProvider)
    }

    /// A program by its file alone, its signature checked once per file and change (`fileCheck`):
    /// how a launcher is known (`Lineage`), without the cost of checking its running code.
    init(file: String) {
        _ = read(code: nil, file: file)
    }

    /// The identity a connection of the process found already, if any: by its token's process and
    /// version.
    static func known(token: Data) -> AppIdentity? {
        guard token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return cache.get(cacheKey(token))
    }

    static func cacheKey(_ token: Data) -> UInt64 {
        token.withUnsafeBytes { UInt64($0.load(fromByteOffset: 20, as: UInt32.self)) << 32 | UInt64($0.load(fromByteOffset: 28, as: UInt32.self)) }
    }

    /// Reads the program's signature: of its running code, which macOS keeps matching the signature,
    /// or, where that is out of reach (Lite's sandbox, a program just starting), of its file, which
    /// the system names by its process (or `file`, given). False if neither can be read.
    private mutating func read(code: SecCode?, file given: String? = nil) -> Bool {
        var staticCode: SecStaticCode?
        var status = errSecCSUnsigned
        if let code {
            guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess else { return false }
            // Some milliseconds, once per process.
            status = SecCodeCheckValidity(code, [], nil)
        } else if let file = given ?? pid.flatMap(Self.file(of:)) {
            if SecStaticCodeCreateWithPath(URL(fileURLWithPath: file) as CFURL, [], &staticCode) == errSecSuccess,
               let staticCode {
                status = Self.fileCheck(file, staticCode)
            } else if given == nil, euid == 0, FilterEnvironment.current.sandboxed, !Self.keptBySystem(file) {
                // A root program whose code and file are both out of the sandbox's reach (a VPN
                // client's service in the user's Library): known by the file macOS names for its
                // process, so it can be proposed and allowed rather than stay blocked in silence.
                path = file
                return true
            }
        }
        guard let staticCode else { return false }
        let valid = status == errSecSuccess
        // Not signed at all: told by its file.
        if status == errSecCSUnsigned { signer = Signer.unsigned(staticCode) }
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation)
        var cdhash: Data?
        if valid, SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess, let dict = info as? [String: Any] {
            identifier = Self.signingIdentifier(dict)
            team = dict[kSecCodeInfoTeamIdentifier as String] as? String
            isTunnelProvider = Self.isEntitledProvider(dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any])
            cdhash = dict[kSecCodeInfoUnique as String] as? Data
            // Only where it matters (`buildsTunnels`): no team (macOS's own carry none), root
            // programs and providers.
            if team == nil || euid == 0 || isTunnelProvider {
                var requirement: SecRequirement?
                if SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess, let requirement {
                    isApple = code.map { SecCodeCheckValidity($0, [], requirement) == errSecSuccess }
                        ?? (SecStaticCodeCheckValidity(staticCode, Signer.signatureOnly, requirement) == errSecSuccess)
                }
            }
            signer = Signer.of(team: team, apple: isApple, cdhash: cdhash)
        }
        var url: CFURL?
        if SecCodeCopyPath(staticCode, [], &url) == errSecSuccess, let path = (url as URL?)?.path {
            self.path = path
            // Its app's only if the app's developer signed it: a program put into a copy of an app
            // isn't the app. macOS's own tools are all signed alike, so an Apple program belongs to
            // an Apple app only by its name too.
            if let signer, let app = Self.outermostApp(path) ?? Self.appOfSystemExtension(path, team: team),
               let id = Bundle(path: app)?.bundleIdentifier {
                let facts = Self.facts(app)
                if facts.signer == signer,
                   signer != Signer.apple || identifier.map({ $0 == id || $0.hasPrefix(id + ".") }) == true {
                    bundle = id
                    appCarriesTunnelProvider = facts.provider
                    appTeam = facts.team
                }
            }
        }
        return true
    }

    /// A file's signature checked (`Signer.signatureOnly`), once a file and its change.
    private static func fileCheck(_ file: String, _ code: SecStaticCode) -> OSStatus {
        let changed = (try? FileManager.default.attributesOfItem(atPath: file))?[.modificationDate] as? Date
        if let known = fileChecks.withLock({ fileCheckCache[file] }), known.changed == changed { return known.status }
        let status = SecStaticCodeCheckValidity(code, Signer.signatureOnly, nil)
        fileChecks.withLock {
            if fileCheckCache.count > 2000 { fileCheckCache.removeAll(keepingCapacity: true) }
            fileCheckCache[file] = (status, changed)
        }
        return status
    }

    private static let fileChecks = NSLock()
    nonisolated(unsafe) private static var fileCheckCache: [String: (status: OSStatus, changed: Date?)] = [:]

    /// Part of macOS, whatever user it runs as (`isApple` is asked of root programs and providers
    /// only): macOS's own VPN runs pppd as the user who connects. Told by the program's file, which
    /// the system names by its process: while a program starts, its running code may not be
    /// reachable yet. Asked only where it matters, as it reads the file (`Connection`).
    func isMacOS() -> Bool {
        if isApple { return true }
        guard let file = path ?? pid.flatMap(Self.file(of:)) else { return false }
        let changed = (try? FileManager.default.attributesOfItem(atPath: file))?[.modificationDate] as? Date
        if let known = Self.appleFiles.withLock({ Self.appleFileCache[file] }), known.changed == changed { return known.apple }
        var code: SecStaticCode?
        var requirement: SecRequirement?
        var apple = false
        if SecStaticCodeCreateWithPath(URL(fileURLWithPath: file) as CFURL, [], &code) == errSecSuccess, let code,
           SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess, let requirement {
            apple = SecStaticCodeCheckValidity(code, Signer.signatureOnly, requirement) == errSecSuccess
        }
        Self.appleFiles.withLock {
            // Bounded as `fileCheckCache`: files, not processes, few of which ever come here.
            if Self.appleFileCache.count > 2000 { Self.appleFileCache.removeAll(keepingCapacity: true) }
            Self.appleFileCache[file] = (apple, changed)
        }
        return apple
    }

    /// A file only macOS puts programs at: on its sealed system volume (`/System`, `/usr` but
    /// `/usr/local`, `/bin`, `/sbin`) or in Apple's folder of the Library, which System Integrity
    /// Protection keeps from anyone else, root included.
    static func keptBySystem(_ file: String) -> Bool {
        guard !file.hasPrefix("/usr/local/") else { return false }
        return ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"].contains { file.hasPrefix($0) }
    }

    private static func file(of pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    /// The identifier a signature gives its program, read with `kSecCSSigningInformation`. None for an
    /// ad hoc signature: whoever signs ad hoc picks the identifier freely, and Go's linker gives every
    /// program it builds the same one, "a.out". Such a program is told by its file.
    static func signingIdentifier(_ info: [String: Any]) -> String? {
        let flags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        guard flags & SecCodeSignatureFlags.adhoc.rawValue == 0 else { return nil }
        return info[kSecCodeInfoIdentifier as String] as? String
    }

    /// The signing identifier the system tells for a process it can't hand the code of (`init`).
    private static func taskIdentifier(_ token: Data) -> String? {
        let audit = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        guard let task = SecTaskCreateWithAuditToken(nil, audit) else { return nil }
        return SecTaskCopySigningIdentifier(task, nil) as String?
    }

    /// The app a system extension came with. macOS runs the extension from its own copy in
    /// /Library/SystemExtensions, outside the app, and installs it only from an app in
    /// /Applications: the app there that carries an extension of the same identifier, signed by
    /// the same team. "/Library/SystemExtensions/…/com.example.vpn.tunnel.systemextension/…" →
    /// "/Applications/Example.app"
    static func appOfSystemExtension(_ path: String, team: String?) -> String? {
        guard path.hasPrefix("/Library/SystemExtensions/"),
              let end = path.range(of: ".systemextension/") ?? path.range(of: ".systemextension", options: .backwards),
              let id = Bundle(path: String(path[..<end.lowerBound]) + ".systemextension")?.bundleIdentifier else { return nil }
        if let known = extensionApps.withLock({ extensionAppsByID[id] }), known.map({ team == nil || Self.team(ofApp: $0) == team }) ?? true {
            return known
        }
        var found: String?
        for folder in ["/Applications", "/Applications/Utilities"] where found == nil {
            for item in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? [] where item.hasSuffix(".app") {
                let app = folder + "/" + item, inside = app + "/Contents/Library/SystemExtensions"
                let carries = ((try? FileManager.default.contentsOfDirectory(atPath: inside)) ?? []).contains {
                    $0.hasSuffix(".systemextension") && Bundle(path: inside + "/" + $0)?.bundleIdentifier == id
                }
                if carries, team == nil || Self.team(ofApp: app) == team { found = app; break }
            }
        }
        // Kept, found or not: an extension runs only once its app is installed, and an app removed
        // leaves its extension running, unchanged, until the device restarts.
        extensionApps.withLock { extensionAppsByID[id] = found }
        return found
    }

    private static let appleFiles = NSLock()
    nonisolated(unsafe) private static var appleFileCache: [String: (apple: Bool, changed: Date?)] = [:]

    private static let extensionApps = NSLock()
    nonisolated(unsafe) private static var extensionAppsByID: [String: String?] = [:]

    /// "/Applications/Example.app/Contents/Frameworks/…/Helper.app/…" → "/Applications/Example.app"
    static func outermostApp(_ path: String) -> String? {
        var parts: [Substring] = []
        for part in path.split(separator: "/") {
            parts.append(part)
            if part.hasSuffix(".app") { return "/" + parts.joined(separator: "/") }
        }
        return nil
    }

    private static func isEntitledProvider(_ entitlements: [String: Any]?) -> Bool {
        let roles = entitlements?["com.apple.developer.networking.networkextension"] as? [String] ?? []
        return roles.contains { $0.hasPrefix("packet-tunnel-provider") || $0.hasPrefix("app-proxy-provider") }
    }

    /// Whether an app carries a NetworkExtension VPN provider: an app extension or a system
    /// extension signed as a packet tunnel or an app proxy. Read from the signatures of its files,
    /// so a VPN client's own window counts from its first launch, before it has connected once.
    static func carriesTunnelProvider(_ app: String) -> Bool { facts(app).provider }
    /// The team that signed the app.
    public static func team(ofApp app: String) -> String? { facts(app).team }

    /// What is read of an app's signatures: whether it carries a VPN provider, its team, and who
    /// signed it (`Signer`). Read again once the app changes (an update in place, an unfinished
    /// installation).
    private static func facts(_ app: String) -> (provider: Bool, team: String?, signer: String?) {
        let changed = (try? FileManager.default.attributesOfItem(atPath: app + "/Contents/Info.plist"))?[.modificationDate] as? Date
        if let known = providers.withLock({ providerApps[app] }), known.changed == changed { return (known.provider, known.team, known.signer) }
        var team: String?
        var signer: String?
        var appCode: SecStaticCode?
        var appInfo: CFDictionary?
        if SecStaticCodeCreateWithPath(URL(fileURLWithPath: app) as CFURL, [], &appCode) == errSecSuccess, let appCode {
            if SecCodeCopySigningInformation(appCode, SecCSFlags(rawValue: kSecCSSigningInformation), &appInfo) == errSecSuccess {
                team = (appInfo as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
            }
            signer = Signer.of(appCode)
        }
        var found = false
        // An extension counts only signed, validly, by the app's own team: one copied into another
        // developer's app, or with a signature made up, doesn't make that app a VPN client.
        // From the App Store the leaf is Apple's, its team only in the signature's team ID.
        var sameTeam: SecRequirement?
        if let team, team.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) }) {
            SecRequirementCreateWithString("anchor apple generic and (certificate leaf[subject.OU] = \"\(team)\" or certificate leaf[field.1.2.840.113635.100.6.1.9])" as CFString, [], &sameTeam)
        }
        for folder in ["Contents/PlugIns", "Contents/Library/SystemExtensions"] where sameTeam != nil {
            let path = app + "/" + folder
            for item in (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []
            where item.hasSuffix(".appex") || item.hasSuffix(".systemextension") {
                var code: SecStaticCode?
                var info: CFDictionary?
                guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path + "/" + item) as CFURL, [], &code) == errSecSuccess, let code,
                      SecStaticCodeCheckValidity(code, Signer.signatureOnly, sameTeam) == errSecSuccess,
                      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSRequirementInformation | kSecCSSigningInformation), &info) == errSecSuccess,
                      let dict = info as? [String: Any], dict[kSecCodeInfoTeamIdentifier as String] as? String == team else { continue }
                if isEntitledProvider(dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any]) { found = true; break }
            }
            if found { break }
        }
        providers.withLock {
            // Bounded as `fileCheckCache`: an app run from where macOS moved it for its first launch
            // (App Translocation) lies somewhere new each time.
            if providerApps.count > 2000 { providerApps.removeAll(keepingCapacity: true) }
            providerApps[app] = (found, team, signer, changed)
        }
        return (found, team, signer)
    }

    /// The app's own programs (the app, the filter, its tools), by the team of their checked
    /// signature: anyone's app may take the app's name. The filter runs as root and could otherwise
    /// pass for a VPN client; it is never learned, proposed or listed as one, and its connections
    /// follow the lists.
    public var isOwn: Bool { team != nil && team == Self.ownTeam }

    /// The bundle identifier of the app the filter came with (`appOfSystemExtension`).
    static let ownApp: String? = {
        guard let path = Bundle.main.executablePath,
              let app = outermostApp(path) ?? appOfSystemExtension(path, team: ownTeam) else { return nil }
        return Bundle(path: app)?.bundleIdentifier
    }()

    /// The team the filter itself is signed by.
    static let ownTeam: String? = {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess
        else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }()

    private static let providers = NSLock()
    nonisolated(unsafe) private static var providerApps: [String: (provider: Bool, team: String?, signer: String?, changed: Date?)] = [:]

    /// Looking a program up takes a while; a process keeps its identity (pid and pid version).
    private static let cache = Cache()

    /// The identities by process: the pid in the upper half of the key, the pid version in the
    /// lower. Past `most`, entries of exited processes and expired ones go; if most still run, it is
    /// emptied whole.
    final class Cache: @unchecked Sendable {
        static let most = 1000
        private let lock = NSLock()
        private var items: [UInt64: (identity: AppIdentity, until: Date?)] = [:]
        /// Whether a process of that number runs.
        private let running: @Sendable (pid_t) -> Bool

        init(running: @escaping @Sendable (pid_t) -> Bool = { kill($0, 0) == 0 || errno != ESRCH }) {
            self.running = running
        }

        var count: Int { lock.withLock { items.count } }

        func get(_ key: UInt64) -> AppIdentity? {
            lock.withLock {
                guard let item = items[key] else { return nil }
                if let until = item.until, until < Date() {
                    items[key] = nil
                    return nil
                }
                return item.identity
            }
        }
        /// Kept for `seconds`, or for good if nil.
        func put(_ key: UInt64, _ value: AppIdentity, for seconds: TimeInterval?) {
            lock.withLock {
                if items.count > Self.most { evict() }
                items[key] = (value, seconds.map { Date(timeIntervalSinceNow: $0) })
            }
        }

        /// Under `lock`. Emptied whole while more than three quarters still run: room is left for
        /// a quarter at least before the next time.
        private func evict() {
            let now = Date()
            items = items.filter { key, item in
                (item.until.map { $0 >= now } ?? true) && running(pid_t(truncatingIfNeeded: key >> 32))
            }
            if items.count > Self.most * 3 / 4 { items.removeAll(keepingCapacity: true) }
        }
    }
}
