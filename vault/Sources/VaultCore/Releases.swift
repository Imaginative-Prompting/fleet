import CryptoKit
import Foundation
import Security

// Updates without the Mac password.
//
// The Keychain item trusts one program: the keyholder, a small helper installed once outside the
// app bundle (so it never changes with an update). The keyholder hands the master key only to a
// Vault.app whose exact code hash (cdhash, checked against the live process by the kernel's code
// signing state) is on the approved-builds list. That list is sealed with a key derived from the
// master key, so only something already holding the key can add to it — and the only thing that
// does is the running Vault, after the owner approves "Install Vault update <commit>, code hash <h>"
// with Face ID on the phone or Touch ID on the Mac. An edited list fails its seal and is ignored.

/// One Vault build that may open the master key.
public struct ApprovedBuild: Codable, Equatable {
    public var cdhash: String
    public var commit: String
    public var build: String
    public var approvedBy: String
    public var approvedAt: Date

    public init(cdhash: String, commit: String, build: String, approvedBy: String, approvedAt: Date = Date()) {
        self.cdhash = cdhash
        self.commit = commit
        self.build = build
        self.approvedBy = approvedBy
        // Whole seconds, so the sealed bytes survive a decode/encode round trip exactly.
        self.approvedAt = Date(timeIntervalSince1970: approvedAt.timeIntervalSince1970.rounded(.down))
    }
}

public enum Releases {
    public static let appIdentifier = "com.imaginative-prompting.vault"

    public enum Loaded: Equatable {
        case missing
        case ok([ApprovedBuild])
        /// Present but its seal doesn't match: written by something that doesn't hold the key.
        case altered
    }

    struct File: Codable {
        var version: Int
        var builds: [ApprovedBuild]
        var seal: String
    }

    static func body(_ builds: [ApprovedBuild]) -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        e.dateEncodingStrategy = .secondsSince1970
        return (try? e.encode(builds)) ?? Data()
    }

    static func seal(_ builds: [ApprovedBuild], key: SymmetricKey) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data("v1\n".utf8) + body(builds), using: key))
    }

    public static func load(_ url: URL = VaultPaths.approvedBuilds, key: SymmetricKey) -> Loaded {
        guard FileManager.default.fileExists(atPath: url.path) else { return .missing }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .secondsSince1970
        guard let raw = try? Data(contentsOf: url), let f = try? d.decode(File.self, from: raw),
              f.version == 1, let given = Data(hexString: f.seal) else { return .altered }
        let expected = seal(f.builds, key: key)
        // Constant-time comparison.
        guard given.count == expected.count, zip(given, expected).reduce(0, { $0 | ($1.0 ^ $1.1) }) == 0 else { return .altered }
        return .ok(f.builds)
    }

    public static func save(_ builds: [ApprovedBuild], url: URL = VaultPaths.approvedBuilds, key: SymmetricKey) throws {
        let f = File(version: 1, builds: builds, seal: seal(builds, key: key).hex)
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .prettyPrinted]
        e.dateEncodingStrategy = .secondsSince1970
        try e.encode(f).write(to: url, options: [.atomic])
        chmod(url.path, 0o600)
    }

    /// "202601151034" → "15 Jan 10:34".
    public static func prettyBuild(_ b: String) -> String {
        let inF = DateFormatter(); inF.dateFormat = "yyyyMMddHHmm"; inF.locale = Locale(identifier: "en_US_POSIX")
        guard let d = inF.date(from: b) else { return b }
        let out = DateFormatter(); out.dateFormat = "d MMM HH:mm"; out.locale = Locale(identifier: "en_US_POSIX")
        return out.string(from: d)
    }

    /// What the owner reads before approving a build: the exact commit and the exact code hash.
    public static func describe(_ c: CodeInfo) -> String {
        "commit \(c.commit) (built \(prettyBuild(c.build))), code hash \(c.cdhash)"
    }
}

/// A signed program, as the Security framework sees it.
public struct CodeInfo: Codable, Equatable {
    public var identifier: String
    public var cdhash: String
    public var commit: String
    public var build: String
    public var path: String
}

public enum CodeIdentity {
    static let strict = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode)

    static func info(_ st: SecStaticCode) throws -> CodeInfo {
        var cf: CFDictionary?
        let s = SecCodeCopySigningInformation(st, SecCSFlags(rawValue: kSecCSSigningInformation), &cf)
        guard s == errSecSuccess, let d = cf as? [String: Any] else { throw VaultError.message("could not read its signature (OSStatus \(s))") }
        guard let id = d[kSecCodeInfoIdentifier as String] as? String, let unique = d[kSecCodeInfoUnique as String] as? Data else {
            throw VaultError.message("it is not signed")
        }
        let plist = d[kSecCodeInfoPList as String] as? [String: Any] ?? [:]
        var path = ""
        var url: CFURL?
        if SecCodeCopyPath(st, [], &url) == errSecSuccess, let u = url as URL? { path = u.path }
        return CodeInfo(identifier: id, cdhash: unique.hex,
                        commit: plist["VaultCommit"] as? String ?? "unknown",
                        build: plist["CFBundleVersion"] as? String ?? "unknown", path: path)
    }

    /// A bundle on disk, strictly validated (every file it seals, nested code included).
    public static func ofBundle(at path: String) throws -> CodeInfo {
        var st: SecStaticCode?
        let s = SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &st)
        guard s == errSecSuccess, let st else { throw VaultError.message("\(path) is not a signed program (OSStatus \(s))") }
        let v = SecStaticCodeCheckValidity(st, strict, nil)
        guard v == errSecSuccess else { throw VaultError.message("\(path) fails signature validation (OSStatus \(v)): it was changed after signing, or isn't signed") }
        return try info(st)
    }

    /// The running process on the other end of a connected Unix socket (or a socketpair it
    /// created), by audit token: valid now, its bundle on disk intact, and its live cdhash equal
    /// to the one reported.
    public static func ofPeer(fd: Int32) throws -> CodeInfo {
        var tok = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) == 0 else {
            throw VaultError.message("could not identify the caller (errno \(errno))")
        }
        let token = withUnsafeBytes(of: &tok) { Data($0) }
        var code: SecCode?
        var s = SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: token] as CFDictionary, [], &code)
        guard s == errSecSuccess, let code else { throw VaultError.message("the caller is not a signed program (OSStatus \(s))") }
        s = SecCodeCheckValidity(code, [], nil)
        guard s == errSecSuccess else { throw VaultError.message("the caller's signature is not valid: its app was changed after signing, or isn't signed (OSStatus \(s))") }
        var st: SecStaticCode?
        s = SecCodeCopyStaticCode(code, [], &st)
        guard s == errSecSuccess, let st else { throw VaultError.message("could not find the caller on disk (OSStatus \(s))") }
        s = SecStaticCodeCheckValidity(st, strict, nil)
        guard s == errSecSuccess else { throw VaultError.message("the caller's app was changed after signing (OSStatus \(s))") }
        let i = try info(st)
        // The kernel's view of the running code must match what is on disk.
        var req: SecRequirement?
        s = SecRequirementCreateWithString("identifier \"\(i.identifier)\" and cdhash H\"\(i.cdhash)\"" as CFString, [], &req)
        guard s == errSecSuccess, let req, SecCodeCheckValidity(code, [], req) == errSecSuccess else {
            throw VaultError.message("the running caller doesn't match its app on disk")
        }
        return i
    }

    /// This process.
    public static func ofSelf() -> CodeInfo? {
        var code: SecCode?
        var st: SecStaticCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &st) == errSecSuccess, let st else { return nil }
        return try? info(st)
    }
}

/// Vault.app's side: ask the keyholder for the master key over a private socketpair.
public final class KeyholderMasterKey: MasterKeySource {
    public let binary: URL
    public var label: String { "keyholder \(binary.path)" }
    public init(binary: URL = VaultPaths.keyholder) { self.binary = binary }

    public static var installed: Bool { FileManager.default.isExecutableFile(atPath: VaultPaths.keyholder.path) }

    public func load() throws -> SymmetricKey? {
        let r = try call(["op": .string("get")])
        if r["none"]?.bool == true { return nil }
        return try key(from: r)
    }

    /// First start with no store: the keyholder makes the key and puts it in the Keychain.
    public func create() throws -> SymmetricKey { try key(from: try call(["op": .string("create")])) }

    public func save(_ key: SymmetricKey) throws {
        let b64 = key.withUnsafeBytes { Data($0) }.base64EncodedString()
        _ = try call(["op": .string("save"), "key": .string(b64)])
    }

    public func replace(_ key: SymmetricKey) throws {
        let b64 = key.withUnsafeBytes { Data($0) }.base64EncodedString()
        do { _ = try call(["op": .string("replace"), "key": .string(b64)]) } catch VaultError.message("unknown request") {
            throw VaultError.message("this Mac's keyholder is from an older Vault and can't take another key. Run scripts/install-keyholder.sh, then restore again.")
        }
    }

    func key(from r: [String: JSONValue]) throws -> SymmetricKey {
        guard let b = r["key"]?.string, let d = Data(base64Encoded: b), d.count == 32 else {
            throw VaultError.message("the keyholder sent no key")
        }
        return SymmetricKey(data: d)
    }

    /// Notes the keyholder attached to its last answer (e.g. the list was altered).
    public private(set) var lastNote: String?

    func call(_ req: [String: JSONValue]) throws -> [String: JSONValue] {
        let r = try Self.exchange(binary: binary, request: req)
        lastNote = r["note"]?.string
        guard r["ok"]?.bool == true else { throw VaultError.message(r["error"]?.string ?? "the keyholder refused") }
        return r
    }

    /// Spawn the keyholder with one end of a socketpair as fd 3 (nothing else inherited, no
    /// environment except the test switch), send one request line, read one answer line.
    public static func exchange(binary: URL, request: [String: JSONValue]) throws -> [String: JSONValue] {
        var sv: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0 else { throw VaultError.message("socketpair failed") }
        defer { close(sv[0]) }
        var fa: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_adddup2(&fa, 2, 2)
        posix_spawn_file_actions_adddup2(&fa, sv[1], 3)
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
        var env: [String] = []
        if let t = VaultPaths.testHome { env.append("\(VaultPaths.testHomeEnv)=\(t.path)") }
        let argv: [UnsafeMutablePointer<CChar>?] = [strdup(binary.path), nil]
        let envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup($0) } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, binary.path, &fa, &attr, argv, envp)
        close(sv[1])
        guard rc == 0 else { throw VaultError.message("could not start the keyholder at \(binary.path) (\(String(cString: strerror(rc))))") }
        defer { var st: Int32 = 0; while waitpid(pid, &st, 0) < 0 && errno == EINTR {} }
        var line = (try JSONEncoder().encode(JSONValue.object(request)))
        line.append(0x0A)
        _ = line.withUnsafeBytes { write(sv[0], $0.baseAddress, $0.count) }
        line.resetBytes(in: 0..<line.count)
        var buf = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(sv[0], &chunk, chunk.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if buf.contains(0x0A) { break }
        }
        defer { buf.resetBytes(in: 0..<buf.count) }
        guard let nl = buf.firstIndex(of: 0x0A),
              let obj = try? JSONDecoder().decode(JSONValue.self, from: buf[..<nl]).object else {
            throw VaultError.message("the keyholder gave no answer")
        }
        return obj
    }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hexString s: String) {
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        self = out
    }
}
