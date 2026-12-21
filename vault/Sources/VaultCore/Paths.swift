import Foundation

/// Where Vault keeps things. The real locations come from the password database (not `$HOME`),
/// so an environment variable cannot move the real store. `VAULT_TEST_HOME` moves *everything*
/// (store, key file, socket, Fleet records, backups) to a throwaway folder; in that mode Vault
/// never touches the Keychain or the real store.
public enum VaultPaths {
    public static let testHomeEnv = "VAULT_TEST_HOME"

    public static var testHome: URL? {
        guard let raw = ProcessInfo.processInfo.environment[testHomeEnv], !raw.isEmpty else { return nil }
        return URL(fileURLWithPath: raw, isDirectory: true)
    }

    public static var isTest: Bool { testHome != nil }

    /// Test mode's private clipboard: one per test home, so tests can run side by side.
    public static var testPasteboard: String { "com.imaginative-prompting.vault.test." + (testHome?.lastPathComponent ?? "none") }

    /// Home folder from the user database, ignoring `$HOME`.
    public static var userHome: URL {
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        }
        return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
    }

    public static var root: URL {
        if let t = testHome { return t }
        return userHome.appendingPathComponent("Library/Application Support/Vault", isDirectory: true)
    }

    public static var socket: URL { root.appendingPathComponent("vault.sock") }
    public static var store: URL { root.appendingPathComponent("store.vault") }
    public static var audit: URL { root.appendingPathComponent("audit.jsonl") }
    public static var history: URL { root.appendingPathComponent("history", isDirectory: true) }
    public static var lock: URL { root.appendingPathComponent("vault.lock") }
    public static var testMasterKeyFile: URL { root.appendingPathComponent("test-master.key") }
    /// Commands `vault run` has running now: pid and start time only (see RunChildren).
    public static var running: URL { root.appendingPathComponent("running.json") }
    /// Documents handed to a running command as files, one folder per run, deleted when it ends.
    public static var runFiles: URL { root.appendingPathComponent("run", isDirectory: true) }
    /// Vault builds allowed to open the master key, sealed (see Releases).
    public static var approvedBuilds: URL { root.appendingPathComponent("approved-builds.json") }
    /// The keyholder: the one small program the Keychain item trusts. Installed once, outside the
    /// app bundle, so app updates never change it (scripts/install-keyholder.sh).
    public static var keyholder: URL { root.appendingPathComponent("keyholder/vault-keyholder") }

    /// Fleet's per-session records (`host_pid`, `child_pid`, …).
    public static var fleetSessions: URL {
        if let t = testHome { return t.appendingPathComponent("fleet/sessions", isDirectory: true) }
        return userHome.appendingPathComponent(".ip-fleet/sessions", isDirectory: true)
    }

    /// Encrypted backups. iCloud Drive when present, so a dead Mac does not take them along.
    public static var backups: URL {
        if let t = testHome { return t.appendingPathComponent("backups", isDirectory: true) }
        let icloud = userHome.appendingPathComponent("Library/Mobile Documents/com~apple~CloudDocs", isDirectory: true)
        if FileManager.default.fileExists(atPath: icloud.path) {
            return icloud.appendingPathComponent("Vault Backups", isDirectory: true)
        }
        return root.appendingPathComponent("backups", isDirectory: true)
    }

    public static func ensureRoot() throws {
        let fm = FileManager.default
        for dir in [root, history, runFiles] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            chmod(dir.path, 0o700)
        }
    }
}
