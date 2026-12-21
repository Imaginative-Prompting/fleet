import CryptoKit
import Foundation

/// Restoring with the recovery code: on a new Mac, after the Keychain item was lost, or back to an older backup.
///
/// On a new Mac the install has already made a fresh key, so the recovered one must take its place in the
/// Keychain; otherwise the keys would open now and never again after the next start. `plan` only reads, and
/// `carryOut` either finishes or leaves everything as it was.
public struct Restore {
    public struct Places {
        public var store: URL, history: URL, backups: URL, audit: URL
        public init(store: URL = VaultPaths.store, history: URL = VaultPaths.history,
                    backups: URL = VaultPaths.backups, audit: URL = VaultPaths.audit) {
            self.store = store
            self.history = history
            self.backups = backups
            self.audit = audit
        }
    }

    public let key: SymmetricKey
    /// The file the keys come from.
    public let from: URL
    public let keyCount: Int
    /// Keys saved in this Vault that the restored ones replace. They are kept in `history`.
    public let setAsideCount: Int
    /// The Keychain holds another key now (a new Mac's first install made one).
    public let replacesKey: Bool

    let sealed: Data
    let hadKey: Bool
    let present: StoreData?
    let places: Places

    /// Finds what the code opens: the file named, else the store in place, else the newest backup. Changes nothing.
    public static func plan(code key: SymmetricKey, backup: URL?, source: MasterKeySource, places: Places = Places()) throws -> Restore {
        let cipher = StoreCipher(master: key)
        let from = try find(backup, cipher: cipher, places: places)
        let data = try VaultStore.openBackup(from, cipher: cipher)
        let now = try source.load()
        let replaces = now != nil && now != key
        var present: StoreData?
        if from.path != places.store.path, let now { present = try? VaultStore.openBackup(places.store, cipher: StoreCipher(master: now)) }
        return Restore(key: key, from: from, keyCount: data.keys.count, setAsideCount: present?.keys.count ?? 0, replacesKey: replaces,
                       sealed: try Data(contentsOf: from), hadKey: now != nil, present: present, places: places)
    }

    static func find(_ named: URL?, cipher: StoreCipher, places: Places) throws -> URL {
        func opens(_ f: URL) -> Bool { (try? VaultStore.openBackup(f, cipher: cipher)) != nil }
        if let named {
            guard FileManager.default.fileExists(atPath: named.path) else { throw VaultError.message("there is no file \(named.path)") }
            guard opens(named) else { throw VaultError.message("this code doesn't open \(named.lastPathComponent). Check the code, or choose another backup.") }
            return named
        }
        if opens(places.store) { return places.store }
        if let newest = VaultStore.backupFiles(in: places.backups).first(where: opens) { return newest }
        throw VaultError.message("this code opens neither the keys on this Mac nor a backup in \(places.backups.path). Check the code, or choose the backup file.")
    }

    /// `log`: the one Vault is writing now, if its keys were open. Close the open store first.
    public func carryOut(source: MasterKeySource, log: AuditLog? = nil) throws {
        let fm = FileManager.default
        let stamp = Int(Date().timeIntervalSince1970)
        let before = try? Data(contentsOf: places.store)
        if from.path != places.store.path {
            if let before {
                // Sealed again with the recovered key, so the one code the owner keeps opens it too.
                let kept = try present.map { try StoreCipher(master: key).seal(JSONEncoder.vault.encode($0)) } ?? before
                try fm.createDirectory(at: places.history, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                try VaultStore.put(kept, at: places.history.appendingPathComponent("store-before-restore-\(stamp).vault"))
            }
            try VaultStore.put(sealed, at: places.store)
        }
        do {
            if !hadKey { try source.save(key) } else if replacesKey { try source.replace(key) }
        } catch {
            if let before { try? VaultStore.put(before, at: places.store) } else { try? fm.removeItem(at: places.store) }
            throw error
        }
        if fm.fileExists(atPath: places.audit.path), !AuditLog.belongs(places.audit, to: StoreCipher(master: key)) {
            // The log is sealed with the key it was written under: the old one is kept, and a new one starts.
            try? fm.createDirectory(at: places.history, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let kept = places.history.appendingPathComponent("audit-before-restore-\(stamp).jsonl")
            if let log { log.move(to: kept) } else { AuditLog.moveFiles(from: places.audit, to: kept) }
        }
    }

    /// "12 keys from store-2026-01-15.vault; the 2 keys that were here are kept in Vault's history".
    public var summary: String {
        func n(_ c: Int) -> String { "\(c) key\(c == 1 ? "" : "s")" }
        return "\(n(keyCount)) from \(from.path == places.store.path ? "this Mac" : from.lastPathComponent)"
            + (setAsideCount > 0 ? "; the \(n(setAsideCount)) that \(setAsideCount == 1 ? "was" : "were") here \(setAsideCount == 1 ? "is" : "are") kept in Vault's history folder" : "")
    }
}
