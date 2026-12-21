import Foundation

/// The sealed store on disk, with history and encrypted backups. All access goes through one
/// lock; every mutation is written (atomically) before it is visible.
public final class VaultStore {
    public let cipher: StoreCipher
    private var current: StoreData
    private let lock = NSRecursiveLock()
    private let url: URL
    private let historyDir: URL
    private let backupDir: URL
    public var historyLimit = 40
    public var backupDays = 45

    public init(cipher: StoreCipher, url: URL = VaultPaths.store, historyDir: URL = VaultPaths.history,
                backupDir: URL = VaultPaths.backups) throws {
        self.cipher = cipher
        self.url = url
        self.historyDir = historyDir
        self.backupDir = backupDir
        if FileManager.default.fileExists(atPath: url.path) {
            let blob = try Data(contentsOf: url)
            let plain = try cipher.open(blob)
            current = try JSONDecoder.vault.decode(StoreData.self, from: plain)
        } else {
            current = .empty()
            try write(current, keepHistory: false)
        }
    }

    public func read<T>(_ body: (StoreData) throws -> T) rethrows -> T {
        lock.lock(); defer { lock.unlock() }
        return try body(current)
    }

    private var closed = false

    /// Before the file changes hands (a restore): waits for a save under way, then refuses every later one. A request
    /// that was already running must not write the old keys over the restored ones.
    public func close() { lock.lock(); closed = true; lock.unlock() }
    /// The restore didn't happen after all.
    public func reopen() { lock.lock(); closed = false; lock.unlock() }

    @discardableResult
    public func mutate<T>(_ body: (inout StoreData) throws -> T) throws -> T {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { throw VaultError.message("Vault's keys were restored while this was running, so nothing was saved. Ask again.") }
        var copy = current
        let result = try body(&copy)
        if copy != current {
            try write(copy, keepHistory: true)
            current = copy
        }
        return result
    }

    private func write(_ data: StoreData, keepHistory: Bool) throws {
        let fm = FileManager.default
        let plain = try JSONEncoder.vault.encode(data)
        let sealed = try cipher.seal(plain)
        if keepHistory, fm.fileExists(atPath: url.path) {
            try? fm.createDirectory(at: historyDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let stamp = Self.stamp(Date())
            try? fm.copyItem(at: url, to: historyDir.appendingPathComponent("store-\(stamp).vault"))
            pruneHistory()
        }
        try Self.put(sealed, at: url)
        backup(sealed)
    }

    /// A sealed store takes a file's place in one step: the old file or the new one, never half of either.
    static func put(_ sealed: Data, at url: URL) throws {
        let tmp = url.deletingLastPathComponent().appendingPathComponent(".store-\(getpid())-\(UInt32.random(in: 0...UInt32.max)).tmp")
        try sealed.write(to: tmp, options: [.atomic])
        chmod(tmp.path, 0o600)
        if rename(tmp.path, url.path) != 0 {
            let why = errno
            try? FileManager.default.removeItem(at: tmp)
            throw VaultError.message("could not replace \(url.lastPathComponent) (errno \(why))")
        }
    }

    /// Two Vaults can share an iCloud folder (an old Mac and a new one, before its keys are restored), so each
    /// backup's name carries a mark of the key that sealed it: one never overwrites or prunes the other's.
    private var mark: String { String(cipher.fingerprint("vault backup name").prefix(6)) }

    private static func isBackup(_ name: String) -> Bool { name.hasPrefix("store-") && name.hasSuffix(".vault") }

    /// Every backup in the folder, whichever key sealed it, newest first.
    public static func backupFiles(in dir: URL) -> [URL] {
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).filter(isBackup)
        func changed(_ n: String) -> Date {
            (try? FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent(n).path))?[.modificationDate] as? Date ?? .distantPast
        }
        return names.map { (day: String($0.prefix(16)), at: changed($0), name: $0) }
            .sorted { ($0.day, $0.at) > ($1.day, $1.at) }.map { dir.appendingPathComponent($0.name) }
    }

    /// One ciphertext copy per day in the backup folder (iCloud Drive when present).
    private func backup(_ sealed: Data) {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: backupDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let day = String(Self.stamp(Date()).prefix(10))
            let target = backupDir.appendingPathComponent("store-\(day)-\(mark).vault")
            try sealed.write(to: target, options: [.atomic])
            chmod(target.path, 0o600)
            let files = try fm.contentsOfDirectory(atPath: backupDir.path).filter(Self.isBackup).sorted()
            let mine = files.filter { $0.hasSuffix("-\(mark).vault") }
            for f in mine.dropLast(backupDays) { try? fm.removeItem(at: backupDir.appendingPathComponent(f)) }
            // Backups from before names carried the mark: past their days, and only if this key opens them.
            let limit = "store-" + Self.stamp(Date().addingTimeInterval(-Double(backupDays) * 86_400)).prefix(10)
            for f in files where f.count == "store-2026-01-15.vault".count && f < limit {
                let old = backupDir.appendingPathComponent(f)
                if (try? Self.openBackup(old, cipher: cipher)) != nil { try? fm.removeItem(at: old) }
            }
        } catch {
            // A failed backup must never block a save; the status command reports backup age.
        }
    }

    public var lastBackup: Date? {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(atPath: backupDir.path) else { return nil }
        let mine = files.filter { $0.hasSuffix("-\(mark).vault") }
        return (mine.isEmpty ? files.filter { $0.count == "store-2026-01-15.vault".count } : mine).compactMap {
            (try? fm.attributesOfItem(atPath: backupDir.appendingPathComponent($0).path))?[.modificationDate] as? Date
        }.max()
    }

    public var backupLocation: String { backupDir.path }

    private func pruneHistory() {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(atPath: historyDir.path)
            .filter({ $0.hasPrefix("store-") }).sorted(), files.count > historyLimit else { return }
        for f in files.prefix(files.count - historyLimit) {
            try? fm.removeItem(at: historyDir.appendingPathComponent(f))
        }
    }

    static func stamp(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd'T'HH-mm-ss.SSS"
        return f.string(from: d)
    }

    /// Open a backup file with a given master key (restore / verification).
    public static func openBackup(_ url: URL, cipher: StoreCipher) throws -> StoreData {
        let plain = try cipher.open(try Data(contentsOf: url))
        return try JSONDecoder.vault.decode(StoreData.self, from: plain)
    }
}
