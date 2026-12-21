import CryptoKit
import Foundation

public struct AuditEntry: Codable, Equatable {
    public var seq: Int
    public var ts: Date
    public var actor: String
    public var action: String
    public var result: String
    public var keys: [String]?
    public var destination: String?
    public var detail: String?
    public var prev: String
    public var mac: String
}

/// Append-only log of every save, use, push, denial and approval. Each line carries an HMAC
/// (keyed by the master key) over its content and the previous line's HMAC, so editing,
/// deleting or reordering lines is detected by `verify()`. It never holds a value.
public final class AuditLog {
    struct Head: Codable { var seq: Int; var mac: String }

    private(set) var url: URL
    private var headURL: URL { url.appendingPathExtension("head") }
    let key: SymmetricKey
    let cipher: StoreCipher
    private let lock = NSLock()
    private var lastMac = "genesis"
    private var lastSeq = 0

    public init(url: URL = VaultPaths.audit, cipher: StoreCipher) {
        self.url = url
        self.cipher = cipher
        self.key = cipher.auditKey
        if let tail = Self.readEntries(url).last {
            lastMac = tail.mac
            lastSeq = tail.seq
        }
    }

    /// The sealed head (last seq + mac) catches lines cut off the end of the log.
    private func writeHead() {
        guard let plain = try? JSONEncoder.vault.encode(Head(seq: lastSeq, mac: lastMac)),
              let sealed = try? cipher.seal(plain) else { return }
        try? sealed.write(to: headURL, options: [.atomic])
        chmod(headURL.path, 0o600)
    }

    private func readHead() -> Head? {
        guard let blob = try? Data(contentsOf: headURL), let plain = try? cipher.open(blob) else { return nil }
        return try? JSONDecoder.vault.decode(Head.self, from: plain)
    }

    /// Was the log at `url` written under this key? (Its sealed head opens.)
    static func belongs(_ url: URL, to cipher: StoreCipher) -> Bool {
        guard let blob = try? Data(contentsOf: url.appendingPathExtension("head")) else { return false }
        return (try? cipher.open(blob)) != nil
    }

    /// The log goes on in another place, for a restore that changes the key: what was still running then is
    /// logged there, under the old key, and never in the new log.
    func move(to new: URL) {
        lock.lock(); defer { lock.unlock() }
        Self.moveFiles(from: url, to: new)
        url = new
    }

    static func moveFiles(from old: URL, to new: URL) {
        for ext in ["", ".head"] { try? FileManager.default.moveItem(atPath: old.path + ext, toPath: new.path + ext) }
    }

    static func readEntries(_ url: URL) -> [AuditEntry] {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        return text.split(separator: "\n").compactMap {
            try? JSONDecoder.vault.decode(AuditEntry.self, from: Data($0.utf8))
        }
    }

    func mac(for e: AuditEntry) -> String {
        var copy = e
        copy.mac = ""
        let body = (try? JSONEncoder.vault.encode(copy)) ?? Data()
        let m = HMAC<SHA256>.authenticationCode(for: body, using: key)
        return Data(m).map { String(format: "%02x", $0) }.joined()
    }

    @discardableResult
    public func record(actor: String, action: String, result: String, keys: [String]? = nil,
                       destination: String? = nil, detail: String? = nil) -> AuditEntry {
        lock.lock(); defer { lock.unlock() }
        var e = AuditEntry(seq: lastSeq + 1, ts: Date(), actor: actor, action: action, result: result,
                           keys: keys, destination: destination, detail: detail, prev: lastMac, mac: "")
        e.mac = mac(for: e)
        if var line = try? JSONEncoder.vault.encode(e) {
            line.append(0x0a)
            if !FileManager.default.fileExists(atPath: url.path) {
                FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
            }
            if let h = try? FileHandle(forWritingTo: url) {
                h.seekToEndOfFile()
                h.write(line)
                try? h.close()
            }
        }
        lastMac = e.mac
        lastSeq = e.seq
        writeHead()
        return e
    }

    public func tail(_ n: Int) -> [AuditEntry] {
        Array(Self.readEntries(url).suffix(n))
    }

    /// Every entry at or after `date` (a time window, so a busy hour can't push entries out of it).
    public func since(_ date: Date) -> [AuditEntry] {
        let all = Self.readEntries(url)
        guard let first = all.lastIndex(where: { $0.ts < date }) else { return all }
        return Array(all[(first + 1)...])
    }

    /// Returns nil when the chain is intact, else a description of the first break.
    public func verify() -> String? {
        let head = readHead()
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            if let h = head, h.seq > 0 { return "the log is missing (it had \(h.seq) entries)" }
            return nil
        }
        var prev = "genesis"
        var expectSeq = 1
        for (i, raw) in text.split(separator: "\n").enumerated() {
            guard let e = try? JSONDecoder.vault.decode(AuditEntry.self, from: Data(raw.utf8)) else {
                return "line \(i + 1) is not a valid entry"
            }
            if e.seq != expectSeq { return "line \(i + 1): expected entry #\(expectSeq), found #\(e.seq) (a line was removed or reordered)" }
            if e.prev != prev { return "entry #\(e.seq) does not follow the entry before it" }
            if mac(for: e) != e.mac { return "entry #\(e.seq) was edited" }
            prev = e.mac
            expectSeq += 1
        }
        let count = expectSeq - 1
        guard let h = head else {
            return count > 0 ? "the sealed head marker is missing or was altered" : nil
        }
        if h.seq != count || h.mac != prev {
            return "the log ends at entry #\(count) but the sealed head says #\(h.seq) (entries were cut off the end)"
        }
        return nil
    }
}
