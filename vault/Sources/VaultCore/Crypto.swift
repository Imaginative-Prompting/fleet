import CryptoKit
import Foundation
import Security

public enum VaultError: Error, CustomStringConvertible {
    case message(String)
    case denied(String)
    case notFound(String)
    case corrupt(String)

    public var description: String {
        switch self {
        case .message(let m): return m
        case .denied(let m): return "denied: \(m)"
        case .notFound(let m): return "not found: \(m)"
        case .corrupt(let m): return "store problem: \(m)"
        }
    }
}

/// Where the master key lives.
public protocol MasterKeySource {
    func load() throws -> SymmetricKey?
    func save(_ key: SymmetricKey) throws
    /// Restore only: the recovered key takes the place of the one a first install made.
    func replace(_ key: SymmetricKey) throws
    var label: String { get }
}

/// The real one: a single generic-password item in the login keychain, created by Vault.app.
/// Its access list trusts only the build of Vault.app that created it, so any other program
/// (including `/usr/bin/security`) gets a system password dialog instead of the value.
public final class KeychainMasterKey: MasterKeySource {
    public static let service = "com.imaginative-prompting.vault.master-key"
    public static let account = "vault"
    public let label = "Keychain item \(KeychainMasterKey.service)"

    public init() {}

    public func load() throws -> SymmetricKey? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else {
            throw VaultError.message("could not open the Vault master key in the Keychain (OSStatus \(status))")
        }
        guard data.count == 32 else { throw VaultError.corrupt("master key has the wrong length") }
        // Not renamed in place: changing the item's attributes could raise a second macOS dialog.
        return SymmetricKey(data: data)
    }

    /// What macOS shows in its dialog ("… stored in '<label>' …"). It must read as a request for
    /// the Mac login password, never as "type a Vault key" (nobody has one to type).
    public static let label = "Vault — unlock with your Mac login password"
    static let itemDescription = "Vault.app's encryption key. macOS asks for your normal login password after a Vault update; you never type this key."

    public func save(_ key: SymmetricKey) throws {
        let data = key.withUnsafeBytes { Data($0) }
        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrLabel as String: Self.label,
            kSecAttrDescription as String: Self.itemDescription,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            if status == errSecDuplicateItem {
                throw VaultError.message("a Vault master key already exists in the Keychain; refusing to overwrite it")
            }
            throw VaultError.message("could not save the Vault master key to the Keychain (OSStatus \(status))")
        }
    }

    /// Only the value changes, in one step: the item, its label and who may open it stay.
    public func replace(_ key: SymmetricKey) throws {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
        ]
        let status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: key.withUnsafeBytes { Data($0) }] as CFDictionary)
        guard status == errSecSuccess else {
            throw VaultError.message("could not replace the Vault master key in the Keychain (OSStatus \(status))")
        }
    }
}

/// Test mode only (`VAULT_TEST_HOME`): a plain file inside the throwaway folder.
public final class FileMasterKey: MasterKeySource {
    let url: URL
    public var label: String { "test key file \(url.path)" }
    public init(url: URL) { self.url = url }

    public func load() throws -> SymmetricKey? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let d = try Data(contentsOf: url)
        guard d.count == 32 else { throw VaultError.corrupt("test key has the wrong length") }
        return SymmetricKey(data: d)
    }

    public func save(_ key: SymmetricKey) throws {
        let d = key.withUnsafeBytes { Data($0) }
        try d.write(to: url, options: [.atomic])
        chmod(url.path, 0o600)
    }

    public func replace(_ key: SymmetricKey) throws { try save(key) }
}

/// Seals the store and derives the sub-keys used for fingerprints and the audit chain.
public struct StoreCipher {
    public static let magic = Data("VAULT1\n".utf8)
    static let aad = Data("vault-store-v1".utf8)

    let key: SymmetricKey
    public let fingerprintKey: SymmetricKey
    public let auditKey: SymmetricKey
    /// Seals the list of Vault builds allowed to open the key (see Releases).
    public let approvedBuildsKey: SymmetricKey

    public init(master: SymmetricKey) {
        key = master
        fingerprintKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, info: Data("vault-fingerprint-v1".utf8), outputByteCount: 32)
        auditKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, info: Data("vault-audit-v1".utf8), outputByteCount: 32)
        approvedBuildsKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, info: Data("vault-approved-builds-v1".utf8), outputByteCount: 32)
    }

    public func seal(_ plaintext: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: Self.aad)
        guard let combined = box.combined else { throw VaultError.message("sealing failed") }
        return Self.magic + combined
    }

    public func open(_ blob: Data) throws -> Data {
        guard blob.starts(with: Self.magic) else { throw VaultError.corrupt("not a Vault store file") }
        let body = blob.dropFirst(Self.magic.count)
        do {
            let box = try AES.GCM.SealedBox(combined: body)
            return try AES.GCM.open(box, using: key, authenticating: Self.aad)
        } catch {
            throw VaultError.corrupt("the store did not open with this master key (wrong key, or the file was changed)")
        }
    }

    public func fingerprint(_ value: String) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(value.utf8), using: fingerprintKey)
        return Data(mac).prefix(6).map { String(format: "%02x", $0) }.joined()
    }
}

public enum Random {
    public static func bytes(_ n: Int) -> Data {
        var d = Data(count: n)
        let status = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return d
    }

    public static func id(_ prefix: String) -> String {
        prefix + "-" + bytes(5).map { String(format: "%02x", $0) }.joined()
    }
}

/// The recovery code: the master key in Crockford base32, in groups of four, plus a 4-character
/// check so a typo is caught before anything is tried.
public enum RecoveryCode {
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public static func encode(_ key: SymmetricKey) -> String {
        let data = key.withUnsafeBytes { Data($0) }
        let check = Data(SHA256.hash(data: data)).prefix(3)
        let chars = base32(data + check)
        return stride(from: 0, to: chars.count, by: 4).map { i in
            String(chars[i..<min(i + 4, chars.count)])
        }.joined(separator: "-")
    }

    public static func decode(_ code: String) throws -> SymmetricKey {
        let cleaned = code.uppercased().filter { !"- \n\t".contains($0) }
            .map { c -> Character in c == "O" ? "0" : (c == "I" || c == "L") ? "1" : c }
        var bits = 0, acc = 0
        var out = Data()
        for c in cleaned {
            guard let v = alphabet.firstIndex(of: c) else { throw VaultError.message("the recovery code has a character that is not in it") }
            acc = (acc << 5) | v
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((acc >> bits) & 0xff))
            }
        }
        guard out.count >= 35 else { throw VaultError.message("the recovery code is too short") }
        let key = out.prefix(32), check = out.dropFirst(32).prefix(3)
        guard Data(SHA256.hash(data: key)).prefix(3) == check else {
            throw VaultError.message("the recovery code's check does not match (a typo?)")
        }
        return SymmetricKey(data: key)
    }

    static func base32(_ data: Data) -> [Character] {
        var out: [Character] = []
        var acc = 0, bits = 0
        for b in data {
            acc = (acc << 8) | Int(b)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[(acc >> bits) & 31])
            }
        }
        if bits > 0 { out.append(alphabet[(acc << (5 - bits)) & 31]) }
        return out
    }
}
