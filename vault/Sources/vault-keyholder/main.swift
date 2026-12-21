import CryptoKit
import Foundation
import VaultCore

// vault-keyholder: the only program the Keychain item trusts. Vault.app starts it with one end of
// a socketpair as fd 3 and sends one request line; it answers one line and exits.
//
//   get     → the master key, only if the caller is Vault.app (identifier) and its live code hash
//             is on the sealed approved-builds list. Never adds anything to the list.
//   create  → first start with no key and no store: make the key, approve the caller.
//   save    → restore with the recovery code when the Keychain has no key: store it, approve the caller.
//   replace → restore on a Mac whose first install already made a key: only for an approved caller, and only
//             with a key that opens the store in place. Approves the caller under the new key.
//
// It reads no settings from its arguments; the environment is consulted only for the test switch
// (VAULT_TEST_HOME), which moves everything to a throwaway folder with a file key.

let fd: Int32 = 3

func answer(_ obj: [String: JSONValue]) -> Never {
    var line = (try? JSONEncoder().encode(JSONValue.object(obj))) ?? Data("{\"ok\":false}".utf8)
    line.append(0x0A)
    _ = line.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    line.resetBytes(in: 0..<line.count)
    exit(0)
}

func refuse(_ why: String, note: String? = nil) -> Never {
    var o: [String: JSONValue] = ["ok": .bool(false), "error": .string(why)]
    if let n = note { o["note"] = .string(n) }
    answer(o)
}

func give(_ key: SymmetricKey, note: String? = nil) -> Never {
    var o: [String: JSONValue] = ["ok": .bool(true), "key": .string(key.withUnsafeBytes { Data($0) }.base64EncodedString())]
    if let n = note { o["note"] = .string(n) }
    answer(o)
}

// fd 3 must be a socket handed to us by our caller.
var sb = stat()
guard fstat(fd, &sb) == 0, (sb.st_mode & S_IFMT) == S_IFSOCK else {
    FileHandle.standardError.write(Data("vault-keyholder is started by Vault.app, not by hand\n".utf8))
    exit(64)
}

var reqData = Data()
var chunk = [UInt8](repeating: 0, count: 1024)
while !reqData.contains(0x0A) && reqData.count < 8192 {
    let n = read(fd, &chunk, chunk.count)
    if n < 0 && errno == EINTR { continue }
    if n <= 0 { break }
    reqData.append(contentsOf: chunk[0..<n])
}
guard let nl = reqData.firstIndex(of: 0x0A),
      let req = try? JSONDecoder().decode(JSONValue.self, from: reqData[..<nl]).object,
      let op = req["op"]?.string else { refuse("unreadable request") }

let caller: CodeInfo
do { caller = try CodeIdentity.ofPeer(fd: fd) } catch { refuse("refused: \(error)") }
guard caller.identifier == Releases.appIdentifier else {
    refuse("refused: the program asking (\(caller.identifier), \(caller.path)) is not Vault")
}

let source: MasterKeySource = VaultPaths.isTest ? FileMasterKey(url: VaultPaths.testMasterKeyFile) : KeychainMasterKey()

func existingKey() -> SymmetricKey? {
    do { return try source.load() } catch { refuse("could not open the Keychain item: \(error)") }
}

/// Returns only if the caller is on the approved-builds list sealed with this key.
func requireApproved(_ key: SymmetricKey) {
    switch Releases.load(key: StoreCipher(master: key).approvedBuildsKey) {
    case .ok(let builds) where builds.contains(where: { $0.cdhash == caller.cdhash }):
        return
    case .ok, .missing:
        refuse("this Vault build is not approved to open your keys (\(Releases.describe(caller))). Approve it from the running Vault first: vault release request <path to Vault.app>")
    case .altered:
        refuse("the list of approved Vault builds was changed by something other than Vault, so it is ignored and no build can open the keys. Repair from the Vault menu (Mac password, then Touch ID).",
               note: "approved-builds list altered outside Vault")
    }
}

func givenKey() -> SymmetricKey {
    guard let b64 = req["key"]?.string, let d = Data(base64Encoded: b64), d.count == 32 else { refuse("no key given") }
    return SymmetricKey(data: d)
}

func opensStore(_ key: SymmetricKey) -> Bool { (try? VaultStore.openBackup(VaultPaths.store, cipher: StoreCipher(master: key))) != nil }

func approveCaller(_ how: String, key: SymmetricKey) throws {
    try Releases.save([ApprovedBuild(cdhash: caller.cdhash, commit: caller.commit, build: caller.build, approvedBy: how)],
                      key: StoreCipher(master: key).approvedBuildsKey)
}

switch op {
case "get":
    guard let key = existingKey() else { answer(["ok": .bool(true), "none": .bool(true)]) }
    requireApproved(key)
    give(key)

case "create":
    guard existingKey() == nil else { refuse("a master key already exists") }
    guard !FileManager.default.fileExists(atPath: VaultPaths.store.path) else {
        refuse("a store exists but the Keychain has no key: restore with your recovery code (Vault menu → Restore)")
    }
    let key = SymmetricKey(size: .bits256)
    do {
        try source.save(key)
        try approveCaller("first start", key: key)
    } catch { refuse("could not create the key: \(error)") }
    give(key)

case "save":
    let key = givenKey()
    guard existingKey() == nil else { refuse("a master key already exists; saving never overwrites one") }
    guard !FileManager.default.fileExists(atPath: VaultPaths.store.path) || opensStore(key) else { refuse("that key does not open the store; nothing was saved") }
    do {
        try source.save(key)
        try approveCaller("restore with recovery code", key: key)
    } catch { refuse("could not save the key: \(error)") }
    answer(["ok": .bool(true)])

case "replace":
    let key = givenKey()
    guard let now = existingKey() else { refuse("there is no master key to replace") }
    requireApproved(now)
    guard opensStore(key) else { refuse("that key does not open the store; nothing was replaced") }
    do { try source.replace(key) } catch { refuse("could not replace the key: \(error)") }
    do { try approveCaller("restore with recovery code", key: key) } catch {
        try? source.replace(now)
        refuse("could not write the list of approved builds, so the key was not replaced: \(error)")
    }
    answer(["ok": .bool(true)])

default:
    refuse("unknown request")
}
