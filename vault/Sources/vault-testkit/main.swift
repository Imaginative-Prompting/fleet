import AppKit
import CryptoKit
import Darwin
import Foundation
import Security
import VaultCore

// Test helper for scripts/e2e.sh. Never installed. Never prints a value.
//   vault-testkit pb-write            stdin → the private TEST pasteboard (never the real clipboard)
//   vault-testkit pb-empty            exit 0 if the test pasteboard holds no string
//   vault-testkit fake-host NAME ROLE -- cmd …
//                                     run cmd under a process that looks exactly like a Fleet
//                                     session host (argv `… -m fleetd.pty_host --name NAME`),
//                                     registered in $VAULT_TEST_HOME/fleet/sessions/NAME.json
//   vault-testkit keychain-probe SERVICE ACCOUNT
//                                     try to read a Keychain item with user interaction OFF;
//                                     prints only the OSStatus (and a length if it ever succeeds)
//   vault-testkit gen-hex N           N random hex chars (for fake test keys), to stdout
//   vault-testkit keyholder-ask       ask the installed keyholder for the master key exactly as
//                                     Vault.app does (sign this binary as com.imaginative-prompting.vault
//                                     to pose as an unapproved build). Prints only the answer's
//                                     ok/error/note; if a key ever came back it is wiped, not printed.

let args = CommandLine.arguments
func fail(_ s: String) -> Never { FileHandle.standardError.write(Data((s + "\n").utf8)); exit(2) }

// Fake Fleet host mode: argv is [x, -m, fleetd.pty_host, --name, NAME, --role, ROLE, --, cmd…]
if args.count > 6, args[1] == "-m", args[2] == "fleetd.pty_host" {
    guard let ni = args.firstIndex(of: "--name"), let dd = args.firstIndex(of: "--"), ni + 1 < args.count else { fail("bad fake-host argv") }
    let name = args[ni + 1]
    let role = args.firstIndex(of: "--role").map { args[$0 + 1] } ?? "worker"
    let cmd = Array(args[(dd + 1)...])
    guard VaultPaths.isTest else { fail("fake-host only runs in test mode") }
    let dir = VaultPaths.fleetSessions
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let rec: [String: Any] = ["name": name, "cli": "test", "role": role, "host_pid": Int(getpid()), "managed": true]
    if let d = try? JSONSerialization.data(withJSONObject: rec) {
        try? d.write(to: dir.appendingPathComponent(name + ".json"))
    }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    p.arguments = cmd
    do { try p.run() } catch { fail("could not run \(cmd): \(error)") }
    p.waitUntilExit()
    exit(p.terminationStatus)
}

guard args.count >= 2 else { fail("usage: see source") }
switch args[1] {
case "pb-write":
    let d = FileHandle.standardInput.readDataToEndOfFile()
    let pb = NSPasteboard(name: NSPasteboard.Name(VaultPaths.testPasteboard))
    pb.clearContents()
    pb.setString(String(decoding: d, as: UTF8.self), forType: .string)
case "pb-empty":
    let pb = NSPasteboard(name: NSPasteboard.Name(VaultPaths.testPasteboard))
    exit((pb.string(forType: .string) ?? "").isEmpty ? 0 : 1)
case "fake-host":
    guard args.count >= 5, let dd = args.firstIndex(of: "--") else { fail("usage: fake-host NAME ROLE -- cmd …") }
    let self_ = ServerCheck.ownExecutable() ?? args[0]
    var newArgv = ["python3", "-m", "fleetd.pty_host", "--name", args[2], "--role", args[3], "--"]
    newArgv += Array(args[(dd + 1)...])
    let cargs = newArgv.map { strdup($0) } + [nil]
    execv(self_, cargs)
    fail("execv failed: \(errno)")
case "outside":
    // Run cmd truly outside Fleet: double-fork so it is re-parented to launchd (pid 1), with its
    // output and exit status passed back over pipes.
    guard let dd = args.firstIndex(of: "--"), dd + 1 < args.count else { fail("usage: outside -- cmd …") }
    let cmd = Array(args[(dd + 1)...])
    var outP: [Int32] = [0, 0], errP: [Int32] = [0, 0], stP: [Int32] = [0, 0]
    pipe(&outP); pipe(&errP); pipe(&stP)
    typealias ForkFn = @convention(c) () -> pid_t
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "fork") else { fail("no fork") }
    let forkFn = unsafeBitCast(sym, to: ForkFn.self)
    let cargs = (["/usr/bin/env"] + cmd).map { strdup($0) } + [nil]   // before forking: no malloc in the child
    let pid = forkFn()
    if pid == 0 {
        setsid()
        if forkFn() != 0 { _exit(0) }
        // Grandchild: its parent has exited, so launchd adopts it.
        for _ in 0..<50 where getppid() != 1 { usleep(10_000) }
        dup2(outP[1], 1); dup2(errP[1], 2)
        close(outP[0]); close(errP[0]); close(stP[0])
        var spawned: pid_t = 0
        var status: Int32 = 127
        if posix_spawn(&spawned, "/usr/bin/env", nil, nil, cargs, environ) == 0 {
            waitpid(spawned, &status, 0)
            status = (status & 0x7f) == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
        }
        var b = UInt8(truncatingIfNeeded: status)
        write(stP[1], &b, 1)
        _exit(0)
    }
    close(outP[1]); close(errP[1]); close(stP[1])
    var st: Int32 = 0
    waitpid(pid, &st, 0)
    let group = DispatchGroup()
    for (src, dst) in [(outP[0], Int32(1)), (errP[0], Int32(2))] {
        group.enter()
        Thread {
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = read(src, &buf, buf.count)
                if n <= 0 { break }
                _ = write(dst, buf, n)
            }
            group.leave()
        }.start()
    }
    var code: UInt8 = 1
    _ = read(stP[0], &code, 1)
    group.wait()
    exit(Int32(code))
case "outside-exec":
    // Like `outside`, but the re-parented process BECOMES the command (exec), so the command itself
    // is launchd's direct child with exactly these arguments. Output is relayed; exit status is not.
    guard let dd = args.firstIndex(of: "--"), dd + 1 < args.count else { fail("usage: outside-exec -- cmd …") }
    let cmd = Array(args[(dd + 1)...])
    var outP: [Int32] = [0, 0], errP: [Int32] = [0, 0]
    pipe(&outP); pipe(&errP)
    typealias ForkFn = @convention(c) () -> pid_t
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "fork") else { fail("no fork") }
    let forkFn = unsafeBitCast(sym, to: ForkFn.self)
    let cargs = (["/usr/bin/env"] + cmd).map { strdup($0) } + [nil]
    let pid = forkFn()
    if pid == 0 {
        setsid()
        if forkFn() != 0 { _exit(0) }
        for _ in 0..<50 where getppid() != 1 { usleep(10_000) }
        dup2(outP[1], 1); dup2(errP[1], 2)
        close(outP[0]); close(errP[0])
        execv("/usr/bin/env", cargs)
        _exit(127)
    }
    close(outP[1]); close(errP[1])
    var st: Int32 = 0
    waitpid(pid, &st, 0)
    let group = DispatchGroup()
    for (src, dst) in [(outP[0], Int32(1)), (errP[0], Int32(2))] {
        group.enter()
        Thread {
            var buf = [UInt8](repeating: 0, count: 65536)
            while true { let n = read(src, &buf, buf.count); if n <= 0 { break }; _ = write(dst, buf, n) }
            group.leave()
        }.start()
    }
    group.wait()
case "webauthn-keygen":
    // A software P-256 "phone" for tests: private key PEM to a file, public SPKI PEM to stdout.
    guard args.count == 3 else { fail("usage: webauthn-keygen <private-key-file>") }
    let k = P256.Signing.PrivateKey()
    try? k.pemRepresentation.write(toFile: args[2], atomically: true, encoding: .utf8)
    chmod(args[2], 0o600)
    print(k.publicKey.pemRepresentation)
case "webauthn-sign":
    // Sign an approval challenge (the `vault approval-challenge --json` reply on stdin) the way the
    // iPhone does: clientDataJSON + authenticatorData(rpIdHash, UP|UV, counter) + ES256 DER.
    guard args.count >= 6 else { fail("usage: webauthn-sign <private-key-file> <rpId> <origin> <credentialId> [flags]") }
    guard let pem = try? String(contentsOfFile: args[2], encoding: .utf8), let key = try? P256.Signing.PrivateKey(pemRepresentation: pem),
          let reply = try? JSONSerialization.jsonObject(with: FileHandle.standardInput.readDataToEndOfFile()) as? [String: Any],
          let ch = (reply["data"] as? [String: Any]) ?? reply as [String: Any]? else { fail("bad input") }
    let flags = UInt8(args.count > 6 ? (Int(args[6]) ?? 5) : 5)
    let cd: [String: Any] = ["type": "webauthn.get", "challenge": ch["challenge"] as? String ?? "", "origin": args[4], "crossOrigin": false]
    let cdj = try! JSONSerialization.data(withJSONObject: cd)
    var auth = Data(SHA256.hash(data: Data(args[3].utf8)))
    auth.append(flags)
    auth.append(contentsOf: [0, 0, 0, 0])
    var signed = auth
    signed.append(Data(SHA256.hash(data: cdj)))
    let sig = try! key.signature(for: signed).derRepresentation
    func b64(_ d: Data) -> String { d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").trimmingCharacters(in: CharacterSet(charactersIn: "=")) }
    let proof: [String: Any] = ["version": 1, "action": ch["action"] as? String ?? "approve", "approvalId": ch["id"] as? String ?? "",
                                "summarySha256": ch["summarySha256"] as? String ?? "", "nonce": ch["nonce"] as? String ?? "",
                                "credentialId": args[5], "clientDataJSON": b64(cdj), "authenticatorData": b64(auth), "signature": b64(sig)]
    print(String(data: try! JSONSerialization.data(withJSONObject: proof), encoding: .utf8)!)
case "keychain-probe":
    guard args.count == 4 else { fail("usage: keychain-probe SERVICE ACCOUNT") }
    SecKeychainSetUserInteractionAllowed(false)
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: args[2],
        kSecAttrAccount as String: args[3], kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var out: CFTypeRef?
    let st = SecItemCopyMatching(q as CFDictionary, &out)
    let msg = (SecCopyErrorMessageString(st, nil) as String?) ?? ""
    if st == errSecSuccess, let d = out as? Data {
        print("status 0 READ SUCCEEDED (length \(d.count))")
    } else {
        print("status \(st) \(msg)")
    }
case "gen-hex":
    let n = Int(args.count > 2 ? args[2] : "32") ?? 32
    print(Random.bytes((n + 1) / 2).map { String(format: "%02x", $0) }.joined().prefix(n))
case "recovery-code":
    // The recovery code of a THROWAWAY test key (test-master.key in a test home), for e2e only.
    guard args.count > 2, args[2].hasSuffix("/test-master.key"), let d = FileManager.default.contents(atPath: args[2]), d.count == 32 else {
        fail("usage: recovery-code <test home>/test-master.key")
    }
    print(RecoveryCode.encode(SymmetricKey(data: d)))
case "keyholder-ask":
    var r = (try? KeyholderMasterKey.exchange(binary: VaultPaths.keyholder, request: ["op": .string("get")])) ?? ["ok": .bool(false), "error": .string("no answer")]
    let gotKey = r["key"] != nil
    r["key"] = nil
    print("ok=\(r["ok"]?.bool ?? false) key=\(gotKey ? "RETURNED (wiped, not shown)" : "none") error=\(r["error"]?.string ?? "-") note=\(r["note"]?.string ?? "-")")
    exit(gotKey ? 3 : 0)
default:
    fail("unknown command \(args[1])")
}
