import CryptoKit
import Foundation
import VaultCore

let vaultVersion = "1.0"

/// Opens the master key and store, and serves the socket. Shared by the menu-bar app and the
/// headless test mode.
final class VaultEngine {
    enum State {
        case unlocking
        case ready
        case needsRestore(String)
        case failed(String)
    }

    private(set) var state: State = .failed("not started")
    private(set) var broker: Broker?
    private(set) var master: SymmetricKey?
    private var server: SocketServer?
    private var lockFD: Int32 = -1
    private let children = RunChildren()
    private var leftovers = 0
    let keySource: MasterKeySource

    /// Once the keyholder is installed it is the only way to the key: Vault.app itself never reads
    /// the Keychain then (except Repair, which the owner starts from the menu).
    init() {
        if KeyholderMasterKey.installed {
            keySource = KeyholderMasterKey()
        } else {
            keySource = Self.directSource
        }
    }

    static var directSource: MasterKeySource {
        VaultPaths.isTest ? FileMasterKey(url: VaultPaths.testMasterKeyFile) : KeychainMasterKey()
    }

    var usesKeyholder: Bool { keySource is KeyholderMasterKey }

    /// One Vault per user: a second copy exits instead of fighting over the socket.
    func acquireLock() -> Bool {
        try? VaultPaths.ensureRoot()
        lockFD = Darwin.open(VaultPaths.lock.path, O_CREAT | O_RDWR, 0o600)
        guard lockFD >= 0 else { return false }
        return flock(lockFD, LOCK_EX | LOCK_NB) == 0
    }

    /// The socket comes up at once (answering "waiting" while locked); the key is opened on a
    /// background queue, because after an update macOS asks the owner for their login password before
    /// it lets the new build into the Keychain, and that dialog may sit unanswered for a while.
    func start(host: BrokerHost, completion: @escaping () -> Void = {}) {
        state = .unlocking
        try? VaultPaths.ensureRoot()
        startServer(nil)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            // If the last Vault was killed, its commands may still hold keys, and their files are still there.
            leftovers = children.stopLeftovers()
            for f in (try? FileManager.default.contentsOfDirectory(at: VaultPaths.runFiles, includingPropertiesForKeys: nil)) ?? [] {
                try? FileManager.default.removeItem(at: f)
            }
            do {
                let storeExists = FileManager.default.fileExists(atPath: VaultPaths.store.path)
                var key = try keySource.load()
                if key == nil {
                    if storeExists {
                        state = .needsRestore("The store exists but its master key is not in the Keychain. Restore it with your recovery code (Vault menu → Restore).")
                        DispatchQueue.main.async(execute: completion)
                        return
                    }
                    if let kh = keySource as? KeyholderMasterKey {
                        key = try kh.create()
                    } else {
                        let fresh = SymmetricKey(size: .bits256)
                        try keySource.save(fresh)
                        key = fresh
                    }
                }
                open(master: key!, host: host)
            } catch {
                var why: String? = "\(error)"
                if usesKeyholder {
                    host.securityAlert("Vault could not open its keys: \(error)")
                    // Test mode only: the throwaway home can ask for the menu's Repair at start.
                    if VaultPaths.isTest, FileManager.default.fileExists(atPath: VaultPaths.root.appendingPathComponent("repair-now").path) {
                        do { try repair(host: host); why = nil } catch { why = "repair: \(error)" }
                    }
                }
                if let why { state = .failed(why) }
            }
            DispatchQueue.main.async(execute: completion)
        }
    }

    /// Repair, started by the owner from the menu when the keyholder refuses (e.g. the approved-builds
    /// list was altered): read the Keychain item directly (macOS asks for the Mac login password),
    /// confirm with Touch ID, and approve the running build.
    func repair(host: BrokerHost) throws {
        guard let me = CodeIdentity.ofSelf() else { throw VaultError.message("could not read this build's signature") }
        guard let key = try Self.directSource.load() else { throw VaultError.message("the Keychain has no Vault key; use Restore with your recovery code") }
        let cipher = StoreCipher(master: key)
        if FileManager.default.fileExists(atPath: VaultPaths.store.path) {
            _ = try VaultStore.openBackup(VaultPaths.store, cipher: cipher)
        }
        guard host.authenticateOwner(reason: "Repair Vault: let this build open your keys — \(Releases.describe(me))") else {
            throw VaultError.message("not confirmed with Touch ID")
        }
        var builds: [ApprovedBuild] = []
        let before = Releases.load(key: cipher.approvedBuildsKey)
        if case .ok(let b) = before { builds = b.filter { $0.cdhash != me.cdhash } }
        builds.append(ApprovedBuild(cdhash: me.cdhash, commit: me.commit, build: me.build, approvedBy: "owner (Mac, Touch ID, repair)"))
        try Releases.save(builds, key: cipher.approvedBuildsKey)
        server?.stop()
        open(master: key, host: host)
        broker?.audit.record(actor: "owner", action: "release-repair", result: "ok",
                             detail: "approved \(Releases.describe(me))\(before == .altered ? "; the list had been altered outside Vault and was replaced" : "")")
    }

    private func open(master key: SymmetricKey, host: BrokerHost) {
        do {
            let cipher = StoreCipher(master: key)
            // A request may still be running on the broker before this one: it saves nothing more, and with the same
            // key it goes on in the same log (two writers would break the chain).
            broker?.store.close()
            let sameKey = master == key
            let store = try VaultStore(cipher: cipher)
            let audit = (sameKey ? broker?.audit : nil) ?? AuditLog(cipher: cipher)
            let b = Broker(store: store, audit: audit, version: vaultVersion, children: children)
            b.host = host
            broker = b
            master = key
            state = .ready
            audit.record(actor: "vault", action: "start", result: "ok", detail: "version \(vaultVersion), \(keySource.label)"
                + (leftovers > 0 ? "; stopped \(leftovers) command(s) left running by a Vault that was killed" : ""))
            leftovers = 0
            startServer(b)
        } catch {
            state = .failed("\(error)")
        }
    }

    /// Restore with the recovery code (see Restore). Returns what came back, for the owner.
    @discardableResult
    func restore(code: String, backup: URL?, host: BrokerHost) throws -> String {
        let key = try RecoveryCode.decode(code)
        let plan = try Restore.plan(code: key, backup: backup, source: keySource)
        // From here the keys change: nothing may use or log with the old ones meanwhile.
        server?.stop()
        children.stopAll(quitting: false)
        broker?.store.close()
        do { try plan.carryOut(source: keySource, log: broker?.audit) } catch {
            broker?.store.reopen()
            startServer(broker)
            throw error
        }
        if !usesKeyholder, let me = CodeIdentity.ofSelf() {
            // Direct mode (no keyholder yet): the owner approved this restore with Touch ID and the
            // recovery code, so record this build for when the keyholder is installed.
            try? Releases.save([ApprovedBuild(cdhash: me.cdhash, commit: me.commit, build: me.build, approvedBy: "restore with recovery code")],
                               key: StoreCipher(master: key).approvedBuildsKey)
        }
        open(master: key, host: host)
        guard case .ready = state else { throw VaultError.message("the keys were put back, but Vault could not open them") }
        broker?.audit.record(actor: "owner", action: "restore", result: "ok", detail: plan.summary)
        return plan.summary
    }

    private func startServer(_ broker: Broker?) {
        server?.stop()
        let s = SocketServer(path: VaultPaths.socket.path) { [weak self] conn in
            if let b = broker {
                b.handle(conn)
            } else {
                _ = conn.receive(Request.self)
                let why: String
                switch self?.state {
                case .unlocking?: why = (self?.usesKeyholder ?? false)
                    ? "Vault is opening its keys. Try again in a minute."
                    : "Vault is waiting for the owner to let it into the Keychain (a password dialog on the Mac, after an update). Try again in a minute."
                case .needsRestore(let m)?: why = m
                case .failed(let m)?: why = "Vault could not open its store: \(m)"
                default: why = "Vault is starting"
                }
                _ = conn.send(Response.fail(why))
            }
        }
        do {
            try s.start()
            server = s
        } catch {
            state = .failed("could not open the socket: \(error)")
        }
    }

    /// Quitting: commands started by `vault run` hold keys, so they stop with Vault.
    func stop() {
        server?.stop()
        let n = children.count
        children.stopAll()
        if n > 0 {
            usleep(200_000)   // the finished runs write their own log lines and answer their callers
            broker?.audit.record(actor: "vault", action: "stop", result: "ok", detail: "stopped \(n) running command(s)")
        }
    }

    private var signalSources: [DispatchSourceSignal] = []

    /// SIGTERM (launchd, logging out) and SIGINT go through `stop` first, then end the process the
    /// usual way, so launchd still sees a signal and not a normal quit. The handler is an empty
    /// function rather than "ignore": a child would inherit "ignore" and never stop.
    func stopOnSignals() {
        for sig in [SIGTERM, SIGINT] {
            signal(sig) { _ in }
            let s = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            s.setEventHandler { [self] in
                stop()
                signal(sig, SIG_DFL)
                kill(getpid(), sig)
            }
            s.resume()
            signalSources.append(s)
        }
    }

    var recoveryCode: String? { master.map(RecoveryCode.encode) }
}
