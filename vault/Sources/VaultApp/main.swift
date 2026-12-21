import AppKit
import Foundation
import VaultCore

setvbuf(stdout, nil, _IOLBF, 0)

if VaultPaths.isTest {
    // Headless test mode: no menu bar, no Touch ID, no real clipboard (see TestHost).
    let engine = VaultEngine()
    guard engine.acquireLock() else {
        print("vault-test: another instance holds \(VaultPaths.lock.path)")
        exit(1)
    }
    let host = TestHost()
    engine.start(host: host) {
        // Test mode only: the throwaway home can hold a recovery code to restore with at start
        // (what the owner does from the menu on a new Mac), confirmed by the test "Touch ID" file.
        let codeFile = VaultPaths.root.appendingPathComponent("restore-code")
        if let code = try? String(contentsOf: codeFile, encoding: .utf8) {
            if host.authenticateOwner(reason: "Restore Vault from a recovery code") {
                do { try engine.restore(code: code.trimmingCharacters(in: .whitespacesAndNewlines), backup: nil, host: host) }
                catch { print("vault-test: restore failed: \(error)") }
            } else { print("vault-test: restore not confirmed") }
        }
        host.broker = engine.broker
        switch engine.state {
        case .ready: print("vault-test: ready at \(VaultPaths.socket.path)")
        case .unlocking: print("vault-test: still unlocking")
        case .needsRestore(let m): print("vault-test: needs restore: \(m)")
        case .failed(let m): print("vault-test: failed: \(m)")
        }
    }
    engine.stopOnSignals()
    RunLoop.main.run()
} else {
    let app = NSApplication.shared
    let delegate = AppHost()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    app.run()
}
