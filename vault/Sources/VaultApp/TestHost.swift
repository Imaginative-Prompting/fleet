import AppKit
import Foundation
import VaultCore

/// Headless host for `VAULT_TEST_HOME` runs: no menu bar, no Touch ID, no real clipboard.
/// - Owner confirmation: answers "yes" only while `<test home>/owner-approves` exists.
/// - Clipboard: a private named pasteboard, never the general one.
/// - Everything the owner would see goes to `<test home>/ui.log` (names only, like the real UI).
final class TestHost: BrokerHost {
    let pb = NSPasteboard(name: NSPasteboard.Name(VaultPaths.testPasteboard))
    let log = VaultPaths.root.appendingPathComponent("ui.log")
    weak var broker: Broker?
    var captureTimer: DispatchSourceTimer?
    var watch = ClipboardWatch(changeCount: 0)

    func write(_ line: String) {
        let l = "\(ISO8601DateFormatter().string(from: Date())) \(line)\n"
        if let h = try? FileHandle(forWritingTo: log) {
            h.seekToEndOfFile(); h.write(Data(l.utf8)); try? h.close()
        } else {
            try? l.write(to: log, atomically: true, encoding: .utf8)
        }
    }

    func authenticateOwner(reason: String) -> Bool {
        let yes = FileManager.default.fileExists(atPath: VaultPaths.root.appendingPathComponent("owner-approves").path)
        write("touch-id \(yes ? "approved" : "declined"): \(reason)")
        return yes
    }

    func readClipboard() -> ClipboardRead? {
        guard let s = pb.string(forType: .string) else { return nil }
        return ClipboardRead(value: s, changeCount: pb.changeCount)
    }

    func clearClipboard(ifUnchangedSince changeCount: Int) {
        if pb.changeCount == changeCount {
            pb.clearContents()
            write("clipboard wiped")
        } else {
            write("clipboard changed since read; left alone")
        }
    }

    func notify(title: String, body: String) { write("notify: \(title) — \(body)") }
    func securityAlert(_ text: String) { write("ALERT: \(text)") }
    func approvalsChanged(_ pending: [Approval]) { write("approvals pending: \(pending.map(\.id).joined(separator: ","))") }
    func openURL(_ url: URL) { write("open-url: \(url.absoluteString)") }

    func captureChanged(_ arm: CaptureArm?) {
        write(arm.map { "armed: \($0.name)" } ?? "disarmed")
        captureTimer?.cancel()
        captureTimer = nil
        guard arm != nil else { return }
        watch = ClipboardWatch(changeCount: pb.changeCount)
        let t = DispatchSource.makeTimerSource(queue: .global())
        t.schedule(deadline: .now() + 0.2, repeating: 0.2)
        t.setEventHandler { [weak self] in
            guard let self, let b = self.broker else { return }
            let c = self.pb.changeCount
            guard let s = self.watch.next(changeCount: c, text: { self.pb.string(forType: .string) }) else { return }
            if let msg = b.offerCapture(ClipboardRead(value: s, changeCount: c)) { self.write("captured: \(msg)") }
        }
        t.resume()
        captureTimer = t
    }
}
