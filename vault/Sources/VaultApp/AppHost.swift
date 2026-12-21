import AppKit
import LocalAuthentication
import VaultCore

/// The menu-bar app: hotkey, save panel, armed capture, approvals, and the owner-only actions
/// (copy, view, recovery kit, restore) that exist only here, behind Touch ID, never on the socket.
final class AppHost: NSObject, NSApplicationDelegate, BrokerHost, NSMenuDelegate {
    let engine = VaultEngine()
    var statusItem: NSStatusItem!
    var hotKey: HotKey?
    var altHotKey: HotKey?
    var captureTimer: Timer?
    var watch = ClipboardWatch(changeCount: 0)
    var openPanels: [NSObject] = []
    var shownSummaries: [String: String] = [:]
    var approvalPanels: [String: FormPanel] = [:]
    var clearTimer: Timer?
    weak var backupField: NSTextField?
    var dueTimer: Timer?
    var lastDueNotice: Date?

    var broker: Broker? { engine.broker }

    // MARK: lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard engine.acquireLock() else {
            NSLog("Vault is already running")
            exit(0)
        }
        NSApp.mainMenu = Shortcuts.menu()
        Focus.follow()
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.image = NSImage(systemSymbolName: "key.horizontal.fill", accessibilityDescription: "Vault")
        statusItem.button?.imagePosition = .imageLeading
        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu
        hotKey = HotKey(keyCode: HotKey.saveKeyCode, modifiers: HotKey.saveModifiers) { [weak self] in self?.saveClipboard() }
        altHotKey = HotKey(keyCode: HotKey.saveKeyCode, modifiers: HotKey.altSaveModifiers, id: 2) { [weak self] in self?.saveClipboard() }
        if hotKey == nil { HUD.show("Vault", "Could not register ⌃⌥⌘V (another app has it). Use the menu.", warning: true) }
        refreshBadge()
        engine.stopOnSignals()
        engine.start(host: self) { [weak self] in
            guard let self else { return }
            refreshBadge()
            if case .needsRestore(let m) = engine.state { HUD.show("Vault needs restoring", m, seconds: 8, warning: true) }
            if case .failed(let m) = engine.state { HUD.show("Vault could not start", m, seconds: 10, warning: true) }
            checkDue()
            if let pending = broker?.pendingApprovals(), !pending.isEmpty { approvalsChanged(pending) }
        }
        dueTimer = Timer.scheduledTimer(withTimeInterval: 6 * 3600, repeats: true) { [weak self] _ in self?.checkDue() }
    }

    func applicationWillTerminate(_ notification: Notification) { engine.stop() }

    // MARK: BrokerHost

    /// Nothing is approved unread: macOS's prompt shows a short request whole, a long one is shown whole here first.
    func authenticateOwner(reason: String) -> Bool {
        if reason.count > Broker.promptLimit, !Thread.isMainThread, !readFirst(reason) { return false }
        return touchID(reason)
    }

    private func readFirst(_ text: String) -> Bool {
        let closed = DispatchSemaphore(value: 0)
        var goOn = false
        onMain {
            let f = FormPanel(title: "Allow this?", intro: text, reading: true, rows: [], okTitle: "Continue…", cancelTitle: "Don't allow")
            f.onOK = { goOn = true }
            f.onClose = { [weak self, weak f] in
                if let f { self?.drop(f) }
                closed.signal()
            }
            keep(f)
            f.show()
        }
        closed.wait()
        return goOn
    }

    private func touchID(_ reason: String) -> Bool {
        let ctx = LAContext()
        ctx.localizedCancelTitle = "Don't allow"
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return false }
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: Broker.promptText(reason)) { success, _ in
            ok = success
            sem.signal()
        }
        if Thread.isMainThread {
            while sem.wait(timeout: .now()) == .timedOut { RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.05)) }
        } else {
            sem.wait()
        }
        return ok
    }

    func onMain<T>(_ body: () -> T) -> T {
        Thread.isMainThread ? body() : DispatchQueue.main.sync(execute: body)
    }

    func readClipboard() -> ClipboardRead? {
        onMain {
            let pb = NSPasteboard.general
            guard let s = pb.string(forType: .string) else { return nil }
            return ClipboardRead(value: s, changeCount: pb.changeCount)
        }
    }

    func clearClipboard(ifUnchangedSince changeCount: Int) {
        onMain {
            let pb = NSPasteboard.general
            if pb.changeCount == changeCount { pb.clearContents() }
        }
    }

    func notify(title: String, body: String) {
        DispatchQueue.main.async { HUD.show(title, body) }
    }

    func securityAlert(_ text: String) {
        DispatchQueue.main.async { HUD.show("Vault security alert", text, seconds: 10, warning: true) }
    }

    func approvalsChanged(_ pending: [Approval]) {
        DispatchQueue.main.async { [self] in
            refreshBadge()
            let ids = Set(pending.map(\.id))
            // Decided elsewhere (the phone, the terminal): close its panel.
            for (id, panel) in approvalPanels where !ids.contains(id) {
                panel.panel.close()
                approvalPanels[id] = nil
            }
            for ap in pending {
                if let shown = shownSummaries[ap.id], shown == ap.summary { continue }
                // New, or a batch that grew: show the whole current list.
                approvalPanels[ap.id]?.panel.close()
                shownSummaries[ap.id] = ap.summary
                showApproval(ap)
            }
        }
    }

    func openURL(_ url: URL) {
        DispatchQueue.main.async { NSWorkspace.shared.open(url) }
    }

    func captureChanged(_ arm: CaptureArm?) {
        // The starting point is taken now, not when the main thread gets to it, so a copy made
        // right after arming is never mistaken for the old clipboard.
        let base = NSPasteboard.general.changeCount
        DispatchQueue.main.async { [self] in
            captureTimer?.invalidate()
            captureTimer = nil
            refreshBadge()
            guard arm != nil else { return }
            watch = ClipboardWatch(changeCount: base)
            captureTimer = Timer.scheduledTimer(withTimeInterval: 0.35, repeats: true) { [weak self] _ in self?.pollCapture() }
        }
    }

    func pollCapture() {
        guard let b = broker else { return }
        let pb = NSPasteboard.general
        let count = pb.changeCount
        guard let s = watch.next(changeCount: count, text: { pb.string(forType: .string) }) else {
            if b.capture == nil { captureChanged(nil) }
            return
        }
        let read = ClipboardRead(value: s, changeCount: count)
        DispatchQueue.global().async { _ = b.offerCapture(read) }
    }

    // MARK: badge and menu

    func refreshBadge() {
        guard let b = broker else {
            statusItem.button?.title = " !"
            return
        }
        let pending = b.pendingApprovals().count
        let armed = b.capture != nil
        var t = ""
        if armed { t += " ◉" }
        if pending > 0 { t += " \(pending)" }
        statusItem.button?.title = t
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func item(_ title: String, _ sel: Selector?, key: String = "", obj: Any? = nil) -> NSMenuItem {
            let i = NSMenuItem(title: title, action: sel, keyEquivalent: key)
            i.target = self
            i.representedObject = obj
            return i
        }
        guard let b = broker else {
            switch engine.state {
            case .unlocking: menu.addItem(item("Opening the Keychain… (answer the password dialog: Always Allow)", nil))
            case .needsRestore(let m): menu.addItem(item(m, nil))
            case .failed(let m):
                menu.addItem(item("Vault could not start: \(m)", nil))
                if engine.usesKeyholder { menu.addItem(item("Repair (Mac password, then Touch ID)…", #selector(repair))) }
            default: break
            }
            menu.addItem(item("Restore with Recovery Code…", #selector(restore)))
            menu.addItem(.separator())
            menu.addItem(item("Quit Vault", #selector(quit)))
            return
        }
        let names = b.keyNames
        let header = item("Vault — \(names.count) key\(names.count == 1 ? "" : "s")\(VaultPaths.isTest ? " (TEST)" : "")", nil)
        menu.addItem(header)
        menu.addItem(.separator())
        let save = item("Save Clipboard to Vault…", #selector(saveClipboard), key: "v")
        save.keyEquivalentModifierMask = [.control, .option, .command]
        menu.addItem(save)
        menu.addItem(item("Mint a Key…", #selector(mintKey)))
        if let a = b.capture {
            menu.addItem(item("Waiting for you to copy \(a.name) — Cancel", #selector(disarm)))
        }
        let pending = b.pendingApprovals()
        if !pending.isEmpty {
            menu.addItem(.separator())
            menu.addItem(item("Waiting for your approval:", nil))
            for ap in pending { menu.addItem(item("  \(ap.summary) — \(ap.requestedBy)", #selector(reviewApproval(_:)), obj: ap.id)) }
        }
        let due = b.dueKeys(within: 14)
        if !due.isEmpty {
            menu.addItem(.separator())
            menu.addItem(item("Due for rotation:", nil))
            for k in due { menu.addItem(item("  Rotate \(k.name)…", #selector(rotateKey(_:)), obj: k.name)) }
        }
        menu.addItem(.separator())
        menu.addItem(item("Copy a Key to the Clipboard…", #selector(copyKey)))
        menu.addItem(item("View a Document…", #selector(viewDocument)))
        menu.addItem(item("Recovery Kit…", #selector(recoveryKit)))
        menu.addItem(item("Restore with Recovery Code…", #selector(restore)))
        menu.addItem(.separator())
        menu.addItem(item("Quit Vault", #selector(quit)))
    }

    func keep(_ o: NSObject) { openPanels.append(o) }
    func drop(_ o: NSObject) { openPanels.removeAll { $0 === o } }

    // MARK: save (⌃⌥⌘V)

    @objc func saveClipboard() {
        guard let b = broker else { HUD.show("Vault is not ready", "Open the Vault menu.", warning: true); return }
        let pb = NSPasteboard.general
        guard let raw = pb.string(forType: .string), !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            HUD.show("Nothing to save", "The clipboard is empty. Copy the key, then press ⌃⌥⌘V.", warning: true)
            return
        }
        let count = pb.changeCount
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lines = trimmed.split(whereSeparator: \.isNewline).count
        let kind = lines > 1 ? nil : Providers.detect(trimmed)
        let existing = Set(b.keyNames)
        // A session announced this key (vault expect): start with its exact name and say who asked.
        let expected = b.nextExpectation()
        var start = SaveDefaults.suggest(envName: kind?.envName, value: lines > 1 ? "" : trimmed, lastProject: b.lastProject, existing: existing)
        var defaultName: String? = kind == nil ? nil : start.name
        var notice: String?
        if let e = expected, let (p, n) = Naming.split(e.name, defaultProject: nil) {
            start.project = p
            defaultName = n
            notice = "Requested by \(e.requestedBy): \(e.name)"
            if let m = SaveDefaults.mismatch(expected: e, value: trimmed, detected: kind) { notice! += "\n⚠︎ " + m }
        }
        let c = SavePanelController(detected: kind, hint: lines > 1 ? nil : Providers.hint(for: trimmed, kind: kind),
                                    length: trimmed.count, lines: lines, projects: b.projects, project: start.project,
                                    existing: existing, existingInfo: b.keySummaries, defaultName: defaultName, notice: notice,
                                    candidates: lines > 1 ? [] : Providers.candidates(trimmed))
        var value: String? = raw
        c.onSave = { name, docKind, purpose, agent, replace in
            guard let v = value else { return }
            value = nil
            DispatchQueue.global().async {
                do {
                    let r = try b.save(SaveSpec(name: name, value: v, kindId: docKind == "token" ? kind?.id : nil, purpose: purpose,
                                                agentUse: agent, docKind: docKind, source: "clipboard (⌃⌥⌘V)", addedBy: "owner", replace: replace))
                    self.clearClipboard(ifUnchangedSince: count)
                    if let e = expected, e.name == r.meta.name { b.fulfil(e) }
                    self.notify(title: r.outcome == "replaced" ? "Rotated — clipboard wiped" : "Saved — clipboard wiped", body: r.meta.name)
                } catch {
                    DispatchQueue.main.async { HUD.show("Not saved", "\(error)", seconds: 6, warning: true) }
                }
            }
        }
        c.onClose = { [weak self, weak c] in
            value = nil
            if let c { self?.drop(c) }
        }
        keep(c)
        c.show()
    }

    // MARK: mint / rotate

    @objc func mintKey() {
        guard let b = broker else { return }
        let kinds = Providers.all.filter { $0.mintURL.hasPrefix("https") }
        let popup = NSPopUpButton()
        popup.addItems(withTitles: kinds.map { "\($0.provider): \($0.displayName)" })
        let project = UI.combo(b.projects, value: b.lastProject)
        let name = UI.field("ENV_NAME", value: kinds.first?.envName ?? "")
        popup.target = self
        let f = FormPanel(title: "Mint a key", intro: "Vault opens the provider's page in your browser. Copy the new key there; Vault saves it under this name by itself and wipes the clipboard.",
                          rows: [("Provider", popup), ("Project", project), ("Name", name)], okTitle: "Open page")
        let observer = NotificationCenter.default.addObserver(forName: NSMenu.didSendActionNotification, object: popup.menu, queue: .main) { _ in
            name.stringValue = kinds[popup.indexOfSelectedItem].envName
        }
        f.onOK = {
            let k = kinds[popup.indexOfSelectedItem]
            let full = "\(project.stringValue)/\(name.stringValue)"
            DispatchQueue.global().async {
                let r = b.armFromMenu(kindId: k.id, name: full)
                if !r.ok { self.notify(title: "Not armed", body: r.error ?? "") }
            }
        }
        f.onClose = { [weak self, weak f] in
            NotificationCenter.default.removeObserver(observer)
            if let f { self?.drop(f) }
        }
        keep(f)
        f.show()
    }

    @objc func rotateKey(_ sender: NSMenuItem) {
        guard let b = broker, let name = sender.representedObject as? String else { return }
        DispatchQueue.global().async {
            let r = b.rotateFromMenu(name: name)
            self.notify(title: r.ok ? "Rotating \(name)" : "Could not rotate", body: r.ok ? "Copy the new key in the page Vault opened." : (r.error ?? ""))
        }
    }

    @objc func disarm() {
        broker?.cancelArm()
        refreshBadge()
    }

    // MARK: approvals

    func showApproval(_ ap: Approval) {
        let phone = broker?.phonePaired != true ? "" : Broker.phoneAllowed(kind: ap.kind) ? " You can also decide it on your iPhone (Fleet Deck, Face ID)." : " This one can't be decided from the phone."
        let f = FormPanel(title: "Approve?", intro: "\(ap.summary)\n\nAsked by \(ap.requestedBy). Approving asks for Touch ID or your Mac password; Later leaves it waiting.\(phone)",
                          reading: true, rows: [], okTitle: "Approve…", extraTitle: "Deny", cancelTitle: "Later")
        f.onOK = { [weak self] in self?.decide(ap.id, approve: true) }
        f.onExtra = { [weak self] in self?.decide(ap.id, approve: false) }
        f.onClose = { [weak self, weak f] in
            if let f { self?.drop(f) }
            if self?.approvalPanels[ap.id] === f { self?.approvalPanels[ap.id] = nil }
        }
        keep(f)
        approvalPanels[ap.id] = f
        f.show()
    }

    @objc func reviewApproval(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String, let ap = broker?.pendingApprovals().first(where: { $0.id == id }) else { return }
        showApproval(ap)
    }

    func decide(_ id: String, approve: Bool) {
        guard let b = broker, b.pendingApprovals().contains(where: { $0.id == id }) else { return }
        DispatchQueue.global().async { [self] in
            if approve {
                guard let current = b.pendingApprovals().first(where: { $0.id == id }),
                      touchID(current.summary) else { return }   // the panel just showed it whole
                // If more lines joined while Touch ID was up, ask again rather than approve unseen text.
                guard b.pendingApprovals().first(where: { $0.id == id })?.summary == current.summary else {
                    notify(title: "More was added — review again", body: current.summary); return
                }
            }
            let r = b.decide(approvalId: id, approve: approve, by: approve ? "owner (Vault menu, Touch ID)" : "owner")
            let carried = r.data?["carriedOut"]?.bool ?? r.ok
            notify(title: !r.ok ? "Not decided" : !approve ? "Denied" : carried ? "Approved — done" : "Approved — but it didn't go through",
                   body: r.ok ? (r.message ?? id) : (r.error ?? ""))
        }
    }

    // MARK: owner-only: copy, view, recovery, restore

    func chooseKey(title: String, intro: String, names: [String], okTitle: String, then: @escaping (String) -> Void) {
        let box = UI.combo(names, value: nil)
        let f = FormPanel(title: title, intro: intro, rows: [("Key", box)], okTitle: okTitle)
        f.onOK = { then(box.stringValue) }
        f.onClose = { [weak self, weak f] in if let f { self?.drop(f) } }
        keep(f)
        f.show()
    }

    @objc func copyKey() {
        guard let b = broker else { return }
        let names = b.keyNames.filter { b.meta($0)?.kind == "token" }
        chooseKey(title: "Copy a key to the clipboard", intro: "For pasting into a dashboard. Touch ID first; the clipboard is wiped after 30 seconds. (Agents can read the clipboard while it is there.)",
                  names: names, okTitle: "Copy…") { name in
            DispatchQueue.global().async { [self] in
                guard authenticateOwner(reason: "Copy \(name) to the clipboard for 30 seconds"),
                      let (v, _) = b.revealForOwnerUI(name: name, purpose: "copy-to-clipboard") else { return }
                DispatchQueue.main.async { [self] in
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.declareTypes([.string, NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"),
                                     NSPasteboard.PasteboardType("org.nspasteboard.TransientType")], owner: nil)
                    pb.setString(v, forType: .string)
                    pb.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                    pb.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
                    let c = pb.changeCount
                    clearTimer?.invalidate()
                    clearTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: false) { _ in
                        if NSPasteboard.general.changeCount == c { NSPasteboard.general.clearContents() }
                    }
                    HUD.show("Copied \(name)", "Paste it now. The clipboard is wiped in 30 seconds.")
                }
            }
        }
    }

    @objc func viewDocument() {
        guard let b = broker else { return }
        chooseKey(title: "View a document", intro: "Recovery codes, service-account files, private keys. Touch ID first.",
                  names: b.keyNames, okTitle: "View…") { name in
            DispatchQueue.global().async { [self] in
                guard authenticateOwner(reason: "Show \(name) on screen"),
                      let (v, meta) = b.revealForOwnerUI(name: name, purpose: "view") else { return }
                let text = meta.encoding == "base64" ? "(binary file, \(Data(base64Encoded: v)?.count ?? 0) bytes; not shown)" : v
                DispatchQueue.main.async { [self] in
                    let w = TextWindow(title: name, intro: "Screen sharing and screenshots cannot capture this window.", text: text, closeAfter: 90)
                    w.onClose = { [weak self, weak w] in if let w { self?.drop(w) } }
                    keep(w)
                    w.show()
                }
            }
        }
    }

    @objc func recoveryKit() {
        DispatchQueue.global().async { [self] in
            guard authenticateOwner(reason: "Show the Vault recovery code"), let code = engine.recoveryCode, let b = broker else { return }
            b.audit.record(actor: "owner (Vault menu, Touch ID)", action: "recovery-kit", result: "shown")
            DispatchQueue.main.async { [self] in
                let w = TextWindow(title: "Vault recovery code",
                                   intro: "Save this in Apple Passwords (or print it). With it, the encrypted backups in \(b.store.backupLocation) can be opened on a new Mac: install Vault, choose Restore with Recovery Code. Without it, nobody can open them.",
                                   text: code, closeAfter: 120, large: true)
                w.onClose = { [weak self, weak w] in if let w { self?.drop(w) } }
                keep(w)
                w.show()
            }
        }
    }

    @objc func repair() {
        DispatchQueue.global().async { [self] in
            do {
                try engine.repair(host: self)
                notify(title: "Vault repaired", body: "This build can open your keys again.")
                DispatchQueue.main.async { self.refreshBadge() }
            } catch {
                DispatchQueue.main.async { HUD.show("Repair failed", "\(error)", seconds: 8, warning: true) }
            }
        }
    }

    @objc func restore() {
        let code = UI.field("XXXX-XXXX-…")
        let path = UI.field("the newest it opens", minWidth: 180)
        let choose = NSButton(title: "Choose…", target: self, action: #selector(chooseBackup))
        choose.bezelStyle = .rounded
        backupField = path
        let here = broker?.keyNames.count ?? 0
        let f = FormPanel(title: "Restore Vault",
                          intro: "Paste the recovery code. Vault brings back the newest backup it opens, or the file you choose."
                              + (here > 0 ? " It takes the place of the \(here) key\(here == 1 ? "" : "s") here now, which Vault sets aside." : ""),
                          rows: [("Recovery code", code), ("Backup", UI.row([path, choose]))], okTitle: "Restore…")
        f.onOK = { [self] in
            let c = code.stringValue
            let p = path.stringValue.trimmingCharacters(in: .whitespaces)
            DispatchQueue.global().async { [self] in
                guard authenticateOwner(reason: "Restore Vault from a recovery code") else { return }
                do {
                    let what = try engine.restore(code: c, backup: p.isEmpty ? nil : URL(fileURLWithPath: (p as NSString).expandingTildeInPath), host: self)
                    DispatchQueue.main.async { HUD.show("Vault restored", what, seconds: 6) }
                    DispatchQueue.main.async { self.refreshBadge() }
                } catch {
                    DispatchQueue.main.async { HUD.show("Restore failed", "\(error)", seconds: 8, warning: true) }
                }
            }
        }
        f.onClose = { [weak self, weak f] in if let f { self?.drop(f) } }
        keep(f)
        f.show()
    }

    @objc func chooseBackup() {
        let p = NSOpenPanel()
        p.directoryURL = VaultPaths.backups
        p.message = "Choose a Vault backup (store-….vault)"
        p.level = .modalPanel
        if p.runModal() == .OK, let u = p.url { backupField?.stringValue = u.path }
    }

    func checkDue() {
        guard let b = broker else { return }
        let due = b.dueKeys(within: 7)
        guard !due.isEmpty else { return }
        if let last = lastDueNotice, Date().timeIntervalSince(last) < 20 * 3600 { return }
        lastDueNotice = Date()
        HUD.show("Keys due for rotation", due.map(\.name).prefix(4).joined(separator: ", ") + (due.count > 4 ? " …" : ""), seconds: 6)
    }

    @objc func quit() { NSApp.terminate(nil) }
}

