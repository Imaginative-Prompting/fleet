import AppKit
import VaultCore

/// Small helpers to build plain AppKit forms in code.
enum UI {
    static func label(_ s: String, bold: Bool = false, size: CGFloat = 13, color: NSColor = .labelColor) -> NSTextField {
        let l = NSTextField(wrappingLabelWithString: s)
        l.font = bold ? .boldSystemFont(ofSize: size) : .systemFont(ofSize: size)
        l.textColor = color
        l.isSelectable = false
        return l
    }

    static func field(_ placeholder: String, value: String = "", minWidth: CGFloat = 300) -> NSTextField {
        let f = NSTextField(string: value)
        f.placeholderString = placeholder
        f.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        f.translatesAutoresizingMaskIntoConstraints = false
        f.widthAnchor.constraint(greaterThanOrEqualToConstant: minWidth).isActive = true
        return f
    }

    static func combo(_ items: [String], value: String?) -> NSComboBox {
        let c = NSComboBox()
        c.addItems(withObjectValues: items)
        c.completes = true
        c.stringValue = value ?? ""
        c.translatesAutoresizingMaskIntoConstraints = false
        c.widthAnchor.constraint(greaterThanOrEqualToConstant: 300).isActive = true
        return c
    }

    static func panel(title: String, content: NSView, width: CGFloat = 470) -> NSPanel {
        let p = NSPanel(contentRect: NSRect(x: 0, y: 0, width: width, height: 200),
                        styleMask: [.titled, .closable], backing: .buffered, defer: false)
        p.title = title
        p.isFloatingPanel = true
        p.level = .floating
        p.hidesOnDeactivate = false
        p.isReleasedWhenClosed = false
        let container = NSView()
        content.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(content)
        NSLayoutConstraint.activate([
            content.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            content.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            content.topAnchor.constraint(equalTo: container.topAnchor, constant: 18),
            content.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -18),
            container.widthAnchor.constraint(equalToConstant: width),
        ])
        p.contentView = container
        p.layoutIfNeeded()
        p.setContentSize(container.fittingSize)
        p.center()
        return p
    }

    static func stack(_ views: [NSView], spacing: CGFloat = 10) -> NSStackView {
        let s = NSStackView(views: views)
        s.orientation = .vertical
        s.alignment = .leading
        s.spacing = spacing
        return s
    }

    static func row(_ views: [NSView]) -> NSStackView {
        let s = NSStackView(views: views)
        s.orientation = .horizontal
        s.spacing = 8
        return s
    }

    static func grid(_ rows: [(String, NSView)]) -> NSGridView {
        let g = NSGridView(views: rows.map { name, view in
            let l = NSTextField(labelWithString: name)   // one line: the field gives way, not the label
            l.textColor = .secondaryLabelColor
            return [l, view]
        })
        g.column(at: 0).xPlacement = .trailing
        g.rowSpacing = 8
        g.columnSpacing = 10
        for i in 0..<g.numberOfRows { g.row(at: i).yPlacement = .center }
        return g
    }
}

/// A menu-bar app shows no menus of its own, but macOS looks there for ⌘C, ⌘V and ⌘W: without these, nobody
/// could paste a recovery code. No Quit: ⌘Q in a panel must not stop Vault.
enum Shortcuts {
    static func menu() -> NSMenu {
        let items: [(String, Selector, String)] = [
            ("Close", #selector(NSWindow.performClose(_:)), "w"), ("Undo", Selector(("undo:")), "z"), ("Redo", Selector(("redo:")), "Z"),
            ("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"),
            ("Select All", #selector(NSText.selectAll(_:)), "a"),
        ]
        let edit = NSMenu(title: "Edit")
        for (title, action, key) in items { edit.addItem(withTitle: title, action: action, keyEquivalent: key) }
        let main = NSMenu()
        main.addItem(withTitle: "Vault", action: nil, keyEquivalent: "").submenu = NSMenu(title: "Vault")
        main.addItem(withTitle: "Edit", action: nil, keyEquivalent: "").submenu = edit
        return main
    }
}

/// Vault's panels take the keyboard. When the last one closes, it goes back to the app the owner was in.
enum Focus {
    private static var before: NSRunningApplication?

    static func follow() {
        remember(NSWorkspace.shared.frontmostApplication)
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main) {
            remember($0.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)
        }
    }

    private static func remember(_ app: NSRunningApplication?) {
        if let app, app != .current, app.activationPolicy == .regular { before = app }
    }

    static func giveBack() {
        DispatchQueue.main.async {   // after the closing panel is gone, and any that replaced it is up
            guard NSApp.isActive, !NSApp.windows.contains(where: { $0.isVisible && $0.level == .floating }),
                  let app = before, !app.isTerminated else { return }
            NSApp.yieldActivation(to: app)
            app.activate()
        }
    }
}

/// A short confirmation that fades out. Never shows a value.
final class HUD {
    static var current: NSPanel?

    static func show(_ title: String, _ body: String, seconds: Double = 2.8, warning: Bool = false) {
        current?.orderOut(nil)
        let p = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 340, height: 64), styleMask: [.borderless, .nonactivatingPanel],
                        backing: .buffered, defer: false)
        p.level = .statusBar
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.collectionBehavior = [.canJoinAllSpaces, .transient]
        let fx = NSVisualEffectView(frame: p.contentRect(forFrameRect: p.frame))
        fx.material = .hudWindow
        fx.state = .active
        fx.wantsLayer = true
        fx.layer?.cornerRadius = 12
        let icon = NSImageView(image: NSImage(systemSymbolName: warning ? "exclamationmark.shield.fill" : "key.fill", accessibilityDescription: nil)!)
        icon.contentTintColor = warning ? .systemOrange : .systemTeal
        icon.symbolConfiguration = .init(pointSize: 20, weight: .semibold)
        let t = UI.label(title, bold: true)
        let b = UI.label(body, size: 12, color: .secondaryLabelColor)
        b.maximumNumberOfLines = 6
        b.preferredMaxLayoutWidth = 270
        let text = UI.stack([t, b], spacing: 2)
        let row = UI.row([icon, text])
        row.alignment = .centerY
        row.translatesAutoresizingMaskIntoConstraints = false
        fx.addSubview(row)
        NSLayoutConstraint.activate([
            row.leadingAnchor.constraint(equalTo: fx.leadingAnchor, constant: 14),
            row.trailingAnchor.constraint(lessThanOrEqualTo: fx.trailingAnchor, constant: -14),
            row.centerYAnchor.constraint(equalTo: fx.centerYAnchor),
            text.widthAnchor.constraint(lessThanOrEqualToConstant: 270),
        ])
        p.contentView = fx
        // As tall as its text: an alert or an error can take several lines.
        p.setContentSize(NSSize(width: 340, height: max(64, row.fittingSize.height + 24)))
        if let screen = NSScreen.main {
            let f = screen.visibleFrame
            p.setFrameOrigin(NSPoint(x: f.maxX - 360, y: f.maxY - 16 - p.frame.height))
        }
        p.orderFrontRegardless()
        current = p
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
            if current === p {
                NSAnimationContext.runAnimationGroup({ ctx in
                    ctx.duration = 0.35
                    p.animator().alphaValue = 0
                }, completionHandler: { p.orderOut(nil); if current === p { current = nil } })
            }
        }
    }
}

/// The ⌃⌥⌘V panel: shows what the clipboard holds (kind and hint only), name and project
/// prefilled; Return saves.
final class SavePanelController: NSObject, NSWindowDelegate {
    let panel: NSPanel
    let nameField: NSTextField
    let projectBox: NSComboBox
    let purposeField: NSTextField
    let agentCheck: NSButton
    let warning: NSTextField
    let saveButton: NSButton
    var onSave: ((String, String, String?, Bool, Bool) -> Void)?
    var onClose: (() -> Void)?
    let existing: Set<String>
    let docKind: String

    let suggest: NSPopUpButton?
    let suggestions: [ProviderKind]

    /// name → "Stripe secret key sk_…4ScX, added 2026-11-20", for the replace warning.
    let existingInfo: [String: String]

    init(detected: ProviderKind?, hint: String?, length: Int, lines: Int, projects: [String], project: String?, existing: Set<String>,
         existingInfo: [String: String] = [:], defaultName: String? = nil, notice: String? = nil, candidates: [ProviderKind] = []) {
        self.existing = existing
        self.existingInfo = existingInfo
        docKind = lines > 1 ? "document" : "token"
        let what: String
        if let d = detected {
            what = "\(d.displayName)\(hint.map { "  \($0)" } ?? "")"
        } else if lines > 1 {
            what = "A document (\(lines) lines) — a file, recovery codes or a private key"
        } else {
            what = "Unrecognised key, \(length) characters\(hint.map { "  \($0)" } ?? "")"
        }
        let header = UI.label("Save the clipboard to Vault", bold: true, size: 14)
        let detectedLabel = UI.label(what, color: .secondaryLabelColor)
        nameField = UI.field("ENV_NAME", value: defaultName ?? detected?.envName ?? (lines > 1 ? "DOCUMENT" : ""))
        projectBox = UI.combo(projects, value: project)
        purposeField = UI.field("what it's for (optional)", value: "")
        agentCheck = NSButton(checkboxWithTitle: "Agents may use it directly (vault run / vault http)", target: nil, action: nil)
        agentCheck.state = (detected?.agentUseDefault ?? false) && lines <= 1 ? .on : .off
        agentCheck.isEnabled = lines <= 1
        warning = UI.label("", size: 12, color: .systemOrange)
        warning.isHidden = true
        saveButton = NSButton(title: "Save", target: nil, action: nil)
        saveButton.keyEquivalent = "\r"
        saveButton.bezelStyle = .rounded
        let cancel = NSButton(title: "Cancel", target: nil, action: nil)
        cancel.keyEquivalent = "\u{1b}"
        cancel.bezelStyle = .rounded
        suggestions = detected == nil ? candidates : []
        var rows: [(String, NSView)] = [("Name", nameField), ("Project", projectBox), ("Purpose", purposeField)]
        if !suggestions.isEmpty {
            let p = NSPopUpButton()
            p.addItem(withTitle: "Could be… (pick to fill the name)")
            p.addItems(withTitles: suggestions.map { "\($0.displayName) → \($0.envName)" })
            rows.insert(("Looks like", p), at: 0)
            suggest = p
        } else {
            suggest = nil
        }
        let grid = UI.grid(rows)
        let buttons = UI.row([NSView(), cancel, saveButton])
        var parts: [NSView] = [header, detectedLabel]
        if let n = notice {
            parts.append(UI.label(n, size: 12, color: n.contains("⚠︎") ? .systemOrange : .systemBlue))
        }
        let content = UI.stack(parts + [grid, agentCheck, warning, buttons], spacing: 12)
        buttons.widthAnchor.constraint(equalTo: content.widthAnchor).isActive = true
        panel = UI.panel(title: "Vault", content: content)
        super.init()
        panel.delegate = self
        saveButton.target = self
        saveButton.action = #selector(save)
        suggest?.target = self
        suggest?.action = #selector(pickSuggestion)
        cancel.target = self
        cancel.action = #selector(cancelPressed)
        NotificationCenter.default.addObserver(self, selector: #selector(refresh), name: NSControl.textDidChangeNotification, object: nameField)
        NotificationCenter.default.addObserver(self, selector: #selector(refresh), name: NSComboBox.selectionDidChangeNotification, object: projectBox)
        NotificationCenter.default.addObserver(self, selector: #selector(refresh), name: NSControl.textDidChangeNotification, object: projectBox)
        refresh()
    }

    @objc func pickSuggestion() {
        guard let p = suggest, p.indexOfSelectedItem > 0 else { return }
        let k = suggestions[p.indexOfSelectedItem - 1]
        nameField.stringValue = k.envName
        agentCheck.state = k.agentUseDefault ? .on : .off
        refresh()
    }

    var fullName: String {
        let p = projectBox.stringValue.trimmingCharacters(in: .whitespaces)
        let n = nameField.stringValue.trimmingCharacters(in: .whitespaces)
        return n.contains("/") ? n : "\(p)/\(n)"
    }

    @objc func refresh() {
        DispatchQueue.main.async { [self] in
            let valid = Naming.split(fullName, defaultProject: nil) != nil
            if !valid {
                warning.stringValue = "Name: letters, digits and _ (like OPENROUTER_API_KEY). Project: lowercase, digits, -."
                warning.isHidden = false
                saveButton.isEnabled = false
            } else if existing.contains(fullName) {
                warning.stringValue = "\(fullName) ALREADY EXISTS\(existingInfo[fullName].map { " (\($0))" } ?? ""). Saving would replace it. Check the project and name."
                warning.isHidden = false
                saveButton.title = "Replace…"
                saveButton.keyEquivalent = ""          // Return never replaces a key
                saveButton.isEnabled = true
            } else {
                warning.isHidden = true
                saveButton.title = "Save"
                saveButton.keyEquivalent = "\r"
                saveButton.isEnabled = true
            }
            panel.setContentSize(panel.contentView!.fittingSize)
        }
    }

    func show() {
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        panel.makeFirstResponder(nameField.stringValue.isEmpty ? nameField : projectBox.stringValue.isEmpty ? projectBox : nameField)
    }

    @objc func save() {
        let replace = existing.contains(fullName)
        if replace {
            // A second, explicit yes, with Cancel as the default button.
            let a = NSAlert()
            a.alertStyle = .warning
            a.messageText = "Replace \(fullName)?"
            a.informativeText = "It already holds \(existingInfo[fullName] ?? "a key"). The new value takes its place everywhere it is pushed next; the old one is kept 14 days. If this is a different key, press Cancel and change the project or name."
            a.addButton(withTitle: "Cancel")
            a.addButton(withTitle: "Replace")
            guard a.runModal() == .alertSecondButtonReturn else { return }
        }
        onSave?(fullName, docKind, purposeField.stringValue.isEmpty ? nil : purposeField.stringValue, agentCheck.state == .on, replace)
        panel.close()
    }

    @objc func cancelPressed() { panel.close() }

    func windowWillClose(_ notification: Notification) {
        NotificationCenter.default.removeObserver(self)
        onClose?()
        Focus.giveBack()
    }
}

/// Generic "pick one and confirm" panel used by Mint, Copy, View and Rotate.
final class FormPanel: NSObject, NSWindowDelegate {
    let panel: NSPanel
    var onOK: (() -> Void)?
    var onExtra: (() -> Void)?
    var onClose: (() -> Void)?

    /// `reading`: the text is what the owner decides on, not a side note.
    init(title: String, intro: String, reading: Bool = false, rows: [(String, NSView)], okTitle: String, extraTitle: String? = nil, cancelTitle: String = "Cancel") {
        let ok = NSButton(title: okTitle, target: nil, action: nil)
        ok.keyEquivalent = "\r"
        ok.bezelStyle = .rounded
        let cancel = NSButton(title: cancelTitle, target: nil, action: nil)
        cancel.keyEquivalent = "\u{1b}"
        cancel.bezelStyle = .rounded
        var buttonViews: [NSView] = [NSView()]
        var extraButton: NSButton?
        if let extraTitle {
            let e = NSButton(title: extraTitle, target: nil, action: nil)
            e.bezelStyle = .rounded
            buttonViews.append(e)
            extraButton = e
        }
        buttonViews += [cancel, ok]
        let buttons = UI.row(buttonViews)
        var views: [NSView] = [UI.label(title, bold: true, size: 14)]
        if !intro.isEmpty { views.append(reading ? UI.label(intro, size: 13) : UI.label(intro, size: 12, color: .secondaryLabelColor)) }
        if !rows.isEmpty { views.append(UI.grid(rows)) }
        views.append(buttons)
        let content = UI.stack(views, spacing: 12)
        buttons.widthAnchor.constraint(equalTo: content.widthAnchor).isActive = true
        panel = UI.panel(title: "Vault", content: content)
        super.init()
        panel.delegate = self
        ok.target = self
        ok.action = #selector(okPressed)
        cancel.target = self
        cancel.action = #selector(cancelPressed)
        extraButton?.target = self
        extraButton?.action = #selector(extraPressed)
    }

    func show() {
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }

    @objc func okPressed() {
        onOK?()
        panel.close()
    }

    @objc func extraPressed() {
        onExtra?()
        panel.close()
    }

    @objc func cancelPressed() { panel.close() }
    func windowWillClose(_ notification: Notification) {
        onClose?()
        Focus.giveBack()
    }
}

/// A read-only text window that closes itself (document view, recovery code).
final class TextWindow: NSObject, NSWindowDelegate {
    let window: NSPanel
    let text: String
    var onClose: (() -> Void)?

    init(title: String, intro: String, text: String, closeAfter seconds: Double, large: Bool = false) {
        self.text = text
        let tv = NSTextView()
        tv.isEditable = false
        tv.isSelectable = true
        tv.font = .monospacedSystemFont(ofSize: large ? 17 : 12, weight: large ? .medium : .regular)
        tv.string = text
        tv.textContainerInset = NSSize(width: 8, height: 8)
        let scroll = NSScrollView()
        scroll.documentView = tv
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        tv.autoresizingMask = [.width]
        tv.isVerticallyResizable = true
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.heightAnchor.constraint(equalToConstant: large ? 120 : 320).isActive = true
        scroll.widthAnchor.constraint(equalToConstant: 560).isActive = true
        let note = UI.label("\(intro) This window closes by itself in \(Int(seconds)) seconds; a minute later, what you copied from it is wiped from the clipboard.", size: 12, color: .secondaryLabelColor)
        let content = UI.stack([UI.label(title, bold: true, size: 14), note, scroll], spacing: 10)
        window = UI.panel(title: "Vault", content: content, width: 600)
        window.sharingType = .none
        super.init()
        window.delegate = self
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in self?.window.close() }
    }

    func show() {
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        (window.contentView?.subviews.first?.subviews.compactMap { $0 as? NSScrollView }.first?.documentView as? NSTextView)?.string = ""
        let pb = NSPasteboard.general
        if let copied = pb.string(forType: .string), !copied.isEmpty, text.contains(copied) {
            let count = pb.changeCount
            DispatchQueue.main.asyncAfter(deadline: .now() + 60) { if pb.changeCount == count { pb.clearContents() } }
        }
        onClose?()
        Focus.giveBack()
    }
}
