import Foundation

/// The words the owner reads before saying yes. Parts of them come from the caller (a command, a session
/// name, a job's label), so nothing a caller writes may look like Vault's own text.
extension Broker {
    static let afterApproval = "Once approved, Vault carries it out itself: don't run it again. The result shows in `vault approvals --all`."

    /// Approval text on its way to the owner. Only the lists Vault writes itself (kind "policy") keep
    /// their line breaks: anywhere else a line break could only be a caller faking an extra line.
    static func approvalText(_ summary: String, kind: String) -> String {
        plain(summary, keepLines: kind.hasPrefix("policy"))
    }

    /// No hidden characters: control and formatting ones (a right-to-left override, a zero-width space)
    /// show as \u{FFFD}, so the owner sees that something is there.
    static func plain(_ s: String, keepLines: Bool = false) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            switch u.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator:
                if u == "\n" { out.append(keepLines ? u : " ") } else { out.append(u.properties.isWhitespace ? " " : "\u{FFFD}") }
            case .format, .privateUse, .unassigned: out.append("\u{FFFD}")
            default: out.append(u)
            }
        }
        return String(out)
    }

    static func plain(_ v: JSONValue) -> JSONValue {
        switch v {
        case .string(let s): return .string(plain(s))
        case .array(let a): return .array(a.map { plain($0) })
        case .object(let o): return .object(Dictionary(o.map { (plain($0.key), plain($0.value)) }, uniquingKeysWith: { a, _ in a }))
        default: return v
        }
    }

    /// An answer as the CLI prints it. Parts of it were written by callers (a command in the log, a reason), so a line
    /// break shows as ⏎ and can't start what looks like a line of Vault's own, and no control character reaches the terminal.
    public static func onScreen(_ v: JSONValue) -> JSONValue {
        switch v {
        case .string(let s):
            return .string(plain(s.split(whereSeparator: \.isNewline).joined(separator: " ⏎ ")))
        case .array(let a): return .array(a.map { onScreen($0) })
        case .object(let o): return .object(o.mapValues { onScreen($0) })
        default: return v
        }
    }

    /// Long text with its middle left out, saying how much: what starts it and what ends it both show.
    public static func shorten(_ s: String, to max: Int) -> String {
        guard s.count > max else { return s }
        let tail = max / 3, head = max - tail
        return "\(s.prefix(head))… [\(s.count - head - tail) more characters] …\(s.suffix(tail))"
    }

    /// A command as the owner reads it before allowing it: quoted where the parts would run together, and each
    /// line break shown (a second line is a second command, never just more words of the first).
    static func commandLine(_ argv: [String]) -> String {
        argv.map { arg in
            let shown = oneLine(arg)
            let plain = !shown.isEmpty && shown.unicodeScalars.allSatisfy { $0.properties.isAlphabetic || $0.properties.numericType != nil || "_@%+=:,./-".unicodeScalars.contains($0) }
            return plain ? shown : "'" + shown.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }.joined(separator: " ")
    }

    /// Runs of spaces become one (they could push text out of sight), and line breaks show as ⏎.
    static func oneLine(_ s: String) -> String {
        s.split(whereSeparator: \.isNewline).map { $0.split(whereSeparator: \.isWhitespace).joined(separator: " ") }
            .filter { !$0.isEmpty }.joined(separator: " ⏎ ")
    }

    /// The longest request macOS's own prompt is trusted to show. A longer one is read whole in Vault's panel first.
    public static let promptLimit = 150

    /// A request as macOS's prompt shows it, after "Vault is trying to" and before a full stop.
    public static func promptText(_ reason: String) -> String {
        var s = shorten(reason, to: promptLimit)
        if s.hasSuffix(".") { s.removeLast() }
        if let first = s.first, let second = s.dropFirst().first, second.isLowercase { s = first.lowercased() + s.dropFirst() }
        return s
    }

    /// A summary as a sentence: exactly one full stop at the end.
    static func sentence(_ s: String) -> String { s.hasSuffix(".") || s.hasSuffix("!") || s.hasSuffix("?") ? s : s + "." }

    /// "Fri 15 Jan at 2:31 PM" (fields in JSON stay ISO 8601).
    static func when(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "EEE d MMM 'at' h:mm a"
        return f.string(from: d)
    }

    /// Who froze Vault or switched agent mode off: a session by its name, Fleet Deck, or the program that
    /// ran `vault`. For reading only. Anyone can start a program under any name, so nothing trusts it,
    /// and approvals never say "Fleet Deck": they give the program and its pid (`outsideName`).
    static func who(_ c: Caller) -> String {
        guard c.kind == .outside, c.problem == nil else { return c.label }
        return ancestors(c.pid).contains { $0.argv.contains("fleetd.server") } ? "Fleet Deck" : outsideName(c)
    }

    /// Who is asking, for a process outside Fleet: the program that ran `vault`, not `vault` itself
    /// ("Terminal", "codex"), past shells and launchers.
    static func outsideName(_ c: Caller) -> String {
        let passThrough: Set<String> = ["vault", "sh", "bash", "zsh", "fish", "env", "login", "sudo", "xargs", "timeout"]
        let names = ancestors(c.pid).map { ($0.execPath as NSString).lastPathComponent }
        let name = names.first { !$0.isEmpty && !passThrough.contains($0) } ?? (c.exe as NSString).lastPathComponent
        return shorten(plain(name), to: 60)
    }

    private static func ancestors(_ pid: Int32) -> [ProcInfo] {
        var out: [ProcInfo] = [], pid = pid
        while out.count < 12, pid > 1, let p = ProcessInspector.info(pid) { out.append(p); pid = p.ppid }
        return out
    }
}
