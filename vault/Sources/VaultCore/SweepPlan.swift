import Foundation

/// Turns a sweep report into a plan the owner can read and edit: what to bring into Vault, and which
/// plaintext copies to blank afterwards. Paths, names and fingerprints only; a report has no values.
public enum SweepPlan {
    /// {"import": [...], "remove": [...], "skipped": [...]}. `vault import --plan` reads the first list and
    /// `vault delete-copies --plan` the second.
    public static func make(_ report: SweepReport) -> JSONValue {
        var items: [JSONValue] = [], skipped: [JSONValue] = []
        var nameOf: [String: String] = [:]          // fingerprint → the name it gets (one value, one key)
        var taken = Set<String>(), files = Set<String>()
        // The plainest copy of a value names it: one with a variable name before a bare match in text.
        let ordered = report.findings.enumerated().sorted { a, b in
            let x = a.element.label == nil ? 1 : 0, y = b.element.label == nil ? 1 : 0
            return (x, a.offset) < (y, b.offset)
        }.map(\.element)
        for f in ordered {
            if let have = f.inVault.first { nameOf[f.fingerprint] = have; files.insert(f.path); continue }
            if let why = leaveOut(f) {
                skipped.append(.object(["path": .string(f.path), "locator": .string(f.locator), "why": .string(why)]))
                continue
            }
            files.insert(f.path)
            guard nameOf[f.fingerprint] == nil else { continue }
            let name = unused("\(project(of: f.path))/\(envName(f))", &taken)
            nameOf[f.fingerprint] = name
            var item: [String: JSONValue] = [
                "source": .string("file"), "path": .string(f.path), "locator": .string(f.locator), "name": .string(name),
                "fingerprint": .string(f.fingerprint), "kind": .string(f.docKind), "gitEverCommitted": .bool(f.gitEverCommitted),
            ]
            if let k = f.kindId { item["provider"] = .string(k) }
            items.append(.object(item))
        }
        return .object([
            "import": .array(items),
            "remove": .array(files.sorted().map { .object(["mode": .string("redact"), "path": .string($0)]) }),
            "skipped": .array(skipped),
        ])
    }

    /// Findings the sweep itself says are probably not yours to keep.
    static func leaveOut(_ f: Finding) -> String? {
        guard let n = f.note else { return nil }
        let real = ["Google service-account", "OAuth client file", "looks like recovery", "PEM private key", "binary credential"]
        return real.contains { n.hasPrefix($0) } ? nil : n
    }

    /// The git repository a file is in, else its folder: lowercase letters, digits and dashes.
    static func project(of path: String) -> String {
        let fm = FileManager.default
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent()
        var dir = parent
        while dir.path.count > 1, !fm.fileExists(atPath: dir.appendingPathComponent(".git").path) { dir.deleteLastPathComponent() }
        let found = dir.path.count > 1 ? dir : parent
        let raw = found.path == VaultPaths.userHome.path ? "personal" : found.lastPathComponent.lowercased()
        let clean = raw.map { $0.isASCII && ($0.isLetter || $0.isNumber) ? String($0) : "-" }.joined()
            .split(separator: "-").joined(separator: "-")
        let p = String(clean.prefix(48))
        return Naming.isValidProject(p) ? p : "unsorted"
    }

    static func envName(_ f: Finding) -> String {
        if f.docKind == "token", let l = f.label, Naming.isValidEnvName(l) { return l.uppercased() }
        if let k = f.kindId.flatMap(Providers.kind), Naming.isValidEnvName(k.envName) { return k.envName }
        let stem = URL(fileURLWithPath: f.path).lastPathComponent.uppercased()
            .map { $0.isASCII && ($0.isLetter || $0.isNumber) ? String($0) : "_" }.joined()
            .split(separator: "_").joined(separator: "_")
        let n = String((stem.first?.isNumber == true ? "FILE_" + stem : stem).prefix(96))
        return Naming.isValidEnvName(n) ? n : "SECRET"
    }

    private static func unused(_ name: String, _ taken: inout Set<String>) -> String {
        var n = name, i = 2
        while !taken.insert(n).inserted { n = "\(name)_\(i)"; i += 1 }
        return n
    }
}
