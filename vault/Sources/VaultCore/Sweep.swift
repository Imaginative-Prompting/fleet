import Foundation

/// One secret found on disk. Never carries the value: only where it is, what it looks like,
/// and a keyed fingerprint (meaningful only inside Vault) so copies can be matched up.
public struct Finding: Codable, Equatable {
    public var path: String
    /// `env:NAME`, `json:$.a.b[0]`, `pem:N`, `re:<kind>:N`, `whole`, `whole-b64`
    public var locator: String
    public var format: String
    public var kindId: String?
    /// The variable / field name the value sat under, if any.
    public var label: String?
    public var length: Int
    public var fingerprint: String
    public var docKind: String
    public var inVault: [String]
    public var gitTracked: Bool
    public var gitEverCommitted: Bool
    public var note: String?
}

public struct SweepReport: Codable {
    public var findings: [Finding]
    public var filesScanned: Int
    public var filesSkippedLarge: Int
    public var unreadable: [String]
    /// Credential stores owned by other tools/apps: reported, never read or moved.
    public var toolStores: [String]
    public var seconds: Double
}

public final class Sweeper {
    let fingerprint: (String) -> String
    let vaultPrints: [String: [String]]
    public var maxFileBytes = 1_000_000
    public var maxFiles = 3_000_000

    public init(fingerprint: @escaping (String) -> String, vaultPrints: [String: [String]]) {
        self.fingerprint = fingerprint
        self.vaultPrints = vaultPrints
    }

    static let skipDirs: Set<String> = [
        "node_modules", ".git", ".hg", ".svn", ".build", ".next", ".nuxt", ".venv", "venv", "__pycache__", ".cache",
        "Pods", "DerivedData", ".Trash", "Library", ".npm", ".cargo", ".rustup", ".gradle", ".m2", ".turbo",
        ".wrangler", ".svelte-kit", "coverage", ".pytest_cache", ".mypy_cache", "site-packages", ".terraform",
        "Caches", ".swiftpm", ".yarn", ".pnpm-store", "bower_components", ".expo", ".angular", ".parcel-cache",
        "Photos Library.photoslibrary", "Music", "Movies", ".Spotlight-V100", ".fseventsd", ".DocumentRevisions-V100",
        // Build output and vendored code: generated, not where a person keeps a secret.
        "dist", "build", "out", ".output", "target", "vendor", ".vercel", ".netlify", "storybook-static",
    ]

    static let skipFiles: Set<String> = [
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "Cargo.lock", "Gemfile.lock",
        "poetry.lock", "Package.resolved", "bun.lockb", "go.sum",
    ]

    static let textExtensions: Set<String> = [
        "env", "vars", "json", "jsonc", "toml", "yaml", "yml", "ini", "cfg", "conf", "txt", "md", "sh", "zsh", "bash",
        "properties", "csv", "js", "mjs", "cjs", "ts", "tsx", "jsx", "py", "rb", "go", "swift", "kt", "java", "php",
        "rs", "cs", "html", "xml", "plist", "sql", "pem", "key", "p8", "crt", "envrc", "npmrc", "netrc", "log", "",
    ]

    static let binaryDocExtensions: Set<String> = ["p12", "pfx", "keystore", "jks", "mobileprovision"]

    static let secretName = try! NSRegularExpression(
        pattern: "(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS$|PWD|PRIVATE|CREDENTIAL|AUTH|DSN|SIGNING|SALT|WEBHOOK|COOKIE|SESSION_SECRET|API)",
        options: [.caseInsensitive])

    static let dotenvLine = try! NSRegularExpression(pattern: #"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=\s*(.*)$"#)

    static let pemBlock = try! NSRegularExpression(
        pattern: #"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----[\s\S]*?-----END \1-----"#)

    static let urlWithPassword = try! NSRegularExpression(pattern: #"^[a-z][a-z0-9+.\-]*://[^:/@\s]+:[^@\s]+@"#, options: [.caseInsensitive])

    static let recoveryName = try! NSRegularExpression(
        pattern: #"(^|[^a-z0-9])(recovery|backup[ _\-]?codes?|2fa|two[ _\-]?factor|otp|mnemonic|seed[ _\-]?phrase)([^a-z0-9]|$)"#,
        options: [.caseInsensitive])

    /// One recovery / backup code: GitHub `xxxxx-xxxxx`, Google `1234 5678`, Discord `abcd-efgh`,
    /// OpenAI `xxxxx-xxxxx-xxxxx-xxxxx-xxxxx-x`, Apple `XXXX-XXXX-…` (optionally numbered).
    static let codeToken = try! NSRegularExpression(pattern: #"^(?:\d+[.)]\s*)?[A-Za-z0-9]{4,6}(?:[\- ][A-Za-z0-9]{4,6}){1,6}(?:-[A-Za-z0-9]{1,3})?$"#)

    /// The codes on a line (bullets stripped; several codes per line split on tabs / 2+ spaces), or
    /// nil when the line is not made of codes.
    static func codesOnLine(_ line: String) -> [String]? {
        var l = line.trimmingCharacters(in: .whitespaces)
        for b in ["* ", "- ", "• "] where l.hasPrefix(b) { l = String(l.dropFirst(b.count)) }
        let parts = l.components(separatedBy: CharacterSet(charactersIn: "\t")).flatMap { $0.components(separatedBy: "  ") }
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !parts.isEmpty, parts.allSatisfy({ codeToken.firstMatch(in: $0, range: NSRange(location: 0, length: ($0 as NSString).length)) != nil }) else { return nil }
        return parts
    }

    /// A real PEM body is base64 (≥ 64 characters, maybe with headers like Proc-Type). Code that
    /// builds a PEM from a variable ("…\(key)…", "'+sys.argv[1]+'") is not a key.
    static func realPEMBody(_ block: String) -> Bool {
        let lines = block.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-----") && !$0.contains(":") }
        let body = lines.joined()
        let b64 = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        return body.count >= 64 && body.unicodeScalars.allSatisfy { b64.contains($0) } && entropy(body) >= 4.0
    }

    /// Values that are clearly not real secrets.
    static func looksFake(_ v: String) -> Bool {
        let l = v.lowercased()
        // Random keys mix letters and digits; identifiers in code (re_compile_something) do not.
        if !(v.contains(where: \.isLetter) && v.contains(where: \.isNumber)) && v.count < 64 { return true }
        if ["example", "xxxx", "0000000", "1234567", "abcdefgh", "placeholder", "dummy", "fake", "redacted", "<your", "your_", "your-"].contains(where: l.contains) { return true }
        return entropy(v) < 3.0
    }

    /// Shannon entropy in bits per character.
    static func entropy(_ s: String) -> Double {
        guard !s.isEmpty else { return 0 }
        var counts: [Character: Int] = [:]
        for c in s { counts[c, default: 0] += 1 }
        let n = Double(s.count)
        return counts.values.reduce(0) { acc, c in let p = Double(c) / n; return acc - p * log2(p) }
    }

    /// `NAME=value` names that hold secrets (env-style UPPER_SNAKE only). Secret words must be whole
    /// segments (SECRET, not SECRETARIS) and names that describe a secret (…_ID, …_AT, …_ENV) are not one.
    static func envNameLooksSecret(_ name: String, strict: Bool = false) -> Bool {
        let u = name.uppercased()
        let segs = u.split(separator: "_").map(String.init)
        guard let last = segs.last else { return false }
        let describing: Set<String> = ["ID", "IDS", "AT", "EXPIRES", "EXPIRY", "TTL", "ENV", "URL", "URI", "PATH", "FILE", "NAME",
                                       "TYPE", "COUNT", "LENGTH", "HASH", "DIGEST", "KIND", "MODE", "VERSION", "HEADER", "PREFIX",
                                       "FIELD", "LABEL", "HINT", "ROTATION", "TOKENS", "KEYS", "SECRETS"]
        if describing.contains(last) { return false }
        let joined = "_" + u + "_"
        let single: Set<String> = ["SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "CREDENTIALS", "BEARER", "APIKEY", "PRIVATEKEY"]
        let phrases = ["_API_KEY_", "_PRIVATE_KEY_", "_ACCESS_KEY_", "_AUTH_TOKEN_", "_ACCESS_TOKEN_", "_REFRESH_TOKEN_",
                       "_SIGNING_KEY_", "_ENCRYPTION_KEY_", "_CLIENT_SECRET_", "_SECRET_KEY_"]
        if segs.contains(where: single.contains) || phrases.contains(where: joined.contains) {
            return !segs.contains("PUBLIC")
        }
        if strict { return false }
        if ["KEY", "TOKEN", "PASSWORD", "SECRET", "PASS", "PWD"].contains(u) { return true }
        return ["KEY", "TOKEN", "PASS", "PWD", "SALT", "DSN"].contains(last) && segs.count > 1
    }

    static let upperSnake = try! NSRegularExpression(pattern: #"^[A-Z][A-Z0-9_]*$"#)

    /// camelCase / kebab → UPPER_SNAKE (for JSON field names).
    static func snake(_ s: String) -> String {
        var out = ""
        var prevLower = false
        for c in s {
            if c.isUppercase && prevLower { out.append("_") }
            out.append(c == "-" || c == "." || c == " " ? "_" : Character(c.uppercased()))
            prevLower = c.isLowercase || c.isNumber
        }
        return out
    }

    /// Where a value sits tells us a lot: test fixtures and docs hold fakes; logs and transcripts hold copies.
    static func pathNote(_ path: String) -> String? {
        let comps = path.lowercased().split(separator: "/").map(String.init)
        let file = comps.last ?? ""
        let testDirs: Set<String> = ["test", "tests", "__tests__", "fixtures", "fixture", "spec", "specs", "mocks", "mock",
                                     "examples", "example", "samples", "sample", "testdata", "test-data", "adversarial", ".horizon"]
        if comps.dropLast().contains(where: testDirs.contains)
            || file.range(of: #"(\.test\.|\.spec\.|_test\.|_tests\.|^test_)"#, options: .regularExpression) != nil {
            return "in a test / example file (probably fake)"
        }
        let generated: Set<String> = [".state", "snapshots", "app-snapshots", "runs", ".tmp", "tmp", "checkouts"]
        if comps.dropLast().contains(where: { generated.contains($0) || $0.contains("cache") }) {
            return "inside app state / cache (generated by a run, not a credential you keep)"
        }
        if comps.dropLast().contains(where: { $0.contains("scrape") || $0.contains("mock") || $0 == "probe" || $0 == "refs" }) {
            return "inside scraped / mock data (probably someone else's or fake)"
        }
        if file.hasSuffix(".log") || comps.contains("file-history") || comps.contains("sessions") || comps.contains(".playwright-mcp")
            || comps.contains("transcripts") || comps.contains("tool-results")
            || (comps.contains(".claude") && (comps.contains("projects") || comps.contains("todos"))) || file.hasSuffix(".jsonl") {
            return "copy inside a log or transcript"
        }
        if file.hasSuffix(".html") || file.hasSuffix(".htm") { return "inside a saved web page (probably the site's own key)" }
        if file.hasSuffix(".md") { return "inside a document (check whether it is real)" }
        return nil
    }

    /// Strong, prefixed provider patterns used to search any text.
    static let strongKinds: [ProviderKind] = Providers.all.filter { $0.detect && $0.pattern != nil && $0.prefix != nil }

    /// Cheap substrings that must appear before a kind's regex is worth running.
    static func anchors(_ kind: ProviderKind) -> [String] {
        switch kind.id {
        case "github-pat": return ["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        case "aws-access-key-id": return ["AKIA", "ASIA"]
        case "stripe-secret": return ["sk_live_", "sk_test_"]
        case "stripe-restricted": return ["rk_live_", "rk_test_"]
        default: return kind.prefix.map { [$0] } ?? []
        }
    }

    static let placeholders: [String] = [
        "your", "changeme", "change-me", "change_me", "example", "placeholder", "xxxxx", "todo", "replace", "<", "${",
        "dummy", "sample", "insert", "redacted", "...", "****", "test123", "password123", "secret123",
    ]

    static func isPlaceholder(_ v: String) -> Bool {
        let l = v.lowercased()
        if l.isEmpty || ["true", "false", "null", "none", "undefined", "0", "1"].contains(l) { return true }
        if Double(l) != nil { return true }
        return placeholders.contains { l.contains($0) && v.count < 60 }
    }

    // MARK: scanning

    public func scan(roots: [URL], extraFiles: [URL] = []) -> SweepReport {
        let started = Date()
        var large = 0
        var unreadable: [String] = []
        var truncated = false
        let fm = FileManager.default
        var files: [URL] = extraFiles
        enumerate: for root in roots {
            guard let en = fm.enumerator(at: root, includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey, .isSymbolicLinkKey, .isRegularFileKey],
                                         options: [.skipsPackageDescendants], errorHandler: { url, _ in
                                             unreadable.append(url.path); return true
                                         }) else { continue }
            for case let url as URL in en {
                let name = url.lastPathComponent
                let vals = try? url.resourceValues(forKeys: [.isDirectoryKey, .fileSizeKey, .isSymbolicLinkKey, .isRegularFileKey])
                if vals?.isSymbolicLink == true { continue }
                if vals?.isDirectory == true {
                    if Self.skipDirs.contains(name) || name.hasSuffix(".app") || name.hasSuffix(".xcarchive") { en.skipDescendants() }
                    continue
                }
                // Regular files only: opening a named pipe or socket would block the scan.
                guard vals?.isRegularFile == true else { continue }
                if Self.skipFiles.contains(name) || name.hasSuffix(".min.js") || name.hasSuffix(".map") { continue }
                let ext = url.pathExtension.lowercased()
                let size = vals?.fileSize ?? 0
                if Self.binaryDocExtensions.contains(ext) {
                    files.append(url)
                    continue
                }
                guard Self.textExtensions.contains(ext) || name.hasPrefix(".env") || name.hasPrefix(".dev.vars") else { continue }
                if size > maxFileBytes { large += 1; continue }
                files.append(url)
                if files.count >= maxFiles { truncated = true; break enumerate }
            }
        }
        // Scan on every core. Each file is independent; results are merged under a lock.
        let lock = NSLock()
        var perFile: [(String, [Finding])] = []
        var unreadableInScan: [String] = []
        DispatchQueue.concurrentPerform(iterations: files.count) { i in
            let url = files[i]
            guard let data = try? Data(contentsOf: url, options: [.mappedIfSafe]) else {
                lock.lock(); unreadableInScan.append(url.path); lock.unlock()
                return
            }
            let found = scanFile(url, data)
            if !found.isEmpty {
                lock.lock(); perFile.append((url.path, found)); lock.unlock()
            }
        }
        unreadable += unreadableInScan
        var findings: [Finding] = []
        var repoCache = GitIndex()
        for (path, found) in perFile.sorted(by: { $0.0 < $1.0 }) {
            let g = repoCache.status(of: path)
            for var f in found {
                f.inVault = vaultPrints[f.fingerprint] ?? []
                f.gitTracked = g.tracked
                f.gitEverCommitted = g.everCommitted
                findings.append(f)
            }
        }
        var report = SweepReport(findings: findings, filesScanned: files.count, filesSkippedLarge: large,
                                 unreadable: Array(unreadable.prefix(200)), toolStores: Self.toolStores(),
                                 seconds: Date().timeIntervalSince(started))
        if truncated { report.unreadable.insert("(stopped listing files at \(maxFiles); sweep narrower folders for the rest)", at: 0) }
        return report
    }

    /// Fast byte search (libc memmem).
    static func has(_ data: Data, _ needle: [UInt8]) -> Bool {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress, raw.count >= needle.count else { return false }
            return needle.withUnsafeBytes { n in memmem(base, raw.count, n.baseAddress!, n.count) != nil }
        }
    }

    static let anchorBytes: [(ProviderKind, [[UInt8]])] = strongKinds.map { k in (k, anchors(k).map { Array($0.utf8) }) }
    static let pemAnchor = Array("PRIVATE KEY-----".utf8)
    static let jsonAnchors: [[UInt8]] = ["private_key", "privateKey", "client_secret", "clientSecret", "secret", "Secret", "SECRET",
                                         "password", "Password", "passwd", "apiKey", "api_key", "API_KEY", "apikey", "ApiKey",
                                         "access_token", "accessToken", "refresh_token", "refreshToken", "auth_token", "authToken",
                                         "credential", "Credential", "bearer"].map { Array($0.utf8) }

    func make(_ url: URL, _ locator: String, _ format: String, _ kind: ProviderKind?, _ label: String?, _ value: String,
              docKind: String = "token", note: String? = nil) -> Finding {
        Finding(path: url.path, locator: locator, format: format, kindId: kind?.id, label: label, length: value.count,
                fingerprint: fingerprint(value), docKind: docKind, inVault: [], gitTracked: false, gitEverCommitted: false,
                note: Self.pathNote(url.path) ?? note)
    }

    public func scanFile(_ url: URL, _ data: Data) -> [Finding] {
        let ext = url.pathExtension.lowercased()
        let name = url.lastPathComponent
        if Self.binaryDocExtensions.contains(ext) {
            guard data.count <= Broker.maxValueBytes / 2 else { return [] }
            return [make(url, "whole-b64", "binary", nil, name, data.base64EncodedString(), docKind: "document",
                         note: "binary credential file (\(ext))")]
        }
        if data.prefix(8192).contains(0) { return [] }
        // Cheap byte checks first; most files can be ruled out without decoding them.
        let isJSONFile = ext == "json" || ext == "jsonc"
        let envishName = name.hasPrefix(".env") || name.hasPrefix(".dev.vars") || ["env", "vars", "sh", "zsh", "bash", "envrc", "npmrc", "properties", "ini", "cfg", "conf", ""].contains(ext)
            || name.hasSuffix("rc") || name.hasSuffix("profile")
        let recoveryByName = Self.recoveryName.firstMatch(in: name, range: NSRange(location: 0, length: (name as NSString).length)) != nil
        let recoveryCandidate = (recoveryByName && data.count <= 16_000) || (data.count <= 8192 && ["txt", "csv", ""].contains(ext))
        let pemHit = Self.has(data, Self.pemAnchor)
        let strongHits = Self.anchorBytes.filter { _, needles in needles.contains { Self.has(data, $0) } }.map(\.0)
        let jsonHit = isJSONFile && Self.jsonAnchors.contains { Self.has(data, $0) }
        guard envishName || jsonHit || recoveryCandidate || pemHit || !strongHits.isEmpty else { return [] }
        let text = String(decoding: data, as: UTF8.self)
        var out: [Finding] = []
        var seen = Set<String>()
        func add(_ f: Finding) {
            if seen.insert(f.fingerprint).inserted { out.append(f) }
        }
        let isExample = name.range(of: #"\.(example|sample|template|dist|defaults?)$|example|sample"#, options: [.regularExpression, .caseInsensitive]) != nil

        // Whole-file documents first: service accounts, OAuth client files, recovery codes.
        if jsonHit, let obj = try? JSONSerialization.jsonObject(with: data) {
            if let d = obj as? [String: Any], d["type"] as? String == "service_account", d["private_key"] != nil {
                add(make(url, "whole", "json", Providers.kind("google-service-account"), name, text,
                         docKind: "document", note: "Google service-account key file"))
                return out
            }
            if let d = obj as? [String: Any], let inner = (d["installed"] ?? d["web"]) as? [String: Any], inner["client_secret"] != nil {
                add(make(url, "whole", "json", Providers.kind("google-oauth-client-json"), name, text,
                         docKind: "document", note: "OAuth client file (client_secret inside)"))
                return out
            }
            if !isExample { walkJSON(obj, path: "$", url: url, add: add) }
        }
        if !isExample, recoveryCandidate, isRecoveryFile(name: name, text: text) {
            add(make(url, "whole", "text", Providers.kind("recovery-codes"), name, text, docKind: "document",
                     note: "looks like recovery / backup codes"))
            return out
        }
        // Private keys in PEM form.
        let ns = text as NSString
        for (i, m) in (pemHit ? Self.pemBlock.matches(in: text, range: NSRange(location: 0, length: ns.length)) : []).enumerated() {
            let block = ns.substring(with: m.range)
            guard Self.realPEMBody(block) else { continue }
            add(make(url, "pem:\(i)", "pem", Providers.kind("pem-private-key"), ns.substring(with: m.range(at: 1)), block,
                     docKind: "document", note: "PEM private key"))
        }
        // KEY=value files (.env, .dev.vars, shell profiles, secrets scripts).
        if envishName {
            var seenNames: [String: Int] = [:]
            for entry in Self.parseDotenv(text) {
                // A name can be assigned more than once (a default, then the real value): the locator
                // names the exact occurrence so import reads back the same one.
                let n = (seenNames[entry.name] ?? 0) + 1
                seenNames[entry.name] = n
                guard let kindOrNil = classifyAssignment(name: entry.name, value: entry.value, isExample: isExample) else { continue }
                let note = Self.isPublicName(entry.name) ? "public by design (\(entry.name.split(separator: "_").first ?? "")_ prefix)" : nil
                add(make(url, n == 1 ? "env:\(entry.name)" : "env:\(entry.name)#\(n)", "dotenv", kindOrNil, entry.name, entry.value, note: note))
            }
        }
        // Strongly-shaped keys anywhere else in the text.
        for kind in strongHits {
            for (i, v) in Self.regexMatches(kind, in: text).enumerated() where !Self.looksFake(String(v.dropFirst(kind.prefix?.count ?? 0))) {
                add(make(url, "re:\(kind.id):\(i)", "text", kind, nil, v, note: isExample ? "inside an example/template file" : nil))
            }
        }
        return out
    }

    func classifyAssignment(name: String, value: String, isExample: Bool) -> ProviderKind?? {
        let v = value
        if let k = Providers.detect(v) { return Self.looksFake(String(v.dropFirst(k.prefix?.count ?? 0))) ? nil : .some(k) }
        if isExample { return nil }
        guard Self.upperSnake.firstMatch(in: name, range: NSRange(location: 0, length: (name as NSString).length)) != nil else { return nil }
        let upper = name.uppercased()
        if upper.hasSuffix("_URL") || upper.hasSuffix("_URI") || upper.hasSuffix("_DSN") || upper == "DSN" {
            // Only URLs with a password in them; judge the password, not the host name.
            let r = NSRange(location: 0, length: (v as NSString).length)
            guard Self.urlWithPassword.firstMatch(in: v, range: r) != nil,
                  let comps = URLComponents(string: v), let pw = comps.password, !Self.isPlaceholder(pw), pw.count >= 6 else { return nil }
            return .some(nil)
        }
        if Self.isPlaceholder(v) { return nil }
        guard Self.envNameLooksSecret(upper) else { return nil }
        if upper.hasSuffix("_ID") && !upper.contains("SECRET") { return nil }
        guard v.count >= 8, !v.contains(" "), !v.hasPrefix("http://"), !v.hasPrefix("https://"), !v.hasPrefix("/") else { return nil }
        let isPassword = ["PASSWORD", "PASSWD", "PASS", "PWD"].contains(where: upper.hasSuffix)
        if !isPassword && (v.count < 16 || Self.entropy(v) < 3.0) { return nil }
        return .some(Providers.all.first { kind in kind.envName == upper && (kind.pattern == nil || Providers.matches(kind, v)) })
    }

    static func isPublicName(_ n: String) -> Bool {
        let u = n.uppercased()
        return u.hasPrefix("NEXT_PUBLIC_") || u.hasPrefix("EXPO_PUBLIC_") || u.hasPrefix("VITE_") || u.hasPrefix("PUBLIC_")
            || u.contains("PUBLISHABLE") || u.contains("ANON_KEY") || u.contains("SITE_KEY")
    }

    func walkJSON(_ obj: Any, path: String, url: URL, add: (Finding) -> Void, depth: Int = 0) {
        guard depth < 12 else { return }
        if let d = obj as? [String: Any] {
            for (k, v) in d {
                // Keys that are not identifiers (paths, sentences) are data, not field names.
                guard k.count <= 64, !k.contains("/"), !k.contains(" "), !k.contains(".") else {
                    if !(v is String) { walkJSON(v, path: path + ".?", url: url, add: add, depth: depth + 1) }
                    continue
                }
                let p = path + "." + k
                if let s = v as? String {
                    if let kind = Providers.detect(s) {
                        if !Self.looksFake(String(s.dropFirst(kind.prefix?.count ?? 0))) { add(make(url, "json:\(p)", "json", kind, k, s)) }
                    } else if Self.envNameLooksSecret(Self.snake(k), strict: true), !Self.isPlaceholder(s),
                              s.count >= 16, s.count <= 4096, !s.contains(" "), !s.hasPrefix("http"), !s.hasPrefix("/"),
                              !s.contains("-----BEGIN"), Self.entropy(s) >= 3.2 {
                        add(make(url, "json:\(p)", "json", nil, k, s))
                    }
                } else {
                    walkJSON(v, path: p, url: url, add: add, depth: depth + 1)
                }
            }
        } else if let a = obj as? [Any] {
            for (i, v) in a.prefix(500).enumerated() {
                let p = path + "[\(i)]"
                if let s = v as? String, let kind = Providers.detect(s) {
                    if !Self.looksFake(String(s.dropFirst(kind.prefix?.count ?? 0))) { add(make(url, "json:\(p)", "json", kind, nil, s)) }
                } else {
                    walkJSON(v, path: p, url: url, add: add, depth: depth + 1)
                }
            }
        }
    }

    func isRecoveryFile(name: String, text: String) -> Bool {
        guard text.count <= 16_000 else { return false }
        let base = (name as NSString).deletingPathExtension
        let hexish = base.count >= 12 && base.allSatisfy { $0.isHexDigit || $0 == "-" || $0 == "@" || $0 == "v" }
        let ext = (name as NSString).pathExtension.lowercased()
        let byName = !hexish && ["txt", "csv", "md", "rtf", ""].contains(ext)
            && Self.recoveryName.firstMatch(in: name, range: NSRange(location: 0, length: (name as NSString).length)) != nil
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let codeLines = lines.compactMap(Self.codesOnLine)
        if byName { return !codeLines.isEmpty }
        // Without a telling file name, codes must mix letters and digits (plain numbers are usually
        // ranges, timings or IDs).
        let mixed = codeLines.flatMap { $0 }.filter { c in c.contains(where: \.isLetter) && c.contains(where: \.isNumber) }.count
        guard mixed * 2 >= codeLines.flatMap({ $0 }).count else { return false }
        let lengths = Set(codeLines.flatMap { $0 }.map(\.count))
        let uniform = codeLines.count >= 6 && (lengths.max() ?? 0) - (lengths.min() ?? 0) <= 3
        return uniform && codeLines.count * 10 >= lines.count * 6
    }

    // MARK: parsing shared with import (same code → same value → same fingerprint)

    public struct DotenvEntry { public var name: String; public var value: String; public var line: Int }

    public static func parseDotenv(_ text: String) -> [DotenvEntry] {
        var out: [DotenvEntry] = []
        let lines = text.components(separatedBy: "\n")
        var i = 0
        while i < lines.count {
            let line = lines[i].hasSuffix("\r") ? String(lines[i].dropLast()) : lines[i]
            let lineNo = i + 1
            i += 1
            let r = NSRange(location: 0, length: (line as NSString).length)
            guard let m = dotenvLine.firstMatch(in: line, range: r) else { continue }
            let ns = line as NSString
            let name = ns.substring(with: m.range(at: 1))
            var raw = ns.substring(with: m.range(at: 2))
            var value: String
            if let q = raw.first, q == "\"" || q == "'" {
                raw.removeFirst()
                if let end = raw.firstIndex(of: q) {
                    value = String(raw[..<end])
                } else {
                    var acc = raw
                    while i < lines.count {
                        let next = lines[i]
                        i += 1
                        if let end = next.firstIndex(of: q) {
                            acc += "\n" + next[..<end]
                            break
                        }
                        acc += "\n" + next
                    }
                    value = acc
                }
                if q == "\"" { value = value.replacingOccurrences(of: "\\n", with: "\n") }
            } else {
                if let hash = raw.range(of: " #") { raw = String(raw[..<hash.lowerBound]) }
                value = raw.trimmingCharacters(in: .whitespaces)
            }
            out.append(DotenvEntry(name: name, value: value, line: lineNo))
        }
        return out
    }

    static func regexMatches(_ kind: ProviderKind, in text: String) -> [String] {
        guard let p = kind.pattern,
              let re = try? NSRegularExpression(pattern: "(?<![A-Za-z0-9_\\-])(?:\(p))(?![A-Za-z0-9_\\-])") else { return [] }
        let ns = text as NSString
        return re.matches(in: text, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range) }
    }

    /// Read one value back out of a file by its locator. Used by import and by delete-copies.
    public static func extract(path: String, locator: String) throws -> (value: String, docKind: String, encoding: String) {
        let url = URL(fileURLWithPath: path)
        guard let data = try? Data(contentsOf: url) else { throw VaultError.message("cannot read \(path)") }
        if locator == "whole-b64" { return (data.base64EncodedString(), "document", "base64") }
        let text = String(decoding: data, as: UTF8.self)
        if locator == "whole" { return (text, "document", "utf8") }
        if locator.hasPrefix("env:") {
            let spec = String(locator.dropFirst(4)).split(separator: "#", maxSplits: 1).map(String.init)
            let name = spec[0], nth = spec.count > 1 ? (Int(spec[1]) ?? 1) : 1
            let all = parseDotenv(text).filter { $0.name == name }
            guard nth >= 1, nth <= all.count else { throw VaultError.message("\(name) is no longer in \(path)") }
            return (all[nth - 1].value, "token", "utf8")
        }
        if locator.hasPrefix("pem:"), let n = Int(locator.dropFirst(4)) {
            let ns = text as NSString
            let ms = pemBlock.matches(in: text, range: NSRange(location: 0, length: ns.length))
            guard n < ms.count else { throw VaultError.message("PEM block \(n) is no longer in \(path)") }
            return (ns.substring(with: ms[n].range), "document", "utf8")
        }
        if locator.hasPrefix("re:") {
            let parts = locator.split(separator: ":").map(String.init)
            guard parts.count == 3, let kind = Providers.kind(parts[1]), let n = Int(parts[2]) else { throw VaultError.message("bad locator \(locator)") }
            let ms = regexMatches(kind, in: text)
            guard n < ms.count else { throw VaultError.message("match \(n) is no longer in \(path)") }
            return (ms[n], "token", "utf8")
        }
        if locator.hasPrefix("json:") {
            guard let obj = try? JSONSerialization.jsonObject(with: data) else { throw VaultError.message("\(path) is no longer valid JSON") }
            guard let v = jsonValue(obj, path: String(locator.dropFirst(5))) else { throw VaultError.message("\(locator) is no longer in \(path)") }
            return (v, "token", "utf8")
        }
        throw VaultError.message("unknown locator \(locator)")
    }

    static func jsonValue(_ root: Any, path: String) -> String? {
        guard path.hasPrefix("$") else { return nil }
        var cur: Any = root
        var rest = Substring(path.dropFirst())
        while !rest.isEmpty {
            if rest.hasPrefix("[") {
                guard let close = rest.firstIndex(of: "]"), let idx = Int(rest[rest.index(after: rest.startIndex)..<close]),
                      let a = cur as? [Any], idx < a.count else { return nil }
                cur = a[idx]
                rest = rest[rest.index(after: close)...]
            } else if rest.hasPrefix(".") {
                rest = rest.dropFirst()
                // Keys may contain anything but '.' and '['.
                let end = rest.firstIndex(where: { $0 == "." || $0 == "[" }) ?? rest.endIndex
                let key = String(rest[..<end])
                guard let d = cur as? [String: Any], let next = d[key] else { return nil }
                cur = next
                rest = rest[end...]
            } else { return nil }
        }
        return cur as? String
    }

    /// Known credential files that belong to other tools. Reported by path; never read or moved.
    public static func toolStores() -> [String] {
        let home = VaultPaths.userHome.path
        let candidates = [
            ".ssh", ".aws/credentials", ".config/gh/hosts.yml", ".config/gcloud", ".netrc", ".npmrc", ".docker/config.json",
            ".kube/config", ".codex/auth.json", ".claude/.credentials.json", "Library/Preferences/.wrangler/config/default.toml",
            ".wrangler/config/default.toml", ".modal.toml", ".fly/config.yml", ".vercel", ".supabase/access-token",
            ".ip-fleet/auth.json", ".config/stripe/config.toml", ".pypirc", ".gem/credentials", ".cargo/credentials.toml",
            "Library/Application Support/Google/Chrome", "Library/Keychains/login.keychain-db",
        ]
        return candidates.map { "\(home)/\($0)" }.filter { FileManager.default.fileExists(atPath: $0) }
    }
}

/// Which files git tracks, and which paths were ever committed, per repository (cached).
struct GitIndex {
    var repos: [String: (tracked: Set<String>, ever: Set<String>)] = [:]
    var repoOf: [String: String?] = [:]

    mutating func status(of path: String) -> (tracked: Bool, everCommitted: Bool) {
        let dir = (path as NSString).deletingLastPathComponent
        guard let root = repoRoot(dir) else { return (false, false) }
        if repos[root] == nil {
            var tracked = Set<String>(), ever = Set<String>()
            if let git = Exec.find("git") {
                if let r = try? Exec.run(git, ["-C", root, "ls-files", "-z"], timeout: 60), r.status == 0 {
                    tracked = Set(r.stdout.split(separator: "\0").map { "\(root)/\($0)" })
                }
                if let r = try? Exec.run(git, ["-C", root, "log", "--all", "--name-only", "--format=", "-z"], timeout: 120), r.status == 0 {
                    ever = Set(r.stdout.split(whereSeparator: { $0 == "\0" || $0 == "\n" }).map { "\(root)/\($0)" })
                }
            }
            repos[root] = (tracked, ever)
        }
        let idx = repos[root]!
        return (idx.tracked.contains(path), idx.ever.contains(path) || idx.tracked.contains(path))
    }

    mutating func repoRoot(_ dir: String) -> String? {
        if let cached = repoOf[dir] { return cached }
        var cur = dir
        var result: String?
        while cur != "/" && !cur.isEmpty {
            if FileManager.default.fileExists(atPath: cur + "/.git") { result = cur; break }
            cur = (cur as NSString).deletingLastPathComponent
        }
        repoOf[dir] = result
        return result
    }
}
