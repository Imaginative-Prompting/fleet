import Foundation

extension Broker {
    // MARK: sweep

    /// Scans folders for secrets inside Vault. The report has paths, locators, formats and
    /// fingerprints: never a value. Any Fleet session may run it (it reveals nothing new).
    func sweep(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        if let p = ctx.caller.problem { return .fail("refused: \(p)") }
        let home = VaultPaths.userHome
        var roots = req.strings("roots").map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
        var extra: [URL] = []
        if roots.isEmpty {
            roots = ["Documents", "Downloads", "Desktop", ".config"].map { home.appendingPathComponent($0) }
            let fm = FileManager.default
            for name in (try? fm.contentsOfDirectory(atPath: home.path)) ?? [] where name.hasPrefix(".") {
                let u = home.appendingPathComponent(name)
                var isDir: ObjCBool = false
                if fm.fileExists(atPath: u.path, isDirectory: &isDir), !isDir.boolValue,
                   ((try? fm.attributesOfItem(atPath: u.path))?[.size] as? Int ?? 0) < 1_000_000 {
                    extra.append(u)
                }
            }
        }
        let vaultRoot = VaultPaths.root.path
        roots = roots.filter { !$0.path.hasPrefix(vaultRoot) }
        let prints = store.read { d -> [String: [String]] in
            var m: [String: [String]] = [:]
            for k in d.keys { m[k.fingerprint, default: []].append(k.name) }
            return m
        }
        let sweeper = Sweeper(fingerprint: { [cipher = store.cipher] in cipher.fingerprint($0) }, vaultPrints: prints)
        let excluded = Set(Sweeper.toolStores())
        var report = sweeper.scan(roots: roots, extraFiles: extra.filter { !excluded.contains($0.path) })
        report.findings.removeAll { f in excluded.contains(f.path) || f.path.hasPrefix(vaultRoot) }
        audit.record(actor: ctx.caller.label, action: "sweep", result: "ok",
                     detail: "\(report.findings.count) finding(s) in \(report.filesScanned) files under \(roots.map(\.path).joined(separator: ", "))")
        return .ok("Found \(report.findings.count) secret(s) in \(report.filesScanned) files (\(Int(report.seconds))s).", data: JSONValue.from(report))
    }

    // MARK: import

    /// items: [{source: file|keychain, path, locator | service, account, name, kind?, provider?, purpose?, fingerprint?}]
    func importItems(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        let items = req.args["items"]?.array ?? []
        guard !items.isEmpty else { throw VaultError.message("nothing to import") }
        let names = items.compactMap { $0["name"]?.string }
        let byProject = Dictionary(grouping: names, by: { $0.split(separator: "/").first.map(String.init) ?? "?" })
            .map { "\($0.key) \($0.value.count)" }.sorted().joined(separator: ", ")
        if let blocked = ownerGate(req, &ctx, summary: "Import \(items.count) secret(s) into Vault (\(byProject))", kind: "import") {
            return blocked
        }
        var results: [JSONValue] = []
        var ok = 0
        for item in items {
            let name = item["name"]?.string ?? "?"
            do {
                let r = try importOne(item, ctx: ctx)
                ok += 1
                results.append(.object(["name": .string(name), "ok": .bool(true), "outcome": .string(r.outcome),
                                        "sameValueAs": JSONValue.from(r.sameValueAs)]))
            } catch {
                results.append(.object(["name": .string(name), "ok": .bool(false), "error": .string("\(error)")]))
                audit.record(actor: ctx.caller.label, action: "import", result: "failed", keys: [name], detail: "\(error)")
            }
        }
        host?.notify(title: "Imported \(ok) of \(items.count)", body: byProject)
        let failures = results.filter { $0["ok"]?.bool == false }.map { "\($0["name"]?.string ?? "?"): \($0["error"]?.string ?? "")" }
        return Response(ok: failures.isEmpty,
                        error: failures.isEmpty ? nil : "\(failures.count) of \(items.count) weren't imported: " + failures.prefix(5).joined(separator: "; ") + (failures.count > 5 ? "; …" : ""),
                        message: "Imported \(ok) of \(items.count).", data: .array(results), pending: nil)
    }

    func importOne(_ item: JSONValue, ctx: RequestContext) throws -> SaveResult {
        guard let name = item["name"]?.string else { throw VaultError.message("item without a name") }
        let source = item["source"]?.string ?? "file"
        var value: String, docKind: String, encoding = "utf8"
        var origin: Origin
        var exposures: [Exposure] = []
        let now = Date()
        switch source {
        case "keychain":
            guard let service = item["service"]?.string, let account = item["account"]?.string else {
                throw VaultError.message("keychain items need service and account")
            }
            value = try readLegacyKeychain(service: service, account: account)
            docKind = value.contains("\n") ? "document" : "token"
            origin = Origin(location: "keychain:\(service)/\(account)", locator: nil, foundAt: now, deletedAt: nil)
            exposures.append(Exposure(kind: "keychain-security-readable", location: "keychain:\(service)/\(account)", noticedAt: now))
        case "file":
            guard let path = item["path"]?.string, let locator = item["locator"]?.string else {
                throw VaultError.message("file items need path and locator")
            }
            let x = try Sweeper.extract(path: path, locator: locator)
            value = x.value; docKind = x.docKind; encoding = x.encoding
            origin = Origin(location: path, locator: locator, foundAt: now, deletedAt: nil)
            exposures.append(Exposure(kind: "plaintext-file", location: path, noticedAt: now))
            if item["gitEverCommitted"]?.bool == true {
                exposures.append(Exposure(kind: "git-history", location: path, noticedAt: now))
            }
        default:
            throw VaultError.message("unknown source \(source)")
        }
        if let expected = item["fingerprint"]?.string, store.cipher.fingerprint(value) != expected {
            throw VaultError.message("the value at \(origin.location) changed since the sweep; sweep again")
        }
        if let k = item["kind"]?.string { docKind = k }
        return try save(SaveSpec(name: name, value: value, kindId: item["provider"]?.string, purpose: item["purpose"]?.string,
                                 agentUse: item["agentUse"]?.bool, docKind: docKind, encoding: encoding,
                                 source: "import:\(source)", addedBy: ctx.approvedVia == nil ? ctx.caller.label : "owner (import)",
                                 replace: false, origin: origin, exposures: exposures, notes: item["notes"]?.string))
    }

    /// The legacy items trust /usr/bin/security, so Vault asks `security` for them (no dialog);
    /// the value comes back over a pipe straight into this process.
    func readLegacyKeychain(service: String, account: String) throws -> String {
        guard !VaultPaths.isTest else {
            // Test mode has its own fake legacy store: <test home>/legacy-keychain/<service>/<account>
            let f = VaultPaths.root.appendingPathComponent("legacy-keychain/\(service)/\(account)")
            guard let d = try? Data(contentsOf: f) else { throw VaultError.notFound("test keychain item \(service)/\(account)") }
            return String(decoding: d, as: UTF8.self)
        }
        let r = try Exec.run("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account, "-w"], timeout: 30)
        guard r.status == 0 else { throw VaultError.notFound("Keychain item \(service)/\(account)") }
        var v = r.stdout
        if v.hasSuffix("\n") { v.removeLast() }
        return v
    }

    // MARK: delete plaintext copies (after a verified import)

    /// items: [{mode: file|lines|keychain, path | service+account}]. Each copy is checked against
    /// Vault first: a file is deleted only if every secret in it is in Vault; lines are removed
    /// only for values Vault holds; a Keychain item only if its value is in Vault.
    func deleteCopies(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        let items = req.args["items"]?.array ?? []
        guard !items.isEmpty else { throw VaultError.message("nothing to delete") }
        let files = items.filter { $0["mode"]?.string == "file" }.count
        let lines = items.filter { ["lines", "redact"].contains($0["mode"]?.string ?? "") }.count
        let kc = items.filter { $0["mode"]?.string == "keychain" }.count
        if let blocked = ownerGate(req, &ctx, summary: "Permanently remove plaintext copies already in Vault: delete \(files) file(s), blank the values in \(lines) file(s) (replaced by vault:NAME), delete \(kc) Keychain item(s)", kind: "delete-copies", queue: true) {
            return blocked
        }
        let prints = store.read { Set($0.keys.map(\.fingerprint)) }
        let sweeper = Sweeper(fingerprint: { [cipher = store.cipher] in cipher.fingerprint($0) }, vaultPrints: [:])
        var results: [JSONValue] = []
        var done = 0
        for item in items {
            let mode = item["mode"]?.string ?? ""
            let label = item["path"]?.string ?? "keychain:\(item["service"]?.string ?? "")/\(item["account"]?.string ?? "")"
            do {
                switch mode {
                case "file":
                    guard let path = item["path"]?.string else { throw VaultError.message("no path") }
                    let data = try Data(contentsOf: URL(fileURLWithPath: path))
                    // Either the whole file is in Vault (as a document), or every secret found in it is.
                    let wholeText = String(data: data, encoding: .utf8)
                    let wholeInVault = prints.contains(store.cipher.fingerprint(wholeText ?? data.base64EncodedString()))
                    let found = sweeper.scanFile(URL(fileURLWithPath: path), data).filter { $0.note?.hasPrefix("public") != true }
                    let missing = wholeInVault ? [] : found.filter { !prints.contains($0.fingerprint) }
                    guard wholeInVault || !found.isEmpty else {
                        throw VaultError.message("kept: Vault holds neither this file nor any secret found in it")
                    }
                    guard missing.isEmpty else {
                        throw VaultError.message("kept: \(missing.count) secret(s) in it are not in Vault (\(missing.map { $0.label ?? $0.locator }.joined(separator: ", ")))")
                    }
                    guard unlink(path) == 0 else { throw VaultError.message("could not delete (errno \(errno))") }
                    markDeleted(location: path)
                case "redact":
                    // Replace each value Vault holds with a marker naming where it went; the rest of the
                    // file stays byte-for-byte (shell history and other non-UTF-8 files included).
                    guard let path = item["path"]?.string else { throw VaultError.message("no path") }
                    let url = URL(fileURLWithPath: path)
                    var data = try Data(contentsOf: url)
                    let found = sweeper.scanFile(url, data).filter { prints.contains($0.fingerprint) }
                    guard !found.isEmpty else { throw VaultError.message("no value in it is in Vault") }
                    let names = store.read { d in Dictionary(d.keys.map { ($0.fingerprint, $0.name) }, uniquingKeysWith: { a, _ in a }) }
                    var replaced = 0
                    for f in found {
                        let v = try Sweeper.extract(path: path, locator: f.locator).value
                        guard v.utf8.count >= Redactor.minimumLength, let name = names[f.fingerprint] else { continue }
                        let (out, n) = Self.replaceBytes(data, Array(v.utf8), Array("vault:\(name)".utf8))
                        data = out
                        replaced += n
                    }
                    guard replaced > 0 else { throw VaultError.message("nothing replaced") }
                    let tmp = path + ".vault-tmp"
                    try data.write(to: URL(fileURLWithPath: tmp))
                    let perms = ((try? FileManager.default.attributesOfItem(atPath: path))?[.posixPermissions] as? Int) ?? 0o600
                    chmod(tmp, mode_t(perms))
                    guard rename(tmp, path) == 0 else { unlink(tmp); throw VaultError.message("could not rewrite (errno \(errno))") }
                    markDeleted(location: path)
                case "lines":
                    guard let path = item["path"]?.string else { throw VaultError.message("no path") }
                    let only = Set((item["names"]?.array ?? []).compactMap(\.string))
                    let text = try String(contentsOfFile: path, encoding: .utf8)
                    let entries = Sweeper.parseDotenv(text)
                    let removable = Set(entries.filter { (only.isEmpty || only.contains($0.name)) && prints.contains(store.cipher.fingerprint($0.value)) }.map(\.line))
                    guard !removable.isEmpty else { throw VaultError.message("no lines whose value is in Vault") }
                    let kept = text.components(separatedBy: "\n").enumerated().filter { !removable.contains($0.offset + 1) }.map(\.element)
                    let tmp = path + ".vault-tmp"
                    try kept.joined(separator: "\n").write(toFile: tmp, atomically: false, encoding: .utf8)
                    let perms = ((try? FileManager.default.attributesOfItem(atPath: path))?[.posixPermissions] as? Int) ?? 0o600
                    chmod(tmp, mode_t(perms))
                    guard rename(tmp, path) == 0 else { unlink(tmp); throw VaultError.message("could not rewrite (errno \(errno))") }
                    markDeleted(location: path)
                case "keychain":
                    guard let s = item["service"]?.string, let a = item["account"]?.string else { throw VaultError.message("need service and account") }
                    let v = try readLegacyKeychain(service: s, account: a)
                    guard prints.contains(store.cipher.fingerprint(v)) else { throw VaultError.message("kept: its value is not in Vault") }
                    if VaultPaths.isTest {
                        try FileManager.default.removeItem(at: VaultPaths.root.appendingPathComponent("legacy-keychain/\(s)/\(a)"))
                    } else {
                        let r = try Exec.run("/usr/bin/security", ["delete-generic-password", "-s", s, "-a", a], timeout: 30)
                        guard r.status == 0 else { throw VaultError.message("security delete failed (\(r.status))") }
                    }
                    markDeleted(location: "keychain:\(s)/\(a)")
                default:
                    throw VaultError.message("mode must be file, redact, lines or keychain")
                }
                done += 1
                results.append(.object(["copy": .string(label), "ok": .bool(true)]))
                audit.record(actor: ctx.approvedVia == nil ? ctx.caller.label : "owner", action: "delete-copy", result: "ok", detail: "\(mode) \(label)")
            } catch {
                results.append(.object(["copy": .string(label), "ok": .bool(false), "error": .string("\(error)")]))
                audit.record(actor: ctx.caller.label, action: "delete-copy", result: "kept", detail: "\(mode) \(label): \(error)")
            }
        }
        let kept = results.filter { $0["ok"]?.bool == false }.map { "\($0["copy"]?.string ?? "?"): \($0["error"]?.string ?? "")" }
        return Response(ok: kept.isEmpty,
                        error: kept.isEmpty ? nil : "\(kept.count) of \(items.count) copies were kept: " + kept.prefix(5).joined(separator: "; ") + (kept.count > 5 ? "; …" : ""),
                        message: "Removed \(done) of \(items.count) plaintext copies.", data: .array(results), pending: nil)
    }

    static func replaceBytes(_ data: Data, _ needle: [UInt8], _ repl: [UInt8]) -> (Data, Int) {
        guard !needle.isEmpty else { return (data, 0) }
        var out = Data()
        out.reserveCapacity(data.count)
        var count = 0
        data.withUnsafeBytes { raw in
            let base = raw.bindMemory(to: UInt8.self)
            var i = 0
            while i < base.count {
                if i + needle.count <= base.count, base[i] == needle[0],
                   memcmp(base.baseAddress! + i, needle, needle.count) == 0 {
                    out.append(contentsOf: repl)
                    i += needle.count
                    count += 1
                } else {
                    out.append(base[i])
                    i += 1
                }
            }
        }
        return (out, count)
    }

    func markDeleted(location: String) {
        try? store.mutate { d in
            for i in d.keys.indices {
                for j in d.keys[i].origins.indices where d.keys[i].origins[j].location == location && d.keys[i].origins[j].deletedAt == nil {
                    d.keys[i].origins[j].deletedAt = Date()
                }
            }
        }
    }

    // MARK: rotation report

    static func providerRisk(_ k: KeyMeta) -> (Double, String) {
        let id = k.provider ?? ""
        let live = k.hint?.contains("live") == true || k.name.lowercased().contains("live")
        switch id {
        case "stripe-secret", "stripe-restricted": return live ? (10, "live Stripe: moves money") : (4, "Stripe test mode")
        case "cloudflare-api-token", "cloudflare-token-minter": return (9, "Cloudflare: DNS, Workers, every site")
        case "github-pat": return (9, "GitHub: code and Actions secrets")
        case "aws-access-key-id", "aws-secret-access-key": return (9, "AWS")
        case "supabase-secret": return (8, "database admin")
        case "google-service-account": return (8, "Google Cloud service account")
        case "r2-access-key-id", "r2-secret-access-key": return (7, "R2 storage")
        case "google-oauth-secret", "github-oauth-secret": return (7, "sign-in for a live site")
        case "openrouter", "openrouter-management", "openai", "anthropic", "gemini", "elevenlabs", "fal", "runpod": return (6, "spends money")
        case "discord-bot", "slack": return (6, "posts as you")
        case "pem-private-key": return (8, "private key")
        case "recovery-codes": return (9, "account recovery")
        case "resend", "sendgrid": return (5, "sends mail as you")
        case "stripe-webhook": return (4, "webhook signing")
        default:
            let n = k.envName.uppercased()
            if n.contains("DATABASE_URL") || n.contains("POSTGRES") { return (7, "database credentials") }
            if n.contains("AUTH_SECRET") || n.contains("JWT") || n.contains("SESSION") { return (6, "signs sessions") }
            return (4, "credential")
        }
    }

    func rotationReport(_ req: Request) -> Response {
        let keys = store.read { $0.keys }
        var rows: [(Double, JSONValue)] = []
        for k in keys where !k.exposures.isEmpty {
            let (risk, why) = Self.providerRisk(k)
            let kinds = Set(k.exposures.map(\.kind))
            var factor = 0.0
            if kinds.contains("git-history") { factor += 3 }
            if kinds.contains("plaintext-file") { factor += 2 }
            if kinds.contains("keychain-security-readable") { factor += 1.5 }
            let rotatedSince = k.rotatedAt.map { r in k.exposures.allSatisfy { $0.noticedAt < r } } ?? false
            if rotatedSince { continue }
            let score = risk * max(factor, 1)
            let kind = k.provider.flatMap(Providers.kind)
            rows.append((score, .object([
                "name": .string(k.name), "score": .number(score.rounded()), "why": .string(why),
                "exposures": JSONValue.from(Array(kinds).sorted()),
                "copies": .number(Double(k.origins.filter { $0.deletedAt == nil }.count)),
                "rotate": .string("vault rotate \(k.name)"),
                "mintPage": kind.map { .string($0.mintURL) } ?? .null,
            ])))
        }
        rows.sort { $0.0 > $1.0 }
        return .ok("\(rows.count) key(s) were exposed before Vault held them and have not been rotated since.", data: .array(rows.map(\.1)))
    }
}
