import Foundation

extension Broker {
    public static let armMinutes: Double = 10

    func mint(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let pid = req.string("provider"), let kind = Providers.kind(pid) else {
            throw VaultError.message("which provider? \(Providers.all.map(\.id).joined(separator: ", "))")
        }
        let project = req.string("project") ?? defaultProject(ctx)
        guard let (p, env) = Naming.split(req.string("name") ?? kind.envName, defaultProject: project) else {
            throw VaultError.message("which project? (vault mint \(kind.id) <project>)")
        }
        let name = "\(p)/\(env)"
        if store.read({ $0.key(named: name) }) != nil {
            throw VaultError.message("\(name) already exists. To replace it with a new one: vault rotate \(name)")
        }
        if let problem = ctx.caller.problem { return .fail("refused: \(problem)") }
        if ctx.caller.kind == .session && !ctx.ownerConfirmed {
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .manageDestinations, project: p) }
            if !d.allowed { return .fail("denied: \(d.reason)") }
        }
        if req.bool("api") == true {
            return try mintViaAPI(kind, name: name, replace: false, req, &ctx)
        }
        return armAndOpen(kind, name: name, project: p, rotating: false, ctx: ctx, purpose: req.string("purpose"))
    }

    func rotate(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name") else { throw VaultError.message("rotate which key?") }
        let k = try requireKey(name)
        if let problem = ctx.caller.problem { return .fail("refused: \(problem)") }
        if !ctx.ownerConfirmed {
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .replace, key: k) }
            if !d.allowed {
                if let blocked = ownerGate(req, &ctx, summary: "Rotate \(name)", kind: "rotate") { return blocked }
            }
        }
        let kind = (req.string("provider") ?? k.provider).flatMap(Providers.kind)
        if req.bool("api") == true {
            guard let kind else { throw VaultError.message("Vault does not know \(name)'s provider; pass --provider") }
            return try mintViaAPI(kind, name: name, replace: true, req, &ctx)
        }
        guard let kind else {
            let a = CaptureArm(id: Random.id("arm"), kindId: nil, name: name, project: k.project, purpose: nil,
                               expiresAt: Date().addingTimeInterval(Self.armMinutes * 60), requestedBy: ctx.caller.label, rotating: true)
            setArm(a)
            return .ok("Armed for 10 minutes: the next key you copy replaces \(name) and is pushed to its \(Set(k.deployments.map(\.destination)).count) destination(s).")
        }
        return armAndOpen(kind, name: name, project: k.project, rotating: true, ctx: ctx, purpose: nil)
    }

    func armAndOpen(_ kind: ProviderKind, name: String, project: String, rotating: Bool, ctx: RequestContext, purpose: String?) -> Response {
        let a = CaptureArm(id: Random.id("arm"), kindId: kind.id, name: name, project: project, purpose: purpose,
                           expiresAt: Date().addingTimeInterval(Self.armMinutes * 60), requestedBy: ctx.caller.label, rotating: rotating)
        setArm(a)
        if let url = URL(string: kind.mintURL) { host?.openURL(url) }
        audit.record(actor: ctx.caller.label, action: rotating ? "rotate" : "mint", result: "armed", keys: [name], detail: "opened \(kind.mintURL)")
        let shape = kind.pattern == nil ? "the next key-like value you copy" : "the next \(kind.displayName) you copy (Vault checks its shape)"
        let after = rotating ? " It then goes to every place the old one was deployed, and Vault reminds you to revoke the old one." : ""
        return .ok("Opened \(kind.mintURL) in your browser. \(kind.steps). Vault saves \(shape) as \(name) and wipes the clipboard (armed for 10 minutes).\(after)")
    }

    func captureStatus() -> Response {
        guard let a = currentArm() else { return .ok("Nothing armed.") }
        return .ok("Armed: the next \(a.kindId.flatMap(Providers.kind)?.displayName ?? "key") you copy is saved as \(a.name) (until \(Self.when(a.expiresAt)))", data: JSONValue.from(a))
    }

    func disarm(_ ctx: RequestContext) -> Response {
        guard let a = currentArm() else { return .ok("Nothing armed.") }
        setArm(nil)
        audit.record(actor: ctx.caller.label, action: "disarm", result: "ok", keys: [a.name])
        return .ok("Disarmed (\(a.name) was not saved).")
    }

    /// Called by the app each time the clipboard changes while a capture is armed. Returns the
    /// confirmation text when it saved something.
    public func offerCapture(_ clip: ClipboardRead) -> String? {
        guard let a = currentArm() else { return nil }
        let value = clip.value.trimmingCharacters(in: .whitespacesAndNewlines)
        let kind = a.kindId.flatMap(Providers.kind)
        if let kind, kind.pattern != nil {
            guard Providers.matches(kind, value) else { return nil }
        } else {
            guard Providers.looksLikeToken(value) else { return nil }
        }
        do {
            let r = try save(SaveSpec(name: a.name, value: value, kindId: kind?.id, purpose: a.purpose, source: "armed-capture",
                                      addedBy: "owner (copied while armed by \(a.requestedBy))", replace: a.rotating))
            host?.clearClipboard(ifUnchangedSince: clip.changeCount)
            setArm(nil)
            var msg = describe(r)
            if a.rotating && r.outcome == "replaced" {
                msg += repushAfterRotation(r.meta)
                if let url = URL(string: kind?.revokeURL ?? kind?.mintURL ?? "") {
                    msg += " Now revoke the old one on the provider's page (Vault opened it)."
                    host?.openURL(url)
                }
            }
            host?.notify(title: a.rotating ? "Rotated" : "Saved", body: r.meta.name)
            return msg
        } catch {
            host?.notify(title: "Not saved", body: "\(error)")
            return nil
        }
    }

    /// After a rotation, put the new value everywhere the old one was.
    func repushAfterRotation(_ meta: KeyMeta) -> String {
        let byDest = Dictionary(grouping: meta.deployments, by: \.destination)
        guard !byDest.isEmpty else { return "" }
        var parts: [String] = []
        for (dest, deps) in byDest.sorted(by: { $0.key < $1.key }) {
            let remoteNames = Set(deps.map(\.remoteName))
            let me = Caller(kind: .outside, session: nil, fleetRole: nil, pid: getpid(), exe: "Vault rotation", hostPid: nil, hostStart: nil, problem: nil)
            var ctx = RequestContext(caller: me, ownerConfirmed: true, approvedVia: "rotation")
            for rn in remoteNames {
                let r = (try? pushCore([(meta, rn)], to: dest, Request(op: "push"), &ctx)) ?? .fail("push failed")
                parts.append(r.ok ? "re-pushed to \(dest)" : "re-push to \(dest) FAILED: \(r.error ?? "")")
            }
        }
        return ". " + parts.joined(separator: "; ") + "."
    }

    // MARK: minting through provider APIs

    func findKey(provider: String) -> KeyMeta? {
        store.read { d in d.keys.first { $0.provider == provider } }
    }

    func mintViaAPI(_ kind: ProviderKind, name: String, replace: Bool, _ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let api = kind.mintAPI else {
            throw VaultError.message("\(kind.displayName) has no key-minting API Vault can use; `vault mint \(kind.id)` opens the page instead")
        }
        let label = req.string("label") ?? "vault \(name) \(ISO8601DateFormatter().string(from: Date()).prefix(10))"
        switch api {
        case "cloudflare":
            let perms = req.strings("permissions")
            guard !perms.isEmpty, let account = req.string("account") else {
                throw VaultError.message("Cloudflare needs --account <account id> and --perm \"Workers Scripts Write\" (one or more)")
            }
            guard let minter = (req.string("minter").flatMap { n in store.read { $0.key(named: n) } }) ?? findKey(provider: "cloudflare-token-minter") else {
                throw VaultError.message("Vault holds no Cloudflare token-minting token yet. Make one once: vault mint cloudflare-token-minter shared (template \"Create Additional Tokens\")")
            }
            if let blocked = ownerGate(req, &ctx, summary: "Mint a Cloudflare API token \"\(label)\" (\(perms.joined(separator: ", "))) as \(name)", kind: "mint-api") {
                return blocked
            }
            guard let minterValue = secretValue(minter.id) else { throw VaultError.message("\(minter.name) has no value") }
            let token = try CloudflareMint.create(minterToken: minterValue, account: account, permissions: perms,
                                                  name: label, ttlDays: req.int("ttlDays"))
            let r = try save(SaveSpec(name: name, value: token.value, kindId: "cloudflare-api-token", purpose: "Cloudflare: \(perms.joined(separator: ", "))",
                                      source: "minted:cloudflare-api", addedBy: ctx.approvedVia == nil ? ctx.caller.label : "owner", replace: replace,
                                      expiresAt: token.expiresOn, notes: "Cloudflare token id \(token.id)"))
            audit.record(actor: ctx.caller.label, action: "mint-api", result: "ok", keys: [name], detail: "cloudflare token id \(token.id)")
            var msg = describe(r)
            if replace { msg += repushAfterRotation(r.meta) }
            host?.notify(title: "Minted", body: name)
            return .ok(msg)
        case "openrouter":
            guard let mgmt = (req.string("minter").flatMap { n in store.read { $0.key(named: n) } }) ?? findKey(provider: "openrouter-management") else {
                throw VaultError.message("Vault holds no OpenRouter management key yet. Make one once: vault mint openrouter-management shared")
            }
            let limit = req.int("limitUSD")
            if let blocked = ownerGate(req, &ctx, summary: "Mint an OpenRouter key \"\(label)\"\(limit.map { " with a $\($0) limit" } ?? "") as \(name)", kind: "mint-api") {
                return blocked
            }
            guard let mgmtValue = secretValue(mgmt.id) else { throw VaultError.message("\(mgmt.name) has no value") }
            let key = try OpenRouterMint.create(managementKey: mgmtValue, name: label, limitUSD: limit)
            let r = try save(SaveSpec(name: name, value: key.value, kindId: "openrouter", source: "minted:openrouter-api",
                                      addedBy: ctx.approvedVia == nil ? ctx.caller.label : "owner", replace: replace,
                                      notes: "OpenRouter key hash \(key.hash)"))
            audit.record(actor: ctx.caller.label, action: "mint-api", result: "ok", keys: [name], detail: "openrouter key hash \(key.hash)")
            var msg = describe(r)
            if replace { msg += repushAfterRotation(r.meta) }
            host?.notify(title: "Minted", body: name)
            return .ok(msg)
        default:
            throw VaultError.message("unknown mint API \(api)")
        }
    }
}

public enum CloudflareMint {
    public struct Minted { public var id: String; public var value: String; public var expiresOn: Date? }

    public static var apiBase = URL(string: "https://api.cloudflare.com/client/v4")!

    /// Looks up permission groups by name and creates a token scoped to one account.
    public static func create(minterToken: String, account: String, permissions: [String], name: String, ttlDays: Int?) throws -> Minted {
        let auth = ["Authorization": "Bearer \(minterToken)", "Content-Type": "application/json"]
        let groupsURL = apiBase.appendingPathComponent("user/tokens/permission_groups")
        let g = try HTTPClient.request("GET", groupsURL, headers: auth, allowedHost: { $0 == apiBase.host })
        guard g.status == 200, let obj = try JSONSerialization.jsonObject(with: g.body) as? [String: Any],
              let groups = obj["result"] as? [[String: Any]] else {
            throw VaultError.message("Cloudflare would not list permission groups (\(g.status)): \(Destinations.cfErrors(g.body))")
        }
        var accountGroups: [[String: String]] = [], zoneGroups: [[String: String]] = []
        for want in permissions {
            guard let grp = groups.first(where: { ($0["name"] as? String)?.caseInsensitiveCompare(want) == .orderedSame }),
                  let id = grp["id"] as? String else {
                throw VaultError.message("Cloudflare has no permission group named \"\(want)\"")
            }
            let scopes = grp["scopes"] as? [String] ?? []
            if scopes.contains(where: { $0.hasSuffix(".zone") }) { zoneGroups.append(["id": id]) } else { accountGroups.append(["id": id]) }
        }
        var policies: [[String: Any]] = []
        let acctResource = "com.cloudflare.api.account.\(account)"
        if !accountGroups.isEmpty {
            policies.append(["effect": "allow", "resources": [acctResource: "*"], "permission_groups": accountGroups])
        }
        if !zoneGroups.isEmpty {
            policies.append(["effect": "allow", "resources": [acctResource: ["com.cloudflare.api.account.zone.*": "*"]], "permission_groups": zoneGroups])
        }
        var body: [String: Any] = ["name": name, "policies": policies]
        var expires: Date?
        if let d = ttlDays, d > 0 {
            expires = Date().addingTimeInterval(Double(d) * 86400)
            body["expires_on"] = ISO8601DateFormatter().string(from: expires!)
        }
        let r = try HTTPClient.request("POST", apiBase.appendingPathComponent("user/tokens"), headers: auth,
                                       body: try JSONSerialization.data(withJSONObject: body), allowedHost: { $0 == apiBase.host })
        guard (200..<300).contains(r.status), let res = (try JSONSerialization.jsonObject(with: r.body) as? [String: Any])?["result"] as? [String: Any],
              let value = res["value"] as? String, let id = res["id"] as? String else {
            let why = (200..<300).contains(r.status) ? "unexpected response shape" : Destinations.cfErrors(r.body)
            throw VaultError.message("Cloudflare did not create the token (\(r.status)): \(why)")
        }
        return Minted(id: id, value: value, expiresOn: expires)
    }
}

public enum OpenRouterMint {
    public struct Minted { public var hash: String; public var value: String }
    public static var apiBase = URL(string: "https://openrouter.ai/api/v1")!

    public static func create(managementKey: String, name: String, limitUSD: Int?) throws -> Minted {
        var body: [String: Any] = ["name": name]
        if let l = limitUSD { body["limit"] = l }
        let r = try HTTPClient.request("POST", apiBase.appendingPathComponent("keys"),
                                       headers: ["Authorization": "Bearer \(managementKey)", "Content-Type": "application/json"],
                                       body: try JSONSerialization.data(withJSONObject: body), allowedHost: { $0 == apiBase.host })
        guard (200..<300).contains(r.status), let obj = try JSONSerialization.jsonObject(with: r.body) as? [String: Any],
              let value = obj["key"] as? String else {
            // Never echo a 2xx body: it may hold a key even if its shape was unexpected.
            let msg = (200..<300).contains(r.status) ? "unexpected response shape" : String(decoding: r.body.prefix(300), as: UTF8.self)
            throw VaultError.message("OpenRouter did not create the key (\(r.status)): \(msg)")
        }
        let hash = ((obj["data"] as? [String: Any])?["hash"] as? String) ?? "?"
        return Minted(hash: hash, value: value)
    }
}
