import Foundation

public struct SaveSpec {
    public var name: String
    public var value: String
    public var kindId: String?
    public var purpose: String?
    public var agentUse: Bool?
    public var docKind: String
    public var encoding: String
    public var source: String
    public var addedBy: String
    public var replace: Bool
    public var expiresAt: Date?
    public var rotateEveryDays: Int?
    public var origin: Origin?
    public var exposures: [Exposure]
    public var notes: String?

    public init(name: String, value: String, kindId: String? = nil, purpose: String? = nil, agentUse: Bool? = nil,
                docKind: String = "token", encoding: String = "utf8", source: String, addedBy: String,
                replace: Bool = false, expiresAt: Date? = nil, rotateEveryDays: Int? = nil, origin: Origin? = nil,
                exposures: [Exposure] = [], notes: String? = nil) {
        self.name = name; self.value = value; self.kindId = kindId; self.purpose = purpose
        self.agentUse = agentUse; self.docKind = docKind; self.encoding = encoding; self.source = source
        self.addedBy = addedBy; self.replace = replace; self.expiresAt = expiresAt
        self.rotateEveryDays = rotateEveryDays; self.origin = origin; self.exposures = exposures; self.notes = notes
    }
}

public struct SaveResult {
    public var meta: KeyMeta
    /// created, replaced, unchanged, merged (same value already stored under this name)
    public var outcome: String
    /// Other keys holding the very same value.
    public var sameValueAs: [String]
}

extension Broker {
    public static let retainPrevious: TimeInterval = 14 * 86400
    public static let maxValueBytes = 2 * 1024 * 1024

    /// The single place a value enters the store.
    public func save(_ spec: SaveSpec) throws -> SaveResult {
        var value = spec.value
        if spec.docKind == "token" { value = value.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard !value.isEmpty else { throw VaultError.message("nothing to save (the value is empty)") }
        guard value.utf8.count <= Self.maxValueBytes else { throw VaultError.message("too large to save (over 2 MB)") }
        guard let (project, env) = Naming.split(spec.name, defaultProject: nil) else {
            throw VaultError.message("\"\(spec.name)\" is not a valid name: use project/ENV_NAME (lowercase project, letters/digits/_ for the env name)")
        }
        let kind = spec.kindId.flatMap(Providers.kind) ?? (spec.docKind == "token" ? Providers.detect(value) : nil)
        let fp = store.cipher.fingerprint(value)
        let now = Date()
        let fullName = "\(project)/\(env)"
        let result: SaveResult = try store.mutate { d in
            let same = d.keys.filter { $0.fingerprint == fp && $0.name != fullName }.map(\.name)
            if let idx = d.keys.firstIndex(where: { $0.name == fullName }) {
                var meta = d.keys[idx]
                if meta.fingerprint == fp {
                    if let o = spec.origin, !meta.origins.contains(where: { $0.location == o.location && $0.locator == o.locator }) {
                        meta.origins.append(o)
                    }
                    for e in spec.exposures where !meta.exposures.contains(where: { $0.kind == e.kind && $0.location == e.location }) {
                        meta.exposures.append(e)
                    }
                    d.keys[idx] = meta
                    return SaveResult(meta: meta, outcome: "unchanged", sameValueAs: same)
                }
                guard spec.replace else {
                    throw VaultError.message("\(fullName) already exists with a different value. To rotate it: vault add \(fullName) --replace (or vault rotate \(fullName))")
                }
                var entry = d.secrets[meta.id] ?? SecretEntry(current: value, previous: [])
                entry.previous.append(RetiredValue(value: entry.current, version: meta.version, retiredAt: now))
                entry.previous = entry.previous.filter { now.timeIntervalSince($0.retiredAt) < Self.retainPrevious }
                entry.current = value
                d.secrets[meta.id] = entry
                meta.version += 1
                meta.rotatedAt = now
                if let days = (kind ?? meta.provider.flatMap(Providers.kind))?.expiresDays { meta.expiresAt = now.addingTimeInterval(Double(days) * 86400) }
                meta.fingerprint = fp
                meta.hint = Providers.hint(for: value, kind: kind ?? meta.provider.flatMap(Providers.kind))
                if let o = spec.origin { meta.origins.append(o) }
                meta.exposures = spec.exposures
                if let p = spec.purpose { meta.purpose = p }
                d.keys[idx] = meta
                d.lastProject = project
                return SaveResult(meta: meta, outcome: "replaced", sameValueAs: same)
            }
            let meta = KeyMeta(
                id: UUID().uuidString, name: fullName, project: project, envName: env,
                provider: kind?.id, purpose: spec.purpose ?? kind?.displayName,
                agentUse: spec.agentUse ?? (spec.docKind == "token" ? (kind?.agentUseDefault ?? false) : false),
                allowedHosts: kind?.allowedHosts ?? [], httpAuth: kind?.httpAuth,
                hint: spec.docKind == "token" ? Providers.hint(for: value, kind: kind) : nil,
                fingerprint: fp, addedAt: now, addedBy: spec.addedBy, source: spec.source, rotatedAt: nil,
                version: 1, expiresAt: spec.expiresAt ?? kind?.expiresDays.map { now.addingTimeInterval(Double($0) * 86400) },
                rotateEveryDays: spec.rotateEveryDays, deployments: [],
                kind: spec.docKind, encoding: spec.encoding, origins: spec.origin.map { [$0] } ?? [],
                exposures: spec.exposures, notes: spec.notes)
            d.keys.append(meta)
            d.secrets[meta.id] = SecretEntry(current: value, previous: [])
            if !d.projects.contains(project) { d.projects.append(project) }
            d.lastProject = project
            return SaveResult(meta: meta, outcome: "created", sameValueAs: same)
        }
        audit.record(actor: spec.addedBy, action: "save", result: result.outcome, keys: [fullName],
                     detail: "source \(spec.source)\(result.sameValueAs.isEmpty ? "" : "; same value as \(result.sameValueAs.joined(separator: ", "))")")
        return result
    }

    func describe(_ r: SaveResult) -> String {
        let what = r.meta.provider.flatMap(Providers.kind)?.displayName ?? (r.meta.kind == "document" ? "document" : "key")
        let hint = r.meta.hint.map { ", \($0)" } ?? ""
        let verb = ["created": "Saved", "replaced": "Rotated", "unchanged": "Already saved"][r.outcome] ?? "Saved"
        var s = "\(verb) \(r.meta.name) (\(what)\(hint))"
        if r.outcome == "replaced" { s += " — now version \(r.meta.version)" }
        if !r.sameValueAs.isEmpty { s += ". Same value as \(r.sameValueAs.joined(separator: ", "))" }
        return s
    }

    // MARK: add

    func add(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        if let p = ctx.caller.problem { return .fail("refused: \(p)") }
        if ctx.caller.kind == .service { return .fail("a background job can only use the keys it was approved for") }
        let source = req.string("source") ?? "clipboard"
        var value: String
        var clip: ClipboardRead?
        switch source {
        case "stdin":
            guard let v = req.string("value") else { throw VaultError.message("no value came in on stdin") }
            value = v
        case "clipboard":
            guard let r = host?.readClipboard(), !r.value.isEmpty else {
                throw VaultError.message("the clipboard is empty (copy the key first)")
            }
            clip = r
            value = r.value
        default:
            throw VaultError.message("source must be clipboard or stdin")
        }
        let docKind = req.string("kind") ?? (value.trimmingCharacters(in: .whitespacesAndNewlines).contains("\n") ? "document" : "token")
        let kind = req.string("provider").flatMap(Providers.kind) ?? (docKind == "token" ? Providers.detect(value.trimmingCharacters(in: .whitespacesAndNewlines)) : nil)
        if let pid = req.string("provider"), Providers.kind(pid) == nil {
            throw VaultError.message("unknown provider \(pid) (see `vault providers`)")
        }
        // No name given, and a session announced the key the owner is pasting (vault expect): use it.
        var expected: Expectation?
        if req.string("name") == nil, source == "clipboard", let e = nextExpectation() {
            if let m = SaveDefaults.mismatch(expected: e, value: value, detected: kind) {
                throw VaultError.message("\(e.requestedBy) asked for \(e.name). \(m) Not saved; if you're sure, give the name: vault add \(e.name)")
            }
            expected = e
        }
        let rawName = expected?.name ?? req.string("name") ?? kind?.envName
        guard let rawName else {
            throw VaultError.message("give it a name (project/ENV_NAME); Vault could not tell what this key is")
        }
        let project = req.string("project") ?? defaultProject(ctx)
        guard let (p, env) = Naming.split(rawName, defaultProject: project) else {
            throw VaultError.message("\"\(rawName)\" is not a valid name. Use project/ENV_NAME, e.g. shop/OPENROUTER_API_KEY")
        }
        let full = "\(p)/\(env)"
        let replace = req.bool("replace") ?? false
        if replace, let existing = store.read({ $0.key(named: full) }) {
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .replace, key: existing) }
            if !d.allowed, let blocked = ownerGate(req, &ctx, summary: "Rotate \(full) to a new value", kind: "replace", queue: false) {
                return blocked
            }
        }
        let spec = SaveSpec(
            name: full, value: value, kindId: kind?.id, purpose: req.string("purpose"),
            agentUse: req.bool("agentUse"), docKind: docKind, encoding: req.string("encoding") == "base64" ? "base64" : "utf8",
            source: source == "stdin" ? "stdin" : "clipboard",
            addedBy: ctx.caller.label, replace: replace,
            expiresAt: req.int("expiresDays").map { Date().addingTimeInterval(Double($0) * 86400) },
            rotateEveryDays: req.int("rotateEveryDays"), notes: req.string("notes"))
        let r = try save(spec)
        if let c = clip { host?.clearClipboard(ifUnchangedSince: c.changeCount) }
        if let e = expected { fulfil(e) }
        let msg = describe(r) + (expected.map { " (requested by \($0.requestedBy))" } ?? "")
        host?.notify(title: r.outcome == "replaced" ? "Rotated" : "Saved", body: r.meta.name)
        if r.outcome == "replaced", !r.meta.deployments.isEmpty {
            return .ok(msg + ". It is deployed at \(Set(r.meta.deployments.map(\.destination)).sorted().joined(separator: ", ")); push the new version with `vault push \(r.meta.name) --to <dest>` (or `vault rotate` does it for you).",
                       data: JSONValue.from(r.meta))
        }
        return .ok(msg + (clip != nil ? ". Clipboard wiped." : ""), data: JSONValue.from(r.meta))
    }

    // MARK: set / rm

    func set(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name") else { throw VaultError.message("which key? (name)") }
        let k = try requireKey(name)
        var ownerFields = ["agentUse", "allowedHosts", "httpAuth"]
        // Blocking pushes is a director's call; lifting a block is the owner's.
        if req.args["doNotPush"] != nil, (req.string("doNotPush") ?? "").isEmpty, k.doNotPush != nil { ownerFields.append("doNotPush") }
        let touchesOwner = ownerFields.contains { req.args[$0] != nil }
        if touchesOwner {
            if req.bool("agentUse") == true && !k.agentUse && ctx.caller.kind == .session && !ctx.ownerConfirmed && req.bool("permanent") != true {
                return .fail("\(name) is push-only. For a job, ask for a time-limited grant instead: vault grant \"\(ctx.caller.label)\" \(name) --use --hours 2. (To make it usable by agents for good, add --permanent; the owner approves.)")
            }
            var parts: [String] = []
            if let v = req.bool("agentUse") { parts.append(v ? "let agents use it directly (run/http) PERMANENTLY" : "make it push-only (agents can push it, not use it)") }
            if req.args["allowedHosts"] != nil { parts.append("allowed hosts → \(req.strings("allowedHosts").joined(separator: ", "))") }
            if let v = req.string("httpAuth") { parts.append("http auth → \(v.isEmpty ? "none" : v.replacingOccurrences(of: "{}", with: "<key>"))") }
            if ownerFields.contains("doNotPush") { parts.append("LIFT the do-not-push block (\(k.doNotPush ?? ""))") }
            // Lifting a do-not-push block alone is "unblock" (a delegate may decide it in agent mode);
            // bundled with any other owner field it is "unblock+set", which stays the owner's.
            let present = ownerFields.filter { req.args[$0] != nil }
            let gateKind = ownerFields.contains("doNotPush") ? (present.count > 1 ? "unblock+set" : "unblock") : "set"
            if let blocked = ownerGate(req, &ctx, summary: "\(name): \(parts.joined(separator: "; "))", kind: gateKind, keys: [name]) {
                return blocked
            }
        } else if !ctx.ownerConfirmed {
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .replace, key: k) }
            if !d.allowed, let blocked = ownerGate(req, &ctx, summary: "Change \(name)'s details", kind: "set") { return blocked }
        }
        var changed: [String] = []
        try store.mutate { d in
            guard let i = d.keys.firstIndex(where: { $0.name == name }) else { throw VaultError.notFound(name) }
            if let v = req.string("purpose") { d.keys[i].purpose = v; changed.append("purpose") }
            if let v = req.string("notes") { d.keys[i].notes = v; changed.append("notes") }
            if let v = req.int("rotateEveryDays") { d.keys[i].rotateEveryDays = v > 0 ? v : nil; changed.append("rotate-every") }
            if let v = req.int("expiresDays") { d.keys[i].expiresAt = v > 0 ? Date().addingTimeInterval(Double(v) * 86400) : nil; changed.append("expires") }
            if let v = req.bool("agentUse") { d.keys[i].agentUse = v; changed.append("agent-use=\(v)") }
            if req.args["allowedHosts"] != nil { d.keys[i].allowedHosts = req.strings("allowedHosts"); changed.append("allowed-hosts") }
            if let v = req.string("httpAuth") { d.keys[i].httpAuth = v.isEmpty ? nil : v; changed.append("http-auth") }
            if let v = req.string("doNotPush") {
                d.keys[i].doNotPush = v.isEmpty ? nil : v
                changed.append(v.isEmpty ? "push block lifted" : "do-not-push: \(v)")
            }
        }
        audit.record(actor: ctx.caller.label, action: "set", result: "ok", keys: [name], detail: changed.joined(separator: ", "))
        return .ok("Updated \(name): \(changed.isEmpty ? "nothing" : changed.joined(separator: ", "))")
    }

    func remove(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name") else { throw VaultError.message("which key? (name)") }
        let k = try requireKey(name)
        let deployed = k.deployments.isEmpty ? "" : " (still deployed at \(Set(k.deployments.map(\.destination)).sorted().joined(separator: ", ")); removing it from Vault does not remove it there)"
        if let blocked = ownerGate(req, &ctx, summary: "Delete \(name) from Vault\(deployed)", kind: "rm") { return blocked }
        try store.mutate { d in
            d.keys.removeAll { $0.id == k.id }
            d.secrets[k.id] = nil
        }
        audit.record(actor: ctx.caller.label, action: "rm", result: "ok", keys: [name], detail: ctx.approvedVia)
        return .ok("Deleted \(name) from Vault\(deployed)")
    }

    /// Rename a key (same value, same deployments; only Vault's name changes).
    func move(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let from = req.string("from"), let toRaw = req.string("to") else { throw VaultError.message("usage: vault mv <project/NAME> <project/NEW_NAME>") }
        let k = try requireKey(from)
        guard let (p, env) = Naming.split(toRaw, defaultProject: k.project) else { throw VaultError.message("\(toRaw) is not a valid name") }
        let to = "\(p)/\(env)"
        guard store.read({ $0.key(named: to) }) == nil else { throw VaultError.message("\(to) already exists") }
        if !ctx.ownerConfirmed {
            let (a, b) = store.read { d in
                let e = PolicyEngine(policy: d.policy)
                return (e.decide(ctx.caller, .replace, key: k), e.decide(ctx.caller, .manageDestinations, project: p))
            }
            if !(a.allowed && b.allowed), let blocked = ownerGate(req, &ctx, summary: "Rename \(from) to \(to)", kind: "mv") { return blocked }
        }
        try store.mutate { d in
            guard let i = d.keys.firstIndex(where: { $0.name == from }) else { throw VaultError.notFound(from) }
            d.keys[i].name = to
            d.keys[i].project = p
            d.keys[i].envName = env
            if !d.projects.contains(p) { d.projects.append(p) }
            for j in d.policy.grants.indices where d.policy.grants[j].scope == from { d.policy.grants[j].scope = to }
        }
        audit.record(actor: ctx.approvedVia == nil ? ctx.caller.label : "owner", action: "mv", result: "ok", keys: [from, to])
        return .ok("Renamed \(from) → \(to). Its deployments keep their remote names.")
    }

    // MARK: grants and roles

    public static let maxPushOnlyUseHours: Double = 24

    func grant(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let session = req.string("session"), let scope = req.string("scope") else {
            throw VaultError.message("usage: grant <session> <project|project/KEY>")
        }
        let actions = grantActions(req)
        guard actions.allSatisfy({ ["use", "push"].contains($0) }) else { throw VaultError.message("actions are use and/or push") }
        let project = scope.split(separator: "/").first.map(String.init) ?? scope
        let key = scope.contains("/") ? try requireKey(scope) : nil
        guard Naming.isValidProject(project) else { throw VaultError.message("unknown project \(project)") }
        // A standing grant (always-on use, e.g. an MCP bridge): one key, no expiry, the owner approves it.
        if req.bool("standing") == true {
            guard let key else { throw VaultError.message("a standing grant is for one key: grant <session> <project/KEY> --use --standing") }
            guard ctx.caller.kind != .service else { return .fail("a background job can only use the keys it was approved for") }
            if let blocked = ownerGate(req, &ctx, summary: "Let \(session) use \(key.name) directly (run/http) with NO expiry (a standing grant; revoke any time with vault revoke)",
                                       kind: "grant", phoneOK: false, keys: [key.name]) {
                return blocked
            }
            let g = Grant(id: Random.id("gr"), session: session, scope: key.name, actions: ["use"], expiresAt: nil,
                          grantedBy: approverLabel(ctx), grantedAt: Date(), overridesPushOnly: true)
            try store.mutate { d in
                d.policy.grants.removeAll { !$0.isLive() || ($0.session == session && $0.scope == key.name && $0.expiresAt == nil) }
                d.policy.grants.append(g)
            }
            audit.record(actor: approverLabel(ctx), action: "grant", result: "ok", keys: [key.name], detail: "\(g.id): \(session) use, standing (no expiry)")
            return .ok("Granted \(session) standing use of \(key.name) (\(g.id)); revoke with: vault revoke \(g.id)")
        }
        // Using a push-only key is an exception the owner approves, for one key, for a few hours.
        let pushOnlyUse = isPushOnlyUse(req)
        var hours = grantHours(req)
        if pushOnlyUse {
            // Policy switch short-grants: a director may give ITSELF ≤3 h use of its own project's push-only key.
            // Agent mode: a director may give that to ANY session (its workers), unasked.
            let (auto, engine, agentOn) = store.read { d in
                (d.policy.autoShortGrants == true, PolicyEngine(policy: d.policy), d.policy.agentMode?.on == true && d.frozen == nil)
            }
            if auto || agentOn, !ctx.ownerConfirmed, ctx.caller.kind == .session, agentOn || ctx.caller.session == session, hours <= 3,
               let k = key, engine.directs(ctx.caller, project: k.project) {
                let g = Grant(id: Random.id("gr"), session: session, scope: k.name, actions: ["use"],
                              expiresAt: Date().addingTimeInterval(hours * 3600),
                              grantedBy: ctx.caller.session == session ? "policy (director, ≤3 h)" : "agent mode (\(ctx.caller.label), director → worker, ≤3 h)",
                              grantedAt: Date(), overridesPushOnly: true)
                try store.mutate { d in
                    d.policy.grants.removeAll { !$0.isLive() }
                    d.policy.grants.append(g)
                }
                audit.record(actor: session, action: "grant", result: "auto-allowed", keys: [k.name],
                             detail: "\(g.id): \(session) use for \(Self.hoursText(hours)) (own project's push-only key; policy)")
                return .ok("Granted \(session) use of \(k.name) for \(Self.hoursText(hours)) (\(g.id)) under the owner's policy; logged in the daily digest. It expires by itself.")
            }
            if let blocked = ownerGate(req, &ctx, summary: "Let \(session) use \(scope) directly (run/http) for \(Self.hoursText(hours)) — it is push-only; this expires by itself",
                                       kind: "grant", phoneOK: false, keys: [scope]) {
                return blocked
            }
        } else if !ctx.ownerConfirmed && !store.read({ PolicyEngine(policy: $0.policy) }).isAllKeys(ctx.caller) {
            let engine = store.read { PolicyEngine(policy: $0.policy) }
            if engine.directs(ctx.caller, project: project) {
                hours = min(hours, PolicyEngine.maxDirectorGrant / 3600)
            } else if let blocked = ownerGate(req, &ctx, summary: "Let \(session) \(actions.joined(separator: " and ")) \(scope) for \(Self.hoursText(hours))", kind: "grant", keys: [scope]) {
                return blocked
            }
        }
        let g = Grant(id: Random.id("gr"), session: session, scope: scope, actions: actions,
                      expiresAt: hours > 0 ? Date().addingTimeInterval(hours * 3600) : nil,
                      grantedBy: ctx.ownerConfirmed ? approverLabel(ctx) : ctx.caller.label, grantedAt: Date(),
                      overridesPushOnly: pushOnlyUse && ctx.ownerConfirmed ? true : nil)
        try store.mutate { d in
            d.policy.grants.removeAll { !$0.isLive() }
            d.policy.grants.append(g)
        }
        audit.record(actor: ctx.approvedVia == nil ? ctx.caller.label : approverLabel(ctx), action: "grant", result: "ok", keys: [scope],
                     detail: "\(g.id): \(session) \(actions.joined(separator: "+")) for \(Self.hoursText(hours))\(pushOnlyUse ? " (push-only key, approved by \(approverLabel(ctx)))" : "")")
        return .ok("Granted \(session) \(actions.joined(separator: " and ")) on \(scope) for \(Self.hoursText(hours)) (\(g.id)); it expires by itself.")
    }

    static func hoursText(_ h: Double) -> String {
        h < 1 ? "\(Int(h * 60)) minutes" : (h == h.rounded() ? "\(Int(h)) hour\(h == 1 ? "" : "s")" : String(format: "%.1f hours", h))
    }

    func revoke(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let id = req.string("id") else { throw VaultError.message("which grant? (id, see `vault policy`)") }
        guard let g = store.read({ $0.policy.grants.first { $0.id == id } }) else { throw VaultError.notFound(id) }
        let project = g.scope.split(separator: "/").first.map(String.init) ?? g.scope
        let engine = store.read { PolicyEngine(policy: $0.policy) }
        if !(engine.isAllKeys(ctx.caller) || engine.directs(ctx.caller, project: project)),
           let blocked = ownerGate(req, &ctx, summary: "Revoke grant \(id) (\(g.session) on \(g.scope))", kind: "revoke", keys: [g.scope]) {
            return blocked
        }
        try store.mutate { $0.policy.grants.removeAll { $0.id == id } }
        audit.record(actor: ctx.caller.label, action: "revoke", result: "ok", keys: [g.scope], detail: "\(id): \(g.session)")
        return .ok("Revoked \(id): \(g.session) no longer has \(g.actions.joined(separator: "+")) on \(g.scope)")
    }

    func setDirectors(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let project = req.string("project"), Naming.isValidProject(project) else { throw VaultError.message("which project?") }
        let sessions = req.strings("sessions")
        if let blocked = ownerGate(req, &ctx, summary: "Set the director(s) of \(project) to: \(sessions.isEmpty ? "nobody" : sessions.joined(separator: ", "))", kind: "directors") {
            return blocked
        }
        try store.mutate { d in
            d.policy.directors[project] = sessions.isEmpty ? nil : sessions
            if !d.projects.contains(project) { d.projects.append(project) }
        }
        audit.record(actor: ctx.caller.label, action: "directors", result: "ok", keys: [project], detail: sessions.joined(separator: ", "))
        return .ok("\(project) directors: \(sessions.isEmpty ? "none" : sessions.joined(separator: ", "))")
    }

    /// Several projects' directors in one request (one approval for the owner).
    func setDirectorsMap(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        let map = req.args["map"]?.object ?? [:]
        guard !map.isEmpty else { throw VaultError.message("no project=session pairs given") }
        var parsed: [(String, [String])] = []
        for (project, v) in map.sorted(by: { $0.key < $1.key }) {
            guard Naming.isValidProject(project) else { throw VaultError.message("\(project) is not a valid project name") }
            parsed.append((project, v.array?.compactMap(\.string) ?? []))
        }
        let summary = "Set project directors: " + parsed.map { "\($0.0) → \($0.1.isEmpty ? "nobody" : $0.1.joined(separator: ", "))" }.joined(separator: "; ")
        if let blocked = ownerGate(req, &ctx, summary: summary, kind: "directors") { return blocked }
        try store.mutate { d in
            for (project, sessions) in parsed {
                d.policy.directors[project] = sessions.isEmpty ? nil : sessions
                if !d.projects.contains(project) { d.projects.append(project) }
            }
        }
        audit.record(actor: ctx.approvedVia == nil ? ctx.caller.label : "owner", action: "directors", result: "ok",
                     keys: parsed.map(\.0), detail: summary)
        return .ok(summary)
    }

    func setAllKeys(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        let sessions = req.strings("sessions")
        if let blocked = ownerGate(req, &ctx, summary: "Let these sessions use every key: \(sessions.joined(separator: ", "))", kind: "all-keys") {
            return blocked
        }
        try store.mutate { $0.policy.allKeys = sessions }
        audit.record(actor: ctx.caller.label, action: "all-keys", result: "ok", detail: sessions.joined(separator: ", "))
        return .ok("All-keys sessions: \(sessions.isEmpty ? "none" : sessions.joined(separator: ", "))")
    }
}
