import Foundation

extension Broker {
    // MARK: destinations

    func destAdd(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let id = req.string("id"), Naming.isValidDestinationId(id) else {
            throw VaultError.message("give the destination an id (letters, digits, - : _ .), e.g. cf:shop-prod")
        }
        guard let kind = req.string("kind") else { throw VaultError.message("which kind? \(Destinations.kinds.keys.sorted().joined(separator: ", "))") }
        let project = req.string("project") ?? defaultProject(ctx)
        guard let project, Naming.isValidProject(project) else { throw VaultError.message("which project does this destination belong to? (--project)") }
        var params: [String: String] = [:]
        for (k, v) in req.args["params"]?.object ?? [:] { if let s = v.string { params[k] = s } }
        let authKey = req.string("auth")
        let dest = Destination(id: id, kind: kind, project: project, params: params, authKey: authKey,
                               createdBy: ctx.caller.label, createdAt: Date(), label: req.string("label"))
        try Destinations.validate(dest)
        if let a = authKey {
            let k = try requireKey(a)
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .push, key: k) }
            if !d.allowed && !ctx.ownerConfirmed,
               let blocked = ownerGate(req, &ctx, summary: "Let destination \(id) authenticate with \(a)", kind: "dest-add") {
                return blocked
            }
        }
        if !ctx.ownerConfirmed {
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .manageDestinations, project: project) }
            if !d.allowed, let blocked = ownerGate(req, &ctx, summary: "Add destination \(id) (\(kind)) to \(project)", kind: "dest-add") {
                return blocked
            }
        }
        try store.mutate { d in
            if d.destinations.contains(where: { $0.id == id }) { throw VaultError.message("destination \(id) already exists (vault dest rm \(id) first)") }
            d.destinations.append(dest)
        }
        audit.record(actor: ctx.caller.label, action: "dest-add", result: "ok", destination: id,
                     detail: "\(kind) \(params.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " "))\(authKey.map { " auth=\($0)" } ?? "")")
        return .ok("Added destination \(id) (\(kind)) for \(project)")
    }

    func destList(_ req: Request) -> Response {
        let project = req.string("project")
        let list = store.read { $0.destinations.filter { project == nil || $0.project == project } }
        let deployed = store.read { d -> [String: Int] in
            var c: [String: Int] = [:]
            for k in d.keys { for dep in Set(k.deployments.map(\.destination)) { c[dep, default: 0] += 1 } }
            return c
        }
        let out = list.map { dest -> JSONValue in
            var o = JSONValue.from(dest).object ?? [:]
            o["keysDeployed"] = .number(Double(deployed[dest.id] ?? 0))
            return .object(o)
        }
        return .ok(data: .array(out))
    }

    func destRemove(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let id = req.string("id"), let dest = store.read({ $0.destination(id) }) else {
            throw VaultError.notFound("destination \(req.string("id") ?? "?")")
        }
        if !ctx.ownerConfirmed {
            let d = store.read { PolicyEngine(policy: $0.policy).decide(ctx.caller, .manageDestinations, project: dest.project) }
            if !d.allowed, let blocked = ownerGate(req, &ctx, summary: "Remove destination \(id)", kind: "dest-rm") { return blocked }
        }
        try store.mutate { $0.destinations.removeAll { $0.id == id } }
        audit.record(actor: ctx.caller.label, action: "dest-rm", result: "ok", destination: id)
        return .ok("Removed destination \(id). Values already pushed there stay there; Vault's deployment records for it are kept for reference.")
    }

    // MARK: push

    func push(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let to = req.string("to") else { throw VaultError.message("push where? (--to <destination>; see `vault dest ls`)") }
        var names = req.strings("names")
        if names.isEmpty, let p = req.string("project") {
            names = store.read { d in d.keys.filter { $0.project == p && $0.kind == "token" }.map(\.name) }
        }
        guard !names.isEmpty else { throw VaultError.message("push which keys?") }
        var remote: [String: String] = [:]
        for (k, v) in req.args["as"]?.object ?? [:] { if let s = v.string { remote[k] = s } }
        let items = try names.map { name -> (KeyMeta, String) in
            let k = try requireKey(name)
            let r = remote[name] ?? k.envName
            guard Naming.isValidEnvName(r) else { throw VaultError.message("\(r) is not a valid secret name") }
            return (k, r)
        }
        return try pushCore(items, to: to, req, &ctx)
    }

    /// Re-push every key deployed at one destination to another (e.g. a new Cloudflare account).
    func repush(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let from = req.string("from"), let to = req.string("to") else { throw VaultError.message("usage: repush --from <dest> --to <dest>") }
        guard store.read({ $0.destination(to) }) != nil else { throw VaultError.notFound("destination \(to)") }
        let items: [(KeyMeta, String)] = store.read { d in
            d.keys.compactMap { k in
                guard let dep = k.deployments.filter({ $0.destination == from }).max(by: { $0.pushedAt < $1.pushedAt }) else { return nil }
                return (k, dep.remoteName)
            }
        }
        guard !items.isEmpty else { throw VaultError.message("Vault has no record of any key deployed at \(from)") }
        return try pushCore(items, to: to, req, &ctx)
    }

    func pushCore(_ items: [(KeyMeta, String)], to: String, _ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let dest = store.read({ $0.destination(to) }) else { throw VaultError.notFound("destination \(to) (see `vault dest ls`)") }
        let names = items.map(\.0.name)
        let summary = "Push \(names.joined(separator: ", ")) to \(to) (\(dest.kind)\(dest.params["script"].map { " \($0)" } ?? "")\(dest.params["worker"].map { " \($0)" } ?? "")\(dest.params["repo"].map { " \($0)" } ?? ""))"
        if let p = ctx.caller.problem {
            raiseAlert("Vault refused \(summary): \(p)", session: ctx.caller.session)
            return .fail("refused: \(p)")
        }
        if items.contains(where: { $0.0.kind == "document" }) {
            throw VaultError.message("documents are not pushed; only tokens are")
        }
        let blocked = items.compactMap { k, _ in k.doNotPush.map { "\(k.name): \($0)" } }
        if !blocked.isEmpty {
            audit.record(actor: ctx.caller.label, action: "push", result: "blocked", keys: items.map(\.0.name), destination: to,
                         detail: blocked.joined(separator: "; "))
            return .fail("refused, marked do-not-push:\n  " + blocked.joined(separator: "\n  ") + "\n(only the owner can lift this: vault set <key> --no-push \"\")")
        }
        if !ctx.ownerConfirmed {
            if ctx.caller.kind == .outside {
                if let blocked = ownerGate(req, &ctx, summary: summary, kind: "push", phoneOK: true, keys: names) { return blocked }
            } else {
                let (engine, approveNew) = store.read { (PolicyEngine(policy: $0.policy), $0.policy.approveNewDeployments) }
                var denied: [String] = []
                for (k, _) in items {
                    let d = engine.decide(ctx.caller, .push, key: k)
                    if !d.allowed { denied.append("\(k.name): \(d.reason)") }
                }
                let destOK = engine.isAllKeys(ctx.caller) || engine.directs(ctx.caller, project: dest.project)
                    || items.allSatisfy({ $0.0.project == dest.project })
                if !destOK { denied.append("\(to) belongs to \(dest.project), which \(ctx.caller.label) does not direct") }
                if let a = dest.authKey, let ak = store.read({ $0.key(named: a) }) {
                    let d = engine.decide(ctx.caller, .push, key: ak)
                    if !d.allowed { denied.append("\(to) authenticates with \(a): \(d.reason)") }
                }
                let fresh = items.filter { k, r in !k.deployments.contains { $0.destination == to && $0.remoteName == r } }
                let needsOwner = !denied.isEmpty || (approveNew && !fresh.isEmpty)
                if needsOwner, let name = delegate(for: ctx.caller, kind: "push", keys: names) {
                    // Agent mode: a delegate's push goes ahead (logged, capped).
                    audit.record(actor: name, action: "push", result: "delegate-allowed", keys: names, destination: to,
                                 detail: denied.isEmpty ? "first time there for \(fresh.map(\.0.name).joined(separator: ", "))" : denied.joined(separator: "; "))
                } else if !denied.isEmpty {
                    audit.record(actor: ctx.caller.label, action: "push", result: "denied", keys: names, destination: to, detail: denied.joined(separator: "; "))
                    return .fail("denied:\n  " + denied.joined(separator: "\n  "))
                } else if approveNew && !fresh.isEmpty {
                    return enqueue(req, ctx, summary: summary + " — first time there for \(fresh.map(\.0.name).joined(separator: ", "))",
                                   kind: "push", phoneOK: true, keys: names)
                }
            }
        }
        if !ctx.ownerConfirmed, let limited = noteKeyUse(ctx, keys: names, verb: "push") { return limited }
        var auth: String?
        if let a = dest.authKey {
            guard let ak = store.read({ $0.key(named: a) }), let v = secretValue(ak.id) else {
                throw VaultError.message("\(to) authenticates with \(a), which is not in Vault")
            }
            auth = v
        }
        let entries = items.compactMap { k, r -> PushEntry? in
            secretValue(k.id).map { PushEntry(keyName: k.name, remoteName: r, value: $0) }
        }
        let outcomes = Destinations.push(dest, entries: entries, auth: auth)
        let now = Date()
        let by = ctx.ownerConfirmed && ctx.caller.kind == .outside ? "owner" : ctx.caller.label
        try store.mutate { d in
            for o in outcomes where o.ok {
                // That remote name now holds this key: no other key is deployed there any more, so a
                // later rotation of the old one (e.g. a _TEST key after _LIVE replaced it) never
                // re-pushes into this slot.
                for j in d.keys.indices where d.keys[j].name != o.key {
                    d.keys[j].deployments.removeAll { $0.destination == to && $0.remoteName == o.remoteName }
                }
                guard let i = d.keys.firstIndex(where: { $0.name == o.key }) else { continue }
                d.keys[i].deployments.removeAll { $0.destination == to && $0.remoteName == o.remoteName }
                d.keys[i].deployments.append(Deployment(destination: to, remoteName: o.remoteName, pushedAt: now,
                                                        pushedBy: by, version: d.keys[i].version))
            }
        }
        for o in outcomes {
            audit.record(actor: by, action: "push", result: o.ok ? "ok" : "failed", keys: [o.key], destination: to,
                         detail: "as \(o.remoteName)\(ctx.approvedVia.map { "; approved via \($0)" } ?? ""): \(o.detail)")
        }
        let okCount = outcomes.filter(\.ok).count
        let lines = outcomes.map { "\($0.ok ? "✓" : "✗") \($0.key) → \(to) as \($0.remoteName): \($0.detail)" }
        if okCount > 0 { host?.notify(title: "Pushed \(okCount) to \(to)", body: outcomes.filter(\.ok).map(\.key).joined(separator: ", ")) }
        let failed = outcomes.filter { !$0.ok }
        let errorText: String? = failed.isEmpty ? nil : (outcomes.count == 1
            ? "The push didn't go through: \(failed[0].detail)"
            : "\(failed.count) of \(outcomes.count) didn't go through: " + failed.map { "\($0.key): \($0.detail)" }.joined(separator: "; "))
        let resp = Response(ok: failed.isEmpty, error: errorText,
                            message: lines.joined(separator: "\n"), data: JSONValue.from(outcomes), pending: nil)
        return resp
    }

    /// Names that actually exist at a destination, next to what Vault thinks it pushed there.
    public func checkDestination(_ id: String) throws -> (remote: [String], recorded: [String]) {
        guard let dest = store.read({ $0.destination(id) }) else { throw VaultError.notFound(id) }
        let auth = dest.authKey.flatMap { a in store.read { $0.key(named: a) }.flatMap { secretValue($0.id) } }
        let remote = try Destinations.remoteNames(dest, auth: auth)
        let recorded = store.read { d in d.keys.flatMap { $0.deployments.filter { $0.destination == id }.map(\.remoteName) } }
        return (remote.sorted(), Array(Set(recorded)).sorted())
    }
}
