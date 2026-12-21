import Foundation

/// Approving Vault builds (see Releases.swift). Only this code adds to the approved-builds list,
/// and only when replaying a request the owner approved (Face ID on the phone or Touch ID on the
/// Mac), with the code hash and commit captured when the request was made — never re-read from
/// the bundle at approval time, so swapping the file after asking changes nothing.
extension Broker {
    func releaseRequest(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        let sealKey = store.cipher.approvedBuildsKey
        if ctx.ownerConfirmed, let h = req.string("cdhash"), let commit = req.string("commit"), let build = req.string("build") {
            guard h.count == 40, Data(hexString: h) != nil else { throw VaultError.message("bad code hash") }
            var builds: [ApprovedBuild]
            switch Releases.load(key: sealKey) {
            case .ok(let b): builds = b
            case .missing: builds = []
            case .altered:
                throw VaultError.message("the approved-builds list was changed outside Vault; repair it from the Vault menu first")
            }
            builds.removeAll { $0.cdhash == h }
            let via = ctx.approvedVia == "touch-id" ? "owner (Touch ID)" : (ctx.approvedVia ?? ctx.caller.label)
            let entry = ApprovedBuild(cdhash: h, commit: commit, build: build, approvedBy: via)
            builds.append(entry)
            try Releases.save(builds, key: sealKey)
            let desc = "commit \(commit) (built \(Releases.prettyBuild(build))), code hash \(h)"
            audit.record(actor: via, action: "release", result: "ok", detail: "approved Vault build \(desc)")
            return .ok("Approved Vault build \(desc). It can open your keys once installed (scripts/install.sh).")
        }
        guard let path = req.string("path") else { throw VaultError.message("usage: vault release request <path to Vault.app>") }
        let info = try CodeIdentity.ofBundle(at: path)
        guard info.identifier == Releases.appIdentifier else {
            throw VaultError.message("\(path) is signed as \(info.identifier), not as Vault (\(Releases.appIdentifier))")
        }
        if case .ok(let b) = Releases.load(key: sealKey), b.contains(where: { $0.cdhash == info.cdhash }) {
            return .ok("Already approved: \(Releases.describe(info)).")
        }
        // What the owner approves is exactly these values; the replay above uses them, not the file.
        var r = Request(op: req.op, args: ["path": .string(path)])
        r.args["cdhash"] = .string(info.cdhash)
        r.args["commit"] = .string(info.commit)
        r.args["build"] = .string(info.build)
        let summary = "Install Vault update: \(Releases.describe(info)) — once installed it can open all your keys"
        if let p = ctx.caller.problem {
            raiseAlert("Vault refused \(summary): \(p)", session: ctx.caller.session)
            return .fail("refused: \(p)")
        }
        if ctx.caller.kind == .service { return .fail("a background job cannot approve Vault builds") }
        if ctx.caller.kind == .session {
            return enqueue(r, ctx, summary: summary, kind: "release", phoneOK: true, batch: false)
        }
        if let blocked = ownerGate(r, &ctx, summary: summary, kind: "release") { return blocked }
        return try releaseRequest(r, &ctx)
    }

    func releaseList() -> Response {
        let me = CodeIdentity.ofSelf()
        var out: [String: JSONValue] = ["running": me.map { JSONValue.from($0) } ?? .null]
        switch Releases.load(key: store.cipher.approvedBuildsKey) {
        case .missing:
            out["state"] = .string("missing")
            out["builds"] = .array([])
        case .altered:
            out["state"] = .string("altered")
            out["builds"] = .array([])
        case .ok(let b):
            out["state"] = .string("ok")
            out["builds"] = .array(b.map { x in
                var o = JSONValue.from(x).object ?? [:]
                o["running"] = .bool(x.cdhash == me?.cdhash)
                return .object(o)
            })
        }
        return .ok(data: .object(out))
    }

    func releaseCheck(_ req: Request) throws -> Response {
        guard let path = req.string("path") else { throw VaultError.message("usage: vault release check <path to Vault.app>") }
        let info = try CodeIdentity.ofBundle(at: path)
        guard info.identifier == Releases.appIdentifier else { return .fail("\(path) is signed as \(info.identifier), not as Vault") }
        switch Releases.load(key: store.cipher.approvedBuildsKey) {
        case .ok(let b) where b.contains(where: { $0.cdhash == info.cdhash }):
            return Response(ok: true, error: nil, message: "Approved: \(Releases.describe(info))", data: JSONValue.from(info), pending: nil)
        case .altered:
            return .fail("the approved-builds list was changed outside Vault; repair it from the Vault menu first")
        default:
            return .fail("not approved yet: \(Releases.describe(info)). Ask first: vault release request \(path)")
        }
    }

    func releaseRemove(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let h = req.string("cdhash")?.lowercased() else { throw VaultError.message("usage: vault release rm <code hash>") }
        let sealKey = store.cipher.approvedBuildsKey
        guard case .ok(var builds) = Releases.load(key: sealKey), let entry = builds.first(where: { $0.cdhash == h }) else {
            throw VaultError.notFound("approved build \(h)")
        }
        if h == CodeIdentity.ofSelf()?.cdhash { throw VaultError.message("that is the build running now; install another approved build first") }
        let desc = "commit \(entry.commit) (built \(Releases.prettyBuild(entry.build))), code hash \(h)"
        if !ctx.ownerConfirmed, let blocked = ownerGate(req, &ctx, summary: "Stop Vault build \(desc) from opening your keys", kind: "release-rm") {
            return blocked
        }
        builds.removeAll { $0.cdhash == h }
        try Releases.save(builds, key: sealKey)
        audit.record(actor: ctx.approvedVia == nil ? ctx.caller.label : "owner", action: "release-rm", result: "ok", detail: desc)
        return .ok("Vault build \(desc) can no longer open your keys.")
    }
}
