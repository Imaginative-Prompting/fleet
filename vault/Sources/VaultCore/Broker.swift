import Foundation

public struct ClipboardRead {
    public var value: String
    public var changeCount: Int
    public init(value: String, changeCount: Int) {
        self.value = value
        self.changeCount = changeCount
    }
}

/// Armed clipboard capture: the next copied value that fits is saved under `name`.
public struct CaptureArm: Codable, Equatable {
    public var id: String
    public var kindId: String?
    public var name: String
    public var project: String
    public var purpose: String?
    public var expiresAt: Date
    public var requestedBy: String
    /// Set when this capture replaces an existing key (rotation).
    public var rotating: Bool
}

/// What the broker needs from the app around it (the menu-bar app, or a headless test host).
public protocol BrokerHost: AnyObject {
    /// Touch ID (falls back to the login password). Blocks until answered.
    func authenticateOwner(reason: String) -> Bool
    func readClipboard() -> ClipboardRead?
    func clearClipboard(ifUnchangedSince changeCount: Int)
    /// A short confirmation for the owner. Never contains a value.
    func notify(title: String, body: String)
    func securityAlert(_ text: String)
    func approvalsChanged(_ pending: [Approval])
    func openURL(_ url: URL)
    func captureChanged(_ arm: CaptureArm?)
}

/// Per-request context.
public struct RequestContext {
    public var caller: Caller
    /// The owner confirmed this request (Touch ID now, or an approval from the queue).
    public var ownerConfirmed: Bool
    public var approvedVia: String?
}

/// The heart of Vault: every socket request lands here. Values are read here and handed only
/// to destinations, scrubbed command runs, or Vault-made HTTPS calls; no response carries one.
public final class Broker {
    public let store: VaultStore
    public let audit: AuditLog
    public weak var host: BrokerHost?
    public let identity: IdentityResolver
    public let version: String
    let armLock = NSLock()
    public private(set) var arm: CaptureArm?
    var phoneStateStorage: PhoneState?
    var useTrackerStorage: UseTracker?
    /// Keys sessions said the owner is about to paste (vault expect), oldest first. In memory only.
    let expectLock = NSLock()
    var expectations: [Expectation] = []
    public let children: RunChildren

    public init(store: VaultStore, audit: AuditLog, identity: IdentityResolver = IdentityResolver(), version: String,
                children: RunChildren = RunChildren()) {
        self.children = children
        self.store = store
        self.audit = audit
        self.identity = identity
        self.version = version
    }

    // MARK: connection entry

    public func handle(_ conn: LineConnection) {
        guard let pid = conn.peerPID else { return }
        let caller = matchService(checkPin(identity.resolve(peerPid: pid)))
        guard let req = conn.receive(Request.self) else { return }
        var ctx = RequestContext(caller: caller, ownerConfirmed: false, approvedVia: nil)
        let pinnedJob = caller.kind == .service && caller.problem == nil && (req.op == "run" || req.op == "http")
        if let f = store.read({ $0.frozen }), !Self.allowedWhileFrozen.contains(req.op), !pinnedJob {
            audit.record(actor: caller.label, action: req.op, result: "refused (frozen)")
            let r = Response.fail("Vault is frozen (by \(f.by), \(Self.when(f.at))): every session's requests are refused until the owner unfreezes it")
            if req.op == "run" || req.op == "http" { _ = conn.sendFrame("end", resp: r) } else { _ = conn.send(r) }
            return
        }
        switch req.op {
        case "run": handleRun(req, &ctx, conn)
        case "http": handleHTTP(req, &ctx, conn)
        default:
            let resp = dispatch(req, &ctx)
            _ = conn.send(resp)
        }
    }

    public func dispatch(_ req: Request, _ ctx: inout RequestContext) -> Response {
        do {
            switch req.op {
            case "ping": return .ok("pong")
            case "status": return status(ctx)
            case "whoami": return whoami(ctx)
            case "ls": return list(req)
            case "show": return try show(req)
            case "providers": return .ok(data: JSONValue.from(Providers.all))
            case "add": return try add(req, &ctx)
            case "set": return try set(req, &ctx)
            case "rm": return try remove(req, &ctx)
            case "mv": return try move(req, &ctx)
            case "dest-add": return try destAdd(req, &ctx)
            case "dest-ls": return destList(req)
            case "dest-rm": return try destRemove(req, &ctx)
            case "dest-check":
                guard let id = req.string("id") else { throw VaultError.message("which destination?") }
                let r = try checkDestination(id)
                return .ok(data: .object(["remote": JSONValue.from(r.remote), "recorded": JSONValue.from(r.recorded)]))
            case "push": return try push(req, &ctx)
            case "repush": return try repush(req, &ctx)
            case "approvals": return approvalsList(req)
            case "approve": return try approve(req, &ctx)
            case "deny": return try deny(req, &ctx)
            case "grant": return try grant(req, &ctx)
            case "approval-challenge": return try approvalChallenge(req)
            case "undo-replace": return try undoReplace(req, &ctx)
            case "expect": return try expect(req, &ctx)
            case "expect-ls": return .ok(data: JSONValue.from(liveExpectations()))
            case "expect-cancel": return try expectCancel(req, &ctx)
            case "release-request": return try releaseRequest(req, &ctx)
            case "release-ls": return releaseList()
            case "release-check": return try releaseCheck(req)
            case "release-rm": return try releaseRemove(req, &ctx)
            case "policy-set": return try policySet(req, &ctx)
            case "policy-apply": return try policyApply(req, &ctx)
            case "passkey-trust": return try passkeyTrust(req, &ctx)
            case "passkey-rm": return try passkeyRemove(req, &ctx)
            case "passkey-ls": return passkeyList()
            case "digest": return digest(req)
            case "service-add": return try serviceAdd(req, &ctx)
            case "service-rm": return try serviceRemove(req, &ctx)
            case "service-ls": return .ok(data: JSONValue.from(store.read { $0.policy.services ?? [] }))
            case "revoke": return try revoke(req, &ctx)
            case "policy": return policyShow()
            case "directors": return try setDirectors(req, &ctx)
            case "directors-map": return try setDirectorsMap(req, &ctx)
            case "all-keys": return try setAllKeys(req, &ctx)
            case "audit": return auditOp(req)
            case "due": return due(req)
            case "mint": return try mint(req, &ctx)
            case "rotate": return try rotate(req, &ctx)
            case "capture": return captureStatus()
            case "disarm": return disarm(ctx)
            case "sweep": return try sweep(req, &ctx)
            case "import": return try importItems(req, &ctx)
            case "delete-copies": return try deleteCopies(req, &ctx)
            case "rotation-report": return rotationReport(req)
            case "agent-mode-on": return try agentModeOn(req, &ctx)
            case "agent-mode-off": return try agentModeOff(req, &ctx)
            case "freeze": return try freeze(req, &ctx)
            case "unfreeze": return try unfreeze(req, &ctx)
            case "alerts": return alertsList(req)
            default: return .fail("unknown operation \(req.op)")
            }
        } catch let e as VaultError {
            return .fail(e.description)
        } catch {
            return .fail("\(error)")
        }
    }

    // MARK: identity tripwire

    /// Pins each session name to its host process. A second live host claiming the same name
    /// is refused (both of them) and the owner is alerted.
    func checkPin(_ c: Caller) -> Caller {
        guard c.kind == .session, let name = c.session, let hp = c.hostPid, let hs = c.hostStart else {
            if let p = c.problem {
                audit.record(actor: c.label, action: "identity", result: "refused", detail: p)
            }
            return c
        }
        var out = c
        let pinned = store.read { $0.sessionPins[name] }
        if let pin = pinned, pin.hostPid == hp, abs(pin.hostStart - hs) < 0.001 { return c }
        if let pin = pinned, ProcessInspector.isAlive(pid: pin.hostPid, start: pin.hostStart) {
            let problem = "two live Fleet hosts claim the name \"\(name)\" (pids \(pin.hostPid) and \(hp)); refusing both"
            out.kind = .outside
            out.problem = problem
            audit.record(actor: name, action: "identity", result: "tripwire", detail: problem)
            raiseAlert("Vault refused a session: \(problem). One of them may be impersonating the other.", session: name)
            return out
        }
        try? store.mutate { $0.sessionPins[name] = SessionPin(hostPid: hp, hostStart: hs) }
        if pinned != nil {
            audit.record(actor: name, action: "identity", result: "re-pinned", detail: "session host changed to pid \(hp) (the old host has exited)")
            if let mode = store.read({ $0.policy.agentMode }), mode.on, mode.delegates[name] != nil {
                // No pid in the text, so a flapping host alerts once per 10 minutes (the pid is in the audit line above).
                raiseAlert("Delegate \(name)'s session host changed. If nobody restarted \(name), freeze Vault (vault freeze).", session: name)
            }
        }
        return c
    }

    // MARK: owner gate and approvals

    /// nil = go ahead. Outside callers confirm with Touch ID now; Fleet sessions get the request
    /// queued for the owner (if `queue`); a caller whose identity did not check out is refused.
    func ownerGate(_ req: Request, _ ctx: inout RequestContext, summary: String, kind: String,
                   phoneOK: Bool = false, queue: Bool = true, keys: [String]? = nil) -> Response? {
        if ctx.ownerConfirmed { return nil }
        let summary = Self.approvalText(summary, kind: kind)
        if let p = ctx.caller.problem {
            raiseAlert("Vault refused \(summary): \(p)", session: ctx.caller.session)
            return .fail("refused: \(p)")
        }
        if ctx.caller.kind == .service {
            return .fail("a background job can only use the keys it was approved for")
        }
        if ctx.caller.kind == .session {
            // Agent mode: a delegate's own request of a delegable kind goes ahead, logged.
            if let name = delegate(for: ctx.caller, kind: kind, keys: keys) {
                audit.record(actor: name, action: kind, result: "delegate-allowed", keys: keys, detail: summary)
                ctx.ownerConfirmed = true
                ctx.approvedVia = "\(name) (delegate, agent mode)"
                return nil
            }
            guard queue else { return .fail("only the owner can do this (from the Vault menu or their own terminal, with Touch ID)") }
            return enqueue(req, ctx, summary: summary, kind: kind, phoneOK: Self.phoneAllowed(kind: kind), keys: keys)
        }
        // Outside Fleet (the owner's own terminal, or a detached job): with the queue-outside policy the
        // request waits in the queue, decidable on the Mac or the phone; Mac-only kinds still ask here.
        if store.read({ $0.policy.queueOutside == true }), Self.phoneAllowed(kind: kind) {
            return enqueueAndWait(req, &ctx, summary: summary + " — asked from outside Fleet (\(Self.outsideName(ctx.caller)), pid \(ctx.caller.pid))", kind: kind, keys: keys)
        }
        let who = "requested by \(Self.outsideName(ctx.caller)) (pid \(ctx.caller.pid), outside Fleet)"
        guard let host = host, host.authenticateOwner(reason: "\(summary) — \(who)") else {
            audit.record(actor: ctx.caller.label, action: kind, result: "touch-id-declined", detail: summary)
            return .fail("not confirmed with Touch ID")
        }
        ctx.ownerConfirmed = true
        ctx.approvedVia = "touch-id"
        return nil
    }

    func enqueue(_ req: Request, _ ctx: RequestContext, summary: String, kind: String, phoneOK: Bool, batch: Bool = true, dedupe: Bool = true,
                 keys: [String]? = nil) -> Response {
        let summary = Self.approvalText(summary, kind: kind)
        var args = req.args
        args["_caller"] = JSONValue.from(ctx.caller)
        let reqJSON = JSONValue.from(Request(op: req.op, args: args))
        let facts = Self.plain(details(of: req, keys: keys))
        // The same request again from the same session (a session that re-runs a push the owner has
        // already approved): never a second prompt. Pending → that approval; decided in the
        // last 2 minutes → what happened.
        let same = JSONValue.from(Request(op: req.op, args: req.args))
        let recent = !dedupe ? nil : store.read { d in
            d.approvals.last { a in
                guard a.requestedBy == ctx.caller.label, var r = try? a.request.decode(Request.self) else { return false }
                r.args.removeValue(forKey: "_caller")
                guard JSONValue.from(r) == same else { return false }
                // A denied or expired request may be asked again (the owner can simply deny again).
                return a.status == "pending" || (["done", "failed"].contains(a.status) && (a.decidedAt.map { Date().timeIntervalSince($0) < 120 } ?? false))
            }
        }
        if let a = recent {
            if a.status == "pending" {
                return .queued(a.id, "Already waiting for the owner (\(a.id)), the same request. \(Self.afterApproval)")
            }
            let when = DateFormatter.localizedString(from: a.decidedAt ?? Date(), dateStyle: .none, timeStyle: .medium)
            return Response(ok: true, error: nil,
                            message: "The owner already approved this at \(when) (\(a.id)); Vault carried it out. Result:\n\(a.result ?? "-")\nNothing new was asked.",
                            data: nil, pending: nil)
        }
        // Batching: join a still-pending approval this session opened in the last N seconds (same
        // phone/Mac class), so the owner sees one prompt listing every line.
        let window = Double(store.read { $0.policy.batchSeconds ?? 0 })
        if batch, window > 0 {
            let now = Date()
            let ps = phone
            ps.lock.lock(); let waiting = Set(ps.waiters.keys); ps.lock.unlock()
            var joined: String?
            try? store.mutate { d in
                guard let i = d.approvals.lastIndex(where: { a in
                    a.status == "pending" && a.requestedBy == ctx.caller.label && now.timeIntervalSince(a.createdAt) <= window
                        && a.phoneOK == phoneOK && !waiting.contains(a.id)
                        && !a.kind.split(separator: "+").contains("release")   // a build approval always stands alone
                }) else { return }
                var a = d.approvals[i]
                if a.extra == nil { a.summary = "• " + a.summary }
                a.summary += "\n• " + summary
                a.extra = (a.extra ?? []) + [reqJSON]
                a.details = (a.details ?? []) + [facts]
                if !a.kind.split(separator: "+").map(String.init).contains(kind) { a.kind += "+" + kind }
                // A scoped delegate can decide the batch only if it knows every line's keys.
                a.keys = (a.keys != nil && keys != nil) ? Array(Set(a.keys! + keys!)).sorted() : nil
                d.approvals[i] = a
                joined = a.id
            }
            if let id = joined {
                audit.record(actor: ctx.caller.label, action: kind, result: "queued", detail: "\(id) (batched): \(summary)")
                host?.approvalsChanged(pendingApprovals())
                return .queued(id, "Added to the owner's pending approval \(id): \(Self.sentence(summary)) \(Self.afterApproval)")
            }
        }
        let id = Random.id("ap")
        let ap = Approval(id: id, kind: kind, requestedBy: ctx.caller.label, createdAt: Date(), status: "pending",
                          summary: summary, request: reqJSON, phoneOK: phoneOK,
                          decidedBy: nil, decidedAt: nil, result: nil, extra: nil, keys: keys, details: [facts])
        do {
            try store.mutate { d in
                d.approvals.append(ap)
                if d.approvals.count > 300 { d.approvals.removeFirst(d.approvals.count - 300) }
            }
        } catch {
            return .fail("could not queue the approval: \(error)")
        }
        audit.record(actor: ctx.caller.label, action: kind, result: "queued", detail: "\(id): \(summary)")
        host?.approvalsChanged(pendingApprovals())
        return .queued(id, "Waiting for the owner to approve (\(id)): \(Self.sentence(summary)) \(Self.afterApproval)")
    }

    public func pendingApprovals() -> [Approval] {
        store.read { $0.approvals.filter { $0.status == "pending" } }
    }

    /// The owner approves from the menu bar (Touch ID inside the app, so `viaApp` skips the prompt
    /// here), from their own terminal, or from the phone (Fleet Deck, Face ID).
    public func decide(approvalId: String, approve: Bool, by: String) -> Response {
        guard let ap = store.read({ $0.approvals.first { $0.id == approvalId } }) else {
            return .fail("no approval \(approvalId)")
        }
        guard ap.status == "pending" else { return .fail("\(approvalId) is already \(ap.status)") }
        if !approve {
            try? store.mutate { d in
                if let i = d.approvals.firstIndex(where: { $0.id == approvalId }) {
                    d.approvals[i].status = "denied"
                    d.approvals[i].decidedBy = by
                    d.approvals[i].decidedAt = Date()
                }
            }
            audit.record(actor: by, action: "deny", result: "ok", detail: "\(approvalId): \(ap.summary)")
            _ = handToWaiter(approvalId, approved: false, by: by)
            host?.approvalsChanged(pendingApprovals())
            host?.notify(title: "Denied", body: ap.summary)
            return .ok("Denied \(approvalId)")
        }
        try? store.mutate { d in
            if let i = d.approvals.firstIndex(where: { $0.id == approvalId }) {
                d.approvals[i].status = "approved"
                d.approvals[i].decidedBy = by
                d.approvals[i].decidedAt = Date()
            }
        }
        audit.record(actor: by, action: "approve", result: "ok", detail: "\(approvalId): \(ap.summary)")
        // A request still waiting on its connection (asked from outside Fleet) carries on by itself.
        if handToWaiter(approvalId, approved: true, by: by) {
            try? store.mutate { d in
                if let i = d.approvals.firstIndex(where: { $0.id == approvalId }) {
                    d.approvals[i].status = "done"
                    d.approvals[i].result = "handed to the waiting request"
                }
            }
            host?.approvalsChanged(pendingApprovals())
            host?.notify(title: "Approved — done", body: ap.summary)
            return .ok("Approved \(approvalId); the waiting request carries on.")
        }
        var outcomes: [String] = []
        var allOK = true
        var lastData: JSONValue?
        for raw in [ap.request] + (ap.extra ?? []) {
            guard var req = try? raw.decode(Request.self),
                  let callerJSON = req.args.removeValue(forKey: "_caller"),
                  let caller = try? callerJSON.decode(Caller.self) else {
                outcomes.append("a queued request could not be read back"); allOK = false; continue
            }
            if req.op == "run" || req.op == "http" {
                outcomes.append("\(req.op) can only run while its caller waits; ask again"); allOK = false; continue
            }
            var ctx = RequestContext(caller: caller, ownerConfirmed: true, approvedVia: by)
            let r = dispatch(req, &ctx)
            allOK = allOK && r.ok
            lastData = r.data
            // What happened, in words: the success lines, or the plain reason it didn't go through.
            outcomes.append(r.ok ? (r.message ?? "Done.") : (r.error ?? "It didn't go through.") )
        }
        let outcome = outcomes.joined(separator: "\n")
        try? store.mutate { d in
            if let i = d.approvals.firstIndex(where: { $0.id == approvalId }) {
                d.approvals[i].status = allOK ? "done" : "failed"
                d.approvals[i].result = outcome
            }
        }
        host?.approvalsChanged(pendingApprovals())
        host?.notify(title: allOK ? "Approved — done" : "Approved — but it didn't go through", body: outcome)
        // The decision itself is recorded either way: ok:true, with carriedOut saying whether the
        // approved action worked. Only a refused decision (bad proof, Mac only, expired) is an error.
        return Response(ok: true, error: nil, message: "Approved ✓\n\(outcome)",
                        data: .object(["approved": .bool(true), "carriedOut": .bool(allOK), "approval": .string(approvalId),
                                       "result": lastData ?? .null]), pending: nil)
    }

    func approvalsList(_ req: Request) -> Response {
        let all = req.bool("all") ?? false
        let list = store.read { d in
            all ? Array(d.approvals.suffix(50)) : d.approvals.filter { $0.status == "pending" }
        }
        let redacted = list.map { ap -> JSONValue in
            .object([
                "id": .string(ap.id), "kind": .string(ap.kind), "requestedBy": .string(ap.requestedBy),
                "createdAt": .string(ISO8601DateFormatter().string(from: ap.createdAt)), "status": .string(ap.status),
                "summary": .string(ap.summary), "details": ap.details.map { .array($0) } ?? .null, "phoneOK": .bool(Self.phoneAllowed(kind: ap.kind)),
                "delegable": .bool(ap.kind.split(separator: "+").allSatisfy { Self.delegableKinds.contains(String($0)) }),
                "result": ap.result.map { .string($0) } ?? .null,
                "decidedBy": ap.decidedBy.map { .string($0) } ?? .null,
                "decidedAt": ap.decidedAt.map { .string(ISO8601DateFormatter().string(from: $0)) } ?? .null,
            ])
        }
        return .ok(data: .array(redacted))
    }

    /// `vault approve <id>` from the owner's terminal (Touch ID), or from Fleet Deck (phone).
    func approve(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let id = req.string("id") else { throw VaultError.message("which approval? (id)") }
        guard let ap = store.read({ $0.approvals.first { $0.id == id } }) else { throw VaultError.notFound(id) }
        if req.string("via") == "deck" { _ = ap; return phoneDecision(req, approve: true) }
        if ctx.caller.kind == .session {
            guard ap.status == "pending" else { return .fail("\(id) is already \(ap.status)") }
            // Requests from outside Fleet stay the owner's: Vault can't tell who made them.
            if !ap.requestedBy.hasPrefix("outside"), let name = delegate(for: ctx.caller, kind: ap.kind, keys: ap.keys) {
                audit.record(actor: name, action: ap.kind, result: "delegate-allowed", keys: ap.keys, detail: "\(id) for \(ap.requestedBy): \(ap.summary)")
                return decide(approvalId: id, approve: true, by: "\(name) (delegate, agent mode)")
            }
        }
        guard ctx.caller.kind == .outside, ctx.caller.problem == nil else {
            return .fail("only the owner approves (Vault menu, their own terminal, or the phone)")
        }
        guard let host = host, host.authenticateOwner(reason: "\(ap.summary) (asked by \(ap.requestedBy))") else {
            return .fail("not confirmed with Touch ID")
        }
        return decide(approvalId: id, approve: true, by: "owner (Touch ID)")
    }

    func deny(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let id = req.string("id") else { throw VaultError.message("which approval? (id)") }
        guard let ap = store.read({ $0.approvals.first { $0.id == id } }) else { throw VaultError.notFound(id) }
        if req.string("via") == "deck" { return phoneDecision(req, approve: false) }
        let own = ctx.caller.kind == .session && ctx.caller.label == ap.requestedBy
        if !own, ap.status == "pending", let name = delegate(for: ctx.caller, kind: ap.kind, keys: ap.keys) {
            audit.record(actor: name, action: "deny", result: "delegate-denied", keys: ap.keys, detail: "\(id) for \(ap.requestedBy): \(ap.summary)")
            return decide(approvalId: id, approve: false, by: "\(name) (delegate, agent mode)")
        }
        guard own || (ctx.caller.kind == .outside && ctx.caller.problem == nil) else {
            return .fail("only the owner, or the session that asked, can withdraw \(id)")
        }
        return decide(approvalId: id, approve: false, by: own ? "\(ap.requestedBy) (withdrew)" : "owner")
    }

    // MARK: status

    func status(_ ctx: RequestContext) -> Response {
        let (keys, projects, pending, dueSoon) = store.read { d -> (Int, Int, Int, Int) in
            let soon = Date().addingTimeInterval(14 * 86400)
            return (d.keys.count, Set(d.keys.map(\.project)).count,
                    d.approvals.filter { $0.status == "pending" }.count,
                    d.keys.filter { ($0.dueAt ?? .distantFuture) < soon }.count)
        }
        var data: [String: JSONValue] = [
            "version": .string(version), "keys": .number(Double(keys)), "projects": .number(Double(projects)),
            "pendingApprovals": .number(Double(pending)), "dueWithin14Days": .number(Double(dueSoon)),
            "testMode": .bool(VaultPaths.isTest), "backupLocation": .string(store.backupLocation),
            "you": .string(ctx.caller.label),
        ]
        let (mode, frozen) = store.read { ($0.policy.agentMode, $0.frozen) }
        data["agentMode"] = .bool(mode?.on == true)
        data["frozen"] = .bool(frozen != nil)
        if let b = store.lastBackup { data["lastBackup"] = .string(ISO8601DateFormatter().string(from: b)) }
        if let a = currentArm() { data["armed"] = .string("\(a.name) until \(Self.when(a.expiresAt))") }
        return .ok(data: .object(data))
    }

    func whoami(_ ctx: RequestContext) -> Response {
        let c = ctx.caller
        let (engine, grants) = store.read { d in
            (PolicyEngine(policy: d.policy), d.policy.grants.filter { $0.session == c.session && $0.isLive() })
        }
        var tier = "outside Fleet: may list names; anything more asks the owner for Touch ID"
        if c.problem != nil { tier = "unverified: refused for anything beyond listing" }
        else if engine.isAllKeys(c) { tier = "all keys (use and push every key)" }
        else if c.kind == .session {
            let p = engine.projectsDirected(by: c)
            tier = p.isEmpty ? (grants.isEmpty ? "worker: no keys unless granted" : "worker with grants")
                : "director of \(p.joined(separator: ", "))"
        }
        return .ok(data: .object([
            "caller": .string(c.label), "kind": .string(c.kind.rawValue),
            "session": c.session.map { .string($0) } ?? .null,
            "problem": c.problem.map { .string($0) } ?? .null,
            "tier": .string(tier),
            "grants": JSONValue.from(grants),
        ]))
    }

    // MARK: listing

    func list(_ req: Request) -> Response {
        let project = req.string("project")
        let keys = store.read { d in d.keys.filter { project == nil || $0.project == project } }
            .sorted { $0.name < $1.name }
        return .ok(data: JSONValue.from(keys))
    }

    func show(_ req: Request) throws -> Response {
        guard let name = req.string("name") else { throw VaultError.message("which key? (name)") }
        let (meta, directors, allKeys) = store.read { d in (d.key(named: name), d.policy.directors, d.policy.allKeys) }
        guard let k = meta else { throw VaultError.notFound(name) }
        var obj = JSONValue.from(k).object ?? [:]
        obj["directors"] = JSONValue.from(directors[k.project] ?? [])
        obj["allKeys"] = JSONValue.from(allKeys)
        return .ok(data: .object(obj))
    }

    func policyShow() -> Response {
        let (p, f) = store.read { ($0.policy, $0.frozen) }
        var v = JSONValue.from(p)
        if case .object(var o) = v {
            o["frozen"] = f.map { JSONValue.from($0) } ?? .null
            v = .object(o)
        }
        return .ok(data: v)
    }

    func auditOp(_ req: Request) -> Response {
        if req.bool("verify") == true {
            if let problem = audit.verify() { return .fail("audit log check FAILED: \(problem)") }
            return .ok("audit log intact")
        }
        return .ok(data: JSONValue.from(audit.tail(req.int("n") ?? 30)))
    }

    func due(_ req: Request) -> Response {
        let days = Double(req.int("days") ?? 30)
        let cutoff = Date().addingTimeInterval(days * 86400)
        let keys = store.read { $0.keys.filter { ($0.dueAt ?? .distantFuture) < cutoff } }
            .sorted { ($0.dueAt ?? .distantFuture) < ($1.dueAt ?? .distantFuture) }
        return .ok(data: JSONValue.from(keys))
    }

    // MARK: helpers

    func secretValue(_ keyId: String) -> String? { store.read { $0.secrets[keyId]?.current } }

    func requireKey(_ name: String) throws -> KeyMeta {
        guard let k = store.read({ $0.key(named: name) }) else { throw VaultError.notFound("no key named \(name) (see `vault ls`)") }
        return k
    }

    func defaultProject(_ ctx: RequestContext) -> String? {
        store.read { d in
            let directed = PolicyEngine(policy: d.policy).projectsDirected(by: ctx.caller)
            if directed.count == 1 { return directed[0] }
            return d.lastProject
        }
    }

    func currentArm() -> CaptureArm? {
        armLock.lock(); defer { armLock.unlock() }
        if let a = arm, a.expiresAt < Date() { arm = nil }
        return arm
    }

    func setArm(_ a: CaptureArm?) {
        armLock.lock()
        arm = a
        armLock.unlock()
        host?.captureChanged(a)
    }
}

extension Broker {
    /// For the Vault app's own menu (Copy / View), after Touch ID inside the app. There is no
    /// socket operation that reaches this; it exists only in the process that holds the key.
    public func revealForOwnerUI(name: String, purpose: String) -> (value: String, meta: KeyMeta)? {
        guard let k = store.read({ $0.key(named: name) }), let v = secretValue(k.id) else { return nil }
        audit.record(actor: "owner (Vault menu, Touch ID)", action: purpose, result: "ok", keys: [name])
        return (v, k)
    }

    public var keyNames: [String] { store.read { $0.keys.map(\.name).sorted() } }
    public var projects: [String] { store.read { d in Array(Set(d.projects + d.keys.map(\.project))).sorted() } }
    public var lastProject: String? { store.read { $0.lastProject } }
    /// name → "Stripe secret key sk_…4ScX, added 2026-11-20" (no values), for the save panel.
    public var keySummaries: [String: String] {
        let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"
        return store.read { d in
            Dictionary(uniqueKeysWithValues: d.keys.map { k in
                (k.name, "\(k.purpose ?? k.kind)\(k.hint.map { " \($0)" } ?? ""), added \(f.string(from: k.addedAt))")
            })
        }
    }
    public func meta(_ name: String) -> KeyMeta? { store.read { $0.key(named: name) } }
    public func dueKeys(within days: Double) -> [KeyMeta] {
        let cutoff = Date().addingTimeInterval(days * 86400)
        return store.read { $0.keys.filter { ($0.dueAt ?? .distantFuture) < cutoff } }
    }
    /// Arm a capture from the app's own Mint menu (the owner, in person).
    public func armFromMenu(kindId: String, name: String) -> Response {
        var ctx = RequestContext(caller: Caller(kind: .outside, session: nil, fleetRole: nil, pid: getpid(), exe: "Vault menu",
                                                hostPid: nil, hostStart: nil, problem: nil), ownerConfirmed: true, approvedVia: "menu")
        return dispatch(Request(op: "mint", args: ["provider": .string(kindId), "name": .string(name)]), &ctx)
    }
    public func rotateFromMenu(name: String) -> Response {
        var ctx = RequestContext(caller: Caller(kind: .outside, session: nil, fleetRole: nil, pid: getpid(), exe: "Vault menu",
                                                hostPid: nil, hostStart: nil, problem: nil), ownerConfirmed: true, approvedVia: "menu")
        return dispatch(Request(op: "rotate", args: ["name": .string(name)]), &ctx)
    }
    public func cancelArm() { setArm(nil) }
}

extension Broker {
    /// The armed capture, if any (for the menu-bar badge).
    public var capture: CaptureArm? { currentArm() }
}

extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
