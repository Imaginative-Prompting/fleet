import Foundation

/// Agent mode, for a Mac its owner mostly uses from elsewhere: the sessions the owner names (the
/// delegates) approve everyday requests on the owner's behalf. Only the owner's own approval (Touch ID
/// or phone Face ID, kind "policy") turns it on; anyone can turn it off.
/// It is TRUST, not ENFORCED: every agent runs as the owner's user, so a determined agent can pose as a
/// delegate while the real one is down. The rails that remain are the audit log, the hourly cap, alerts, the
/// daily digest and the freeze.
public struct AgentMode: Codable, Equatable {
    public var on: Bool
    /// Delegate session → the projects it may decide for ("*" = every project).
    public var delegates: [String: [String]]
    /// Delegate approvals per hour, all delegates together; past it, requests go back to the owner.
    public var capPerHour: Int
    public var changedAt: Date
    public var changedBy: String
}

public struct FreezeState: Codable, Equatable {
    public var at: Date
    public var by: String
    public var reason: String?
}

public struct VaultAlert: Codable, Equatable {
    public var id: String
    public var at: Date
    public var text: String
    public var session: String?
}

/// Per-session key use in the last hour (memory only: a restart starts the count again).
final class UseTracker {
    let lock = NSLock()
    var uses: [String: [(at: Date, key: String)]] = [:]
    var alerted: [String: Date] = [:]
}

extension Broker {
    /// What a delegate may decide. Never: Vault builds, passkeys, policy (agent mode itself),
    /// unfreeze, deleting or renaming keys, director roles, all-keys, destinations, imports, and the
    /// owner-only menu actions (copy, view, export), which are not socket operations at all.
    public static let delegableKinds: Set<String> = ["grant", "revoke", "run", "http", "push", "service", "service-rm", "unblock"]
    /// Delegates decide background jobs (and their re-pins) only for Fleet's own LaunchAgents; any other
    /// job stays the owner's. A label is chosen by whoever writes the
    /// plist, so this stops mistakes, not a determined agent.
    public static let fleetJobLabelPrefix = "com.imaginativeprompting."
    public static func serviceKind(label: String) -> String {
        label.hasPrefix(fleetJobLabelPrefix) ? "service" : "service-other"
    }
    static let keyUsesPerHour = 120
    static let bulkKeysPerHour = 8
    /// What still works while Vault is frozen: reading names and state, deciding approvals as the owner
    /// (Touch ID or phone proof), freezing, switching agent mode off, asking to unfreeze.
    static let allowedWhileFrozen: Set<String> = [
        "ping", "status", "whoami", "ls", "show", "providers", "approvals", "approval-challenge", "approve", "deny",
        "policy", "digest", "audit", "passkey-ls", "service-ls", "release-ls", "release-request", "release-check",
        "dest-ls", "expect-ls", "capture", "disarm", "due", "rotation-report",
        "freeze", "unfreeze", "agent-mode-off", "alerts",
    ]

    var useTracker: UseTracker {
        objc_sync_enter(self); defer { objc_sync_exit(self) }
        if let t = useTrackerStorage { return t }
        let t = UseTracker()
        useTrackerStorage = t
        return t
    }

    static func project(of keyOrProject: String) -> String {
        keyOrProject.split(separator: "/").first.map(String.init) ?? keyOrProject
    }

    /// The delegate that may decide this, or nil. Checks: agent mode on, not frozen, the caller is a
    /// verified Fleet session named as a delegate, every part of `kind` is delegable, every key is in
    /// the delegate's projects, and the hourly cap is not reached (reaching it alerts the owner once).
    func delegate(for caller: Caller, kind: String, keys: [String]?) -> String? {
        guard caller.kind == .session, caller.problem == nil, let name = caller.session else { return nil }
        let (mode, frozen) = store.read { ($0.policy.agentMode, $0.frozen) }
        guard frozen == nil, let mode, mode.on, let scope = mode.delegates[name] else { return nil }
        guard kind.split(separator: "+").allSatisfy({ Self.delegableKinds.contains(String($0)) }) else { return nil }
        if !scope.contains("*") {
            guard let keys, !keys.isEmpty, keys.allSatisfy({ scope.contains(Self.project(of: $0)) }) else { return nil }
        }
        if delegateActionsInLastHour() >= mode.capPerHour {
            raiseAlert("Agent mode reached its cap (\(mode.capPerHour) delegate approvals in an hour); \(name)'s requests now come to you", session: name)
            return nil
        }
        return name
    }

    /// Counted from the audit log, so restarting Vault does not reset it.
    func delegateActionsInLastHour() -> Int {
        audit.since(Date().addingTimeInterval(-3600)).filter { $0.result == "delegate-allowed" }.count
    }

    /// Who approved what `ctx` carries out: the owner, or the delegate that decided it.
    func approverLabel(_ ctx: RequestContext) -> String {
        if let v = ctx.approvedVia, v.contains("(delegate") { return v }
        return "owner"
    }

    // MARK: agent mode on / off

    func agentModeOn(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard store.read({ $0.frozen }) == nil else { return .fail("Vault is frozen; the owner unfreezes it first (vault unfreeze)") }
        var delegates: [String: [String]] = [:]
        let before = store.read { $0.policy.agentMode }
        for (session, v) in req.args["delegates"]?.object ?? [:] {
            guard !session.isEmpty, !session.contains("/"), !session.hasPrefix("."), !session.hasPrefix("service:"),
                  !session.hasPrefix("outside"), Self.plain(session) == session else { throw VaultError.message("\(session) is not a Fleet session name") }
            let projects = (v.array ?? []).compactMap(\.string)
            guard !projects.isEmpty, projects.allSatisfy({ $0 == "*" || Naming.isValidProject($0) }) else {
                throw VaultError.message("\(session): give its projects (* for every project), e.g. \(session)=machine")
            }
            delegates[session] = projects.sorted()
        }
        // Nobody named: the same delegates as last time (they are kept while agent mode is off).
        let again = delegates.isEmpty
        if again { delegates = before?.delegates ?? [:] }
        guard !delegates.isEmpty else {
            throw VaultError.message("agent mode was never set up, so name at least one delegate: vault agent-mode on --delegate <session>[=project,…] [--cap 30]")
        }
        let cap = req.int("cap") ?? (again ? before?.capPerHour : nil) ?? 30
        guard (1...200).contains(cap) else { throw VaultError.message("--cap takes 1–200 approvals an hour") }
        let lines = delegates.sorted { $0.key < $1.key }.map { s, p in
            "• \(s): " + (p.contains("*") ? "every project" : p.map { "\($0)/*" }.joined(separator: ", ") + " only")
        }
        let summary = """
        AGENT MODE ON: these sessions may approve on your behalf, without asking you:
        \(lines.joined(separator: "\n"))
        They may decide: lending keys to sessions (also with no end) and taking them back; commands, web calls and \
        pushes with keys; background jobs with Fleet's name; lifting a do-not-push.
        Never: Vault builds, passkeys, agent mode itself, unfreezing, deleting keys, who directs a project, copying or \
        viewing a key. Requests from outside Fleet still come to you.
        At most \(cap) an hour, then they come to you. Each one is logged and in your daily digest.
        Anyone can switch it off or freeze Vault. Only you turn it back on.
        """
        if !ctx.ownerConfirmed {
            if let b = before, b.on, b.delegates == delegates, b.capPerHour == cap {
                return .ok("Agent mode is already on:\n" + lines.joined(separator: "\n") + "\nCap: \(cap) delegate approvals an hour.")
            }
            // What the owner approves is exactly the delegates and cap shown, whatever changes meanwhile.
            var r = Request(op: req.op)
            r.args["delegates"] = JSONValue.from(delegates)
            r.args["cap"] = .number(Double(cap))
            return askOwner(r, ctx, summary: summary, kind: "policy")
        }
        let by = approverLabel(ctx)
        try store.mutate { d in
            d.policy.agentMode = AgentMode(on: true, delegates: delegates, capPerHour: cap, changedAt: Date(), changedBy: by)
        }
        audit.record(actor: by, action: "agent-mode", result: "on", detail: lines.joined(separator: " ") + " cap \(cap)/h")
        return .ok("Agent mode is ON:\n" + lines.joined(separator: "\n") + "\nCap: \(cap) delegate approvals an hour.")
    }

    /// Anyone may switch agent mode off (the safe direction); the owner is told.
    func agentModeOff(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        let who = Self.who(ctx.caller)
        let wasOn = store.read { $0.policy.agentMode?.on == true }
        guard wasOn else { return .ok("Agent mode is already off.") }
        try store.mutate { d in
            d.policy.agentMode?.on = false
            d.policy.agentMode?.changedAt = Date()
            d.policy.agentMode?.changedBy = who
        }
        audit.record(actor: ctx.caller.label, action: "agent-mode", result: "off", detail: "by \(who)")
        raiseAlert("Agent mode switched OFF by \(who); delegates no longer approve for you", session: nil)
        return .ok("Agent mode is OFF. Only the owner can turn it back on (vault agent-mode on, then Face ID or Touch ID).")
    }

    // MARK: freeze

    /// Anyone may freeze Vault (the safe direction): every session's requests are refused, and agent mode
    /// goes off. Running `vault run` children are not killed.
    func freeze(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        if let f = store.read({ $0.frozen }) {
            return .ok("Vault is already frozen (by \(f.by), \(Self.when(f.at))).")
        }
        let who = Self.who(ctx.caller)
        let reason = req.string("reason").map { Self.plain(String($0.prefix(200))) }
        try store.mutate { d in
            d.frozen = FreezeState(at: Date(), by: who, reason: reason)
            if d.policy.agentMode?.on == true {
                d.policy.agentMode?.on = false
                d.policy.agentMode?.changedAt = Date()
                d.policy.agentMode?.changedBy = "freeze by \(who)"
            }
        }
        audit.record(actor: ctx.caller.label, action: "freeze", result: "ok", detail: "by \(who)\(reason.map { ": \($0)" } ?? "")")
        raiseAlert("Vault FROZEN by \(who)\(reason.map { ": \($0)" } ?? ""). Every session's requests are refused until you unfreeze it.", session: nil)
        return .ok("Vault is FROZEN: every session's requests are refused and agent mode is off. Background jobs the owner approved keep running. Only the owner unfreezes it (vault unfreeze, then Face ID or Touch ID).")
    }

    func unfreeze(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let f = store.read({ $0.frozen }) else { return .ok("Vault is not frozen.") }
        let when = Self.when(f.at)
        let summary = "Unfreeze Vault (frozen by \(f.by), \(when)\(f.reason.map { ": \($0)" } ?? "")). Agent mode stays off until you turn it on again."
        // Never delegable, and no delegate decides anything while Vault is frozen anyway.
        if !ctx.ownerConfirmed { return askOwner(req, ctx, summary: summary, kind: "unfreeze") }
        try store.mutate { $0.frozen = nil }
        audit.record(actor: approverLabel(ctx), action: "unfreeze", result: "ok", detail: "frozen by \(f.by), \(when)")
        host?.notify(title: "Vault unfrozen", body: "Agent mode stays off until you turn it on.")
        return .ok("Vault is unfrozen. Agent mode stays off until the owner turns it on.")
    }

    /// Queue something only the owner decides and return its id at once, whoever asks: Fleet Deck's
    /// button (a process outside Fleet) opens it for Face ID, and the owner's own terminal gets the Mac
    /// panel. Asking again while it waits gives back the same id, whoever asked first.
    func askOwner(_ req: Request, _ ctx: RequestContext, summary: String, kind: String) -> Response {
        if let p = ctx.caller.problem {
            raiseAlert("Vault refused \(summary): \(p)", session: ctx.caller.session)
            return .fail("refused: \(p)")
        }
        if ctx.caller.kind == .service { return .fail("a background job can only use the keys it was approved for") }
        if let a = pendingApprovals().first(where: { a in a.kind == kind && a.summary == summary }) {
            return .queued(a.id, "Already waiting for the owner (\(a.id)), the same request. \(Self.afterApproval)")
        }
        return enqueue(req, ctx, summary: summary, kind: kind, phoneOK: Self.phoneAllowed(kind: kind), batch: false, dedupe: false)
    }

    // MARK: alerts

    /// Records an alert for the owner (phone via Fleet Deck's `vault alerts`, and the Mac). The same text
    /// within 10 minutes is logged but not repeated. Parts of it can come from a caller, so it is always one line.
    func raiseAlert(_ alert: String, session: String?) {
        let text = Self.plain(alert)
        let now = Date()
        var repeated = false
        try? store.mutate { d in
            var list = d.alerts ?? []
            if let last = list.last(where: { $0.text == text }), now.timeIntervalSince(last.at) < 600 { repeated = true; return }
            list.append(VaultAlert(id: Random.id("al"), at: now, text: text, session: session))
            if list.count > 200 { list.removeFirst(list.count - 200) }
            d.alerts = list
        }
        audit.record(actor: session ?? "vault", action: "alert", result: repeated ? "repeated" : "raised", detail: text)
        if !repeated { host?.securityAlert(text) }
    }

    func alertsList(_ req: Request) -> Response {
        let since = Date().addingTimeInterval(-Double(req.int("hours") ?? 24) * 3600)
        let list = store.read { ($0.alerts ?? []).filter { $0.at >= since } }
        return .ok("\(list.count) alert(s)", data: JSONValue.from(list))
    }

    // MARK: key use: rate limit, bulk alert, first use

    /// Called before a session uses keys (run, http, push). Over 120 uses in an hour: refused and
    /// the owner alerted. More than 8 distinct keys in an hour: the owner alerted. A session's first use of
    /// a key goes into the digest. Background jobs and the owner's own terminal are not counted.
    func noteKeyUse(_ ctx: RequestContext, keys: [String], verb: String) -> Response? {
        guard ctx.caller.kind == .session, let session = ctx.caller.session, !keys.isEmpty else { return nil }
        let now = Date(), hourAgo = now.addingTimeInterval(-3600)
        let t = useTracker
        t.lock.lock()
        var list = (t.uses[session] ?? []).filter { $0.at >= hourAgo }
        if list.count + keys.count > Self.keyUsesPerHour {
            t.uses[session] = list
            t.lock.unlock()
            audit.record(actor: session, action: verb, result: "rate-limited", keys: keys, detail: "\(list.count) key uses in the last hour")
            raiseAlert("\(session) hit the limit of \(Self.keyUsesPerHour) key uses an hour; its requests are refused for now", session: session)
            return .fail("refused: \(session) used keys \(list.count) times in the last hour (limit \(Self.keyUsesPerHour)); the owner has been told")
        }
        list += keys.map { (at: now, key: $0) }
        t.uses[session] = list
        let distinct = Set(list.map(\.key)).count
        var bulk = false
        if distinct > Self.bulkKeysPerHour, (t.alerted[session].map { now.timeIntervalSince($0) > 3600 } ?? true) {
            t.alerted[session] = now
            bulk = true
        }
        t.lock.unlock()
        if bulk {
            raiseAlert("\(session) used \(distinct) different keys in the last hour (more than \(Self.bulkKeysPerHour)); check it if that isn't expected", session: session)
        }
        var firsts: [String] = []
        try? store.mutate { d in
            var users = d.keyUsers ?? [:]
            for k in keys where !(users[k] ?? []).contains(session) {
                users[k, default: []].append(session)
                firsts.append(k)
            }
            if !firsts.isEmpty { d.keyUsers = users }
        }
        if !firsts.isEmpty {
            audit.record(actor: session, action: verb, result: "first-use", keys: firsts, detail: "\(session) used \(firsts.joined(separator: ", ")) for the first time")
        }
        return nil
    }
}
