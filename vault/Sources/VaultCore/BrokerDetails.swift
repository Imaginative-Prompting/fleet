import Foundation

/// The facts of a request, as fields, next to the sentence the owner reads. An app that shows
/// approvals (Fleet Deck) builds its headline from these instead of taking the sentence apart.
///
/// They are recorded when the request is made, so the history still says who a grant was for after
/// the grant is gone. They are names only, picked one by one from the request, never copied whole.
/// What the owner approves, and what a Face ID proof signs, is always the sentence (`summary`).
extension Broker {
    func details(of req: Request, keys: [String]?) -> JSONValue {
        var o: [String: JSONValue] = ["op": .string(req.op)]
        func put(_ name: String, _ v: String?) { if let v, !v.isEmpty { o[name] = .string(v) } }
        func put(_ name: String, _ v: [String]) { if !v.isEmpty { o[name] = JSONValue.from(v) } }
        /// `shop` is a project, `shop/API_KEY` a key.
        func scope(_ s: String?) {
            guard let s else { return }
            if s.contains("/") { put("keys", [s]) } else { put("project", s) }
        }
        put("keys", (keys ?? []).filter { $0.contains("/") })
        switch req.op {
        case "push", "repush":
            put("destination", req.string("to"))
            put("from", req.string("from"))
        case "grant":
            put("session", req.string("session"))
            scope(req.string("scope"))
            put("actions", req.bool("standing") == true ? ["use"] : grantActions(req))
            if req.bool("standing") == true { o["standing"] = .bool(true) } else { o["hours"] = .number(grantHours(req)) }
        case "revoke":
            put("grantId", req.string("id"))
            if let g = store.read({ d in d.policy.grants.first { $0.id == req.string("id") } }) {
                put("session", g.session)
                put("actions", g.actions)
                scope(g.scope)
            }
        case "service-add", "service-rm":
            put("job", req.string("name"))
            put("label", req.string("label"))
            if let argv = req.args["asked"]?["argv"]?.array?.compactMap(\.string), let dd = argv.firstIndex(of: "--") {
                put("command", Self.commandLine(Array(argv[(dd + 1)...])))
            }
        case "dest-add", "dest-rm":
            put("destination", req.string("id"))
            put("kind", req.string("kind"))
            put("project", req.string("project"))
            put("authKey", req.string("auth"))
        case "rm", "set", "add": put("keys", [req.string("name")].compactMap { $0 })
        case "mv":
            put("keys", [req.string("from")].compactMap { $0 })
            put("newName", req.string("to"))
        case "undo-replace":
            put("keys", [req.string("name")].compactMap { $0 })
            put("newName", req.string("to"))
        case "mint", "rotate":
            put("keys", [req.string("name")].compactMap { $0 }.filter { $0.contains("/") })
            put("provider", req.string("provider"))
        case "directors":
            put("project", req.string("project"))
            put("sessions", req.strings("sessions"))
        case "all-keys": put("sessions", req.strings("sessions"))
        case "agent-mode-on":
            o["delegates"] = req.args["delegates"]
            o["capPerHour"] = req.args["cap"]
        case "unfreeze":
            if let f = store.read({ $0.frozen }) {
                put("frozenBy", f.by)
                put("reason", f.reason)
            }
        case "release-request":
            put("commit", req.string("commit"))
            put("build", req.string("build"))
            put("codeHash", req.string("cdhash"))
        case "passkey-trust", "passkey-rm": put("credentialId", req.string("credentialId"))
        case "import", "delete-copies": o["items"] = .number(Double(req.args["items"]?.array?.count ?? 0))
        default: break
        }
        return .object(o)
    }

    func grantActions(_ req: Request) -> [String] {
        let a = req.strings("actions")
        return a.isEmpty ? ["use", "push"] : a
    }

    /// Using a push-only key is an exception: 2 hours unless asked otherwise, and at most a day.
    func isPushOnlyUse(_ req: Request) -> Bool {
        guard grantActions(req).contains("use"), let s = req.string("scope"), s.contains("/") else { return false }
        return store.read { $0.key(named: s) }.map { !$0.agentUse } == true
    }

    func grantHours(_ req: Request) -> Double {
        let pushOnlyUse = isPushOnlyUse(req)
        let hours = Double(req.int("hours") ?? (pushOnlyUse ? 2 : 24))
        return pushOnlyUse ? min(max(hours, 0.25), Self.maxPushOnlyUseHours) : hours
    }
}
