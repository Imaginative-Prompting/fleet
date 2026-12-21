import Foundation

/// A session tells Vault which key the owner is about to paste (`vault expect project/NAME`), so the
/// next ⌃⌥⌘V panel starts with that exact name, says who asked, and checks the clipboard looks
/// like the expected kind. Expectations expire by themselves (default 10 min, max 60), queue in
/// order, and a session may only announce keys for projects it directs (an all-keys session: any).
/// Nothing here can replace a key: the panel's own "Replace …?" step still applies.
public struct Expectation: Codable, Equatable {
    public var id: String
    public var name: String
    public var kindId: String?
    public var requestedBy: String
    public var createdAt: Date
    public var expiresAt: Date
}

extension Broker {
    func expect(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let raw = req.string("name"), let (project, env) = Naming.split(raw, defaultProject: nil) else {
            throw VaultError.message("usage: vault expect <project/NAME> [--kind <provider id>] [--minutes 10]")
        }
        let name = "\(project)/\(env)"
        var kindId: String?
        if let k = req.string("kind") {
            guard Providers.kind(k) != nil else {
                throw VaultError.message("unknown kind \(k); see `vault providers` (e.g. stripe-restricted, stripe-webhook, stripe-secret)")
            }
            kindId = k
        }
        let minutes = min(60, max(1, Int(req.args["minutes"]?.number ?? 10)))
        if let p = ctx.caller.problem { return .fail("refused: \(p)") }
        switch ctx.caller.kind {
        case .service: return .fail("a background job cannot announce keys")
        case .session:
            let engine = store.read { PolicyEngine(policy: $0.policy) }
            guard engine.isAllKeys(ctx.caller) || engine.directs(ctx.caller, project: project) else {
                return .fail("\(ctx.caller.label) can only announce keys for projects it directs (ask \(project)'s director)")
            }
        case .outside: break
        }
        let now = Date()
        let e = Expectation(id: Random.id("ex"), name: name, kindId: kindId, requestedBy: ctx.caller.label,
                            createdAt: now, expiresAt: now.addingTimeInterval(Double(minutes) * 60))
        expectLock.lock()
        expectations.removeAll { $0.expiresAt <= now || ($0.name == name && $0.requestedBy == e.requestedBy) }
        expectations.append(e)
        let ahead = expectations.count - 1
        expectLock.unlock()
        audit.record(actor: ctx.caller.label, action: "expect", result: "ok", keys: [name], detail: "for \(minutes) min\(kindId.map { ", kind \($0)" } ?? "")")
        host?.notify(title: "Ready for \(name)", body: "\(ctx.caller.label) is waiting for you to copy it, then press ⌃⌥⌘V")
        let until = DateFormatter.localizedString(from: e.expiresAt, dateStyle: .none, timeStyle: .short)
        return .ok("The owner's \(ahead == 0 ? "next" : "\(ahead + 1)th") ⌃⌥⌘V will start with \(name) (until \(until)).\(ahead > 0 ? " \(ahead) earlier request(s) come first." : "")")
    }

    func expectCancel(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name") else { throw VaultError.message("usage: vault expect --cancel <project/NAME>") }
        let mayAny = ctx.caller.kind == .outside || store.read { PolicyEngine(policy: $0.policy) }.isAllKeys(ctx.caller)
        expectLock.lock(); defer { expectLock.unlock() }
        let before = expectations.count
        expectations.removeAll { $0.name == name && (mayAny || $0.requestedBy == ctx.caller.label) }
        return before == expectations.count ? .fail("no expectation for \(name) of yours") : .ok("Cancelled: \(name)")
    }

    public func liveExpectations() -> [Expectation] {
        expectLock.lock(); defer { expectLock.unlock() }
        expectations.removeAll { $0.expiresAt <= Date() }
        return expectations
    }

    /// The panel's starting point: the oldest live expectation.
    public func nextExpectation() -> Expectation? { liveExpectations().first }

    /// Called after the panel saved under exactly the expected name.
    public func fulfil(_ e: Expectation) {
        expectLock.lock(); expectations.removeAll { $0.id == e.id }; expectLock.unlock()
        audit.record(actor: "owner", action: "expect", result: "fulfilled", keys: [e.name], detail: "requested by \(e.requestedBy)")
    }
}

extension SaveDefaults {
    /// A warning when the clipboard doesn't look like what was announced (nil when it does).
    public static func mismatch(expected: Expectation, value: String, detected: ProviderKind?) -> String? {
        var out: [String] = []
        if let k = expected.kindId, let want = Providers.kind(k), detected?.id != k {
            out.append("expected \(want.displayName), but the clipboard looks like \(detected?.displayName ?? "something else")")
        }
        let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let isLive = ["sk_live_", "rk_live_", "pk_live_"].contains(where: { v.hasPrefix($0) })
        if expected.name.hasSuffix("_TEST") && isLive { out.append("the name says TEST but this is a LIVE key") }
        if expected.name.hasSuffix("_LIVE") && testSuffix(v) != nil { out.append("the name says LIVE but this is a TEST key") }
        return out.isEmpty ? nil : "Check before saving: " + out.joined(separator: "; ") + "."
    }
}
