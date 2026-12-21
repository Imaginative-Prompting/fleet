import Foundation

public enum Action: String, Codable, CaseIterable {
    /// Put a value on a destination.
    case push
    /// `vault run` / `vault http`: the key is used for a command or call the caller chose.
    case use
    /// Replace an existing key's value (rotate).
    case replace
    /// Manage destinations of a project.
    case manageDestinations
    /// Grant a session use/push on a project or key.
    case grant
}

public struct Decision: Equatable {
    public var allowed: Bool
    public var reason: String
    public static func allow(_ r: String) -> Decision { Decision(allowed: true, reason: r) }
    public static func deny(_ r: String) -> Decision { Decision(allowed: false, reason: r) }
}

/// Who may do what. Owner actions (Touch ID) are not decided here: they are never available to
/// a Fleet session, whatever the policy says.
public struct PolicyEngine {
    public let policy: Policy
    public let now: Date

    public init(policy: Policy, now: Date = Date()) {
        self.policy = policy
        self.now = now
    }

    public func isAllKeys(_ caller: Caller) -> Bool {
        caller.kind == .session && caller.session.map { policy.allKeys.contains($0) } == true
    }

    public func directs(_ caller: Caller, project: String) -> Bool {
        guard caller.kind == .session, let s = caller.session else { return false }
        return policy.directors[project]?.contains(s) == true
    }

    public func projectsDirected(by caller: Caller) -> [String] {
        guard caller.kind == .session, let s = caller.session else { return [] }
        return policy.directors.filter { $0.value.contains(s) }.map(\.key).sorted()
    }

    func liveGrants(for caller: Caller) -> [Grant] {
        guard caller.kind == .session, let s = caller.session else { return [] }
        return policy.grants.filter { $0.session == s && $0.isLive(at: now) }
    }

    /// May `caller` do `action` on `key`?
    public func service(_ caller: Caller) -> ServiceIdentity? {
        guard caller.kind == .service, let s = caller.session, s.hasPrefix("service:") else { return nil }
        let name = String(s.dropFirst("service:".count))
        return policy.services?.first { $0.name == name }
    }

    public func decide(_ caller: Caller, _ action: Action, key: KeyMeta) -> Decision {
        if caller.kind == .service {
            guard let svc = service(caller) else { return .deny("unknown service") }
            guard action == .use, svc.keys.contains(key.name) else {
                return .deny("the background job \(svc.name) may only use \(svc.keys.joined(separator: ", "))")
            }
            return .allow("background job \(svc.name), approved by \(svc.registeredBy) for \(key.name)")
        }
        guard caller.kind == .session, let session = caller.session else {
            if let p = caller.problem { return .deny("identity did not check out: \(p)") }
            return .deny("only Fleet sessions are trusted without Touch ID; this caller is outside Fleet")
        }
        if action == .use && !key.agentUse {
            if let g = liveGrants(for: caller).first(where: { $0.scope == key.name && $0.actions.contains("use") && $0.overridesPushOnly == true }) {
                let until = g.expiresAt.map { " until \(Broker.when($0))" } ?? ""
                return .allow("The owner let \(session) use this push-only key\(until)")
            }
            return .deny("\(key.name) is push-only. To use it for a job, ask for a time-limited grant: vault grant \"\(session)\" \(key.name) --use --hours 2 (the owner approves)")
        }
        if isAllKeys(caller) { return .allow("\(session) may use every key") }
        if directs(caller, project: key.project) {
            return .allow("\(session) directs \(key.project)")
        }
        let grant = liveGrants(for: caller).first { g in
            (g.scope == key.project || g.scope == key.name) && g.actions.contains(action.rawValue)
        }
        if let g = grant {
            let until = g.expiresAt.map { " until \(Broker.when($0))" } ?? ""
            return .allow("granted by \(g.grantedBy)\(until)")
        }
        switch action {
        case .replace, .manageDestinations, .grant:
            return .deny("\(session) does not direct \(key.project)")
        default:
            return .deny("\(session) has no access to \(key.project) keys (directors: \(policy.directors[key.project]?.joined(separator: ", ") ?? "none"))")
        }
    }

    /// Project-level rights (destinations, grants, adding keys over an existing name).
    public func decide(_ caller: Caller, _ action: Action, project: String) -> Decision {
        guard caller.kind == .session, let session = caller.session else {
            if let p = caller.problem { return .deny("identity did not check out: \(p)") }
            return .deny("only Fleet sessions are trusted without Touch ID; this caller is outside Fleet")
        }
        if isAllKeys(caller) { return .allow("\(session) may manage every project") }
        if directs(caller, project: project) { return .allow("\(session) directs \(project)") }
        return .deny("\(session) does not direct \(project)")
    }

    /// Longest a director may grant to one of its workers.
    public static let maxDirectorGrant: TimeInterval = 7 * 86400
}
