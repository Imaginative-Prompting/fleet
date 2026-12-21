import Foundation

/// Everything about a key except its value. This is what every session may see.
public struct KeyMeta: Codable, Equatable {
    public var id: String
    /// `<project>/<ENV_NAME>`, e.g. `shop/OPENROUTER_API_KEY`.
    public var name: String
    public var project: String
    /// Default name when pushing or injecting (the part after the slash).
    public var envName: String
    public var provider: String?
    public var purpose: String?
    /// Agents with access may use it directly (`vault run` / `vault http`). Otherwise push only.
    public var agentUse: Bool
    /// Hosts `vault http` may send it to (exact host, or `.example.com` for subdomains).
    public var allowedHosts: [String]
    /// How `vault http` attaches it: `header:<Name>:<template with {}>` or `query:<param>`.
    public var httpAuth: String?
    /// Provider prefix + last 4 characters, only for long keys (helps match a dashboard row).
    public var hint: String?
    /// Keyed HMAC of the value (reveals nothing without the master key); same value → same print.
    public var fingerprint: String
    public var addedAt: Date
    public var addedBy: String
    public var source: String
    public var rotatedAt: Date?
    public var version: Int
    public var expiresAt: Date?
    public var rotateEveryDays: Int?
    public var deployments: [Deployment]
    /// `token` (one-line credential) or `document` (service-account JSON, recovery codes, PEM, …).
    /// Documents are never used by agents directly; viewing one needs Touch ID.
    public var kind: String
    /// `utf8`, or `base64` for binary documents (.p12 and the like).
    public var encoding: String
    /// Every place a copy of this value was found or imported from.
    public var origins: [Origin]
    /// Ways this value was exposed before Vault held it (drives the rotation report).
    public var exposures: [Exposure]
    public var notes: String?
    /// When set, every push of this key is refused with this reason (e.g. "exposed: never deploy").
    /// Directors can set it; only the owner can lift it.
    public var doNotPush: String?

    public var nextRotation: Date? {
        guard let days = rotateEveryDays else { return nil }
        return (rotatedAt ?? addedAt).addingTimeInterval(Double(days) * 86400)
    }

    /// Earliest of expiry and next rotation.
    public var dueAt: Date? {
        [expiresAt, nextRotation].compactMap { $0 }.min()
    }
}

public struct Origin: Codable, Equatable {
    /// File path, or `keychain:<service>/<account>`.
    public var location: String
    /// Line, env name or JSON path inside the file, when relevant.
    public var locator: String?
    public var foundAt: Date
    /// Set once the plaintext copy there was deleted (after a verified import).
    public var deletedAt: Date?
}

public struct Exposure: Codable, Equatable {
    /// `keychain-security-readable`, `plaintext-file`, `git-history`, `shell-history`, `clipboard`.
    public var kind: String
    public var location: String
    public var noticedAt: Date
}

public struct Deployment: Codable, Equatable {
    public var destination: String
    public var remoteName: String
    public var pushedAt: Date
    public var pushedBy: String
    public var version: Int
}

public struct Destination: Codable, Equatable {
    public var id: String
    /// `cloudflare-worker`, `cloudflare-pages`, `wrangler`, `github-actions`.
    public var kind: String
    public var project: String
    public var params: [String: String]
    /// A Vault key used to authenticate the push itself (e.g. a Cloudflare API token).
    public var authKey: String?
    public var createdBy: String
    public var createdAt: Date
    public var label: String?
}

public struct Grant: Codable, Equatable {
    public var id: String
    public var session: String
    /// A project name, or a full key name (`project/ENV`).
    public var scope: String
    /// `use` (run/http) and/or `push`.
    public var actions: [String]
    public var expiresAt: Date?
    public var grantedBy: String
    public var grantedAt: Date
    /// Approved by the owner for one push-only key: that session may use it directly until it expires.
    public var overridesPushOnly: Bool?

    public func isLive(at now: Date = Date()) -> Bool { expiresAt.map { $0 > now } ?? true }
}

/// A background job (a LaunchAgent outside Fleet) that the owner approved to use certain keys. Its
/// launchd definition runs `vault run -k … -- <command>`; Vault recognises it by launchd's own record
/// of the job's PID, its exact arguments, and the SHA-256 of the files those arguments name.
public struct ServiceIdentity: Codable, Equatable {
    public var name: String
    public var label: String
    public var argv: [String]
    /// file path → SHA-256 (hex) at approval time: the job's plist and every file its command names.
    public var pins: [String: String]
    public var keys: [String]
    public var registeredAt: Date
    public var registeredBy: String

    /// Keys named by `-k NAME[=ENV]` / `--key NAME[=ENV]` before `--` in a `vault run` command line.
    public static func runKeys(_ argv: [String]) -> [String]? {
        guard argv.count >= 4, argv[1] == "run", let dd = argv.firstIndex(of: "--"), dd + 1 < argv.count else { return nil }
        var keys: [String] = []
        var i = 2
        while i < dd {
            if argv[i] == "-k" || argv[i] == "--key", i + 1 < dd {
                keys.append(String(argv[i + 1].split(separator: "=", maxSplits: 1)[0]))
                i += 2
            } else {
                i += 1
            }
        }
        return keys.isEmpty ? nil : keys
    }
}

public struct Policy: Codable, Equatable {
    /// Sessions that may use and push every key (a lead that runs the others). Nobody at first.
    public var allKeys: [String]
    /// project → director session names.
    public var directors: [String: [String]]
    public var grants: [Grant]
    /// First push of a key to a destination it was never deployed to needs the owner's approval.
    public var approveNewDeployments: Bool
    /// Background jobs approved to use specific keys (see ServiceIdentity).
    public var services: [ServiceIdentity]?
    /// Directors may give themselves ≤3 h use of their own project's push-only keys (logged).
    public var autoShortGrants: Bool?
    /// Requests from outside Fleet wait in the approval queue instead of raising Touch ID at once.
    public var queueOutside: Bool?
    /// Requests one session makes within this many seconds join one approval.
    public var batchSeconds: Int?
    /// Agent mode: named delegates approve on the owner's behalf. Off until the owner turns it on.
    public var agentMode: AgentMode?

    /// A new Vault trusts no session with anything; the owner names directors (`vault directors`).
    public static let initial = Policy(allKeys: [], directors: [:], grants: [], approveNewDeployments: true)
}

public struct Approval: Codable, Equatable {
    public var id: String
    public var kind: String
    public var requestedBy: String
    public var createdAt: Date
    /// pending, approved, denied, done, failed, expired
    public var status: String
    /// Human summary shown to the owner: names only.
    public var summary: String
    /// The original request, replayed on approval.
    public var request: JSONValue
    /// Whether a phone (Fleet Deck) approval is acceptable for this one.
    public var phoneOK: Bool
    public var decidedBy: String?
    public var decidedAt: Date?
    public var result: String?
    /// More requests batched into this approval (each replayed on approval).
    public var extra: [JSONValue]?
    /// The keys (or projects) the request touches, when known: a scoped delegate may only decide
    /// approvals whose every key is in its projects.
    public var keys: [String]?
    /// The same request as fields, one entry per line of `summary` (see BrokerDetails).
    public var details: [JSONValue]? = nil
}

public struct RetiredValue: Codable, Equatable {
    public var value: String
    public var version: Int
    public var retiredAt: Date
}

/// The only place values live. Never encoded into anything but the sealed store.
public struct SecretEntry: Codable, Equatable {
    public var current: String
    public var previous: [RetiredValue]
}

public struct SessionPin: Codable, Equatable {
    public var hostPid: Int32
    public var hostStart: Double
}

public struct StoreData: Codable, Equatable {
    public var formatVersion: Int
    public var keys: [KeyMeta]
    public var secrets: [String: SecretEntry]
    public var destinations: [Destination]
    public var policy: Policy
    public var approvals: [Approval]
    public var sessionPins: [String: SessionPin]
    public var projects: [String]
    public var lastProject: String?
    /// Phone passkeys the owner trusted on the Mac for approvals.
    public var passkeys: [TrustedPasskey]?
    /// Set by `vault freeze` (anyone): every session's requests are refused until the owner unfreezes.
    public var frozen: FreezeState?
    /// Unusual things the owner is told about (phone via Fleet Deck, and the Mac), newest last.
    public var alerts: [VaultAlert]?
    /// key name → the sessions that have used it (a first use goes into the digest).
    public var keyUsers: [String: [String]]?

    public static func empty() -> StoreData {
        StoreData(
            formatVersion: 1, keys: [], secrets: [:], destinations: [], policy: .initial,
            approvals: [], sessionPins: [:], projects: [], lastProject: nil
        )
    }

    public func key(named name: String) -> KeyMeta? { keys.first { $0.name == name } }
    public func destination(_ id: String) -> Destination? { destinations.first { $0.id == id } }
}

public enum Naming {
    public static func isValidProject(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 48 && s.allSatisfy { $0.isASCII && ($0.isLowercase || $0.isNumber || $0 == "-") }
            && s.first != "-"
    }

    public static func isValidEnvName(_ s: String) -> Bool {
        guard let first = s.first, first.isASCII, first.isLetter || first == "_" else { return false }
        return s.count <= 96 && s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }
    }

    public static func isValidDestinationId(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 64
            && s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == ":" || $0 == "_" || $0 == ".") }
    }

    /// Split `project/ENV`; a bare `ENV` uses `defaultProject`.
    public static func split(_ name: String, defaultProject: String?) -> (project: String, env: String)? {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        if parts.count == 2 {
            guard isValidProject(parts[0]), isValidEnvName(parts[1]) else { return nil }
            return (parts[0], parts[1])
        }
        if parts.count == 1, let p = defaultProject, isValidProject(p), isValidEnvName(parts[0]) {
            return (p, parts[0])
        }
        return nil
    }
}
