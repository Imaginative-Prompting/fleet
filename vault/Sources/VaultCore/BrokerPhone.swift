import CryptoKit
import Foundation

/// Approving from the owner's iPhone (Fleet Deck, Face ID), fewer prompts by policy, batching, and
/// requests from outside Fleet that wait in the queue instead of raising Touch ID at once.
///
/// A phone decision is a WebAuthn assertion from a passkey the owner trusted on the Mac, over a
/// challenge bound to the action, the approval id, the exact text and a single-use nonce. Vault
/// verifies it itself, so Fleet (or anything else running as the owner) cannot forge one.
extension Broker {
    /// Approval kinds that are never decided from the phone (approve; deny is always allowed).
    /// Everything else is decided on the phone too. Trusting a passkey stays at the Mac: one tricked
    /// approval there would hand over the owner's approval
    /// power for good.
    public static let macOnlyKinds: Set<String> = ["passkey"]

    /// A batched approval's kind is "a+b+…": phone-approvable only if every part is.
    public static func phoneAllowed(kind: String) -> Bool {
        kind.split(separator: "+").allSatisfy { !macOnlyKinds.contains(String($0)) }
    }

    // MARK: in-memory state (challenges and waiting requests do not survive a restart, by design)

    final class PhoneState {
        struct Pending { var approvalId: String; var action: String; var summarySha256: String; var expiresAt: Date; var used: Bool }
        final class Waiter {
            let sem = DispatchSemaphore(value: 0)
            var approved: Bool?
            var by: String?
        }
        let lock = NSLock()
        var challenges: [String: Pending] = [:]   // nonce → pending
        var waiters: [String: Waiter] = [:]       // approval id → waiting request
    }

    var phone: PhoneState {
        objc_sync_enter(self); defer { objc_sync_exit(self) }
        if let p = phoneStateStorage { return p }
        let p = PhoneState()
        phoneStateStorage = p
        return p
    }

    static var fleetPasskeysFile: URL {
        VaultPaths.isTest ? VaultPaths.root.appendingPathComponent("fleet/passkeys.json")
            : VaultPaths.userHome.appendingPathComponent(".ip-fleet/passkeys.json")
    }

    // MARK: policy switches (off until the owner turns them on)

    func policySet(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name"), let value = req.string("value") else {
            throw VaultError.message("usage: vault policy set <short-grants|queue-outside|batch> <on|off|SECONDS>")
        }
        let on = ["on", "yes", "true", "1"].contains(value.lowercased())
        let summary: String
        switch name {
        case "short-grants":
            summary = on ? "POLICY: directors may give themselves ≤3 h use of their own project's push-only keys without asking you (logged, in the daily digest)"
                : "POLICY: directors must ask you for every use of a push-only key"
        case "queue-outside":
            summary = on ? "POLICY: requests from processes outside Fleet wait in the approval queue (approvable on the phone) instead of raising Touch ID"
                : "POLICY: requests from outside Fleet raise Touch ID on the Mac at once"
        case "batch":
            guard let secs = Int(value), (0...600).contains(secs) else { throw VaultError.message("batch takes seconds, 0–600") }
            summary = secs > 0 ? "POLICY: requests one session makes within \(secs) s become one approval" : "POLICY: one approval per request"
        default:
            throw VaultError.message("unknown policy \(name): short-grants, queue-outside, batch")
        }
        if let blocked = ownerGate(req, &ctx, summary: summary, kind: "policy") { return blocked }
        try store.mutate { d in
            switch name {
            case "short-grants": d.policy.autoShortGrants = on
            case "queue-outside": d.policy.queueOutside = on
            default: d.policy.batchSeconds = Int(value) ?? 0
            }
        }
        audit.record(actor: "owner", action: "policy", result: "ok", detail: summary)
        return .ok(summary)
    }

    /// Several policy switches (and, optionally, trusting the phone passkey) in ONE Mac approval.
    func policyApply(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        var lines: [String] = []
        let shortGrants = req.bool("shortGrants"), queueOutside = req.bool("queueOutside"), batch = req.int("batchSeconds")
        if let v = shortGrants { lines.append(v ? "Directors may give themselves ≤3 h use of their own project's push-only keys without asking you (logged, in the daily phone digest)" : "Directors ask you for every use of a push-only key") }
        if let v = queueOutside { lines.append(v ? "Requests from processes outside Fleet wait in the approval queue (approvable on the phone, 5 min) instead of raising Touch ID" : "Requests from outside Fleet raise Touch ID at once") }
        if let v = batch {
            guard (0...600).contains(v) else { throw VaultError.message("batch takes seconds, 0–600") }
            lines.append(v > 0 ? "Requests one session makes within \(v) s become one approval" : "One approval per request")
        }
        var trust: TrustedPasskey?
        if let cred = req.string("trustPasskey") {
            guard let rpId = req.string("rpId"), !rpId.isEmpty else { throw VaultError.message("--rp-id <Fleet Deck host> is needed to trust a passkey") }
            trust = try readFleetPasskey(cred, rpId: rpId)
            lines.append("Trust the passkey \"\(Self.plain(trust!.label))\" (\(cred)) to approve from the phone with Face ID (check that Fleet Deck shows the same ID: Settings → Face ID → Trust for Vault)")
        }
        guard !lines.isEmpty else { throw VaultError.message("nothing to apply") }
        let summary = "POLICY:\n" + lines.map { "• " + $0 }.joined(separator: "\n")
        // Trusting a passkey rides along as its own kind, so the whole approval stays Mac-only.
        if let blocked = ownerGate(req, &ctx, summary: summary, kind: trust != nil ? "policy+passkey" : "policy") { return blocked }
        try store.mutate { d in
            if let v = shortGrants { d.policy.autoShortGrants = v }
            if let v = queueOutside { d.policy.queueOutside = v }
            if let v = batch { d.policy.batchSeconds = v }
            if let t = trust {
                var keys = d.passkeys ?? []
                keys.removeAll { $0.credentialId == t.credentialId }
                keys.append(t)
                d.passkeys = keys
            }
        }
        audit.record(actor: "owner", action: "policy", result: "ok", detail: lines.joined(separator: " | "))
        return .ok("Applied:\n" + lines.map { "• " + $0 }.joined(separator: "\n"))
    }

    func readFleetPasskey(_ cred: String, rpId: String) throws -> TrustedPasskey {
        guard let data = FileManager.default.contents(atPath: Self.fleetPasskeysFile.path),
              let list = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]],
              let entry = list.first(where: { $0["id"] as? String == cred }),
              let pem = entry["public_key_pem"] as? String else {
            throw VaultError.message("no passkey \(cred) in \(Self.fleetPasskeysFile.path)")
        }
        guard (try? P256PEM.check(pem)) != nil else { throw VaultError.message("that passkey's public key is not a P-256 key") }
        return TrustedPasskey(credentialId: cred, label: entry["label"] as? String ?? "phone", rpId: rpId, origin: "https://\(rpId)",
                              publicKeyPEM: pem, signCount: entry["sign_count"] as? Int ?? 0, trustedAt: Date())
    }

    // MARK: passkeys

    public var phonePaired: Bool { store.read { !($0.passkeys ?? []).isEmpty } }

    func passkeyTrust(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let cred = req.string("credentialId"), let rpId = req.string("rpId"), !rpId.isEmpty else {
            throw VaultError.message("usage: vault passkey trust <credential id> --rp-id <Fleet Deck host>")
        }
        let pk = try readFleetPasskey(cred, rpId: rpId)
        if let blocked = ownerGate(req, &ctx, summary: "Trust the passkey \"\(pk.label)\" (\(cred)) to approve Vault requests from the phone with Face ID. Check that the same ID shows in Fleet Deck: Settings → Face ID → Trust for Vault.",
                                   kind: "passkey") {
            return blocked
        }
        try store.mutate { d in
            var keys = d.passkeys ?? []
            keys.removeAll { $0.credentialId == cred }
            keys.append(pk)
            d.passkeys = keys
        }
        audit.record(actor: "owner", action: "passkey", result: "trusted", detail: "\(pk.label) \(cred) for \(rpId)")
        return .ok("Trusted \(pk.label) (\(cred)). Approvals can now be decided from it with Face ID.")
    }

    func passkeyRemove(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let cred = req.string("credentialId"), store.read({ ($0.passkeys ?? []).contains { $0.credentialId == cred } }) else {
            throw VaultError.notFound("no trusted passkey \(req.string("credentialId") ?? "?")")
        }
        if let blocked = ownerGate(req, &ctx, summary: "Stop trusting the passkey \(cred) for phone approvals", kind: "passkey") { return blocked }
        try store.mutate { d in d.passkeys?.removeAll { $0.credentialId == cred } }
        audit.record(actor: "owner", action: "passkey", result: "removed", detail: cred)
        return .ok("Removed \(cred).")
    }

    func passkeyList() -> Response {
        let keys = store.read { $0.passkeys ?? [] }
        return .ok(data: .array(keys.map { k in
            .object(["credentialId": .string(k.credentialId), "label": .string(k.label), "rpId": .string(k.rpId),
                     "trustedAt": .string(ISO8601DateFormatter().string(from: k.trustedAt))])
        }))
    }

    // MARK: challenges and proofs

    func approvalChallenge(_ req: Request) throws -> Response {
        guard let id = req.string("id") else { throw VaultError.message("which approval?") }
        // No default: the action the Face ID proof is bound to must be stated, never assumed.
        guard let action = req.string("for"), ["approve", "deny"].contains(action) else {
            throw VaultError.message("say which: --for approve or --for deny")
        }
        guard let ap = store.read({ $0.approvals.first { $0.id == id } }) else { throw VaultError.notFound(id) }
        guard ap.status == "pending" else { return .fail("\(id) is already \(ap.status)") }
        let phoneOK = Self.phoneAllowed(kind: ap.kind)
        if action == "approve" && !phoneOK {
            return .fail("Mac only: \(ap.kind) approvals are decided on the Mac (Vault menu, Touch ID)")
        }
        let keys = store.read { $0.passkeys ?? [] }
        guard let first = keys.first else { return .fail("no phone passkey is trusted yet (on the Mac: vault passkey trust …)") }
        let nonce = WebAuthn.b64url(Random.bytes(24))
        let sumSha = WebAuthn.sha256Hex(ap.summary)
        let expires = Date().addingTimeInterval(WebAuthn.challengeSeconds)
        let ch = WebAuthn.challengeBytes(action: action, id: id, summarySha256: sumSha, nonce: nonce)
        let ps = phone
        ps.lock.lock()
        ps.challenges = ps.challenges.filter { $0.value.expiresAt > Date() && !$0.value.used }
        ps.challenges[nonce] = .init(approvalId: id, action: action, summarySha256: sumSha, expiresAt: expires, used: false)
        ps.lock.unlock()
        audit.record(actor: "phone (Fleet Deck)", action: "challenge", result: action, detail: "\(id): Face ID asked to \(action)")
        let out = ApprovalChallenge(id: id, action: action, summary: ap.summary, summarySha256: sumSha, nonce: nonce,
                                    challenge: WebAuthn.b64url(ch), expiresAt: expires.timeIntervalSince1970,
                                    rpId: first.rpId, origin: first.origin, credentialIds: keys.map(\.credentialId), phoneOK: phoneOK)
        return .ok(data: JSONValue.from(out))
    }

    /// Checks a phone proof for `action` on approval `id`. Consumes the nonce whatever the result.
    func checkPhoneProof(_ proofJSON: JSONValue?, id: String, action: String) -> String? {
        guard let proof = try? proofJSON?.decode(PhoneProof.self) else { return "no phone proof (expected --proof-stdin)" }
        guard proof.approvalId == id, (proof.action ?? action) == action else { return "the proof is for a different approval or action" }
        let ps = phone
        ps.lock.lock()
        let pending = ps.challenges[proof.nonce]
        if pending != nil { ps.challenges[proof.nonce]?.used = true }
        ps.lock.unlock()
        guard let pending, !pending.used else { return "unknown or already-used challenge (ask for a fresh one)" }
        guard pending.expiresAt > Date() else { return "the challenge expired (2 minutes); ask for a fresh one" }
        guard pending.approvalId == id, pending.action == action else { return "the challenge is for a different approval or action" }
        guard let ap = store.read({ $0.approvals.first { $0.id == id } }) else { return "no such approval" }
        let nowSha = WebAuthn.sha256Hex(ap.summary)
        guard nowSha == pending.summarySha256, proof.summarySha256 == nowSha else {
            return "the request's text changed after the phone showed it; review it again"
        }
        guard let key = store.read({ ($0.passkeys ?? []).first { $0.credentialId == proof.credentialId } }) else {
            return "that passkey is not trusted by Vault"
        }
        let expected = WebAuthn.challengeBytes(action: action, id: id, summarySha256: nowSha, nonce: proof.nonce)
        do {
            let count = try WebAuthn.verify(proof, expectedChallenge: expected, key: key)
            if count > 0 {
                try? store.mutate { d in
                    if let i = d.passkeys?.firstIndex(where: { $0.credentialId == key.credentialId }) { d.passkeys?[i].signCount = count }
                }
            }
            return nil
        } catch {
            return "\(error)"
        }
    }

    func phoneDecision(_ req: Request, approve: Bool) -> Response {
        guard let id = req.string("id") else { return .fail("which approval?") }
        let action = approve ? "approve" : "deny"
        if let why = checkPhoneProof(req.args["proof"], id: id, action: action) {
            audit.record(actor: "phone (Fleet Deck)", action: action, result: "refused", detail: "\(id): \(why)")
            raiseAlert("Vault refused a phone \(action) for \(id): \(why)", session: nil)
            return .fail("refused: \(why)")
        }
        if approve, let ap = store.read({ $0.approvals.first { $0.id == id } }), !Self.phoneAllowed(kind: ap.kind) {
            return .fail("Mac only: \(ap.kind) approvals are decided on the Mac")
        }
        host?.notify(title: approve ? "Approved on iPhone (Face ID)" : "Denied on iPhone", body: store.read { $0.approvals.first { $0.id == id }?.summary } ?? id)
        return decide(approvalId: id, approve: approve, by: "owner (iPhone, Face ID)")
    }

    // MARK: requests from outside Fleet wait for a decision

    /// Queue the request and block (up to `seconds`) until the owner decides on the Mac or the phone.
    func enqueueAndWait(_ req: Request, _ ctx: inout RequestContext, summary: String, kind: String, keys: [String]? = nil, seconds: Double = 300) -> Response? {
        // Each waiting process needs its own approval to be handed to, so no dedupe here.
        let resp = enqueue(req, ctx, summary: summary, kind: kind, phoneOK: Self.phoneAllowed(kind: kind), batch: false, dedupe: false, keys: keys)
        guard let id = resp.pending else { return resp }
        let w = PhoneState.Waiter()
        let ps = phone
        ps.lock.lock(); ps.waiters[id] = w; ps.lock.unlock()
        let got = w.sem.wait(timeout: .now() + seconds)
        ps.lock.lock(); ps.waiters[id] = nil; ps.lock.unlock()
        if got == .timedOut {
            try? store.mutate { d in
                if let i = d.approvals.firstIndex(where: { $0.id == id && $0.status == "pending" }) {
                    d.approvals[i].status = "expired"
                    d.approvals[i].result = "nobody decided within \(Int(seconds / 60)) minutes"
                }
            }
            host?.approvalsChanged(pendingApprovals())
            return .fail("not approved within \(Int(seconds / 60)) minutes (\(id)); ask again when the owner can look")
        }
        guard w.approved == true else { return .fail("The owner denied it (\(id))") }
        ctx.ownerConfirmed = true
        ctx.approvedVia = w.by
        return nil
    }

    /// If a request is waiting on this approval, hand it the decision instead of replaying it.
    func handToWaiter(_ id: String, approved: Bool, by: String) -> Bool {
        let ps = phone
        ps.lock.lock(); defer { ps.lock.unlock() }
        guard let w = ps.waiters[id] else { return false }
        w.approved = approved
        w.by = by
        w.sem.signal()
        return true
    }

    // MARK: digest

    func digest(_ req: Request) -> Response {
        let hours = Double(req.int("hours") ?? 24)
        let since = Date().addingTimeInterval(-hours * 3600)
        let recent = audit.since(since)
        let entries = recent.filter { $0.result == "auto-allowed" }
        let delegated = recent.filter { ["delegate-allowed", "delegate-denied"].contains($0.result) }
        let firsts = recent.filter { $0.result == "first-use" }
        let modes = recent.filter { ["agent-mode", "freeze", "unfreeze"].contains($0.action) }
        let (decided, alerts) = store.read { d in
            (d.approvals.filter { ($0.decidedAt ?? .distantPast) >= since }, (d.alerts ?? []).filter { $0.at >= since })
        }
        return .ok("\(entries.count) action(s) allowed automatically, \(delegated.count) decided by delegates (agent mode), \(decided.count) approval(s) decided, \(firsts.count) first use(s) of a key by a session, \(alerts.count) alert(s) in the last \(Int(hours)) h.",
                   data: .object(["auto": JSONValue.from(entries), "delegated": JSONValue.from(delegated), "decided": JSONValue.from(decided),
                                  "firstUse": JSONValue.from(firsts), "alerts": JSONValue.from(alerts), "agentMode": JSONValue.from(modes)]))
    }
}

enum P256PEM {
    static func check(_ pem: String) throws {
        _ = try WebAuthn.publicKey(fromPEM: pem)
    }
}
