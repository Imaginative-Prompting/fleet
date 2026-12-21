import Foundation

public struct PushEntry {
    public var keyName: String
    public var remoteName: String
    public var value: String
}

public struct PushOutcome: Codable {
    public var key: String
    public var remoteName: String
    public var ok: Bool
    public var detail: String
}

/// The fixed ways Vault puts a value somewhere. Agents choose a destination, never a command.
public enum Destinations {
    public static let kinds: [String: String] = [
        "cloudflare-worker": "Worker secret via the Cloudflare API (params: account, script; needs --auth <Cloudflare token key>)",
        "cloudflare-pages": "Pages project secret via the Cloudflare API (params: account, project, environment=production|preview; needs --auth)",
        "wrangler": "wrangler secret put, run in a project folder (params: dir, worker?, env?, account?; --auth optional)",
        "github-actions": "gh secret set (params: repo=owner/name, env?, app=actions|dependabot|codespaces)",
    ]

    public static func validate(_ d: Destination) throws {
        func need(_ k: String) throws -> String {
            guard let v = d.params[k], !v.isEmpty else { throw VaultError.message("\(d.kind) needs \(k)=…") }
            return v
        }
        switch d.kind {
        case "cloudflare-worker":
            let acct = try need("account")
            _ = try need("script")
            guard acct.count == 32, acct.allSatisfy(\.isHexDigit) else { throw VaultError.message("account must be the 32-character Cloudflare account ID") }
            guard d.authKey != nil else { throw VaultError.message("cloudflare-worker needs --auth <a Vault key holding a Cloudflare API token>") }
        case "cloudflare-pages":
            let acct = try need("account")
            _ = try need("project")
            guard acct.count == 32, acct.allSatisfy(\.isHexDigit) else { throw VaultError.message("account must be the 32-character Cloudflare account ID") }
            if let env = d.params["environment"], !["production", "preview"].contains(env) {
                throw VaultError.message("environment must be production or preview")
            }
            guard d.authKey != nil else { throw VaultError.message("cloudflare-pages needs --auth <a Vault key holding a Cloudflare API token>") }
        case "wrangler":
            let dir = try need("dir")
            var isDir: ObjCBool = false
            guard dir.hasPrefix("/"), FileManager.default.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue else {
                throw VaultError.message("dir must be an existing absolute folder")
            }
            guard wranglerBinary(near: dir) != nil else {
                throw VaultError.message("no wrangler installed in \(dir) or its parents (npm i -D wrangler there)")
            }
        case "github-actions":
            let repo = try need("repo")
            guard repo.split(separator: "/").count == 2 else { throw VaultError.message("repo must be owner/name") }
            if let app = d.params["app"], !["actions", "dependabot", "codespaces"].contains(app) {
                throw VaultError.message("app must be actions, dependabot or codespaces")
            }
        default:
            throw VaultError.message("unknown destination kind \(d.kind). Kinds: \(kinds.keys.sorted().joined(separator: ", "))")
        }
        for (k, v) in d.params where v.contains("\n") || v.hasPrefix("-") {
            throw VaultError.message("parameter \(k) has a value that is not allowed")
        }
    }

    static func wranglerBinary(near dir: String) -> String? {
        var url = URL(fileURLWithPath: dir)
        for _ in 0..<8 {
            let candidate = url.appendingPathComponent("node_modules/.bin/wrangler").path
            if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
            let parent = url.deletingLastPathComponent()
            if parent.path == url.path { break }
            url = parent
        }
        return nil
    }

    public static func push(_ d: Destination, entries: [PushEntry], auth: String?) -> [PushOutcome] {
        let scrub = Redactor(secrets: entries.map { ($0.keyName, $0.value) } + (auth.map { [("auth", $0)] } ?? []))
        switch d.kind {
        case "cloudflare-worker": return entries.map { cloudflareWorker(d, $0, auth: auth ?? "", scrub: scrub) }
        case "cloudflare-pages": return [cloudflarePages(d, entries, auth: auth ?? "", scrub: scrub)].flatMap { $0 }
        case "wrangler": return entries.map { wrangler(d, $0, auth: auth, scrub: scrub) }
        case "github-actions": return entries.map { github(d, $0, scrub: scrub) }
        default: return entries.map { PushOutcome(key: $0.keyName, remoteName: $0.remoteName, ok: false, detail: "unknown kind") }
        }
    }

    /// Names present at the destination (never values; no destination returns them anyway).
    public static func remoteNames(_ d: Destination, auth: String?) throws -> [String] {
        switch d.kind {
        case "cloudflare-worker":
            let url = URL(string: "https://api.cloudflare.com/client/v4/accounts/\(d.params["account"]!)/workers/scripts/\(esc(d.params["script"]!))/secrets")!
            let r = try HTTPClient.request("GET", url, headers: ["Authorization": "Bearer \(auth ?? "")"], allowedHost: { $0 == "api.cloudflare.com" })
            let obj = try JSONSerialization.jsonObject(with: r.body) as? [String: Any]
            guard r.status == 200, let list = obj?["result"] as? [[String: Any]] else {
                throw VaultError.message("Cloudflare answered \(r.status): \(cfErrors(r.body))")
            }
            return list.compactMap { $0["name"] as? String }
        case "wrangler":
            guard let bin = wranglerBinary(near: d.params["dir"]!) else { throw VaultError.message("wrangler not found") }
            var args = ["secret", "list", "--format", "json"]
            if let w = d.params["worker"] { args += ["--name", w] }
            if let e = d.params["env"] { args += ["--env", e] }
            let r = try Exec.run(bin, args, cwd: d.params["dir"], env: wranglerEnv(d, auth: auth), timeout: 120)
            guard r.status == 0, let data = r.stdout.data(using: .utf8),
                  let list = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
                throw VaultError.message("wrangler secret list failed: \(tail(r.stderr + r.stdout))")
            }
            return list.compactMap { $0["name"] as? String }
        case "github-actions":
            guard let gh = Exec.find("gh") else { throw VaultError.message("gh is not installed") }
            var args = ["secret", "list", "--repo", d.params["repo"]!, "--json", "name"]
            if let e = d.params["env"] { args += ["--env", e] }
            if let a = d.params["app"] { args += ["--app", a] }
            let r = try Exec.run(gh, args, timeout: 60)
            guard r.status == 0, let data = r.stdout.data(using: .utf8),
                  let list = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
                throw VaultError.message("gh secret list failed: \(tail(r.stderr))")
            }
            return list.compactMap { $0["name"] as? String }
        case "cloudflare-pages":
            let url = URL(string: "https://api.cloudflare.com/client/v4/accounts/\(d.params["account"]!)/pages/projects/\(esc(d.params["project"]!))")!
            let r = try HTTPClient.request("GET", url, headers: ["Authorization": "Bearer \(auth ?? "")"], allowedHost: { $0 == "api.cloudflare.com" })
            let obj = try JSONSerialization.jsonObject(with: r.body) as? [String: Any]
            let env = d.params["environment"] ?? "production"
            guard r.status == 200, let res = obj?["result"] as? [String: Any],
                  let cfg = (res["deployment_configs"] as? [String: Any])?[env] as? [String: Any] else {
                throw VaultError.message("Cloudflare answered \(r.status): \(cfErrors(r.body))")
            }
            return ((cfg["env_vars"] as? [String: Any]) ?? [:]).keys.sorted()
        default:
            return []
        }
    }

    static func esc(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? s
    }

    static func tail(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.count > 600 ? "…" + t.suffix(600) : t
    }

    static func cfErrors(_ body: Data) -> String {
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let errs = obj["errors"] as? [[String: Any]], !errs.isEmpty else {
            return tail(String(decoding: body.prefix(400), as: UTF8.self))
        }
        return errs.map { "\($0["code"] ?? ""): \($0["message"] ?? "")" }.joined(separator: "; ")
    }

    static func cloudflareWorker(_ d: Destination, _ e: PushEntry, auth: String, scrub: Redactor) -> PushOutcome {
        let url = URL(string: "https://api.cloudflare.com/client/v4/accounts/\(d.params["account"]!)/workers/scripts/\(esc(d.params["script"]!))/secrets")!
        let body = try? JSONSerialization.data(withJSONObject: ["name": e.remoteName, "text": e.value, "type": "secret_text"])
        do {
            let r = try HTTPClient.request("PUT", url, headers: ["Authorization": "Bearer \(auth)", "Content-Type": "application/json"],
                                           body: body, allowedHost: { $0 == "api.cloudflare.com" })
            let ok = (200..<300).contains(r.status)
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: ok,
                               detail: ok ? "set on Worker \(d.params["script"]!)" : scrub.scrub("Cloudflare \(r.status): \(cfErrors(r.body))"))
        } catch {
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: false, detail: scrub.scrub("\(error)"))
        }
    }

    static func cloudflarePages(_ d: Destination, _ entries: [PushEntry], auth: String, scrub: Redactor) -> [PushOutcome] {
        let env = d.params["environment"] ?? "production"
        let url = URL(string: "https://api.cloudflare.com/client/v4/accounts/\(d.params["account"]!)/pages/projects/\(esc(d.params["project"]!))")!
        var vars: [String: Any] = [:]
        for e in entries { vars[e.remoteName] = ["type": "secret_text", "value": e.value] }
        let body = try? JSONSerialization.data(withJSONObject: ["deployment_configs": [env: ["env_vars": vars]]])
        do {
            let r = try HTTPClient.request("PATCH", url, headers: ["Authorization": "Bearer \(auth)", "Content-Type": "application/json"],
                                           body: body, allowedHost: { $0 == "api.cloudflare.com" })
            let ok = (200..<300).contains(r.status)
            let detail = ok ? "set on Pages project \(d.params["project"]!) (\(env)); takes effect on the next deployment"
                : scrub.scrub("Cloudflare \(r.status): \(cfErrors(r.body))")
            return entries.map { PushOutcome(key: $0.keyName, remoteName: $0.remoteName, ok: ok, detail: detail) }
        } catch {
            return entries.map { PushOutcome(key: $0.keyName, remoteName: $0.remoteName, ok: false, detail: scrub.scrub("\(error)")) }
        }
    }

    static func wranglerEnv(_ d: Destination, auth: String?) -> [String: String] {
        var env = Exec.baseEnvironment()
        env["WRANGLER_SEND_METRICS"] = "false"
        // Not WRANGLER_LOG=error: wrangler prints `secret list --format json` through its logger.
        env["WRANGLER_LOG_SANITIZE"] = "true"
        if let a = auth { env["CLOUDFLARE_API_TOKEN"] = a }
        if let acct = d.params["account"] { env["CLOUDFLARE_ACCOUNT_ID"] = acct }
        return env
    }

    static func wrangler(_ d: Destination, _ e: PushEntry, auth: String?, scrub: Redactor) -> PushOutcome {
        guard let bin = wranglerBinary(near: d.params["dir"]!) else {
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: false, detail: "wrangler not found near \(d.params["dir"]!)")
        }
        var args = ["secret", "put", e.remoteName]
        var scope: [String] = []
        if let w = d.params["worker"] { scope += ["--name", w] }
        if let env = d.params["env"] { scope += ["--env", env] }
        args += scope
        let target = d.params["worker"].map { "Worker \($0)" } ?? "the Worker in \(d.params["dir"]!)"
        do {
            // Never create a Worker: `secret put` on a missing name can make an empty draft one.
            // Check it exists first (listing names fails with "not found" for a missing Worker).
            let check = try Exec.run(bin, ["secret", "list", "--format", "json"] + scope, cwd: d.params["dir"],
                                     env: wranglerEnv(d, auth: auth), timeout: 120, scrub: scrub)
            guard check.status == 0, !check.timedOut else {
                let said = tail(check.stderr + "\n" + check.stdout)
                let missing = said.localizedCaseInsensitiveContains("not found") || said.contains("10007")
                return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: false,
                                   detail: missing ? "\(target) does not exist yet; nothing was sent (Vault never creates a Worker; deploy it first)"
                                                   : "could not confirm \(target) exists, so nothing was sent: \(said)")
            }
            let r = try Exec.run(bin, args, cwd: d.params["dir"], env: wranglerEnv(d, auth: auth),
                                 stdin: Data(e.value.utf8), timeout: 180, scrub: scrub)
            let ok = r.status == 0 && !r.timedOut
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: ok,
                               detail: ok ? "set on \(target) (wrangler)" : "wrangler failed (exit \(r.status)\(r.timedOut ? ", timed out" : "")): \(tail(r.stderr + "\n" + r.stdout))")
        } catch {
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: false, detail: "\(error)")
        }
    }

    static func github(_ d: Destination, _ e: PushEntry, scrub: Redactor) -> PushOutcome {
        guard let gh = Exec.find("gh") else {
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: false, detail: "gh is not installed")
        }
        var args = ["secret", "set", e.remoteName, "--repo", d.params["repo"]!]
        if let env = d.params["env"] { args += ["--env", env] }
        if let app = d.params["app"] { args += ["--app", app] }
        do {
            let r = try Exec.run(gh, args, stdin: Data(e.value.utf8), timeout: 90, scrub: scrub)
            let ok = r.status == 0
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: ok,
                               detail: ok ? "set on GitHub \(d.params["repo"]!)\(d.params["env"].map { " (\($0))" } ?? "")" : "gh failed: \(tail(r.stderr))")
        } catch {
            return PushOutcome(key: e.keyName, remoteName: e.remoteName, ok: false, detail: "\(error)")
        }
    }
}
