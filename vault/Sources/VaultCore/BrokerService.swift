import CryptoKit
import Foundation

/// Background jobs (LaunchAgents outside Fleet) that the owner approved to use specific keys.
///
/// The job's launchd definition runs `vault run -k <key> … -- <command>`, so the process launchd
/// starts IS the vault CLI. Vault recognises it when all of these hold:
///   - the caller's nearest ancestor that is launchd's direct child has exactly the approved arguments;
///   - launchd itself reports that process as the job's PID (`launchctl print gui/<uid>/<label>`);
///   - the job's plist and every file its command names still have their approved SHA-256.
/// A changed file is refused (and the owner alerted) until the owner approves the job again.
/// What the owner approves is what was there when the job was asked for: its command and the hashes
/// travel with the request, and the approval fails if any of them changed in between.
extension Broker {
    static func sha256(_ path: String) -> String? {
        FileManager.default.contents(atPath: path).map(sha256)
    }

    static func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    static func launchAgentsDir() -> URL {
        VaultPaths.isTest ? VaultPaths.root.appendingPathComponent("LaunchAgents", isDirectory: true)
            : VaultPaths.userHome.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
    }

    /// The PID launchd reports for a job in this user's GUI domain, if it is running.
    static func launchdPID(label: String) -> Int32? {
        guard let r = try? Exec.run("/bin/launchctl", ["print", "gui/\(getuid())/\(label)"], timeout: 10), r.status == 0 else { return nil }
        for line in r.stdout.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("pid = "), let n = Int32(t.dropFirst(6)) { return n }
        }
        return nil
    }

    /// Files a job's command names (absolute, or relative to its WorkingDirectory), plus its plist.
    static func pinnedFiles(argv: [String], workingDirectory: String?, plist: String) -> [String] {
        var out = [plist]
        guard let dd = argv.firstIndex(of: "--") else { return out }
        for a in argv[(dd + 1)...] {
            let path = a.hasPrefix("/") ? a : workingDirectory.map { ($0 as NSString).appendingPathComponent(a) }
            var isDir: ObjCBool = false
            if let p = path, FileManager.default.fileExists(atPath: p, isDirectory: &isDir), !isDir.boolValue {
                out.append((p as NSString).standardizingPath)
            }
        }
        return out
    }

    /// Turn an outside caller into a verified service, when it is one.
    func matchService(_ c: Caller) -> Caller {
        guard c.kind == .outside, c.problem == nil, c.session == nil else { return c }
        let services = store.read { $0.policy.services ?? [] }
        guard !services.isEmpty else { return c }
        var pid = c.pid
        var root: ProcInfo?
        for _ in 0..<16 {
            guard let p = ProcessInspector.info(pid) else { break }
            if p.ppid == 1 { root = p; break }
            pid = p.ppid
        }
        guard let root, let svc = services.first(where: { $0.argv == root.argv }) else { return c }
        var out = c
        // The alert text carries no pid, so a KeepAlive relaunch loop alerts once per 10 minutes, not each try.
        func refuse(_ why: String, alert: String? = nil) -> Caller {
            out.problem = why
            audit.record(actor: "service:\(svc.name)", action: "identity", result: "refused", detail: why)
            raiseAlert("Vault refused the background job \(svc.name): \(alert ?? why)", session: nil)
            return out
        }
        guard Self.launchdPID(label: svc.label) == root.pid else {
            return refuse("launchd does not report pid \(root.pid) as job \(svc.label); something else is using its command line",
                          alert: "launchd does not report it as job \(svc.label); something else is using its command line")
        }
        for (path, sha) in svc.pins.sorted(by: { $0.key < $1.key }) where Self.sha256(path) != sha {
            return refuse("\((path as NSString).lastPathComponent) changed since the owner approved this job; approve it again: vault service add \(svc.name) --label \(svc.label)")
        }
        out.kind = .service
        out.session = "service:\(svc.name)"
        out.hostPid = root.pid
        out.hostStart = root.start
        return out
    }

    /// What a background job's command gets besides its keys: a small fixed environment, and the
    /// variables its own plist sets. The plist is read once and checked against its approved hash.
    func serviceEnvironment(_ c: Caller) throws -> [String: String] {
        guard let svc = store.read({ PolicyEngine(policy: $0.policy).service(c) }) else { throw VaultError.message("unknown background job") }
        let plist = Self.launchAgentsDir().appendingPathComponent("\(svc.label).plist").path
        guard let data = FileManager.default.contents(atPath: plist), Self.sha256(data) == svc.pins[plist],
              let obj = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw VaultError.message("\(svc.label).plist changed since the owner approved this job")
        }
        return Exec.baseEnvironment().merging(obj["EnvironmentVariables"] as? [String: String] ?? [:]) { _, set in set }
    }

    func serviceAdd(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name"), Naming.isValidProject(name) else {
            throw VaultError.message("give the job a short name (lowercase, digits, -)")
        }
        guard let label = req.string("label"), !label.isEmpty, !label.contains("/") else {
            throw VaultError.message("which LaunchAgent? (--label com.example.job)")
        }
        let plist = Self.launchAgentsDir().appendingPathComponent("\(label).plist").path
        guard let data = FileManager.default.contents(atPath: plist),
              let obj = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw VaultError.message("no readable LaunchAgent at \(plist)")
        }
        guard (obj["Label"] as? String) == label else { throw VaultError.message("\(plist) is not the job \(label)") }
        var argv = obj["ProgramArguments"] as? [String] ?? []
        if let program = obj["Program"] as? String, argv.isEmpty { argv = [program] }
        guard let cli = argv.first.map({ URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }),
              cli.hasSuffix(".app/Contents/Helpers/vault"), let keys = ServiceIdentity.runKeys(argv) else {
            throw VaultError.message("the job must run `vault run -k <key> … -- <command>` (its ProgramArguments start with the vault CLI)")
        }
        for k in keys { _ = try requireKey(k) }
        let pinsList = Self.pinnedFiles(argv: argv, workingDirectory: obj["WorkingDirectory"] as? String, plist: plist)
        var pins: [String: String] = [:]
        for p in pinsList { pins[p] = p == plist ? Self.sha256(data) : Self.sha256(p) }
        let files = pinsList.map { ($0 as NSString).lastPathComponent }.joined(separator: ", ")
        let asked: [String: JSONValue] = ["argv": JSONValue.from(argv), "pins": JSONValue.from(pins)]
        if ctx.ownerConfirmed, let was = req.args["asked"], was != .object(asked) {
            throw VaultError.message("the job \(name) changed after you were asked, so nothing was approved. Ask again: vault service add \(name) --label \(label)")
        }
        var r = req
        r.args["asked"] = .object(asked)
        let command = Self.commandLine(Array(argv[(argv.firstIndex(of: "--")! + 1)...]))
        if let blocked = ownerGate(r, &ctx, summary: "Let the background job \(name) (\(label)) use \(keys.joined(separator: ", ")) with no expiry. It runs: \(command). Pinned: \(files); any change to those files needs your approval again.",
                                   kind: Self.serviceKind(label: label), keys: keys) {
            return blocked
        }
        let svc = ServiceIdentity(name: name, label: label, argv: argv, pins: pins, keys: keys, registeredAt: Date(),
                                  registeredBy: approverLabel(ctx) != "owner" ? approverLabel(ctx)
                                      : ctx.approvedVia == nil && ctx.caller.kind == .outside ? "owner" : "owner (approved)")
        try store.mutate { d in
            var list = d.policy.services ?? []
            list.removeAll { $0.name == name }
            list.append(svc)
            d.policy.services = list
        }
        audit.record(actor: approverLabel(ctx), action: "service-add", result: "ok", keys: keys, detail: "\(name) = \(label); pinned \(files)")
        return .ok("Approved the background job \(name) (\(label)) to use \(keys.joined(separator: ", ")). Pinned: \(files).")
    }

    func serviceRemove(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name"), store.read({ ($0.policy.services ?? []).contains { $0.name == name } }) else {
            throw VaultError.notFound("no background job named \(req.string("name") ?? "?")")
        }
        if !ctx.ownerConfirmed {
            let engine = store.read { PolicyEngine(policy: $0.policy) }
            let svcKeys = store.read { ($0.policy.services ?? []).first { $0.name == name }?.keys }
            if !engine.isAllKeys(ctx.caller), let blocked = ownerGate(req, &ctx, summary: "Stop the background job \(name) from using its keys", kind: "service-rm", keys: svcKeys) {
                return blocked
            }
        }
        try store.mutate { d in d.policy.services?.removeAll { $0.name == name } }
        audit.record(actor: ctx.caller.label, action: "service-rm", result: "ok", detail: name)
        return .ok("The background job \(name) can no longer use Vault keys.")
    }
}
