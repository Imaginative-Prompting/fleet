import Darwin
import Foundation
import VaultCore

// `vault` — the thin client. It never sees a value except one the user pipes or pastes into
// `vault add`, which it hands straight to the Vault app after checking the app's signature.

setvbuf(stdout, nil, _IOLBF, 0)
var argv = Array(CommandLine.arguments.dropFirst())
var jsonOut = false
if let i = argv.firstIndex(of: "--json") { jsonOut = true; argv.remove(at: i) }

func eprint(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }
func die(_ s: String, code: Int32 = 1) -> Never { eprint("vault: " + s); exit(code) }

let usage = """
vault: keeps your API keys and lets your agents use them without seeing them. Values never come back out.

  vault                                   status
  vault whoami                            who Vault thinks you are, and what you may do
  vault ls [project]                      keys (names + metadata)
  vault show <project/NAME>               one key, with where it is deployed
  vault add [project/NAME]                save the clipboard (then wipes it); name guessed from the key if left out
        [--stdin | --file PATH] [--project P] [--provider K] [--purpose TEXT] [--replace]
        [--agent-use | --push-only] [--document] [--expires-days N] [--rotate-every N]
  vault set <name> [--purpose T] [--notes T] [--rotate-every N] [--expires-days N]
        [--agent-use on|off [--permanent]] [--allowed-hosts h1,h2] [--http-auth 'header:Authorization:Bearer {}']
        [--no-push "reason"]   (block every push of the key; --no-push "" lifts it: the owner only)
  vault rm <name>                         vault mv <name> <new-name>
  vault push <name>... --to <dest> [--as NAME=REMOTE_NAME]   |   vault push --project P --to <dest>
  vault repush --from <dest> --to <dest>  move everything deployed at one place to another
  vault run -k <name>[=ENV] [-k …] [--stdin] -- <command …>     run with keys in its env (output scrubbed)
  vault http <name> [-X METHOD] <https-url> [-H 'K: V'] [-d DATA | --data-file F | --data-stdin] [-o FILE] [-i] [--meta-json]
  vault dest add <id> --kind K --project P [--auth <key>] key=value …   (kinds: vault dest kinds)
  vault dest ls [project] | rm <id> | check <id> | kinds
  vault mint <provider> [project] [--name N] [--api --account ID --perm "Workers Scripts Write" … | --limit-usd N]
  vault rotate <name> [--api …]           replace a key (opens the page, re-pushes everywhere it was)
  vault capture | disarm                  what the clipboard is armed for
  vault expect <project/NAME> [--kind K] [--minutes 10] | ls | --cancel N   (the owner's next ⌃⌥⌘V starts with this name)
  vault undo-replace <project/NAME> --to <project/NAME>   (a save replaced the wrong key: move it, restore the old one)
  vault release ls | request <Vault.app> | check <Vault.app> | rm <code hash>   (which builds may open the keys)
  vault approvals [--all] | approve <id> | deny <id>   (phone: approval-challenge <id> --for approve|deny; approve|deny <id> --via deck --proof-stdin)
  vault policy set <short-grants|queue-outside|batch> <value> | policy apply [--short-grants on] [--queue-outside on] [--batch 60] [--trust-passkey ID --rp-id HOST]
  vault passkey ls | trust <id> --rp-id HOST | rm <id>      vault digest [--hours 24]
  vault grant <session> <project|name> [--use] [--push] [--hours N] [--standing] | revoke <grant-id> | policy
                                          (use of a push-only key: key-scoped, the owner approves, 2 h default, 24 h max)
  vault service add <name> --label <LaunchAgent> | ls | rm <name>   (background job running `vault run …`; the owner approves)
  vault agent-mode on [--delegate <session>[=project,…] … [--cap 30]] | off   (delegates approve for the owner, who alone
                                          turns it on; without --delegate: the same ones as last time)
  vault freeze [--reason "…"] | unfreeze | alerts [--hours 24]   (anyone freezes; only the owner unfreezes)
  vault directors <project> [session …] | --set "project=Session" …   vault all-keys <session …>   (the owner only)
  vault audit [-n N] [--verify]           vault due [--days N]
  vault sweep [folder …] [--plan FILE]    find secrets in files (paths + fingerprints only); --plan writes what to
        [--out FILE]                      import and what to blank afterwards, for you to edit
  vault import --plan FILE                bring them into Vault (the owner approves)
  vault delete-copies --plan FILE         blank the copies that are safely in Vault (the owner approves)
  vault rotation-report                   what was exposed before Vault and should be rotated
  vault providers                         the provider catalog (dashboard pages, key shapes)
Add --json to any command for raw output.
"""

// MARK: connection

func connect() -> LineConnection {
    let conn: LineConnection
    do { conn = try SocketClient.connect(path: VaultPaths.socket.path) } catch { die("\(error)") }
    let exe = ServerCheck.ownExecutable() ?? ""
    if let app = ServerCheck.enclosingApp(of: exe) {
        if let problem = ServerCheck.verifyPeer(conn, appPath: app) {
            die("refusing to talk to the Vault socket: \(problem)")
        }
    } else if !VaultPaths.isTest {
        die("this vault binary is not inside Vault.app, so it cannot check who it is talking to. Use ~/.local/bin/vault.")
    }
    return conn
}

func call(_ op: String, _ args: [String: JSONValue] = [:]) -> Response {
    let conn = connect()
    guard conn.send(Request(op: op, args: args)) else { die("could not send to Vault") }
    guard let r = conn.receive(Response.self) else { die("Vault closed the connection without answering") }
    return r
}

func printJSON(_ v: JSONValue?) {
    let e = JSONEncoder.vault
    e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    if let v, let d = try? e.encode(v) { print(String(decoding: d, as: UTF8.self)) }
}

/// `exact`: the answer is passed on as it came (JSON for another program). Everything else is made safe to read.
func finish(_ r: Response, exact: Bool = false, render: ((JSONValue?) -> Void)? = nil) -> Never {
    if jsonOut {
        printJSON(JSONValue.from(r))
        exit(r.ok ? 0 : 1)
    }
    if let m = r.message { print(m) }
    if let render, r.ok || r.data != nil { render(exact ? r.data : r.data.map { Broker.onScreen($0) }) }
    if let e = r.error { eprint("vault: \(e)") }
    if let p = r.pending { eprint("(approval \(p) is waiting for the owner)") }
    exit(r.pending != nil ? 3 : (r.ok ? 0 : 1))
}

// MARK: argument helpers

struct Args {
    var rest: [String]
    mutating func flag(_ names: String...) -> Bool {
        for n in names { if let i = rest.firstIndex(of: n) { rest.remove(at: i); return true } }
        return false
    }
    mutating func value(_ names: String...) -> String? {
        for n in names {
            if let i = rest.firstIndex(of: n), i + 1 < rest.count {
                let v = rest[i + 1]
                rest.removeSubrange(i...(i + 1))
                return v
            }
            if let i = rest.firstIndex(where: { $0.hasPrefix(n + "=") }) {
                let v = String(rest[i].dropFirst(n.count + 1))
                rest.remove(at: i)
                return v
            }
        }
        return nil
    }
    mutating func values(_ name: String) -> [String] {
        var out: [String] = []
        while let v = value(name) { out.append(v) }
        return out
    }
    /// What is left without the options. An option that takes a value also takes the word after it, so names are found
    /// wherever the options stand: `vault passkey trust --rp-id deck.example ID` is the same as with the ID first.
    func positional() -> [String] {
        var out: [String] = [], skip = false
        for w in rest {
            if skip { skip = false } else if Self.takesValue.contains(w) { skip = true } else if !w.hasPrefix("--") { out.append(w) }
        }
        return out
    }
    /// Every name given to value() or values(); scripts/e2e.sh checks that none is missing.
    static let takesValue: Set<String> = [
        "--account", "--agent-use", "--allowed-hosts", "--as", "--auth", "--batch", "--cancel", "--cap", "--data", "--data-file",
        "--days", "--delegate", "--expires-days", "--file", "--for", "--from", "--from-fleet", "--hours", "--http-auth", "--key",
        "--kind", "--label", "--limit-usd", "--method", "--minter", "--minutes", "--name", "--no-push", "--notes", "--out", "--perm",
        "--plan", "--project", "--provider", "--purpose", "--queue-outside", "--reason", "--rotate-every", "--rp-id", "--set",
        "--short-grants", "--to", "--trust-passkey", "--ttl-days", "--via", "-H", "-X", "-d", "-k", "-n", "-o", "-p",
    ]
}

extension String { var nilIfNone: String? { isEmpty ? nil : self } }

func s(_ v: String?) -> JSONValue { v.map { .string($0) } ?? .null }

func date(_ v: JSONValue?) -> String {
    guard let str = v?.string else { return "—" }
    return String(str.prefix(10))
}

/// A column: filled up to its width, never cut (a cut name or result is worse than a crooked column).
func pad(_ s: String, _ n: Int) -> String { s.count >= n ? s : s + String(repeating: " ", count: n - s.count) }

/// Vault answers in UTC; people read their own clock.
func localTime(_ v: JSONValue?) -> String {
    guard let s = v?.string, let d = ISO8601DateFormatter().date(from: s) ?? fractional.date(from: s) else { return v?.string ?? "?" }
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    return f.string(from: d)
}
let fractional: ISO8601DateFormatter = { let f = ISO8601DateFormatter(); f.formatOptions.insert(.withFractionalSeconds); return f }()

func readStdinAll() -> Data { FileHandle.standardInput.readDataToEndOfFile() }

func readHidden(_ prompt: String) -> String {
    var buf = [CChar](repeating: 0, count: 8192)
    guard let p = readpassphrase(prompt, &buf, buf.count, 0) else { die("no input") }
    let v = String(cString: p)
    memset(&buf, 0, buf.count)
    return v
}

// MARK: commands

// Asking about a command never runs it. After `--` the words belong to the command `vault run` starts.
if argv.prefix(while: { $0 != "--" }).contains(where: { $0 == "--help" || $0 == "-h" }) { print(usage); exit(0) }

let cmd = argv.first ?? "status"
var a = Args(rest: Array(argv.dropFirst()))

switch cmd {
case "help":
    print(usage)

case "status":
    let r = call("status")
    finish(r) { d in
        guard let o = d?.object else { return }
        print("Vault \(o["version"]?.string ?? "")\(o["testMode"]?.bool == true ? " (TEST MODE)" : "")")
        print("  keys: \(Int(o["keys"]?.number ?? 0)) in \(Int(o["projects"]?.number ?? 0)) project(s)")
        print("  waiting for the owner: \(Int(o["pendingApprovals"]?.number ?? 0))   due within 14 days: \(Int(o["dueWithin14Days"]?.number ?? 0))")
        if let armed = o["armed"]?.string { print("  armed: \(armed)") }
        print("  backups: \(o["backupLocation"]?.string ?? "?") (last \(o["lastBackup"]?.string == nil ? "never" : localTime(o["lastBackup"])))")
        let you = o["you"]?.string ?? "?"
        print("  you: \(you.hasPrefix("outside-fleet[") ? "outside Fleet, so Vault asks before every use of a key" : you)")
        if o["frozen"]?.bool == true { print("  FROZEN: every session's requests are refused until the owner unfreezes it") }
        if o["agentMode"]?.bool == true { print("  agent mode: ON (delegates approve for the owner; vault policy)") }
    }

case "whoami":
    finish(call("whoami")) { d in
        guard let o = d?.object else { return }
        print("\(o["caller"]?.string ?? "?") — \(o["tier"]?.string ?? "")")
        if let p = o["problem"]?.string { print("  identity problem: \(p)") }
        for g in o["grants"]?.array ?? [] {
            print("  grant \(g["id"]?.string ?? ""): \(g["actions"]?.array?.compactMap(\.string).joined(separator: "+") ?? "") on \(g["scope"]?.string ?? "") until \(date(g["expiresAt"]))")
        }
    }

case "ls", "list":
    let project = a.positional().first
    finish(call("ls", ["project": s(project)])) { d in
        let keys = d?.array ?? []
        if keys.isEmpty { print("(no keys\(project.map { " in \($0)" } ?? ""))"); return }
        print(pad("NAME", 44) + pad("WHAT", 30) + pad("USE", 6) + pad("DEPLOYED", 10) + pad("ADDED", 11) + "HINT")
        for k in keys {
            let what = k["provider"]?.string.flatMap(Providers.kind)?.displayName ?? (k["kind"]?.string == "document" ? "document" : (k["purpose"]?.string ?? "key"))
            let deps = Set((k["deployments"]?.array ?? []).compactMap { $0["destination"]?.string }).count
            print(pad(k["name"]?.string ?? "", 44) + pad(what, 30) + pad(k["agentUse"]?.bool == true ? "agent" : "push", 6)
                  + pad(deps == 0 ? "—" : "\(deps) place\(deps == 1 ? "" : "s")", 10) + pad(date(k["addedAt"]), 11) + (k["hint"]?.string ?? ""))
        }
    }

case "show":
    guard let name = a.positional().first else { die("show which key?") }
    finish(call("show", ["name": .string(name)])) { d in
        guard let o = d?.object else { return }
        print(o["name"]?.string ?? "")
        for (label, key) in [("what", "purpose"), ("provider", "provider"), ("kind", "kind"), ("hint", "hint"), ("fingerprint", "fingerprint"),
                             ("added by", "addedBy"), ("source", "source"), ("notes", "notes")] {
            if let v = o[key]?.string { print("  \(pad(label, 12)) \(v)") }
        }
        print("  \(pad("added", 12)) \(date(o["addedAt"]))   version \(Int(o["version"]?.number ?? 1))   rotated \(date(o["rotatedAt"]))")
        print("  \(pad("agents", 12)) \(o["agentUse"]?.bool == true ? "may use it directly (run/http)" : "push only")")
        if let b = o["doNotPush"]?.string { print("  \(pad("DO NOT PUSH", 12)) \(b)") }
        if let hosts = o["allowedHosts"]?.array, !hosts.isEmpty { print("  \(pad("http hosts", 12)) \(hosts.compactMap(\.string).joined(separator: ", "))") }
        print("  \(pad("directors", 12)) \(o["directors"]?.array?.compactMap(\.string).joined(separator: ", ").nilIfNone ?? "none")\(o["allKeys"]?.array?.compactMap(\.string).joined(separator: ", ").nilIfNone.map { " (and \($0): every key)" } ?? "")")
        if o["expiresAt"] != nil || o["rotateEveryDays"] != nil {
            print("  \(pad("expires", 12)) \(date(o["expiresAt"]))   rotate every \(o["rotateEveryDays"]?.number.map { "\(Int($0)) days" } ?? "—")")
        }
        let deps = o["deployments"]?.array ?? []
        print("  deployed at \(deps.count == 0 ? "nowhere yet" : "")")
        for dep in deps {
            print("    \(dep["destination"]?.string ?? "") as \(dep["remoteName"]?.string ?? "") — \(date(dep["pushedAt"])) by \(dep["pushedBy"]?.string ?? ""), v\(Int(dep["version"]?.number ?? 0))\(Int(dep["version"]?.number ?? 0) != Int(o["version"]?.number ?? 0) ? " (OLD VERSION)" : "")")
        }
        let origins = o["origins"]?.array ?? []
        if !origins.isEmpty {
            print("  copies found")
            for og in origins { print("    \(og["location"]?.string ?? "")\(og["locator"]?.string.map { " [\($0)]" } ?? "")\(og["deletedAt"]?.string != nil ? " — deleted" : "")") }
        }
        let ex = o["exposures"]?.array?.compactMap { $0["kind"]?.string } ?? []
        if !ex.isEmpty { print("  exposed as   \(Set(ex).sorted().joined(separator: ", "))") }
    }

case "providers":
    finish(call("providers")) { d in
        for k in d?.array ?? [] {
            print(pad(k["id"]?.string ?? "", 26) + pad(k["envName"]?.string ?? "", 32) + (k["mintURL"]?.string ?? ""))
        }
    }

case "add":
    var args: [String: JSONValue] = [:]
    if let p = a.value("--project", "-p") { args["project"] = .string(p) }
    if let k = a.value("--provider") { args["provider"] = .string(k) }
    if let t = a.value("--purpose") { args["purpose"] = .string(t) }
    if let n = a.value("--notes") { args["notes"] = .string(n) }
    if let d = a.value("--expires-days") { args["expiresDays"] = .number(Double(d) ?? 0) }
    if let d = a.value("--rotate-every") { args["rotateEveryDays"] = .number(Double(d) ?? 0) }
    if a.flag("--replace") { args["replace"] = .bool(true) }
    if a.flag("--agent-use") { args["agentUse"] = .bool(true) }
    if a.flag("--push-only") { args["agentUse"] = .bool(false) }
    if a.flag("--document") { args["kind"] = .string("document") }
    let file = a.value("--file")
    let useStdin = a.flag("--stdin")
    if let n = a.positional().first { args["name"] = .string(n) }
    if let file {
        guard let d = FileManager.default.contents(atPath: (file as NSString).expandingTildeInPath) else { die("cannot read \(file)") }
        if let text = String(data: d, encoding: .utf8), !text.contains("\0") {
            args["value"] = .string(text)
        } else {
            args["value"] = .string(d.base64EncodedString())
            args["encoding"] = .string("base64")
        }
        args["kind"] = .string("document")
        args["source"] = .string("stdin")
    } else if useStdin {
        if isatty(0) == 1 {
            args["value"] = .string(readHidden("Paste the value (it will not show), then Return: "))
        } else {
            args["value"] = .string(String(decoding: readStdinAll(), as: UTF8.self))
        }
        args["source"] = .string("stdin")
    } else {
        args["source"] = .string("clipboard")
    }
    finish(call("add", args))

case "set":
    guard let name = a.positional().first else { die("set which key?") }
    var args: [String: JSONValue] = ["name": .string(name)]
    if let v = a.value("--purpose") { args["purpose"] = .string(v) }
    if let v = a.value("--notes") { args["notes"] = .string(v) }
    if let v = a.value("--rotate-every") { args["rotateEveryDays"] = .number(Double(v) ?? 0) }
    if let v = a.value("--expires-days") { args["expiresDays"] = .number(Double(v) ?? 0) }
    if let v = a.value("--agent-use") { args["agentUse"] = .bool(["on", "yes", "true", "1"].contains(v.lowercased())) }
    if a.flag("--permanent") { args["permanent"] = .bool(true) }
    if let v = a.value("--no-push") { args["doNotPush"] = .string(v) }
    if let v = a.value("--allowed-hosts") { args["allowedHosts"] = .array(v.split(separator: ",").map { .string(String($0)) }) }
    if let v = a.value("--http-auth") { args["httpAuth"] = .string(v) }
    finish(call("set", args))

case "mv", "rename":
    let pos = a.positional()
    guard pos.count == 2 else { die("usage: vault mv <project/NAME> <project/NEW_NAME>") }
    finish(call("mv", ["from": .string(pos[0]), "to": .string(pos[1])]))

case "rm", "remove":
    guard let name = a.positional().first else { die("remove which key?") }
    finish(call("rm", ["name": .string(name)]))

case "push":
    guard let to = a.value("--to") else { die("push where? --to <destination> (see vault dest ls)") }
    var args: [String: JSONValue] = ["to": .string(to)]
    if let p = a.value("--project") { args["project"] = .string(p) }
    var asMap: [String: JSONValue] = [:]
    for m in a.values("--as") {
        let parts = m.split(separator: "=", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { die("--as takes NAME=REMOTE_NAME") }
        asMap[parts[0]] = .string(parts[1])
    }
    if !asMap.isEmpty { args["as"] = .object(asMap) }
    let names = a.positional()
    if !names.isEmpty { args["names"] = .array(names.map { .string($0) }) }
    finish(call("push", args))

case "repush":
    guard let from = a.value("--from"), let to = a.value("--to") else { die("usage: vault repush --from <dest> --to <dest>") }
    finish(call("repush", ["from": .string(from), "to": .string(to)]))

case "run":
    guard let dd = a.rest.firstIndex(of: "--") else { die("usage: vault run -k NAME[=ENV] -- command …") }
    let command = Array(a.rest[(dd + 1)...])
    a.rest = Array(a.rest[..<dd])
    var keys: [JSONValue] = []
    for spec in a.values("-k") + a.values("--key") {
        let parts = spec.split(separator: "=", maxSplits: 1).map(String.init)
        var o: [String: JSONValue] = ["name": .string(parts[0])]
        if parts.count == 2 { o["env"] = .string(parts[1]) }
        keys.append(.object(o))
    }
    for spec in a.values("--file") {
        let parts = spec.split(separator: "=", maxSplits: 1).map(String.init)
        var o: [String: JSONValue] = ["name": .string(parts[0]), "file": .bool(true)]
        if parts.count == 2 { o["env"] = .string(parts[1]) }
        keys.append(.object(o))
    }
    let wantsStdin = a.flag("--stdin")
    var env: [String: JSONValue] = [:]
    for (k, v) in ProcessInfo.processInfo.environment where !k.hasPrefix("VAULT_") { env[k] = .string(v) }
    let conn = connect()
    let req = Request(op: "run", args: ["keys": .array(keys), "argv": .array(command.map { .string($0) }),
                                        "cwd": .string(FileManager.default.currentDirectoryPath), "env": .object(env),
                                        "stdin": .bool(wantsStdin)])
    guard conn.send(req) else { die("could not send to Vault") }
    if wantsStdin {
        Thread {
            while true {
                let d = FileHandle.standardInput.availableData
                if d.isEmpty { _ = conn.sendFrame("eof"); return }
                _ = conn.sendFrame("in", b64: d)
            }
        }.start()
    }
    signal(SIGINT, SIG_IGN)
    let sigSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
    sigSrc.setEventHandler { _ = conn.sendFrame("signal", extra: ["sig": .number(Double(SIGINT))]) }
    sigSrc.resume()
    while let line = conn.readLine() {
        guard let f = try? JSONDecoder.vault.decode(JSONValue.self, from: line) else { continue }
        switch f["t"]?.string {
        case "out": if let b = f["b64"]?.string, let d = Data(base64Encoded: b) { FileHandle.standardOutput.write(d) }
        case "err": if let b = f["b64"]?.string, let d = Data(base64Encoded: b) { FileHandle.standardError.write(d) }
        case "end":
            let r = (try? f["resp"]?.decode(Response.self)) ?? Response.fail("bad answer")
            if let m = r.message { eprint("vault: \(m)") }
            if let e = r.error { eprint("vault: \(e)") }
            exit(r.ok ? Int32(r.data?["exit"]?.number ?? 0) : 1)
        default: break
        }
    }
    die("Vault closed the connection")

case "http":
    var headers: [String: JSONValue] = [:]
    for h in a.values("-H") {
        guard let colon = h.firstIndex(of: ":") else { die("-H takes 'Name: value'") }
        headers[String(h[..<colon]).trimmingCharacters(in: .whitespaces)] = .string(String(h[h.index(after: colon)...]).trimmingCharacters(in: .whitespaces))
    }
    var method = a.value("-X", "--method")
    var body: Data?
    if let d = a.value("-d", "--data") { body = Data(d.utf8) }
    if let f = a.value("--data-file") {
        guard let d = FileManager.default.contents(atPath: f) else { die("cannot read \(f)") }
        body = d
    }
    if a.flag("--data-stdin") { body = readStdinAll() }
    let outFile = a.value("-o")
    let showHeaders = a.flag("-i")
    let metaJSON = a.flag("--meta-json")
    let pos = a.positional()
    guard pos.count >= 2 else { die("usage: vault http <key> [-X METHOD] <https-url>") }
    if method == nil { method = body == nil ? "GET" : "POST" }
    var args: [String: JSONValue] = ["name": .string(pos[0]), "url": .string(pos[1]), "method": .string(method!), "headers": .object(headers)]
    if let b = body { args["bodyB64"] = .string(b.base64EncodedString()) }
    let conn = connect()
    guard conn.send(Request(op: "http", args: args)) else { die("could not send") }
    var out: FileHandle = .standardOutput
    if let o = outFile {
        FileManager.default.createFile(atPath: o, contents: nil)
        guard let h = FileHandle(forWritingAtPath: o) else { die("cannot write \(o)") }
        out = h
    }
    var status = 0
    while let line = conn.readLine() {
        guard let f = try? JSONDecoder.vault.decode(JSONValue.self, from: line) else { continue }
        switch f["t"]?.string {
        case "status":
            status = Int(f["status"]?.number ?? 0)
            if metaJSON {
                let meta = JSONValue.object(["status": .number(Double(status)), "headers": f["headers"] ?? .object([:])])
                if let d = try? JSONEncoder.vault.encode(meta) { eprint(String(decoding: d, as: UTF8.self)) }
            }
            if showHeaders {
                eprint("HTTP \(status)")
                for (k, v) in (f["headers"]?.object ?? [:]).sorted(by: { $0.key < $1.key }) { eprint("\(k): \(v.string ?? "")") }
            }
        case "out": if let b = f["b64"]?.string, let d = Data(base64Encoded: b) { out.write(d) }
        case "end":
            let r = (try? f["resp"]?.decode(Response.self)) ?? Response.fail("bad answer")
            if let e = r.error { eprint("vault: \(e)") }
            exit(r.ok ? (status >= 400 ? 22 : 0) : 1)
        default: break
        }
    }
    die("Vault closed the connection")

case "dest":
    let sub = a.rest.first ?? "ls"
    a.rest = Array(a.rest.dropFirst())
    switch sub {
    case "kinds":
        for (k, v) in Destinations.kinds.sorted(by: { $0.key < $1.key }) { print(pad(k, 20) + v) }
    case "ls":
        finish(call("dest-ls", ["project": s(a.positional().first)])) { d in
            for dest in d?.array ?? [] {
                let params = (dest["params"]?.object ?? [:]).map { "\($0.key)=\($0.value.string ?? "")" }.sorted().joined(separator: " ")
                print(pad(dest["id"]?.string ?? "", 30) + pad(dest["kind"]?.string ?? "", 19) + pad(dest["project"]?.string ?? "", 14)
                      + "\(Int(dest["keysDeployed"]?.number ?? 0)) key(s)  \(params)\(dest["authKey"]?.string.map { " auth=\($0)" } ?? "")")
            }
        }
    case "add":
        guard let id = a.positional().first else { die("usage: vault dest add <id> --kind K --project P key=value …") }
        var args: [String: JSONValue] = ["id": .string(id)]
        if let k = a.value("--kind") { args["kind"] = .string(k) }
        if let p = a.value("--project") { args["project"] = .string(p) }
        if let au = a.value("--auth") { args["auth"] = .string(au) }
        if let l = a.value("--label") { args["label"] = .string(l) }
        var params: [String: JSONValue] = [:]
        for p in a.positional().dropFirst() {
            let parts = p.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { die("parameters are key=value (got \(p))") }
            params[parts[0]] = .string(parts[1])
        }
        args["params"] = .object(params)
        finish(call("dest-add", args))
    case "rm":
        guard let id = a.positional().first else { die("remove which destination?") }
        finish(call("dest-rm", ["id": .string(id)]))
    case "check":
        guard let id = a.positional().first else { die("check which destination?") }
        finish(call("dest-check", ["id": .string(id)])) { d in
            let remote = Set(d?["remote"]?.array?.compactMap(\.string) ?? [])
            let recorded = Set(d?["recorded"]?.array?.compactMap(\.string) ?? [])
            print("present there: \(remote.sorted().joined(separator: ", "))")
            let missing = recorded.subtracting(remote)
            if !missing.isEmpty { print("Vault pushed these but they are NOT there now: \(missing.sorted().joined(separator: ", "))") }
            let unknown = remote.subtracting(recorded)
            if !unknown.isEmpty { print("there, but not pushed by Vault: \(unknown.sorted().joined(separator: ", "))") }
        }
    default: die("dest ls | add | rm | check | kinds")
    }

case "mint", "rotate":
    var args: [String: JSONValue] = [:]
    if a.flag("--api") { args["api"] = .bool(true) }
    if let v = a.value("--name") { args["name"] = .string(v) }
    if let v = a.value("--account") { args["account"] = .string(v) }
    if let v = a.value("--label") { args["label"] = .string(v) }
    if let v = a.value("--minter") { args["minter"] = .string(v) }
    if let v = a.value("--ttl-days") { args["ttlDays"] = .number(Double(v) ?? 0) }
    if let v = a.value("--limit-usd") { args["limitUSD"] = .number(Double(v) ?? 0) }
    if let v = a.value("--purpose") { args["purpose"] = .string(v) }
    if let v = a.value("--provider") { args["provider"] = .string(v) }
    let perms = a.values("--perm")
    if !perms.isEmpty { args["permissions"] = .array(perms.map { .string($0) }) }
    let pos = a.positional()
    if cmd == "mint" {
        guard let p = pos.first else { die("mint which provider? (vault providers)") }
        args["provider"] = .string(p)
        if pos.count > 1 { args["project"] = .string(pos[1]) }
    } else {
        guard let n = pos.first else { die("rotate which key?") }
        args["name"] = .string(n)
    }
    finish(call(cmd, args))

case "capture": finish(call("capture"))
case "disarm": finish(call("disarm"))

case "approvals":
    finish(call("approvals", ["all": .bool(a.flag("--all"))])) { d in
        let list = d?.array ?? []
        if list.isEmpty { print("(nothing waiting)") }
        for ap in list {
            print("\(ap["id"]?.string ?? "")  [\(ap["status"]?.string ?? "")]  \(ap["summary"]?.string ?? "") — asked by \(ap["requestedBy"]?.string ?? "")\(ap["phoneOK"]?.bool == true ? "  (phone OK)" : "")")
            if let r = ap["result"]?.string { print("    → \(r)") }
        }
    }
case "approve", "deny":
    guard let id = a.positional().first else { die("\(cmd) which approval? (vault approvals)") }
    var args: [String: JSONValue] = ["id": .string(id)]
    if let via = a.value("--via") { args["via"] = .string(via) }
    if a.flag("--proof-stdin") {
        guard let proof = try? JSONDecoder.vault.decode(JSONValue.self, from: readStdinAll()) else { die("--proof-stdin: not JSON") }
        args["proof"] = proof
    }
    finish(call(cmd, args))

case "approval-challenge":
    guard let id = a.positional().first, let act = a.value("--for") else { die("usage: vault approval-challenge <id> --for approve|deny") }
    finish(call("approval-challenge", ["id": .string(id), "for": .string(act)]), exact: true) { d in printJSON(d) }

case "passkey":
    let sub = a.rest.first ?? "ls"
    a.rest = Array(a.rest.dropFirst())
    switch sub {
    case "ls":
        finish(call("passkey-ls")) { d in
            let list = d?.array ?? []
            if list.isEmpty { print("(no phone passkey trusted)") }
            for k in list { print("\(pad(k["label"]?.string ?? "", 20)) \(k["credentialId"]?.string ?? "")  \(k["rpId"]?.string ?? "")  trusted \(date(k["trustedAt"]))") }
        }
    case "trust":
        let fromFleet = a.value("--from-fleet")
        guard let cred = fromFleet ?? a.positional().first, let rp = a.value("--rp-id") else {
            die("usage: vault passkey trust <credential id> --rp-id <Fleet Deck host>   (or --from-fleet <credential id>)")
        }
        finish(call("passkey-trust", ["credentialId": .string(cred), "rpId": .string(rp)]))
    case "rm":
        guard let cred = a.positional().first else { die("usage: vault passkey rm <credential id>") }
        finish(call("passkey-rm", ["credentialId": .string(cred)]))
    default: die("vault passkey ls | trust <id> --rp-id HOST | rm <id>")
    }

case "digest":
    finish(call("digest", ["hours": .number(Double(a.value("--hours") ?? "24") ?? 24)])) { d in
        for e in d?["auto"]?.array ?? [] {
            print("auto     \(localTime(e["ts"]))  \(e["actor"]?.string ?? "")  \(e["detail"]?.string ?? "")")
        }
        for e in d?["delegated"]?.array ?? [] {
            print("delegate \(localTime(e["ts"]))  \(e["actor"]?.string ?? "")  \(e["action"]?.string ?? "")  \(e["detail"]?.string ?? "")")
        }
        for ap in d?["decided"]?.array ?? [] {
            print("\(pad(ap["status"]?.string ?? "", 8)) \(date(ap["decidedAt"]))  \(ap["decidedBy"]?.string ?? "")  \(ap["summary"]?.string ?? "")")
        }
        for e in d?["firstUse"]?.array ?? [] {
            print("first    \(localTime(e["ts"]))  \(e["detail"]?.string ?? "")")
        }
        for al in d?["alerts"]?.array ?? [] {
            print("ALERT    \(localTime(al["at"]))  \(al["text"]?.string ?? "")")
        }
    }

case "agent-mode":
    let sub = a.positional().first ?? ""
    switch sub {
    case "on":
        var delegates: [String: JSONValue] = [:]
        for d in a.values("--delegate") {
            let parts = d.split(separator: "=", maxSplits: 1).map(String.init)
            let projects = parts.count > 1 ? parts[1].split(separator: ",").map(String.init) : ["*"]
            delegates[parts[0]] = .array(projects.map { .string($0) })
        }
        var args: [String: JSONValue] = ["delegates": .object(delegates)]
        if let c = a.value("--cap") { args["cap"] = .number(Double(c) ?? 0) }
        finish(call("agent-mode-on", args))
    case "off": finish(call("agent-mode-off"))
    default: die("vault agent-mode on [--delegate <session>[=project,…] … [--cap 30]] | off   (show: vault policy)")
    }
case "freeze":
    finish(call("freeze", a.value("--reason").map { ["reason": .string($0)] } ?? [:]))
case "unfreeze":
    finish(call("unfreeze"))
case "alerts":
    finish(call("alerts", ["hours": .number(Double(a.value("--hours") ?? "24") ?? 24)])) { d in
        for al in d?.array ?? [] { print("\(localTime(al["at"]))  \(al["text"]?.string ?? "")") }
    }

case "grant":
    let pos = a.positional()
    guard pos.count >= 2 else { die("usage: vault grant <session> <project|project/NAME> [--use] [--push] [--hours N]") }
    var actions: [JSONValue] = []
    if a.flag("--use") { actions.append(.string("use")) }
    if a.flag("--push") { actions.append(.string("push")) }
    var args: [String: JSONValue] = ["session": .string(pos[0]), "scope": .string(pos[1]), "actions": .array(actions)]
    if let h = a.value("--hours") { args["hours"] = .number(Double(h) ?? 24) }
    if a.flag("--standing") { args["standing"] = .bool(true) }
    finish(call("grant", args))
case "service":
    let sub = a.rest.first ?? "ls"
    a.rest = Array(a.rest.dropFirst())
    switch sub {
    case "ls":
        finish(call("service-ls")) { d in
            let list = d?.array ?? []
            if list.isEmpty { print("(no background jobs approved)") }
            for s in list {
                print("\(pad(s["name"]?.string ?? "", 20)) \(pad(s["label"]?.string ?? "", 44)) keys: \(s["keys"]?.array?.compactMap(\.string).joined(separator: ", ") ?? "")  approved \(date(s["registeredAt"]))")
            }
        }
    case "add":
        guard let name = a.positional().first, let label = a.value("--label") else { die("usage: vault service add <name> --label <LaunchAgent label>") }
        finish(call("service-add", ["name": .string(name), "label": .string(label)]))
    case "rm":
        guard let name = a.positional().first else { die("usage: vault service rm <name>") }
        finish(call("service-rm", ["name": .string(name)]))
    default: die("vault service ls | add <name> --label L | rm <name>")
    }

case "undo-replace":
    guard let name = a.positional().first, let to = a.value("--to") else {
        die("usage: vault undo-replace <project/NAME> --to <project/NAME it was meant for>")
    }
    finish(call("undo-replace", ["name": .string(name), "to": .string(to)]))

case "expect":
    // Tell Vault which key the owner is about to paste: their next ⌃⌥⌘V starts with this name.
    if a.rest.first == "ls" || a.rest.isEmpty {
        finish(call("expect-ls")) { d in
            let list = d?.array ?? []
            if list.isEmpty { print("(no keys expected)") }
            for e in list { print("\(pad(e["name"]?.string ?? "", 44)) by \(pad(e["requestedBy"]?.string ?? "", 22)) until \(date(e["expiresAt"]))\(e["kindId"]?.string.map { "  kind \($0)" } ?? "")") }
        }
    }
    if let c = a.value("--cancel") { finish(call("expect-cancel", ["name": .string(c)])) }
    guard let name = a.positional().first else { die("usage: vault expect <project/NAME> [--kind <provider id>] [--minutes 10] | ls | --cancel <name>") }
    var args: [String: JSONValue] = ["name": .string(name)]
    if let k = a.value("--kind") { args["kind"] = .string(k) }
    if let m = a.value("--minutes"), let n = Double(m) { args["minutes"] = .number(n) }
    finish(call("expect", args))

case "release":
    // Which Vault builds may open the keys (through the keyholder). Approving one is the owner's call:
    // Face ID on the phone or Touch ID on the Mac, with the exact commit and code hash shown.
    let sub = a.rest.first ?? "ls"
    a.rest = Array(a.rest.dropFirst())
    func appPath() -> String {
        guard let p = a.positional().first else { die("give the path to a Vault.app, e.g. build/Vault.app") }
        return URL(fileURLWithPath: (p as NSString).expandingTildeInPath).standardizedFileURL.path
    }
    switch sub {
    case "ls":
        finish(call("release-ls")) { d in
            let state = d?["state"]?.string ?? "?"
            if state == "missing" { print("(no approved-builds list yet: Vault still opens the Keychain directly)") }
            if state == "altered" { print("WARNING: the approved-builds list was changed outside Vault and is ignored. Repair from the Vault menu.") }
            for b in d?["builds"]?.array ?? [] {
                let mark = b["running"]?.bool == true ? "▶ running " : "          "
                print("\(mark)\(b["cdhash"]?.string ?? "")  commit \(pad(b["commit"]?.string ?? "", 18)) built \(Releases.prettyBuild(b["build"]?.string ?? ""))  approved \(date(b["approvedAt"])) by \(b["approvedBy"]?.string ?? "")")
            }
            if let r = d?["running"], r != .null, !(d?["builds"]?.array ?? []).contains(where: { $0["running"]?.bool == true }) {
                print("running build (not on the list): \(r["cdhash"]?.string ?? "") commit \(r["commit"]?.string ?? "")")
            }
        }
    case "request": finish(call("release-request", ["path": .string(appPath())]))
    case "check": finish(call("release-check", ["path": .string(appPath())]))
    case "rm":
        guard let h = a.positional().first else { die("usage: vault release rm <code hash>") }
        finish(call("release-rm", ["cdhash": .string(h)]))
    default: die("vault release ls | request <Vault.app> | check <Vault.app> | rm <code hash>")
    }

case "revoke":
    guard let id = a.positional().first else { die("revoke which grant? (vault policy)") }
    finish(call("revoke", ["id": .string(id)]))
case "policy" where a.rest.first == "set" || a.rest.first == "apply":
    let sub = a.rest.removeFirst()
    if sub == "set" {
        let pos = a.positional()
        guard pos.count == 2 else { die("usage: vault policy set <short-grants|queue-outside|batch> <on|off|SECONDS>") }
        finish(call("policy-set", ["name": .string(pos[0]), "value": .string(pos[1])]))
    }
    var args: [String: JSONValue] = [:]
    func onoff(_ v: String) -> JSONValue { .bool(["on", "yes", "true", "1"].contains(v.lowercased())) }
    if let v = a.value("--short-grants") { args["shortGrants"] = onoff(v) }
    if let v = a.value("--queue-outside") { args["queueOutside"] = onoff(v) }
    if let v = a.value("--batch") { args["batchSeconds"] = .number(Double(v) ?? 0) }
    if let v = a.value("--trust-passkey") { args["trustPasskey"] = .string(v) }
    if let v = a.value("--rp-id") { args["rpId"] = .string(v) }
    finish(call("policy-apply", args))

case "policy":
    finish(call("policy")) { d in
        guard let o = d?.object else { return }
        if let f = o["frozen"]?.object { print("FROZEN by \(f["by"]?.string ?? "?"), \(localTime(f["at"]))\(f["reason"]?.string.map { ": \($0)" } ?? "") — only the owner unfreezes (vault unfreeze)") }
        if let m = o["agentMode"]?.object {
            let ds = (m["delegates"]?.object ?? [:]).sorted { $0.key < $1.key }
                .map { "\($0.key) (\($0.value.array?.compactMap(\.string).joined(separator: ",") ?? ""))" }.joined(separator: ", ")
            print("agent mode: \(m["on"]?.bool == true ? "ON" : "off") — delegates \(ds); cap \(Int(m["capPerHour"]?.number ?? 0))/h; last changed by \(m["changedBy"]?.string ?? "?")")
        } else {
            print("agent mode: off (never turned on)")
        }
        print("may use every key: \(o["allKeys"]?.array?.compactMap(\.string).joined(separator: ", ").nilIfNone ?? "nobody")")
        print("directors:")
        for (p, ss) in (o["directors"]?.object ?? [:]).sorted(by: { $0.key < $1.key }) {
            print("  \(pad(p, 22)) \(ss.array?.compactMap(\.string).joined(separator: ", ") ?? "")")
        }
        print("first push to a new place needs the owner: \(o["approveNewDeployments"]?.bool == true ? "yes" : "no")")
        print("directors' ≤3 h own-key grants automatic: \(o["autoShortGrants"]?.bool == true ? "yes" : "no")   outside-Fleet requests queued: \(o["queueOutside"]?.bool == true ? "yes" : "no")   batch window: \(Int(o["batchSeconds"]?.number ?? 0)) s")
        for s in o["services"]?.array ?? [] { print("background job \(s["name"]?.string ?? ""): \(s["keys"]?.array?.compactMap(\.string).joined(separator: ", ") ?? "")") }
        for g in o["grants"]?.array ?? [] {
            print("grant \(g["id"]?.string ?? ""): \(g["session"]?.string ?? "") \(g["actions"]?.array?.compactMap(\.string).joined(separator: "+") ?? "") on \(g["scope"]?.string ?? "") until \(date(g["expiresAt"])) (by \(g["grantedBy"]?.string ?? ""))")
        }
    }
case "directors":
    let sets = a.values("--set")
    if !sets.isEmpty {
        var map: [String: [String]] = [:]
        for pair in sets {
            let parts = pair.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { die("--set takes \"project=Session Name\"") }
            map[parts[0], default: []].append(parts[1])
        }
        finish(call("directors-map", ["map": .object(map.mapValues { .array($0.map { .string($0) }) })]))
    }
    let pos = a.positional()
    guard let project = pos.first else { die("usage: vault directors <project> [session …]") }
    finish(call("directors", ["project": .string(project), "sessions": .array(pos.dropFirst().map { .string($0) })]))
case "all-keys":
    finish(call("all-keys", ["sessions": .array(a.positional().map { .string($0) })]))

case "audit":
    if a.flag("--verify") { finish(call("audit", ["verify": .bool(true)])) }
    let n = Int(a.value("-n") ?? "30") ?? 30
    finish(call("audit", ["n": .number(Double(n))])) { d in
        for e in d?.array ?? [] {
            let ts = localTime(e["ts"])
            print("\(ts)  \(pad(e["actor"]?.string ?? "", 24)) \(pad(e["action"]?.string ?? "", 12)) \(pad(e["result"]?.string ?? "", 10)) \(e["keys"]?.array?.compactMap(\.string).joined(separator: ",") ?? "")\(e["destination"]?.string.map { " → \($0)" } ?? "")\(e["detail"]?.string.map { "  \($0)" } ?? "")")
        }
    }

case "due":
    finish(call("due", ["days": .number(Double(a.value("--days") ?? "30") ?? 30)])) { d in
        let keys = d?.array ?? []
        if keys.isEmpty { print("(nothing due)") }
        for k in keys { print("\(pad(k["name"]?.string ?? "", 44)) expires \(date(k["expiresAt"]))  rotate every \(k["rotateEveryDays"]?.number.map { "\(Int($0))d" } ?? "—")") }
    }

case "sweep":
    let out = a.value("--out"), planFile = a.value("--plan")
    let roots = a.positional()
    let r = call("sweep", ["roots": .array(roots.map { .string(($0 as NSString).expandingTildeInPath) })])
    if let out, let d = r.data {
        let e = JSONEncoder.vault
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try? e.encode(d).write(to: URL(fileURLWithPath: out))
        print("wrote \(out)")
    }
    if let planFile, let report = r.data.flatMap({ try? $0.decode(SweepReport.self) }) {
        let plan = SweepPlan.make(report)
        let e = JSONEncoder.vault
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        do { try e.encode(plan).write(to: URL(fileURLWithPath: planFile)) } catch { die("could not write \(planFile): \(error.localizedDescription)") }
        func n(_ k: String) -> Int { plan[k]?.array?.count ?? 0 }
        print("""
        wrote \(planFile): \(n("import")) key(s) to import, \(n("remove")) file(s) to blank afterwards, \(n("skipped")) finding(s) left out (see why in "skipped").
        Read it and fix the names, then: vault import --plan \(planFile)
        When everything works from Vault:  vault delete-copies --plan \(planFile)
        """)
    }
    finish(r) { d in
        guard out == nil, planFile == nil else { return }
        for f in d?["findings"]?.array ?? [] {
            let inVault = f["inVault"]?.array?.compactMap(\.string) ?? []
            print("\(pad(f["kindId"]?.string ?? f["format"]?.string ?? "", 24)) \(f["path"]?.string ?? "") [\(f["locator"]?.string ?? "")] len \(Int(f["length"]?.number ?? 0)) fp \(f["fingerprint"]?.string ?? "")\(f["gitEverCommitted"]?.bool == true ? " GIT" : "")\(inVault.isEmpty ? "" : " in vault: \(inVault.joined(separator: ","))")\(f["note"]?.string.map { " (\($0))" } ?? "")")
        }
        print("tool-owned stores (left alone): \(d?["toolStores"]?.array?.compactMap(\.string).joined(separator: ", ") ?? "")")
    }

case "import", "delete-copies":
    guard let plan = a.value("--plan") else { die("usage: vault \(cmd) --plan FILE (from vault sweep --plan, or a JSON array of items)") }
    guard let data = FileManager.default.contents(atPath: plan), let whole = try? JSONDecoder.vault.decode(JSONValue.self, from: data) else { die("\(plan) is not JSON") }
    let items = whole[cmd == "import" ? "import" : "remove"] ?? whole
    guard items.array != nil else { die("\(plan) has no list of items") }
    finish(call(cmd, ["items": items])) { d in
        for item in d?.array ?? [] {
            let ok = item["ok"]?.bool == true
            print("\(ok ? "✓" : "✗") \(item["name"]?.string ?? item["copy"]?.string ?? "")\(item["outcome"]?.string.map { " (\($0))" } ?? "")\(item["error"]?.string.map { ": \($0)" } ?? "")")
        }
    }

case "rotation-report":
    finish(call("rotation-report")) { d in
        for row in d?.array ?? [] {
            print("\(pad("\(Int(row["score"]?.number ?? 0))", 4)) \(pad(row["name"]?.string ?? "", 44)) \(pad(row["why"]?.string ?? "", 34)) \(row["exposures"]?.array?.compactMap(\.string).joined(separator: "+") ?? "")  → \(row["rotate"]?.string ?? "")")
        }
    }

default:
    eprint(usage)
    exit(2)
}
