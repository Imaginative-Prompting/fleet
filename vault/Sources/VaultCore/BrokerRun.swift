import Foundation

extension Broker {
    struct UseSpec {
        var key: KeyMeta
        var env: String
        var asFile: Bool
    }

    func resolveUses(_ req: Request, _ ctx: inout RequestContext, verb: String) throws -> (uses: [UseSpec], error: Response?) {
        var specs: [UseSpec] = []
        for item in req.args["keys"]?.array ?? [] {
            guard let name = item["name"]?.string else { continue }
            let k = try requireKey(name)
            let env = item["env"]?.string ?? k.envName
            guard Naming.isValidEnvName(env) else { throw VaultError.message("\(env) is not a valid environment variable name") }
            specs.append(UseSpec(key: k, env: env, asFile: item["file"]?.bool ?? (k.kind == "document")))
        }
        guard !specs.isEmpty else { throw VaultError.message("which keys? (-k project/NAME[=ENV])") }
        let names = specs.map(\.key.name)
        if let p = ctx.caller.problem {
            raiseAlert("Vault refused \(verb) with \(names.joined(separator: ", ")): \(p)", session: ctx.caller.session)
            return ([], .fail("refused: \(p)"))
        }
        if ctx.caller.kind == .outside && !ctx.ownerConfirmed {
            if let blocked = ownerGate(req, &ctx, summary: "\(verb.capitalized) with \(names.joined(separator: ", ")): \(whatItDoes(req, specs.map(\.key)))", kind: verb, queue: false, keys: names) {
                return ([], blocked)
            }
        }
        if !ctx.ownerConfirmed {
            let engine = store.read { PolicyEngine(policy: $0.policy) }
            let denied = specs.compactMap { s -> String? in
                let d = engine.decide(ctx.caller, .use, key: s.key)
                return d.allowed ? nil : "\(s.key.name): \(d.reason)"
            }
            if !denied.isEmpty {
                if let name = delegate(for: ctx.caller, kind: verb, keys: names) {
                    // Agent mode: a delegate may use keys it has no grant for (logged, capped).
                    audit.record(actor: name, action: verb, result: "delegate-allowed", keys: names, detail: denied.joined(separator: "; "))
                } else {
                    audit.record(actor: ctx.caller.label, action: verb, result: "denied", keys: names, detail: denied.joined(separator: "; "))
                    return ([], .fail("denied:\n  " + denied.joined(separator: "\n  ")))
                }
            }
        }
        if let limited = noteKeyUse(ctx, keys: names, verb: verb) { return ([], limited) }
        return (specs, nil)
    }

    /// The command or request itself, on one line, for the owner to read before allowing it.
    private func whatItDoes(_ req: Request, _ keys: [KeyMeta]) -> String {
        let secrets = keys.compactMap { k in secretValue(k.id).map { (k.name, $0) } }
        let line = req.op == "http" ? Self.oneLine("\((req.string("method") ?? "GET").uppercased()) \(req.string("url") ?? "?")")
            : Self.commandLine(req.strings("argv").map { Redactor(secrets: secrets).scrub($0) })
        return Self.shorten(Redactor(secrets: secrets).scrub(line), to: 1500)
    }

    // MARK: run

    func handleRun(_ req: Request, _ ctx: inout RequestContext, _ conn: LineConnection) {
        func finish(_ r: Response) { _ = conn.sendFrame("end", resp: r) }
        let argv = req.strings("argv")
        guard !argv.isEmpty else { return finish(.fail("nothing to run (vault run -k NAME -- command …)")) }
        let uses: [UseSpec]
        do {
            let (u, err) = try resolveUses(req, &ctx, verb: "run")
            if let err { return finish(err) }
            uses = u
        } catch let e as VaultError { return finish(.fail(e.description)) } catch { return finish(.fail("\(error)")) }

        var env: [String: String] = [:]
        if ctx.caller.kind == .service {
            // A background job gets a small fixed environment plus what its pinned plist sets, never the
            // caller's: `launchctl setenv` can put a variable (PYTHONPATH, NODE_OPTIONS) into every job.
            do { env = try serviceEnvironment(ctx.caller) } catch { return finish(.fail("\(error)")) }
        } else {
            for (k, v) in req.args["env"]?.object ?? [:] { if let s = v.string { env[k] = s } }
            if env.isEmpty { env = Exec.baseEnvironment() }
        }
        env = env.filter { !$0.key.hasPrefix("VAULT_") }
        var secrets: [(String, String)] = []
        var tempDir: URL?
        for u in uses {
            guard var value = secretValue(u.key.id) else { return finish(.fail("\(u.key.name) has no value")) }
            if u.asFile {
                if tempDir == nil {
                    let dir = VaultPaths.runFiles.appendingPathComponent(Random.id("t"), isDirectory: true)
                    do { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]) }
                    catch { return finish(.fail("could not make a private folder for \(u.key.name): \(error.localizedDescription)")) }
                    tempDir = dir
                }
                let f = tempDir!.appendingPathComponent(u.env)
                let data = u.key.encoding == "base64" ? (Data(base64Encoded: value) ?? Data()) : Data(value.utf8)
                FileManager.default.createFile(atPath: f.path, contents: data, attributes: [.posixPermissions: 0o600])
                secrets.append((u.key.name, value))
                value = f.path
                env[u.env] = value
            } else {
                env[u.env] = value
                secrets.append((u.key.name, value))
            }
        }
        defer { if let t = tempDir { try? FileManager.default.removeItem(at: t) } }

        let scrubOut = Redactor(secrets: secrets)
        let scrubErr = Redactor(secrets: secrets)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = argv
        p.environment = env
        if let cwd = req.string("cwd"), FileManager.default.fileExists(atPath: cwd) { p.currentDirectoryURL = URL(fileURLWithPath: cwd) }
        let outPipe = Pipe(), errPipe = Pipe(), inPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        let wantsStdin = req.bool("stdin") ?? false
        p.standardInput = wantsStdin ? inPipe : FileHandle.nullDevice
        let group = DispatchGroup()
        group.enter(); group.enter()
        outPipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty {
                h.readabilityHandler = nil
                let rest = scrubOut.finish()
                if !rest.isEmpty { _ = conn.sendFrame("out", b64: rest) }
                group.leave()
            } else {
                let s = scrubOut.feed(d)
                if !s.isEmpty { _ = conn.sendFrame("out", b64: s) }
            }
        }
        errPipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty {
                h.readabilityHandler = nil
                let rest = scrubErr.finish()
                if !rest.isEmpty { _ = conn.sendFrame("err", b64: rest) }
                group.leave()
            } else {
                let s = scrubErr.feed(d)
                if !s.isEmpty { _ = conn.sendFrame("err", b64: s) }
            }
        }
        let names = uses.map(\.key.name)
        let cmdline = String(scrubOut.scrub(argv.joined(separator: " ")).prefix(300))
        do {
            guard try children.start(p) else { return finish(.fail("Vault is quitting; try again once it is back")) }
        } catch {
            audit.record(actor: ctx.caller.label, action: "run", result: "failed", keys: names, detail: "\(cmdline): \(error)")
            return finish(.fail("could not start \(argv[0]): \(error)"))
        }
        audit.record(actor: ctx.caller.label, action: "run", result: "started", keys: names, detail: cmdline)
        // Reader: stdin frames, and a closed connection (the agent pressed Ctrl-C or died) stops the
        // command and the helpers it started.
        let child = p
        let running = children
        let reader = Thread {
            while true {
                guard let line = conn.readLine(),
                      let frame = try? JSONDecoder.vault.decode(JSONValue.self, from: line) else {
                    running.stop(child.processIdentifier)
                    return
                }
                switch frame["t"]?.string {
                case "in":
                    if wantsStdin, let b = frame["b64"]?.string, let d = Data(base64Encoded: b) {
                        try? inPipe.fileHandleForWriting.write(contentsOf: d)
                    }
                case "eof":
                    if wantsStdin { try? inPipe.fileHandleForWriting.close() }
                case "signal":
                    if child.isRunning { kill(child.processIdentifier, Int32(frame["sig"]?.number ?? Double(SIGINT))) }
                default: break
                }
            }
        }
        reader.start()
        p.waitUntilExit()
        _ = group.wait(timeout: .now() + 5)
        children.finished(p.processIdentifier)
        let code = p.terminationReason == .uncaughtSignal ? 128 + p.terminationStatus : p.terminationStatus
        let hits = scrubOut.hits + scrubErr.hits
        audit.record(actor: ctx.caller.label, action: "run", result: "exit \(code)", keys: names,
                     detail: cmdline + (hits > 0 ? " — scrubbed \(hits) occurrence(s) of a value from its output" : ""))
        _ = conn.sendFrame("end", resp: .ok(hits > 0 ? "scrubbed \(hits) occurrence(s) of a Vault value from the output" : nil,
                                            data: .object(["exit": .number(Double(code))])))
    }

    // MARK: http

    public static func hostAllowed(_ host: String, _ allowed: [String]) -> Bool {
        let h = host.lowercased()
        return allowed.contains { a in
            let a = a.lowercased()
            if a.hasPrefix(".") { return h.hasSuffix(a) || h == String(a.dropFirst()) }
            return h == a
        }
    }

    func handleHTTP(_ req: Request, _ ctx: inout RequestContext, _ conn: LineConnection) {
        func finish(_ r: Response) { _ = conn.sendFrame("end", resp: r) }
        guard let name = req.string("name") else { return finish(.fail("which key?")) }
        var r = req
        r.args["keys"] = .array([.object(["name": .string(name)])])
        let key: KeyMeta
        do {
            let (u, err) = try resolveUses(r, &ctx, verb: "http")
            if let err { return finish(err) }
            key = u[0].key
        } catch let e as VaultError { return finish(.fail(e.description)) } catch { return finish(.fail("\(error)")) }

        guard let urlString = req.string("url"), let url = URL(string: urlString), url.scheme == "https", let host = url.host else {
            return finish(.fail("give an https:// URL"))
        }
        guard !key.allowedHosts.isEmpty else {
            return finish(.fail("\(key.name) has no allowed hosts; the owner can set them: vault set \(key.name) --allowed-hosts host1,host2"))
        }
        guard Self.hostAllowed(host, key.allowedHosts) else {
            audit.record(actor: ctx.caller.label, action: "http", result: "denied", keys: [name], detail: "host \(host) not in \(key.allowedHosts.joined(separator: ","))")
            return finish(.fail("\(key.name) may only be sent to \(key.allowedHosts.joined(separator: ", ")), not \(host)"))
        }
        guard let auth = key.httpAuth else {
            return finish(.fail("\(key.name) has no http-auth form set (e.g. header:Authorization:Bearer {})"))
        }
        guard let value = secretValue(key.id) else { return finish(.fail("\(key.name) has no value")) }
        var headers: [String: String] = [:]
        for (k, v) in req.args["headers"]?.object ?? [:] { if let s = v.string { headers[k] = s } }
        var finalURL = url
        var credentialHeaders: Set<String> = []
        let parts = auth.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        if parts.count == 3, parts[0] == "header" {
            headers = headers.filter { $0.key.lowercased() != parts[1].lowercased() }
            headers[parts[1]] = parts[2].replacingOccurrences(of: "{}", with: value)
            credentialHeaders.insert(parts[1])
        } else if parts.count >= 2, parts[0] == "query" {
            var comps = URLComponents(url: url, resolvingAgainstBaseURL: false)!
            comps.queryItems = (comps.queryItems ?? []).filter { $0.name != parts[1] } + [URLQueryItem(name: parts[1], value: value)]
            finalURL = comps.url!
            credentialHeaders.insert("query:" + parts[1].lowercased())
        } else {
            return finish(.fail("\(key.name)'s http-auth form \(auth) is not understood"))
        }
        let method = (req.string("method") ?? "GET").uppercased()
        let body = req.string("bodyB64").flatMap { Data(base64Encoded: $0) }
        let scrub = Redactor(secrets: [(key.name, value)])
        let safeURL = scrub.scrub(finalURL.absoluteString)
        do {
            let res = try HTTPClient.request(method, finalURL, headers: headers, body: body, timeout: Double(req.int("timeout") ?? 120),
                                             allowedHost: { Self.hostAllowed($0, key.allowedHosts) }, credentialHeaders: credentialHeaders)
            var hs: [String: JSONValue] = [:]
            for (k, v) in res.headers { hs[k] = .string(scrub.scrub(v)) }
            _ = conn.sendFrame("status", extra: ["status": .number(Double(res.status)), "headers": .object(hs)])
            let clean = scrub.scrub(res.body)
            var off = 0
            while off < clean.count {
                let end = min(off + 1_000_000, clean.count)
                _ = conn.sendFrame("out", b64: clean.subdata(in: off..<end))
                off = end
            }
            audit.record(actor: ctx.caller.label, action: "http", result: "\(res.status)", keys: [name],
                         detail: "\(method) \(scrub.scrub(url.absoluteString).prefix(200))\(scrub.hits > 0 ? " — scrubbed \(scrub.hits) occurrence(s) from the response" : "")")
            finish(.ok(nil, data: .object(["status": .number(Double(res.status))])))
        } catch {
            audit.record(actor: ctx.caller.label, action: "http", result: "failed", keys: [name], detail: "\(method) \(safeURL.prefix(200)): \(scrub.scrub("\(error)"))")
            finish(.fail(scrub.scrub("request failed: \(error)")))
        }
    }
}
