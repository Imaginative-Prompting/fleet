import Foundation

public struct ExecResult {
    public var status: Int32
    public var stdout: String
    public var stderr: String
    public var timedOut: Bool
}

/// Runs a fixed command with a value on stdin (never on the command line), a minimal fixed
/// environment, and its output scrubbed of the given secrets.
public enum Exec {
    public static let searchPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

    public static func baseEnvironment() -> [String: String] {
        let home = VaultPaths.userHome.path
        return [
            "PATH": searchPath, "HOME": home, "USER": NSUserName(), "LOGNAME": NSUserName(),
            "LANG": "en_US.UTF-8", "TMPDIR": NSTemporaryDirectory(),
            "NO_COLOR": "1", "CI": "1",
        ]
    }

    public static func find(_ tool: String) -> String? {
        for dir in searchPath.split(separator: ":") {
            let p = "\(dir)/\(tool)"
            if FileManager.default.isExecutableFile(atPath: p) { return p }
        }
        return nil
    }

    public static func run(_ exe: String, _ args: [String], cwd: String? = nil, env: [String: String]? = nil,
                           stdin: Data? = nil, timeout: TimeInterval = 180, scrub: Redactor? = nil) throws -> ExecResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        if let cwd { p.currentDirectoryURL = URL(fileURLWithPath: cwd) }
        p.environment = env ?? baseEnvironment()
        let inPipe = Pipe(), outPipe = Pipe(), errPipe = Pipe()
        p.standardInput = stdin == nil ? FileHandle.nullDevice : inPipe
        p.standardOutput = outPipe
        p.standardError = errPipe
        var out = Data(), err = Data()
        let lock = NSLock()
        let group = DispatchGroup()
        group.enter(); group.enter()
        outPipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; group.leave() } else { lock.lock(); out.append(d); lock.unlock() }
        }
        errPipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; group.leave() } else { lock.lock(); err.append(d); lock.unlock() }
        }
        try p.run()
        if let stdin {
            let w = inPipe.fileHandleForWriting
            try? w.write(contentsOf: stdin)
            try? w.close()
        }
        var timedOut = false
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning {
            if Date() > deadline {
                timedOut = true
                p.terminate()
                usleep(300_000)
                if p.isRunning { kill(p.processIdentifier, SIGKILL) }
                break
            }
            usleep(20_000)
        }
        p.waitUntilExit()
        _ = group.wait(timeout: .now() + 5)
        func clean(_ d: Data) -> String {
            let s = scrub?.scrub(d) ?? d
            return String(decoding: s, as: UTF8.self)
        }
        lock.lock(); defer { lock.unlock() }
        return ExecResult(status: p.terminationStatus, stdout: clean(out), stderr: clean(err), timedOut: timedOut)
    }
}

public struct HTTPResult {
    public var status: Int
    public var headers: [String: String]
    public var body: Data
    public var finalURL: URL?
}

/// HTTPS made inside Vault. Ephemeral session (no cookies, no disk cache). On a redirect to a
/// host that is not allowed, the credential headers are dropped before following it.
public final class HTTPClient: NSObject, URLSessionTaskDelegate {
    let allowedHost: (String) -> Bool
    let credentialHeaders: Set<String>

    init(allowedHost: @escaping (String) -> Bool, credentialHeaders: Set<String>) {
        self.allowedHost = allowedHost
        self.credentialHeaders = Set(credentialHeaders.map { $0.lowercased() })
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                           newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        var r = request
        if let host = request.url?.host, !allowedHost(host) || request.url?.scheme != "https" {
            for h in r.allHTTPHeaderFields?.keys ?? [:].keys where credentialHeaders.contains(h.lowercased()) {
                r.setValue(nil, forHTTPHeaderField: h)
            }
            if let url = r.url, var comps = URLComponents(url: url, resolvingAgainstBaseURL: false) {
                comps.queryItems = comps.queryItems?.filter { !credentialHeaders.contains("query:" + $0.name.lowercased()) }
                r.url = comps.url
            }
        }
        completionHandler(r)
    }

    public static func request(_ method: String, _ url: URL, headers: [String: String] = [:], body: Data? = nil,
                               timeout: TimeInterval = 60, maxBytes: Int = 256 * 1024 * 1024,
                               allowedHost: @escaping (String) -> Bool = { _ in true },
                               credentialHeaders: Set<String> = ["Authorization"]) throws -> HTTPResult {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = max(timeout, 600)
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        let delegate = HTTPClient(allowedHost: allowedHost, credentialHeaders: credentialHeaders)
        let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var req = URLRequest(url: url)
        req.httpMethod = method
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        req.httpBody = body
        let sem = DispatchSemaphore(value: 0)
        var result: Result<HTTPResult, Error> = .failure(VaultError.message("no response"))
        let task = session.dataTask(with: req) { data, resp, err in
            if let err { result = .failure(err) }
            else if let http = resp as? HTTPURLResponse {
                var hs: [String: String] = [:]
                for (k, v) in http.allHeaderFields { hs["\(k)"] = "\(v)" }
                let d = data ?? Data()
                if d.count > maxBytes { result = .failure(VaultError.message("response too large")) }
                else { result = .success(HTTPResult(status: http.statusCode, headers: hs, body: d, finalURL: http.url)) }
            }
            sem.signal()
        }
        task.resume()
        sem.wait()
        return try result.get()
    }
}
