import Darwin
import Foundation

public struct ProcInfo: Equatable {
    public var pid: Int32
    public var ppid: Int32
    /// Process start time (seconds since 1970), from the kernel. Pins a PID against reuse.
    public var start: Double
    public var execPath: String
    public var argv: [String]
}

/// Reads process facts from the kernel (`sysctl`), which a caller cannot alter for a process
/// that is already running.
public enum ProcessInspector {
    public static func info(_ pid: Int32) -> ProcInfo? {
        guard pid > 0 else { return nil }
        var kinfo = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &kinfo, &size, nil, 0) == 0, size > 0, kinfo.kp_proc.p_pid == pid else { return nil }
        let tv = kinfo.kp_proc.p_un.__p_starttime
        let start = Double(tv.tv_sec) + Double(tv.tv_usec) / 1_000_000
        let args = procArgs(pid)
        return ProcInfo(pid: pid, ppid: kinfo.kp_eproc.e_ppid, start: start,
                        execPath: args?.exec ?? "", argv: args?.argv ?? [])
    }

    public static func isAlive(pid: Int32, start: Double) -> Bool {
        guard let p = info(pid) else { return false }
        return abs(p.start - start) < 0.001
    }

    static func procArgs(_ pid: Int32) -> (exec: String, argv: [String])? {
        var mib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        var argmax: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctl(&mib, 2, &argmax, &size, nil, 0) == 0, argmax > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(argmax))
        var mib2: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var bufSize = Int(argmax)
        guard sysctl(&mib2, 3, &buf, &bufSize, nil, 0) == 0, bufSize > MemoryLayout<Int32>.size else { return nil }
        let argc = buf.withUnsafeBytes { $0.load(as: Int32.self) }
        var i = MemoryLayout<Int32>.size
        func cstring() -> String {
            let startIdx = i
            while i < bufSize && buf[i] != 0 { i += 1 }
            let s = String(decoding: buf[startIdx..<i], as: UTF8.self)
            return s
        }
        let exec = cstring()
        while i < bufSize && buf[i] == 0 { i += 1 }
        var argv: [String] = []
        // Only argv is read; the environment that follows it is deliberately ignored.
        for _ in 0..<max(0, Int(argc)) where i < bufSize {
            argv.append(cstring())
            i += 1
        }
        return (exec, argv)
    }
}

public enum CallerKind: String, Codable {
    /// A process under a Fleet session host, verified against Fleet's record.
    case session
    /// Anything else: the owner's own terminal, cron, another app, or an unverifiable Fleet claim.
    case outside
    /// A background job the owner approved (launchd's record + pinned files checked); `session` is "service:<name>".
    case service
}

public struct Caller: Codable, Equatable {
    public var kind: CallerKind
    public var session: String?
    public var fleetRole: String?
    public var pid: Int32
    public var exe: String
    public var hostPid: Int32?
    public var hostStart: Double?
    /// Set when something claimed to be a Fleet session but did not check out.
    public var problem: String?
    /// Outside Fleet: the program that ran `vault` ("Terminal"). For reading; nothing trusts it.
    public var program: String?

    public var label: String {
        if let s = session, kind == .session || kind == .service { return s }
        return "outside-fleet[\(program ?? (exe as NSString).lastPathComponent) pid \(pid)]"
    }
}

/// Works out which Fleet session (if any) a socket peer belongs to, from the kernel's process
/// tree: the nearest ancestor that is `python -m fleetd.pty_host --name <session>`, cross-checked
/// against Fleet's own record of that session's host PID.
public struct IdentityResolver {
    public let sessionsDir: URL
    public var maxDepth = 64

    public init(sessionsDir: URL = VaultPaths.fleetSessions) { self.sessionsDir = sessionsDir }

    public static func fleetHostName(_ argv: [String]) -> (name: String, role: String?)? {
        let isHost = argv.enumerated().contains { idx, a in
            (a == "fleetd.pty_host" && idx > 0 && argv[idx - 1] == "-m") || a.hasSuffix("fleetd/pty_host.py")
        }
        guard isHost else { return nil }
        func value(_ flag: String) -> String? {
            for (idx, a) in argv.enumerated() {
                if a == flag, idx + 1 < argv.count { return argv[idx + 1] }
                if a.hasPrefix(flag + "=") { return String(a.dropFirst(flag.count + 1)) }
                if a == "--" { break }
            }
            return nil
        }
        guard let name = value("--name"), !name.isEmpty else { return nil }
        return (name, value("--role"))
    }

    public func resolve(peerPid: Int32) -> Caller {
        let peer = ProcessInspector.info(peerPid)
        var caller = Caller(kind: .outside, session: nil, fleetRole: nil, pid: peerPid,
                            exe: peer?.execPath ?? "?", hostPid: nil, hostStart: nil, problem: nil)
        var pid = peerPid
        var seen = Set<Int32>()
        for _ in 0..<maxDepth {
            guard pid > 1, !seen.contains(pid), let p = ProcessInspector.info(pid) else { break }
            seen.insert(pid)
            if let host = Self.fleetHostName(p.argv) {
                caller.session = host.name
                caller.fleetRole = host.role
                caller.hostPid = p.pid
                caller.hostStart = p.start
                if let problem = verify(name: host.name, hostPid: p.pid) {
                    caller.problem = problem
                    caller.kind = .outside
                } else {
                    caller.kind = .session
                }
                return caller
            }
            pid = p.ppid
        }
        caller.program = Broker.outsideName(caller)
        return caller
    }

    /// Fleet writes `<sessions>/<name>.json` with `host_pid`; it must name this very process.
    func verify(name: String, hostPid: Int32) -> String? {
        guard !name.contains("/"), !name.hasPrefix("."), Broker.plain(name) == name else { return "session name \"\(name)\" is not a valid Fleet name" }
        let file = sessionsDir.appendingPathComponent(name + ".json")
        guard let data = try? Data(contentsOf: file),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return "Fleet has no record of a session named \"\(name)\""
        }
        let recorded = (obj["host_pid"] as? NSNumber)?.int32Value
        guard recorded == hostPid else {
            return "Fleet's record for \"\(name)\" names a different host process (\(recorded.map(String.init) ?? "none") ≠ \(hostPid))"
        }
        if let n = obj["name"] as? String, n != name {
            return "Fleet's record for \"\(name)\" is for \"\(n)\""
        }
        return nil
    }
}
