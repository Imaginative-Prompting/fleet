import Darwin
import Foundation
import Security

/// One request per connection: a JSON line `{op, args}`; the server answers with one JSON line
/// `{ok, error?, message?, data?, pending?}`. Streaming ops (`run`, `http`) exchange frames
/// (`{t:"out"|"err"|"in"|"eof"|"end", b64?, resp?}`) and finish with `{t:"end", resp}`.
public struct Request: Codable {
    public var op: String
    public var args: [String: JSONValue]
    public init(op: String, args: [String: JSONValue] = [:]) {
        self.op = op
        self.args = args
    }

    public func string(_ k: String) -> String? { args[k]?.string }
    public func bool(_ k: String) -> Bool? { args[k]?.bool }
    public func int(_ k: String) -> Int? { args[k]?.number.map { Int($0) } }
    public func strings(_ k: String) -> [String] { args[k]?.array?.compactMap(\.string) ?? [] }
}

public struct Response: Codable {
    public var ok: Bool
    public var error: String?
    public var message: String?
    public var data: JSONValue?
    /// Approval id when the request was queued for the owner.
    public var pending: String?

    public static func ok(_ message: String? = nil, data: JSONValue? = nil) -> Response {
        Response(ok: true, error: nil, message: message, data: data, pending: nil)
    }

    public static func fail(_ error: String, data: JSONValue? = nil) -> Response {
        Response(ok: false, error: error, message: nil, data: data, pending: nil)
    }

    public static func queued(_ id: String, _ message: String) -> Response {
        Response(ok: true, error: nil, message: message, data: nil, pending: id)
    }
}

/// A connected Unix stream socket, line-framed.
public final class LineConnection {
    public let fd: Int32
    private var buffer = Data()
    private let writeLock = NSLock()
    public static let maxLine = 96 * 1024 * 1024
    public private(set) var closed = false

    public init(fd: Int32) {
        self.fd = fd
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close() }

    public func close() {
        if !closed {
            closed = true
            Darwin.close(fd)
        }
    }

    public func readLine() -> Data? {
        while true {
            if let nl = buffer.firstIndex(of: 0x0a) {
                let line = buffer[buffer.startIndex..<nl]
                buffer.removeSubrange(buffer.startIndex...nl)
                return Data(line)
            }
            if buffer.count > Self.maxLine { return nil }
            var chunk = [UInt8](repeating: 0, count: 65536)
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n <= 0 { return nil }
            buffer.append(contentsOf: chunk[0..<n])
        }
    }

    @discardableResult
    public func writeLine(_ data: Data) -> Bool {
        writeLock.lock(); defer { writeLock.unlock() }
        var payload = data
        payload.append(0x0a)
        return payload.withUnsafeBytes { raw -> Bool in
            var off = 0
            while off < raw.count {
                let n = Darwin.write(fd, raw.baseAddress! + off, raw.count - off)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                off += n
            }
            return true
        }
    }

    public func send<T: Encodable>(_ value: T) -> Bool {
        guard let d = try? JSONEncoder.vault.encode(value) else { return false }
        return writeLine(d)
    }

    public func receive<T: Decodable>(_ type: T.Type) -> T? {
        guard let line = readLine() else { return nil }
        return try? JSONDecoder.vault.decode(T.self, from: line)
    }

    public func sendFrame(_ t: String, b64: Data? = nil, resp: Response? = nil, extra: [String: JSONValue] = [:]) -> Bool {
        var obj = extra
        obj["t"] = .string(t)
        if let b = b64 { obj["b64"] = .string(b.base64EncodedString()) }
        if let r = resp { obj["resp"] = JSONValue.from(r) }
        return send(JSONValue.object(obj))
    }

    /// The peer's PID, from the kernel.
    public var peerPID: Int32? {
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0, pid > 0 else { return nil }
        return pid
    }

    /// The peer's UID, from the kernel.
    public var peerUID: uid_t? {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) == 0 else { return nil }
        return cred.cr_uid
    }
}

public enum SocketError: Error, CustomStringConvertible {
    case failed(String)
    public var description: String { if case .failed(let s) = self { return s }; return "socket error" }
}

func withSockaddr<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) throws -> T {
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
        throw SocketError.failed("socket path too long: \(path)")
    }
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        raw.copyBytes(from: bytes)
        raw[bytes.count] = 0
    }
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    return withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
}

/// Accepts connections on the Vault socket and hands each to `handler` on its own thread.
public final class SocketServer {
    public let path: String
    private var listenFD: Int32 = -1
    private let handler: (LineConnection) -> Void

    public init(path: String, handler: @escaping (LineConnection) -> Void) {
        self.path = path
        self.handler = handler
    }

    public func start() throws {
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketError.failed("socket() failed: errno \(errno)") }
        let oldMask = umask(0o077)
        let rc = try withSockaddr(path) { bind(fd, $0, $1) }
        umask(oldMask)
        guard rc == 0 else { Darwin.close(fd); throw SocketError.failed("bind(\(path)) failed: errno \(errno)") }
        chmod(path, 0o600)
        guard listen(fd, 64) == 0 else { Darwin.close(fd); throw SocketError.failed("listen failed: errno \(errno)") }
        listenFD = fd
        let t = Thread { [weak self] in self?.acceptLoop() }
        t.name = "vault-accept"
        t.start()
    }

    private func acceptLoop() {
        while listenFD >= 0 {
            let cfd = accept(listenFD, nil, nil)
            if cfd < 0 {
                if errno == EINTR { continue }
                if listenFD < 0 { return }
                usleep(50_000)
                continue
            }
            let conn = LineConnection(fd: cfd)
            let t = Thread { [handler] in
                // Same macOS user only. (The socket is 0600 inside a 0700 folder as well.)
                guard conn.peerUID == getuid() else { conn.close(); return }
                handler(conn)
                conn.close()
            }
            t.stackSize = 1 << 20
            t.start()
        }
    }

    public func stop() {
        if listenFD >= 0 {
            Darwin.close(listenFD)
            listenFD = -1
        }
        unlink(path)
    }
}

public enum SocketClient {
    public static func connect(path: String) throws -> LineConnection {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketError.failed("socket() failed") }
        let rc = try withSockaddr(path) { Darwin.connect(fd, $0, $1) }
        guard rc == 0 else {
            Darwin.close(fd)
            throw SocketError.failed("Vault is not running (no answer on \(path)). Start it: open ~/Applications/Vault.app")
        }
        return LineConnection(fd: fd)
    }
}

/// Lets the CLI check that the process on the other end of the socket is the genuine Vault app
/// from its own bundle (same code signature), before it sends a value or a recovery code.
public enum ServerCheck {
    /// Path of the running executable, symlinks resolved.
    public static func ownExecutable() -> String? {
        var size: UInt32 = 0
        _NSGetExecutablePath(nil, &size)
        var buf = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buf, &size) == 0 else { return nil }
        guard let real = realpath(buf, nil) else { return String(cString: buf) }
        defer { free(real) }
        return String(cString: real)
    }

    /// `…/Vault.app/Contents/Helpers/vault` → `…/Vault.app`.
    public static func enclosingApp(of exe: String) -> String? {
        let comps = exe.split(separator: "/")
        guard let idx = comps.lastIndex(where: { $0.hasSuffix(".app") }) else { return nil }
        return "/" + comps[0...idx].joined(separator: "/")
    }

    /// nil when the peer is the Vault app of this bundle with a valid signature; else why not.
    public static func verifyPeer(_ conn: LineConnection, appPath: String) -> String? {
        guard let pid = conn.peerPID else { return "could not read the server's process ID" }
        let expected = appPath + "/Contents/MacOS/Vault"
        guard let info = ProcessInspector.info(pid) else { return "could not inspect the server process" }
        var pathBuf = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        let actual = n > 0 ? String(cString: pathBuf) : info.execPath
        let actualReal = realpath(actual, nil).map { p -> String in defer { free(p) }; return String(cString: p) } ?? actual
        let expectedReal = realpath(expected, nil).map { p -> String in defer { free(p) }; return String(cString: p) } ?? expected
        guard actualReal == expectedReal else {
            return "the process on the Vault socket is \(actual), not \(expected)"
        }
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: appPath) as CFURL, [], &staticCode) == errSecSuccess,
              let sc = staticCode else { return "could not read Vault.app's signature" }
        var req: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(sc, [], &req) == errSecSuccess, let requirement = req else {
            return "Vault.app has no designated requirement (unsigned?)"
        }
        var guest: SecCode?
        let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess, let g = guest else {
            return "could not inspect the server's running code"
        }
        let status = SecCodeCheckValidity(g, [], requirement)
        guard status == errSecSuccess else { return "the server's code signature does not match Vault.app (OSStatus \(status))" }
        return nil
    }
}
