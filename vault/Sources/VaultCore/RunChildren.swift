import Darwin
import Foundation

/// The commands `vault run` has started and that are still running.
///
/// A command holds its keys in its environment, so it must not outlive Vault: nothing would scrub its
/// output any more, and a background job restarted by launchd would run twice.
/// - When Vault quits, `stopAll` stops them.
/// - When the program that asked goes away, `stop` stops its command.
/// - Their pids and start times (nothing else) are kept in `running.json`, so if Vault itself is
///   killed, its next start stops what was left behind (`stopLeftovers`).
///
/// Each command leads its own process group, so stopping it also reaches the helpers it started.
public final class RunChildren {
    public struct Entry: Codable, Equatable {
        public var pid: Int32
        /// Kernel start time: a pid that was reused by another program never matches.
        public var start: Double
    }

    private let file: URL
    private let lock = NSLock()
    private var entries: [Entry] = []
    private var stopping = false

    public init(file: URL = VaultPaths.running) { self.file = file }

    /// Starts a command and remembers it, as one step. False when Vault is quitting (nothing starts).
    func start(_ p: Process) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !stopping else { return false }
        try p.run()
        if let info = ProcessInspector.info(p.processIdentifier) {
            entries.append(Entry(pid: info.pid, start: info.start))
            write()
        }
        return true
    }

    func finished(_ pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        entries.removeAll { $0.pid == pid }
        write()
    }

    /// Ask a command to stop, and make it stop if it has not after `grace` seconds.
    func stop(_ pid: Int32, grace: TimeInterval = 20) {
        lock.lock()
        let found = entries.filter { $0.pid == pid }
        lock.unlock()
        Self.end(found, grace: grace)
    }

    /// Every running command stops. When Vault is quitting, no new one starts either.
    public func stopAll(quitting: Bool = true, grace: TimeInterval = 3) {
        lock.lock()
        stopping = quitting
        let all = entries
        lock.unlock()
        Self.end(all, grace: grace)
        lock.lock(); defer { lock.unlock() }
        entries = []
        write()
    }

    /// At start: stop commands a Vault that was killed left running. Returns how many there were.
    @discardableResult
    public func stopLeftovers(grace: TimeInterval = 3) -> Int {
        guard let d = FileManager.default.contents(atPath: file.path) else { return 0 }
        let left = ((try? JSONDecoder.vault.decode([Entry].self, from: d)) ?? []).filter { ProcessInspector.isAlive(pid: $0.pid, start: $0.start) }
        Self.end(left, grace: grace)
        try? FileManager.default.removeItem(at: file)
        return left.count
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return entries.count
    }

    private func write() {
        if entries.isEmpty { try? FileManager.default.removeItem(at: file); return }
        guard let d = try? JSONEncoder.vault.encode(entries) else { return }
        try? d.write(to: file, options: [.atomic])
        chmod(file.path, 0o600)
    }

    private static func end(_ list: [Entry], grace: TimeInterval) {
        // Checked once, while the command is still there: its pid and start time match, and it leads
        // its group. A group id is not reused while any of its processes lives.
        let targets = list.filter { ProcessInspector.isAlive(pid: $0.pid, start: $0.start) }
            .map { getpgid($0.pid) == $0.pid ? -$0.pid : $0.pid }
        guard !targets.isEmpty else { return }
        for t in targets { _ = kill(t, SIGTERM) }
        func left() -> [Int32] { targets.filter { kill($0, 0) == 0 } }
        let deadline = Date().addingTimeInterval(grace)
        while !left().isEmpty && Date() < deadline { usleep(50_000) }
        for t in left() { _ = kill(t, SIGKILL) }
    }
}
