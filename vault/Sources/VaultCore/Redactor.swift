import Foundation

/// Scrubs secret values out of a byte stream (command output, HTTP bodies), including common
/// encodings of them, even when a value is split across chunks.
public final class Redactor {
    struct Pattern {
        let bytes: [UInt8]
        let replacement: [UInt8]
    }

    private let patterns: [Pattern]
    private let maxLen: Int
    private var carry: [UInt8] = []
    public private(set) var hits = 0

    /// Values shorter than this are not scrubbed (they would mangle ordinary output).
    public static let minimumLength = 8

    public init(secrets: [(name: String, value: String)]) {
        var list: [Pattern] = []
        for (name, value) in secrets where value.utf8.count >= Self.minimumLength {
            let repl = Array("«vault:\(name)»".utf8)
            for variant in Self.variants(of: value) {
                list.append(Pattern(bytes: Array(variant.utf8), replacement: repl))
            }
        }
        // Longest first so a longer encoding wins over a shorter one at the same spot.
        var seen = Set<[UInt8]>()
        patterns = list.sorted { $0.bytes.count > $1.bytes.count }.filter { seen.insert($0.bytes).inserted }
        maxLen = patterns.map(\.bytes.count).max() ?? 0
    }

    static func variants(of value: String) -> [String] {
        let raw = Data(value.utf8)
        var v: [String] = [value]
        let b64 = raw.base64EncodedString()
        v.append(b64)
        v.append(b64.trimmingCharacters(in: CharacterSet(charactersIn: "=")))
        let url = b64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        v.append(url)
        v.append(url.trimmingCharacters(in: CharacterSet(charactersIn: "=")))
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        if let pct = value.addingPercentEncoding(withAllowedCharacters: allowed) { v.append(pct) }
        // JSON-escaped form (values with quotes, slashes or backslashes).
        if let data = try? JSONEncoder().encode(value), var s = String(data: data, encoding: .utf8) {
            s.removeFirst(); s.removeLast()
            v.append(s)
        }
        return v.filter { $0.utf8.count >= minimumLength }
    }

    public var isEmpty: Bool { patterns.isEmpty }

    /// Feed a chunk; returns what is safe to emit now (a short tail is held back in case a
    /// value continues into the next chunk).
    public func feed(_ chunk: Data) -> Data {
        guard !patterns.isEmpty else { return chunk }
        carry.append(contentsOf: chunk)
        return Data(scan(final: false))
    }

    /// Emit whatever is held back (call at end of stream).
    public func finish() -> Data {
        guard !patterns.isEmpty else { return Data() }
        return Data(scan(final: true))
    }

    public func scrub(_ data: Data) -> Data {
        var out = feed(data)
        out.append(finish())
        return out
    }

    public func scrub(_ s: String) -> String {
        String(decoding: scrub(Data(s.utf8)), as: UTF8.self)
    }

    private func scan(final: Bool) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(carry.count)
        let n = carry.count
        let limit = final ? n : n - (maxLen - 1)
        var i = 0
        carry.withUnsafeBufferPointer { buf in
            while i < limit {
                var matched: Pattern?
                for p in patterns where i + p.bytes.count <= n {
                    if buf[i] == p.bytes[0] && memcmp(buf.baseAddress! + i, p.bytes, p.bytes.count) == 0 {
                        matched = p
                        break
                    }
                }
                if let m = matched {
                    out.append(contentsOf: m.replacement)
                    i += m.bytes.count
                    hits += 1
                } else {
                    out.append(buf[i])
                    i += 1
                }
            }
        }
        carry.removeFirst(min(i, carry.count))
        if final {
            out.append(contentsOf: carry)
            carry.removeAll()
        }
        return out
    }
}
