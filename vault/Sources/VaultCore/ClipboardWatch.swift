import Foundation

/// Notices a new copy while a capture is armed. A program that copies first clears the clipboard
/// (which is what changes its count) and then writes the text, so a look between the two finds a new
/// count and no text: that copy is looked at again, not skipped.
public struct ClipboardWatch {
    private var seen: Int
    private var looks = 0
    /// A copy with no text at all (an image) is given up after this many looks.
    static let maxLooks = 10

    public init(changeCount: Int) { seen = changeCount }

    /// The text of a copy made since the last one, once.
    public mutating func next(changeCount: Int, text: () -> String?) -> String? {
        guard changeCount != seen else { return nil }
        if let t = text() {
            seen = changeCount
            looks = 0
            return t
        }
        looks += 1
        if looks >= Self.maxLooks { seen = changeCount; looks = 0 }
        return nil
    }
}
