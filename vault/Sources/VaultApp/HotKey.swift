import Carbon
import Foundation

/// A system-wide hotkey through Carbon's RegisterEventHotKey (no Accessibility permission needed).
final class HotKey {
    private var ref: EventHotKeyRef?
    private var handler: EventHandlerRef?
    private let action: () -> Void
    private static var registry: [UInt32: HotKey] = [:]
    private static var installed = false
    private let id: UInt32

    init?(keyCode: Int, modifiers: Int, id: UInt32 = 1, action: @escaping () -> Void) {
        self.action = action
        self.id = id
        if !HotKey.installed {
            var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
            let status = InstallEventHandler(GetApplicationEventTarget(), { _, event, _ -> OSStatus in
                var hk = EventHotKeyID()
                GetEventParameter(event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID), nil,
                                  MemoryLayout<EventHotKeyID>.size, nil, &hk)
                if let h = HotKey.registry[hk.id] { DispatchQueue.main.async { h.action() } }
                return noErr
            }, 1, &spec, nil, nil)
            guard status == noErr else { return nil }
            HotKey.installed = true
        }
        let hkID = EventHotKeyID(signature: OSType(0x564C_5454), id: id)
        let status = RegisterEventHotKey(UInt32(keyCode), UInt32(modifiers), hkID, GetApplicationEventTarget(), 0, &ref)
        guard status == noErr else { return nil }
        HotKey.registry[id] = self
    }

    deinit {
        if let r = ref { UnregisterEventHotKey(r) }
        HotKey.registry[id] = nil
    }

    static let saveKeyCode = kVK_ANSI_V
    static let saveModifiers = controlKey | optionKey | cmdKey
    /// ⌃⌥⇧V also saves (an easy slip for ⌃⌥⌘V); registered only if no other app has it.
    static let altSaveModifiers = controlKey | optionKey | shiftKey
}
