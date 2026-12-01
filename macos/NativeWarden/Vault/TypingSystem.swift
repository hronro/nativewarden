import AppKit
import ApplicationServices
import Carbon.HIToolbox

/// What was in front when the shortcut was pressed: the app, and the title of the window
/// of it that has the keyboard, where the system says.
struct TypingFront: Equatable, Sendable {
    /// The app, by the number the system knows its process by.
    let app: pid_t
    /// What the app is called.
    let name: String
    /// The file the app runs from.
    let program: String?
    /// The title of its window that has the keyboard. `nil` where it has none, or the
    /// system would not say: it says so only to an app its user has allowed to ask.
    let windowTitle: String?
    /// Where that window is on the screens, as the Accessibility interface says it:
    /// measured from the top left of the main screen, downwards. `nil` where the system
    /// would not say. It is what the panel is put beside.
    var windowFrame: CGRect? = nil

    /// The title the core is told. A Mac's windows are not titled after their app, as
    /// windows elsewhere are, and which logins are for a window goes by what is in its
    /// title. So the app's name is put after the title, and is all of it where the
    /// window has no title.
    var title: String {
        Self.title(window: windowTitle, app: name)
    }

    static func title(window: String?, app: String) -> String {
        let window = window?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return window.isEmpty ? app : "\(window) - \(app)"
    }
}

/// The system's side of typing a login into another app: the shortcut that asks for it,
/// what is in front, the system's leave to type into other apps, and the typing itself.
///
/// Which logins are for a window, when to ask and what to type are the core's. This is the
/// mechanism, and nothing here decides. The tests bring their own, and touch nothing of
/// the system's: they register no shortcut, ask no permission and type nowhere.
@MainActor
protocol TypingSystem: AnyObject {
    /// Whether the user has allowed the app to type into other apps and to ask them for
    /// the titles of their windows: Accessibility, under Privacy & Security in System
    /// Settings. Without it nothing typed here arrives anywhere.
    var isTrusted: Bool { get }
    /// Has the system ask the user for that, in its own dialog. Only ever because the
    /// user did something that needs it.
    func askToBeTrusted()
    /// Shows where it is allowed, in System Settings.
    func showTrustSettings()
    /// Listens for the shortcut, wherever it is pressed, in place of any it listened for
    /// before, or for none with `nil`. `pressed` is called on the main thread. Says
    /// whether the shortcut is listened for afterwards: the system gives one to one app
    /// at a time.
    func listen(for shortcut: TypingShortcut?, pressed: @escaping @MainActor () -> Void) -> Bool
    /// What is in front now. `nil` for nothing, and for this app itself.
    func front() -> TypingFront?
    /// Whether this app is the one in front now, which is where what is typed goes.
    func isInFront(_ app: pid_t) -> Bool
    /// Whether this app is still running.
    func isRunning(_ app: pid_t) -> Bool
    /// Puts this app in front, as it was before this one came forward to ask something.
    func bringForward(_ app: pid_t)
    /// Types text where the keyboard is, as the keys of a keyboard would: UTF-16.
    func type(_ text: [UInt16])
    /// Called on the main thread when another app has come in front, or one has quit.
    var changed: (@MainActor () -> Void)? { get set }
}

extension TypingShortcut {
    /// The keys of a keyboard by the number the system has for each, which is of where
    /// the key is and not of what is printed on it: these are where an American keyboard
    /// has the letter or the digit.
    static let keyCodes: [Character: Int] = [
        "A": kVK_ANSI_A, "B": kVK_ANSI_B, "C": kVK_ANSI_C, "D": kVK_ANSI_D, "E": kVK_ANSI_E,
        "F": kVK_ANSI_F, "G": kVK_ANSI_G, "H": kVK_ANSI_H, "I": kVK_ANSI_I, "J": kVK_ANSI_J,
        "K": kVK_ANSI_K, "L": kVK_ANSI_L, "M": kVK_ANSI_M, "N": kVK_ANSI_N, "O": kVK_ANSI_O,
        "P": kVK_ANSI_P, "Q": kVK_ANSI_Q, "R": kVK_ANSI_R, "S": kVK_ANSI_S, "T": kVK_ANSI_T,
        "U": kVK_ANSI_U, "V": kVK_ANSI_V, "W": kVK_ANSI_W, "X": kVK_ANSI_X, "Y": kVK_ANSI_Y,
        "Z": kVK_ANSI_Z,
        "0": kVK_ANSI_0, "1": kVK_ANSI_1, "2": kVK_ANSI_2, "3": kVK_ANSI_3, "4": kVK_ANSI_4,
        "5": kVK_ANSI_5, "6": kVK_ANSI_6, "7": kVK_ANSI_7, "8": kVK_ANSI_8, "9": kVK_ANSI_9,
    ]

    /// The system's number for the shortcut's key, if it is one that has one here.
    var keyCode: Int? {
        Self.keyCodes[key]
    }

    /// The keys that are held with it, as the system's older interface for shortcuts
    /// counts them, which is the one that listens wherever a shortcut is pressed.
    var carbonModifiers: Int {
        (control ? controlKey : 0) | (option ? optionKey : 0) | (shift ? shiftKey : 0)
            | (command ? cmdKey : 0)
    }

    /// The shortcut that a key and the keys held with it make, as an event has them.
    /// `nil` for a key that is no letter and no digit. Whether the keys held with it are
    /// enough to make a shortcut of it is the core's to say.
    init?(keyCode: Int, flags: NSEvent.ModifierFlags) {
        guard let key = Self.keyCodes.first(where: { $0.value == keyCode })?.key else {
            return nil
        }
        self.init(
            control: flags.contains(.control), option: flags.contains(.option),
            shift: flags.contains(.shift), command: flags.contains(.command), key: key)
    }
}

/// The real one: a shortcut of the system's, the Accessibility interface, and events made
/// as a keyboard makes them.
///
/// None of it is done while the app is only a host for its tests. A test brings a system
/// of its own, and if one ever did not, nothing of the user's would be touched for it.
@MainActor
final class SystemTyping: TypingSystem {
    var changed: (@MainActor () -> Void)?

    private var hotKey: EventHotKeyRef?
    private var handler: EventHandlerRef?
    private var pressed: (@MainActor () -> Void)?
    private var isWatching = false

    var isTrusted: Bool {
        guard !isHostingTests else { return false }
        return AXIsProcessTrusted()
    }

    func askToBeTrusted() {
        guard !isHostingTests else { return }
        // The name the system has for "and ask the user if not".
        let asking = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(asking)
    }

    func showTrustSettings() {
        guard !isHostingTests,
            let place = URL(
                string:
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        else { return }
        NSWorkspace.shared.open(place)
    }

    func listen(for shortcut: TypingShortcut?, pressed: @escaping @MainActor () -> Void) -> Bool {
        guard !isHostingTests else { return false }
        if let hotKey {
            UnregisterEventHotKey(hotKey)
            self.hotKey = nil
        }
        self.pressed = pressed
        watch()
        guard let shortcut, let keyCode = shortcut.keyCode else { return false }
        if handler == nil {
            var kind = EventTypeSpec(
                eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
            // The system calls this on the main thread, from the app's own run of events.
            // It is handed the object to tell, which lives as long as the app does.
            let status = InstallEventHandler(
                GetApplicationEventTarget(),
                { _, _, context in
                    guard let context else { return OSStatus(eventNotHandledErr) }
                    let typing = Unmanaged<SystemTyping>.fromOpaque(context).takeUnretainedValue()
                    MainActor.assumeIsolated {
                        typing.pressed?()
                    }
                    return noErr
                }, 1, &kind, Unmanaged.passUnretained(self).toOpaque(), &handler)
            guard status == noErr else { return false }
        }
        // "NWty", and the one shortcut there is.
        let name = EventHotKeyID(signature: 0x4E57_7479, id: 1)
        let status = RegisterEventHotKey(
            UInt32(keyCode), UInt32(shortcut.carbonModifiers), name, GetApplicationEventTarget(),
            0, &hotKey)
        return status == noErr && hotKey != nil
    }

    /// Has `changed` called when another app comes in front and when one quits.
    private func watch() {
        guard !isWatching else { return }
        isWatching = true
        let center = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.didActivateApplicationNotification,
            NSWorkspace.didTerminateApplicationNotification,
        ] {
            center.addObserver(self, selector: #selector(appsChanged), name: name, object: nil)
        }
    }

    @objc private func appsChanged() {
        changed?()
    }

    func front() -> TypingFront? {
        guard !isHostingTests, let app = NSWorkspace.shared.frontmostApplication,
            app.processIdentifier != ProcessInfo.processInfo.processIdentifier
        else { return nil }
        let window = Self.window(of: app.processIdentifier)
        return TypingFront(
            app: app.processIdentifier,
            name: app.localizedName ?? app.executableURL?.lastPathComponent ?? "",
            program: app.executableURL?.path, windowTitle: window.title,
            windowFrame: window.frame)
    }

    /// The window of an app that has the keyboard, as the app says of it through the
    /// Accessibility interface: its title, and where it is. An app that takes long to
    /// answer is not waited for.
    private static func window(of app: pid_t) -> (title: String?, frame: CGRect?) {
        guard AXIsProcessTrusted() else { return (nil, nil) }
        let element = AXUIElementCreateApplication(app)
        AXUIElementSetMessagingTimeout(element, 0.5)
        var window: CFTypeRef?
        guard
            AXUIElementCopyAttributeValue(element, kAXFocusedWindowAttribute as CFString, &window)
                == .success,
            let window, CFGetTypeID(window) == AXUIElementGetTypeID()
        else { return (nil, nil) }
        // Checked to be one just above.
        let focused = window as! AXUIElement
        var title: CFTypeRef?
        let hasTitle =
            AXUIElementCopyAttributeValue(focused, kAXTitleAttribute as CFString, &title)
            == .success
        return (hasTitle ? title as? String : nil, frame(of: focused))
    }

    /// Where a window is: its top left corner and its size, which the interface hands
    /// over as two values of its own kind.
    private static func frame(of window: AXUIElement) -> CGRect? {
        var position: CFTypeRef?
        var size: CFTypeRef?
        guard
            AXUIElementCopyAttributeValue(window, kAXPositionAttribute as CFString, &position)
                == .success,
            AXUIElementCopyAttributeValue(window, kAXSizeAttribute as CFString, &size) == .success,
            let position, let size,
            CFGetTypeID(position) == AXValueGetTypeID(), CFGetTypeID(size) == AXValueGetTypeID()
        else { return nil }
        var origin = CGPoint.zero
        var extent = CGSize.zero
        // Checked to be values of that kind just above.
        guard AXValueGetValue(position as! AXValue, .cgPoint, &origin),
            AXValueGetValue(size as! AXValue, .cgSize, &extent),
            extent.width > 0, extent.height > 0
        else { return nil }
        return CGRect(origin: origin, size: extent)
    }

    func isInFront(_ app: pid_t) -> Bool {
        guard !isHostingTests else { return false }
        return NSWorkspace.shared.frontmostApplication?.processIdentifier == app
    }

    func isRunning(_ app: pid_t) -> Bool {
        guard !isHostingTests else { return false }
        return NSRunningApplication(processIdentifier: app).map { !$0.isTerminated } ?? false
    }

    func bringForward(_ app: pid_t) {
        guard !isHostingTests else { return }
        NSRunningApplication(processIdentifier: app)?.activate(options: [])
    }

    func type(_ text: [UInt16]) {
        guard !isHostingTests, !text.isEmpty else { return }
        let source = CGEventSource(stateID: .combinedSessionState)
        // One character to an event, pressed and let go of: every app reads that, where
        // some read only the first character of an event that carries several. The two
        // halves of a character that takes two units go together.
        var at = 0
        while at < text.count {
            let isPair = UTF16.isLeadSurrogate(text[at]) && at + 1 < text.count
            let length = isPair ? 2 : 1
            text[at..<(at + length)].withUnsafeBufferPointer { units in
                for isDown in [true, false] {
                    guard
                        let event = CGEvent(
                            keyboardEventSource: source, virtualKey: 0, keyDown: isDown)
                    else { continue }
                    // No key is held with it, whatever is held on the real keyboard.
                    event.flags = []
                    event.keyboardSetUnicodeString(
                        stringLength: units.count, unicodeString: units.baseAddress)
                    event.post(tap: .cghidEventTap)
                }
            }
            at += length
            // What was typed is taken in before the next arrives.
            usleep(1_500)
        }
    }
}
