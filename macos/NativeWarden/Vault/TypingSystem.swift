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
    /// Listens as well for a shortcut for each of the things a login has to type, by its
    /// place in the list, wherever they are pressed, in place of any it listened for
    /// before: for none with nothing. They are taken from every other app for as long, so
    /// they are listened for only while the list is there. `pressed` is called on the
    /// main thread with the place. Says which of them the system gave.
    func listen(
        forFields shortcuts: [Int: TypingShortcut], pressed: @escaping @MainActor (Int) -> Void
    ) -> Set<Int>
    /// The keyboard as it is laid out now: which key is the one for each letter and
    /// digit, which is where a shortcut that is written with it is pressed.
    var keyboard: KeyboardLayout { get }
    /// Called on the main thread when the keyboard is laid out otherwise than it was:
    /// what is listened for is then where it was, and is listened for anew.
    var keyboardChanged: (@MainActor () -> Void)? { get set }
    /// What is in front now. `nil` for nothing, and for this app itself.
    func front() -> TypingFront?
    /// Where what has the keyboard is on the screens, in whichever app is in front, as
    /// the Accessibility interface says it: measured from the top left of the main
    /// screen, downwards. `nil` where the system would not say, which it does only to an
    /// app its user has allowed to ask. It is what something shown for a field that was
    /// just filled in is put beside.
    func focusedFrame() -> CGRect?
    /// Whether this app is the one in front now, which is where what is typed goes.
    func isInFront(_ app: pid_t) -> Bool
    /// Whether this app is still running.
    func isRunning(_ app: pid_t) -> Bool
    /// Puts this app in front, as it was before this one came forward to ask something.
    func bringForward(_ app: pid_t)
    /// Waits for Control, Option, Shift and Command to be let go of on the keyboard, and
    /// then calls `then` on the main thread with `true`: at once where none of them is
    /// held. What is typed while one is held could be taken for a command by the app it
    /// is typed into, and a shortcut is pressed with them held. Where they are still held
    /// after a few seconds, `then` is called with `false`, and nothing should be typed.
    func whenModifiersAreUp(_ then: @escaping @MainActor (Bool) -> Void)
    /// Types text where the keyboard is, as the keys of a keyboard would: UTF-16.
    func type(_ text: [UInt16])
    /// Called on the main thread when another app has come in front, or one has quit.
    var changed: (@MainActor () -> Void)? { get set }
}

extension TypingShortcut {
    /// The system's number for the shortcut's key, which is of where the key is and not
    /// of what is printed on it: where this keyboard has the letter or the digit.
    func keyCode(on keyboard: KeyboardLayout) -> Int? {
        keyboard.keyCode(for: key)
    }

    /// The keys that are held with it, as the system's older interface for shortcuts
    /// counts them, which is the one that listens wherever a shortcut is pressed.
    var carbonModifiers: Int {
        (control ? controlKey : 0) | (option ? optionKey : 0) | (shift ? shiftKey : 0)
            | (command ? cmdKey : 0)
    }

    /// The shortcut that a key and the keys held with it make, as an event has them: the
    /// key is the letter or the digit that this keyboard has there. `nil` for a key that
    /// is neither. Whether the keys held with it are enough to make a shortcut of it is
    /// the core's to say.
    init?(keyCode: Int, flags: NSEvent.ModifierFlags, on keyboard: KeyboardLayout) {
        guard let key = keyboard.character(for: keyCode) else { return nil }
        self.init(
            control: flags.contains(.control), option: flags.contains(.option),
            shift: flags.contains(.shift), command: flags.contains(.command), key: key)
    }
}

/// What the system knows this app's shortcuts by: "NWty", the number of the one that asks
/// for a login to be typed, and the number the ones for the things a login has start at.
private let hotKeySignature: OSType = 0x4E57_7479
private let mainHotKey: UInt32 = 1
private let firstFieldHotKey: UInt32 = 100

/// The real one: a shortcut of the system's, the Accessibility interface, and events made
/// as a keyboard makes them.
///
/// None of it is done while the app is only a host for its tests. A test brings a system
/// of its own, and if one ever did not, nothing of the user's would be touched for it.
@MainActor
final class SystemTyping: TypingSystem {
    var changed: (@MainActor () -> Void)?
    var keyboardChanged: (@MainActor () -> Void)?

    private var hotKey: EventHotKeyRef?
    private var fieldHotKeys: [EventHotKeyRef] = []
    private var handler: EventHandlerRef?
    private var pressed: (@MainActor () -> Void)?
    private var fieldPressed: (@MainActor (Int) -> Void)?
    private var isWatching = false
    /// The keyboard as it was laid out when a shortcut was last listened for.
    private var listenedOn: KeyboardLayout?
    /// What waits for the keys that are held with others to be let go of, in the order
    /// it was asked.
    private var waiting: [@MainActor (Bool) -> Void] = []

    /// How long keys that are held are waited for, and how often they are looked at.
    private static let longestHeld: TimeInterval = 3
    private static let looksEvery: TimeInterval = 0.02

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
        guard let shortcut else {
            // Nothing is listened for, on any keyboard, unless a login's fields are.
            if fieldHotKeys.isEmpty {
                listenedOn = nil
            }
            return false
        }
        let keyboard = self.keyboard
        listenedOn = keyboard
        guard let keyCode = shortcut.keyCode(on: keyboard), handles() else { return false }
        let name = EventHotKeyID(signature: hotKeySignature, id: mainHotKey)
        let status = RegisterEventHotKey(
            UInt32(keyCode), UInt32(shortcut.carbonModifiers), name, GetApplicationEventTarget(),
            0, &hotKey)
        return status == noErr && hotKey != nil
    }

    func listen(
        forFields shortcuts: [Int: TypingShortcut], pressed: @escaping @MainActor (Int) -> Void
    ) -> Set<Int> {
        guard !isHostingTests else { return [] }
        for hotKey in fieldHotKeys {
            UnregisterEventHotKey(hotKey)
        }
        fieldHotKeys = []
        fieldPressed = shortcuts.isEmpty ? nil : pressed
        guard !shortcuts.isEmpty, handles() else { return [] }
        watch()
        let keyboard = self.keyboard
        listenedOn = keyboard
        var given: Set<Int> = []
        for (field, shortcut) in shortcuts.sorted(by: { $0.key < $1.key }) {
            guard field >= 0, let keyCode = shortcut.keyCode(on: keyboard) else { continue }
            var hotKey: EventHotKeyRef?
            let name = EventHotKeyID(
                signature: hotKeySignature, id: firstFieldHotKey + UInt32(field))
            let status = RegisterEventHotKey(
                UInt32(keyCode), UInt32(shortcut.carbonModifiers), name,
                GetApplicationEventTarget(), 0, &hotKey)
            if status == noErr, let hotKey {
                fieldHotKeys.append(hotKey)
                given.insert(field)
            }
        }
        return given
    }

    /// Has the system tell this object of the shortcuts that are pressed, if it does not
    /// already, and says whether it does.
    private func handles() -> Bool {
        guard handler == nil else { return true }
        var kind = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        // The system calls this on the main thread, from the app's own run of events.
        // It is handed the object to tell, which lives as long as the app does, and the
        // event says which of the shortcuts it was.
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, event, context in
                guard let event, let context else { return OSStatus(eventNotHandledErr) }
                var name = EventHotKeyID()
                let status = GetEventParameter(
                    event, EventParamName(kEventParamDirectObject),
                    EventParamType(typeEventHotKeyID), nil, MemoryLayout<EventHotKeyID>.size,
                    nil, &name)
                guard status == noErr, name.signature == hotKeySignature else {
                    return OSStatus(eventNotHandledErr)
                }
                let which = name.id
                let typing = Unmanaged<SystemTyping>.fromOpaque(context).takeUnretainedValue()
                MainActor.assumeIsolated {
                    typing.hotKeyPressed(which)
                }
                return noErr
            }, 1, &kind, Unmanaged.passUnretained(self).toOpaque(), &handler)
        return status == noErr && handler != nil
    }

    private func hotKeyPressed(_ which: UInt32) {
        if which == mainHotKey {
            pressed?()
        } else if which >= firstFieldHotKey {
            fieldPressed?(Int(which - firstFieldHotKey))
        }
    }

    var keyboard: KeyboardLayout {
        KeyboardLayout.current()
    }

    /// Has `changed` called when another app comes in front and when one quits, and
    /// `keyboardChanged` when the keyboard is laid out otherwise.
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
        // What the system tells every program when another way of typing is chosen,
        // which is when the keys may be laid out otherwise.
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(inputSourceChanged),
            name: Notification.Name(kTISNotifySelectedKeyboardInputSourceChanged as String),
            object: nil)
    }

    @objc private func appsChanged() {
        changed?()
    }

    /// Another way of typing was chosen. It is said only where the keys for the letters
    /// and the digits are others than they were: between two that have them in the same
    /// places, nothing that is listened for has moved.
    @objc private func inputSourceChanged() {
        guard let listenedOn, keyboard != listenedOn else { return }
        keyboardChanged?()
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

    func focusedFrame() -> CGRect? {
        guard !isHostingTests, AXIsProcessTrusted() else { return nil }
        let everything = AXUIElementCreateSystemWide()
        // An app that takes long to answer is not waited for.
        AXUIElementSetMessagingTimeout(everything, 0.3)
        var focused: CFTypeRef?
        guard
            AXUIElementCopyAttributeValue(
                everything, kAXFocusedUIElementAttribute as CFString, &focused) == .success,
            let focused, CFGetTypeID(focused) == AXUIElementGetTypeID()
        else { return nil }
        // Checked to be one just above.
        return Self.frame(of: focused as! AXUIElement)
    }

    /// Where a window is, or anything else the interface knows of: its top left corner
    /// and its size, which the interface hands over as two values of its own kind.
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

    func whenModifiersAreUp(_ then: @escaping @MainActor (Bool) -> Void) {
        guard !isHostingTests else {
            then(false)
            return
        }
        // Behind whatever waits already, so that what was asked first is done first.
        guard waiting.isEmpty else {
            waiting.append(then)
            return
        }
        guard Self.modifiersAreDown else {
            then(true)
            return
        }
        waiting.append(then)
        look(until: Date().addingTimeInterval(Self.longestHeld))
    }

    /// Whether one of the keys that make a command of another is down on the keyboard
    /// itself, whatever any program has said of them.
    private static var modifiersAreDown: Bool {
        let held = CGEventSource.flagsState(.hidSystemState)
        return !held.isDisjoint(with: [.maskControl, .maskAlternate, .maskShift, .maskCommand])
    }

    /// Looks whether the keys have been let go of, and again in a moment if not, until
    /// they have been or it has been too long. Then whatever waited is told which.
    private func look(until deadline: Date) {
        let areUp = !Self.modifiersAreDown
        guard areUp || Date() >= deadline else {
            let timer = Timer(timeInterval: Self.looksEvery, repeats: false) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.look(until: deadline)
                }
            }
            // Whatever the app is in the middle of, a menu that is open included.
            RunLoop.main.add(timer, forMode: .common)
            return
        }
        let waited = waiting
        waiting = []
        for then in waited {
            then(areUp)
        }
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
