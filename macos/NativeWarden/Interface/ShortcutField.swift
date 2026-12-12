import AppKit
import Carbon.HIToolbox

/// Button-style recorder control that displays a keyboard shortcut and captures a new one
/// when clicked.
///
/// Passes any recorded key combination to `onRecorded`; validation of allowed modifiers and
/// keys is enforced in the core.
final class ShortcutField: NSButton {
    /// Currently displayed shortcut.
    var shortcut: TypingShortcut? {
        didSet { draw() }
    }
    /// Invoked with the newly recorded shortcut.
    var onRecorded: (TypingShortcut) -> Void = { _ in }
    /// Returns the active keyboard layout used to resolve key codes into characters.
    var keyboard: @MainActor () -> KeyboardLayout = { KeyboardLayout.current() }
    /// Whether the control is currently capturing the next keypress.
    private(set) var isRecording = false

    init() {
        super.init(frame: .zero)
        bezelStyle = .rounded
        setButtonType(.momentaryPushIn)
        target = self
        action = #selector(clicked)
        draw()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This control is created programmatically.")
    }

    private func draw() {
        title =
            isRecording
            ? String(localized: "Type Shortcut…") : (shortcut?.written ?? String(localized: "None"))
        toolTip =
            isRecording
            ? String(localized: "Press your desired shortcut keys, or press Escape to cancel.")
            : String(localized: "Click to record a new shortcut.")
    }

    @objc private func clicked() {
        if isRecording {
            stopRecording()
        } else {
            startRecording()
        }
    }

    /// Enters recording mode and claims keyboard focus to capture the next keypress.
    func startRecording() {
        guard isEnabled else { return }
        isRecording = true
        window?.makeFirstResponder(self)
        draw()
    }

    func stopRecording() {
        isRecording = false
        draw()
    }

    override var acceptsFirstResponder: Bool { isEnabled }

    override func resignFirstResponder() -> Bool {
        stopRecording()
        return super.resignFirstResponder()
    }

    /// Intercepts Command-key combinations before the menu bar handles them while recording.
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        isRecording ? take(event) : super.performKeyEquivalent(with: event)
    }

    override func keyDown(with event: NSEvent) {
        if !isRecording || !take(event) {
            super.keyDown(with: event)
        }
    }

    /// Processes a key-down event while recording. Escape cancels without changing the
    /// shortcut; letter or digit keys are mapped via the unshifted keyboard layout and
    /// reported to `onRecorded`. Returns `true` if the event was consumed.
    @discardableResult
    func take(_ event: NSEvent) -> Bool {
        guard isRecording, event.type == .keyDown else { return false }
        if Int(event.keyCode) == kVK_Escape {
            stopRecording()
            return true
        }
        let held = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        guard
            let pressed = TypingShortcut(
                keyCode: Int(event.keyCode), flags: held, on: keyboard())
        else { return false }
        stopRecording()
        onRecorded(pressed)
        return true
    }
}
