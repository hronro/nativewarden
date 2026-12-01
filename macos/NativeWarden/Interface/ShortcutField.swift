import AppKit
import Carbon.HIToolbox

/// Shows a shortcut, and takes another: a click on it, and the next key that is pressed,
/// with whatever keys are held with it, is the shortcut that is meant.
///
/// It passes on which keys those were. Whether they make a shortcut at all is the core's
/// to say, and a key that is typed, with nothing held to make a shortcut of it, is refused
/// there and not here.
final class ShortcutField: NSButton {
    /// The shortcut that is shown.
    var shortcut: TypingShortcut? {
        didSet { draw() }
    }
    /// Called with the keys that were pressed while it was listening.
    var onRecorded: (TypingShortcut) -> Void = { _ in }
    /// The keyboard as it is laid out, asked when a key is pressed: an event says where
    /// the key is, and the shortcut is written with the letter or the digit that is there.
    var keyboard: @MainActor () -> KeyboardLayout = { KeyboardLayout.current() }
    /// Whether the next key that is pressed is taken for the shortcut.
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
        fatalError("This control is made in code.")
    }

    private func draw() {
        title =
            isRecording
            ? String(localized: "Type a Shortcut…") : (shortcut?.written ?? String(localized: "None"))
        toolTip =
            isRecording
            ? String(localized: "Press the keys of the shortcut, or Escape to keep the one there is.")
            : String(localized: "Click to choose another shortcut.")
    }

    @objc private func clicked() {
        if isRecording {
            stopRecording()
        } else {
            startRecording()
        }
    }

    /// Begins to listen: the next key that is pressed in the window is the shortcut.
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

    /// A key with the Command key held comes this way, before any menu has it.
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        isRecording ? take(event) : super.performKeyEquivalent(with: event)
    }

    override func keyDown(with event: NSEvent) {
        if !isRecording || !take(event) {
            super.keyDown(with: event)
        }
    }

    /// Takes a key that was pressed while it was listening, and says whether it was taken.
    /// Escape ends the listening and changes nothing. A letter or a digit is passed on
    /// with the keys that were held with it: the one this keyboard has on that key, with
    /// nothing held, and not what the keys that are held make of it. Any other key is let
    /// go by, and the listening goes on.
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
