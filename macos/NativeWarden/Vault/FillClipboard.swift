import Foundation

/// Puts on the clipboard what the AutoFill extension hands over for it.
///
/// Where the system does not ask for a verification code by itself, the code that goes
/// with a password that was just filled in is put on the clipboard, to be pasted where the
/// site asks for it next. The extension has no business with the clipboard. It asks the
/// app, through the core, and the app puts the code there as it puts every secret there:
/// marked as one, kept to this Mac, and taken off again after the time the user has set.
@MainActor
final class FillClipboard {
    private let core: Core
    private let clipboard: Clipboard
    /// How often something had been handed over when this last looked.
    private var seen: UInt64

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        self.clipboard = clipboard
        seen = core.snapshot.clipboardAsked
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
    }

    @objc private func coreDidChange() {
        let asked = core.snapshot.clipboardAsked
        guard asked != seen else { return }
        seen = asked
        if let secret = core.takeForClipboard() {
            clipboard.copy(secret, isSecret: true)
        }
    }
}
