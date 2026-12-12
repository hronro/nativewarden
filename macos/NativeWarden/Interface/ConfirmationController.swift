import AppKit

/// Presents confirmation sheets requested by the core for destructive or irreversible actions
/// (logging out, deleting items/Sends/folders, removing attachments, or discarding edits).
///
/// The core decides when confirmation is required by populating `Snapshot.confirm`. This
/// controller displays the sheet, forwards the user's answer, and automatically dismisses the
/// sheet if the confirmation is cleared or superseded.
@MainActor
final class ConfirmationController {
    private let core: Core
    private weak var window: NSWindow?

    /// Presents a confirmation sheet on `window` and returns a closure to dismiss it.
    /// Does nothing if `window` is hidden. Overridden in tests.
    var ask: (Confirmation, NSWindow, @escaping (Bool) -> Void) -> (() -> Void) = {
        confirmation, window, answer in
        guard window.isVisible else { return {} }
        let alert = NSAlert.confirmation(confirmation)
        alert.beginSheetModal(for: window) { response in
            // Ignore `.abort` responses caused by programmatic dismissal.
            switch response {
            case .alertFirstButtonReturn: answer(true)
            case .alertSecondButtonReturn: answer(false)
            default: break
            }
        }
        return { [weak window, weak sheet = alert.window] in
            if let window, let sheet, window.attachedSheet === sheet {
                window.endSheet(sheet, returnCode: .abort)
            }
        }
    }

    /// Currently active confirmation and its dismissal closure.
    private var asking: (confirmation: Confirmation, dismiss: () -> Void)?

    init(core: Core, window: NSWindow) {
        self.core = core
        self.window = window
        core.follow(self) { $0.update() }
    }

    /// Whether a confirmation sheet is currently presented.
    var isAsking: Bool { asking != nil }

    private func update() {
        let confirmation = core.snapshot.confirm
        if let asking, asking.confirmation != confirmation {
            // Dismiss the sheet if the confirmation was answered, canceled, or replaced.
            self.asking = nil
            asking.dismiss()
        }
        guard let confirmation, asking == nil, let window else { return }
        var isAnswered = false
        let dismiss = ask(confirmation, window) { [weak self] yes in
            isAnswered = true
            guard let self else { return }
            // Ignore late responses for a confirmation that is no longer active.
            guard self.core.snapshot.confirm == confirmation else { return }
            self.asking = nil
            self.core.answerConfirm(yes)
        }
        // Tests may invoke the completion synchronously before `ask` returns.
        if !isAnswered {
            asking = (confirmation, dismiss)
        }
    }
}
