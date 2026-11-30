import AppKit

/// Puts to the user what the core asks before it does something that cannot be taken back:
/// logging out, deleting an item, a Send or a folder, taking a file off an item, closing an
/// editor with changes in it.
///
/// When to ask is the core's to say. A command that would lose something puts its question
/// into the snapshot and does nothing more; this shows the question as a sheet, in this
/// app's words, and passes the answer on, which is what does the thing. A question goes
/// away by itself when what it was about does, and then the sheet goes with it. Nothing
/// that asks is kept here.
@MainActor
final class ConfirmationController {
    private let core: Core
    private weak var window: NSWindow?

    /// Asks the question as a sheet on the window: the question, the window, and what to
    /// call with the answer. It gives back a way to take the question away again. A window
    /// that is not on the screen is not asked in: the tests have none that is, and answer
    /// the core themselves, or put their own answer here.
    var ask: (Confirmation, NSWindow, @escaping (Bool) -> Void) -> (() -> Void) = {
        confirmation, window, answer in
        guard window.isVisible else { return {} }
        let alert = NSAlert.confirmation(confirmation)
        alert.beginSheetModal(for: window) { response in
            // Taken away, a sheet ends with a response of its own that is neither button.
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

    /// The question that is up, and how to take it away.
    private var asking: (confirmation: Confirmation, dismiss: () -> Void)?

    init(core: Core, window: NSWindow) {
        self.core = core
        self.window = window
        core.follow(self) { $0.update() }
    }

    /// Whether a question is up just now.
    var isAsking: Bool { asking != nil }

    private func update() {
        let confirmation = core.snapshot.confirm
        if let asking, asking.confirmation != confirmation {
            // Answered, or what it was about has gone, or another question took its place.
            self.asking = nil
            asking.dismiss()
        }
        guard let confirmation, asking == nil, let window else { return }
        var isAnswered = false
        let dismiss = ask(confirmation, window) { [weak self] yes in
            isAnswered = true
            guard let self else { return }
            // An answer to a question that is no longer the one being asked is no answer.
            guard self.core.snapshot.confirm == confirmation else { return }
            self.asking = nil
            self.core.answerConfirm(yes)
        }
        // The tests answer before this returns.
        if !isAnswered {
            asking = (confirmation, dismiss)
        }
    }
}
