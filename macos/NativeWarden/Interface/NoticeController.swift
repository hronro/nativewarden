import AppKit

/// Tells the user what the core has for them to be told: that the settings were reset,
/// because their file had been changed by something other than this app.
///
/// What there is to tell, and when, is the core's to say. This puts it in the app's words,
/// as a sheet on the window, and tells the core once it has been read, which is when the
/// core stops having it to tell. A notice is not a question: nothing follows from it but
/// that it has been read.
@MainActor
final class NoticeController {
    private let core: Core
    private weak var window: NSWindow?

    /// Tells it as a sheet on the window, and calls back once it has been read: the
    /// notice, the window, and what to call then. Says whether it was put up at all. A
    /// window that is not on the screen is not told in, nor one that has a sheet up
    /// already: the notice keeps until it can be read. The tests put their own telling here.
    var tell: (Notice, NSWindow, @escaping () -> Void) -> Bool = { notice, window, read in
        guard window.isVisible, window.attachedSheet == nil else { return false }
        NSAlert.notice(notice).beginSheetModal(for: window) { _ in read() }
        return true
    }

    /// Whether the notice is up just now.
    private(set) var isTelling = false

    init(core: Core, window: NSWindow) {
        self.core = core
        self.window = window
        core.follow(self) { $0.update() }
        // What could not be told while the window was away is told when it is back.
        NotificationCenter.default.addObserver(
            self, selector: #selector(windowCameBack), name: NSWindow.didBecomeKeyNotification,
            object: window)
    }

    @objc private func windowCameBack() {
        update()
    }

    private func update() {
        guard let notice = core.snapshot.notice, !isTelling, let window else { return }
        isTelling = tell(notice, window) { [weak self] in
            guard let self else { return }
            self.isTelling = false
            self.core.dismissNotice()
        }
    }
}

extension NSAlert {
    /// What the core has for the user to be told, in this app's words.
    static func notice(_ notice: Notice) -> NSAlert {
        let alert = NSAlert()
        switch notice {
        case .settingsReset:
            alert.alertStyle = .warning
            alert.messageText = String(localized: "Your settings were reset")
            alert.informativeText = String(
                localized:
                    "The settings file was changed by another program. NativeWarden keeps settings only as they were made here, with the vault open, so nothing of the changed file was used: every setting is back to its default. You can set them again in Settings."
            )
        }
        alert.addButton(withTitle: String(localized: "OK"))
        return alert
    }
}
