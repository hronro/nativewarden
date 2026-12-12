import AppKit

/// Presents one-way informational notices from the core (such as when settings were reset
/// due to external modification of the settings file).
///
/// The core decides when a notice should be shown. This controller displays it as a sheet
/// on the main window and notifies the core once the user dismisses it.
@MainActor
final class NoticeController {
    private let core: Core
    private weak var window: NSWindow?

    /// Presents the notice as a sheet on `window` and invokes the completion handler when
    /// dismissed. Returns `false` if the window is hidden or already showing a sheet so the
    /// notice can be presented later. Overridden in tests.
    var tell: (Notice, NSWindow, @escaping () -> Void) -> Bool = { notice, window, read in
        guard window.isVisible, window.attachedSheet == nil else { return false }
        NSAlert.notice(notice).beginSheetModal(for: window) { _ in read() }
        return true
    }

    /// Whether a notice sheet is currently being presented.
    private(set) var isTelling = false

    init(core: Core, window: NSWindow) {
        self.core = core
        self.window = window
        core.follow(self) { $0.update() }
        // Retry presenting any pending notice when the window becomes key.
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
    /// Builds an alert for an informational notice from the core.
    static func notice(_ notice: Notice) -> NSAlert {
        let alert = NSAlert()
        switch notice {
        case .settingsReset:
            alert.alertStyle = .warning
            alert.messageText = String(localized: "Your settings were reset")
            alert.informativeText = String(
                localized:
                    "The settings file was modified outside of NativeWarden. For security, NativeWarden ignored the modified file and restored all settings to their defaults. You can reconfigure them in Settings."
            )
        }
        alert.addButton(withTitle: String(localized: "OK"))
        return alert
    }
}
