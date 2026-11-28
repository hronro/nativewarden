import AppKit

/// Starts the core, owns the window, and carries out the menu and toolbar commands.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSUserInterfaceValidations {
    private var core: Core?
    private var clipboard: Clipboard?
    private(set) var mainWindow: MainWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.mainMenu = MainMenu.make()
        do {
            // The app answers the `nw` command line while it runs, so that both use one
            // unlocked vault: unlocking in either unlocks the other.
            start(with: try Core(hostsAgent: true))
            mainWindow?.showWindow(nil)
            if #available(macOS 14.0, *) {
                NSApp.activate()
            } else {
                NSApp.activate(ignoringOtherApps: true)
            }
        } catch {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = String(localized: "NativeWarden could not start.")
            alert.informativeText = error.localizedDescription
            alert.runModal()
            NSApp.terminate(nil)
        }
    }

    /// Makes the window for `core`, without showing it.
    func start(with core: Core, pasteboard: NSPasteboard = .general) {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: core.clearsClipboardAfter)
        self.core = core
        self.clipboard = clipboard
        mainWindow = MainWindowController(core: core, clipboard: clipboard)
    }

    /// A secret that is still on the clipboard does not outlive the app that was going to
    /// take it off.
    func applicationWillTerminate(_ notification: Notification) {
        clipboard?.takeSecretOff()
    }

    /// Closing the window leaves the app running: it still holds the vault for `nw`.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows {
            mainWindow?.showWindow(nil)
        }
        return true
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }

    // MARK: Commands

    @objc func showMainWindow(_ sender: Any?) {
        mainWindow?.showWindow(nil)
    }

    @objc func syncVault(_ sender: Any?) {
        core?.sync()
    }

    @objc func lockVault(_ sender: Any?) {
        core?.lock()
    }

    @objc func logOut(_ sender: Any?) {
        guard let core, let window = mainWindow?.window else { return }
        mainWindow?.showWindow(nil)
        let alert = NSAlert.logOutConfirmation(account: core.snapshot.account)
        alert.beginSheetModal(for: window) { response in
            if response == .alertFirstButtonReturn {
                core.logOut()
            }
        }
    }

    @objc func findInVault(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        mainWindow?.focusSearch()
    }

    @objc func copyUsername(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(withRole: .username)
    }

    @objc func copyPassword(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(withRole: .password)
    }

    @objc func copyVerificationCode(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(withRole: .totp)
    }

    /// Whether a command of this delegate can be carried out now. Menu items and toolbar
    /// buttons both ask here, so the two never disagree.
    func validateUserInterfaceItem(_ item: any NSValidatedUserInterfaceItem) -> Bool {
        guard let core else { return false }
        let snapshot = core.snapshot
        let detail = mainWindow?.root.vault?.detail
        switch item.action {
        case #selector(syncVault(_:)):
            return snapshot.screen == .unlocked && snapshot.activity == .idle
        case #selector(lockVault(_:)), #selector(findInVault(_:)):
            return snapshot.screen == .unlocked
        case #selector(logOut(_:)):
            return snapshot.screen != .loggedOut
        case #selector(copyUsername(_:)):
            return detail?.hasField(withRole: .username) ?? false
        case #selector(copyPassword(_:)):
            return detail?.hasField(withRole: .password) ?? false
        case #selector(copyVerificationCode(_:)):
            return detail?.hasField(withRole: .totp) ?? false
        default:
            return true
        }
    }
}
