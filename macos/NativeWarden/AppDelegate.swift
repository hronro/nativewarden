import AppKit

/// Starts the core, owns the window, and carries out the menu and toolbar commands.
///
/// It also says where the app is to be found. While it has a window open it is in the Dock,
/// like any app. With its last window closed it goes on running, since it still holds the
/// vault for `nw` and for `ssh`, and is then found by its icon in the menu bar and nowhere
/// else: a click there brings the window back, and the Dock's icon with it. Without the
/// icon in the menu bar, which is a setting, it stays in the Dock.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSUserInterfaceValidations {
    private var core: Core?
    private(set) var clipboard: Clipboard?
    private(set) var mainWindow: MainWindowController?
    /// The settings window, once it has been asked for.
    private(set) var settingsWindow: SettingsWindowController?
    /// The password generator's window, once it has been asked for.
    private(set) var generatorWindow: GeneratorWindowController?
    private let statusItem = StatusItemController()
    /// Whether the app is opened at login, which the system keeps. A test brings its own.
    var loginItem: any LoginItem = SystemLoginItem()
    /// The system's side of AutoFill. A test brings its own.
    var autoFill: any AutoFillSystem = SystemAutoFill()
    /// What keeps the system's suggestions in step with the vault, in a copy of the app
    /// that provides logins.
    private(set) var fillSuggestions: FillSuggestions?
    /// What unlocks the vault with the device when the AutoFill extension asks for it.
    private(set) var fillUnlocker: FillUnlocker?
    /// What the settings were when the menu bar was last brought in line with them.
    private var appliedSettings: UInt64?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // The app has one window, and nothing to put in a tab. Said before the menu bar is
        // made, this keeps the system from adding its tab commands to the View menu.
        NSWindow.allowsAutomaticWindowTabbing = false
        NSApp.mainMenu = MainMenu.make()
        do {
            // The app answers the `nw` command line while it runs, so that both use one
            // unlocked vault: unlocking in either unlocks the other.
            let core = try Core(hostsAgent: true)
            start(with: core)
            // A request for a key shows the window, and the app is in the Dock with it.
            mainWindow?.sshRequests?.comeForward = { [weak self] in self?.comeForward() }
            NotificationCenter.default.addObserver(
                self, selector: #selector(windowWillClose(_:)),
                name: NSWindow.willCloseNotification, object: nil)
            applyShellSettings()
            startAutoFill()
            watchForBeingLeft()
            // Opened by the system at login, with an icon in the menu bar to be found by,
            // the app starts there and keeps its window to itself until it is asked for.
            // So it does when its own extension starts it, to have a login filled in
            // somewhere else: the vault is unlocked there, where the user is looking.
            let forAFill = FillPlace.takeQuietStart()
            if Self.wasOpenedAtLogin || forAFill, core.setting(.statusIcon).value != 0 {
                settleInDock()
                return
            }
            if forAFill {
                // With no icon to be found by, the window is there, and stays behind.
                mainWindow?.showWindow(nil)
            } else {
                showMainWindow(nil)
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

    /// How the device proves its owner is there: Touch ID, unless a test brings its own.
    private var deviceUnlocker: any DeviceUnlocker = EnclaveUnlocker()

    /// Makes the window for `core`, without showing it.
    func start(
        with core: Core, pasteboard: NSPasteboard = .general,
        deviceUnlocker: (any DeviceUnlocker)? = nil
    ) {
        if let deviceUnlocker {
            self.deviceUnlocker = deviceUnlocker
        }
        // How long a secret stays is the user's setting, which can change while the app runs.
        let clipboard = Clipboard(
            pasteboard: pasteboard, clearsAfter: { [weak core] in core?.clearsClipboardAfter })
        self.core = core
        self.clipboard = clipboard
        mainWindow = MainWindowController(
            core: core, clipboard: clipboard, deviceUnlocker: self.deviceUnlocker)
        fillUnlocker = FillUnlocker(core: core, deviceUnlocker: self.deviceUnlocker)
        statusItem.clicked = { [weak self] in self?.showMainWindow(nil) }
        statusItem.menu = { [weak core] in
            StatusItemController.menu(for: core?.snapshot.screen ?? .loggedOut)
        }
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
    }

    /// What the system posts when this Mac is left, and where: when it is about to sleep
    /// and when another user is switched to, to the workspace's observers; when its screen
    /// is locked, to every program that listens for it.
    static let awayNotifications: [(center: NotificationCenter, name: Notification.Name)] = [
        (NSWorkspace.shared.notificationCenter, NSWorkspace.willSleepNotification),
        (NSWorkspace.shared.notificationCenter, NSWorkspace.sessionDidResignActiveNotification),
        (DistributedNotificationCenter.default(), Notification.Name("com.apple.screenIsLocked")),
    ]

    /// Tells the core whenever this Mac is left. What follows from that is the core's to
    /// say: by a setting, it locks the vault, so that the Mac's own lock is never all that
    /// stands in front of it.
    private func watchForBeingLeft() {
        for (center, name) in Self.awayNotifications {
            center.addObserver(self, selector: #selector(wasLeft(_:)), name: name, object: nil)
        }
    }

    @objc func wasLeft(_ notification: Notification) {
        core?.noteAway()
    }

    /// Whether the system opened the app because the user logged in, and not the user
    /// themselves. The system says so in the event it opens the app with.
    private static var wasOpenedAtLogin: Bool {
        let event = NSAppleEventManager.shared().currentAppleEvent
        return event?.eventID == kAEOpenApplication
            && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue
                == keyAELaunchedAsLogInItem
    }

    /// In a copy of the app that provides logins to the system's AutoFill: listens for
    /// the extension where the two can meet, and keeps the system's suggestions in step
    /// with the vault.
    func startAutoFill() {
        guard let core, autoFill.isAvailable else { return }
        if !isHostingTests, let socket = FillPlace.socket {
            // The system says where the shared directory is, and need not have made it.
            try? FileManager.default.createDirectory(
                at: socket.deletingLastPathComponent(), withIntermediateDirectories: true)
            // Only this app's own extension is answered there: anything else the user
            // runs can reach the place too, and what is asked for is passwords.
            // Whether that came off is said in the settings: without it no login is filled
            // in, however the system is set up.
            autoFill.isListening = core.serveFills(at: socket, allowing: .ownCode)
        }
        fillSuggestions = FillSuggestions(core: core, system: autoFill)
    }

    /// Back from somewhere else, which may have been System Settings, where the app is
    /// turned on for AutoFill and the system's list of suggestions is emptied when it is
    /// turned off.
    func applicationDidBecomeActive(_ notification: Notification) {
        fillSuggestions?.update(forgettingWhatWasWritten: true)
        settingsWindow?.refreshAutoFill()
    }

    @objc private func coreDidChange() {
        // A test's app has no place in the user's menu bar. With the icon there or gone,
        // the app may belong somewhere else than it did.
        if !isHostingTests, applyShellSettings() {
            settleInDock()
        }
    }

    /// Brings the menu bar in line with the settings: the icon is there or it is not.
    /// Says whether the settings were other than the last time.
    @discardableResult
    private func applyShellSettings() -> Bool {
        guard let core, appliedSettings != core.snapshot.settingsRevision else { return false }
        appliedSettings = core.snapshot.settingsRevision
        statusItem.setVisible(core.setting(.statusIcon).value != 0)
        return true
    }

    // MARK: The Dock

    /// Whether the app belongs in the Dock: while it has a window, and always if the menu
    /// bar has no icon of it, since then the Dock is the only place to find it.
    nonisolated static func belongsInDock(hasWindows: Bool, hasStatusIcon: Bool) -> Bool {
        hasWindows || !hasStatusIcon
    }

    /// Whether the app has a window open, on screen or waiting in the Dock, other than
    /// one that is closing. Any window with a title bar counts, the one that says what
    /// the app is among them. What has none is not a window to the user: the icon in the
    /// menu bar is one of those, and so is a popover.
    private func hasWindows(otherThan closing: NSWindow?) -> Bool {
        NSApp.windows.contains { window in
            window !== closing && window.styleMask.contains(.titled)
                && (window.isVisible || window.isMiniaturized)
        }
    }

    @objc private func windowWillClose(_ notification: Notification) {
        // The window is still open while it says this. What is left is looked at once it
        // has closed.
        let closing = notification.object as? NSWindow
        Task { @MainActor [weak self] in
            self?.settleInDock(without: closing)
        }
    }

    /// Puts the app in the Dock or takes it out, going by what is open and by whether the
    /// menu bar has its icon.
    private func settleInDock(without closing: NSWindow? = nil) {
        // A test's app is where the test runner put it.
        guard !isHostingTests, let core else { return }
        let belongs = Self.belongsInDock(
            hasWindows: hasWindows(otherThan: closing),
            hasStatusIcon: core.setting(.statusIcon).value != 0)
        let policy: NSApplication.ActivationPolicy = belongs ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        if !belongs {
            // With nothing of its own to show, the app steps back first, so that the app
            // the user was in before is in front again, with its own menu bar.
            NSApp.hide(nil)
        }
        NSApp.setActivationPolicy(policy)
    }

    /// Brings the app in front of whatever is there, and into the Dock, where an app with
    /// a window is.
    private func comeForward() {
        guard !isHostingTests else { return }
        // In this order: an app that is already in front when it is given a place in the
        // Dock is not given its menu bar.
        if NSApp.activationPolicy() != .regular {
            NSApp.setActivationPolicy(.regular)
        }
        if NSApp.isHidden {
            NSApp.unhide(nil)
        }
        // Asked for from the menu bar, or by `ssh` from a terminal, the app is not the one
        // in front, and it is to be: politely asking the app in front to yield is not
        // enough for either.
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Shows one of the app's windows, in front.
    private func show(_ window: NSWindowController?) {
        // A test's window is never put on the user's screen.
        guard !isHostingTests else { return }
        comeForward()
        window?.showWindow(nil)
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
            showMainWindow(nil)
        }
        return true
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }

    // MARK: Commands

    @objc func showMainWindow(_ sender: Any?) {
        show(mainWindow)
    }

    @objc func showSettings(_ sender: Any?) {
        guard let core, let clipboard else { return }
        let settings =
            settingsWindow
            ?? SettingsWindowController(
                core: core, deviceUnlocker: deviceUnlocker, clipboard: clipboard,
                loginItem: loginItem, autoFill: autoFill)
        settingsWindow = settings
        show(settings)
    }

    @objc func showGenerator(_ sender: Any?) {
        guard let core, let clipboard else { return }
        let generator = generatorWindow ?? GeneratorWindowController(core: core, clipboard: clipboard)
        generatorWindow = generator
        show(generator)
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

    /// The places that have a command, and a shortcut, of their own in the View menu, in
    /// the order of the menu. A menu item says which it is for by its tag.
    static let menuScopes: [Scope] =
        [.all, .favorites] + ItemKind.creatable.map(Scope.kind) + [.sends, .trash]

    @objc func showScope(_ sender: NSMenuItem) {
        guard Self.menuScopes.indices.contains(sender.tag) else { return }
        mainWindow?.showWindow(nil)
        core?.setScope(Self.menuScopes[sender.tag])
    }

    @objc func toggleSidebar(_ sender: Any?) {
        mainWindow?.root.vault?.toggleSidebar(sender)
    }

    private func newItem(_ kind: ItemKind) {
        mainWindow?.showWindow(nil)
        core?.newItem(kind)
    }

    @objc func newLogin(_ sender: Any?) {
        newItem(.login)
    }

    @objc func newCard(_ sender: Any?) {
        newItem(.card)
    }

    @objc func newIdentity(_ sender: Any?) {
        newItem(.identity)
    }

    @objc func newSecureNote(_ sender: Any?) {
        newItem(.secureNote)
    }

    @objc func newSSHKey(_ sender: Any?) {
        newItem(.sshKey)
    }

    /// The command that makes an item of each kind.
    static func newItemAction(for kind: ItemKind) -> Selector? {
        switch kind {
        case .login: #selector(newLogin(_:))
        case .card: #selector(newCard(_:))
        case .identity: #selector(newIdentity(_:))
        case .secureNote: #selector(newSecureNote(_:))
        case .sshKey: #selector(newSSHKey(_:))
        case .textSend: #selector(newTextSend(_:))
        case .fileSend: #selector(newFileSend(_:))
        case .other, .otherSend: nil
        }
    }

    @objc func newTextSend(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        core?.newSend(.textSend)
    }

    @objc func newFileSend(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        core?.newSend(.fileSend)
    }

    @objc func copySendLink(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyLink()
    }

    @objc func removeSendPassword(_ sender: Any?) {
        core?.removeSendPassword()
    }

    @objc func newFolder(_ sender: Any?) {
        mainWindow?.showWindow(nil)
        mainWindow?.root.vault?.sidebar.askForNewFolder()
    }

    /// The folder being looked at, which is the one the folder commands are about.
    private var shownFolder: String? {
        if case .folder(let name) = core?.snapshot.scope { name } else { nil }
    }

    @objc func renameFolder(_ sender: Any?) {
        if let shownFolder {
            mainWindow?.root.vault?.sidebar.askToRename(folder: shownFolder)
        }
    }

    @objc func deleteFolder(_ sender: Any?) {
        if let shownFolder {
            mainWindow?.root.vault?.sidebar.askToDelete(folder: shownFolder)
        }
    }

    @objc func editItem(_ sender: Any?) {
        // Through the item on screen, which asks for the master password first if the
        // item wants it.
        mainWindow?.root.vault?.detail.edit()
    }

    @objc func saveItem(_ sender: Any?) {
        core?.save()
    }

    @objc func toggleFavorite(_ sender: Any?) {
        mainWindow?.root.vault?.detail.toggleFavorite()
    }

    @objc func attachFile(_ sender: Any?) {
        mainWindow?.root.vault?.detail.attachFile()
    }

    @objc func moveToTrash(_ sender: Any?) {
        core?.trashSelected()
    }

    @objc func restoreItem(_ sender: Any?) {
        core?.restoreSelected()
    }

    @objc func deleteItem(_ sender: Any?) {
        mainWindow?.root.vault?.detail.askToDelete()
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
        let isUnlocked = snapshot.screen == .unlocked
        // One thing at a time: nothing else starts while something is being sent, and while
        // the editor is open what is selected stays as it is.
        let isFree = isUnlocked && snapshot.activity == .idle && snapshot.editing == nil
        let selected = isFree ? snapshot.detail : nil
        let menuItem = item as? NSMenuItem
        switch item.action {
        case #selector(syncVault(_:)):
            return isUnlocked && snapshot.activity == .idle
        case #selector(lockVault(_:)), #selector(findInVault(_:)):
            return isUnlocked
        case #selector(logOut(_:)):
            return snapshot.screen != .loggedOut
        case #selector(showScope(_:)):
            if let menuItem, Self.menuScopes.indices.contains(menuItem.tag) {
                let isShown = isUnlocked && Self.menuScopes[menuItem.tag] == snapshot.scope
                menuItem.state = isShown ? .on : .off
            }
            return isUnlocked && snapshot.editing == nil
        case #selector(toggleSidebar(_:)):
            return isUnlocked
        case #selector(newLogin(_:)), #selector(newCard(_:)), #selector(newIdentity(_:)),
            #selector(newSecureNote(_:)), #selector(newSSHKey(_:)), #selector(newFolder(_:)),
            #selector(newTextSend(_:)), #selector(newFileSend(_:)):
            return isFree && snapshot.canChange
        case #selector(copySendLink(_:)):
            return snapshot.editing == nil && detail?.hasField(withRole: .sendLink) ?? false
        case #selector(removeSendPassword(_:)):
            return selected != nil && detail?.hasField(withRole: .sendPassword) ?? false
        case #selector(renameFolder(_:)), #selector(deleteFolder(_:)):
            return isFree && snapshot.canChange && shownFolder != nil
        case #selector(editItem(_:)):
            return selected?.isTrashed == false && snapshot.canChange
        case #selector(saveItem(_:)):
            return snapshot.editing != nil && snapshot.draftCanSave && snapshot.activity == .idle
        case #selector(toggleFavorite(_:)):
            menuItem?.title =
                snapshot.detail?.isFavorite == true
                ? String(localized: "Remove from Favorites") : String(localized: "Add to Favorites")
            return selected?.isTrashed == false && selected?.kind.isSend == false
                && snapshot.canChange
        case #selector(attachFile(_:)):
            return detail?.canAttach ?? false
        case #selector(moveToTrash(_:)):
            // Its shortcut is also how the text up to the cursor is deleted. While something
            // is being typed, in the search field for one, that is what the keys are for.
            let isTyping = mainWindow?.window?.firstResponder is NSText
            return selected?.isTrashed == false && selected?.kind.isSend == false && !isTyping
        case #selector(restoreItem(_:)):
            return selected?.isTrashed == true
        case #selector(deleteItem(_:)):
            // An item is deleted from the trash. A Send has none.
            return selected?.isTrashed == true || selected?.kind.isSend == true
        case #selector(copyUsername(_:)):
            return snapshot.editing == nil && detail?.hasField(withRole: .username) ?? false
        case #selector(copyPassword(_:)):
            return snapshot.editing == nil && detail?.hasField(withRole: .password) ?? false
        case #selector(copyVerificationCode(_:)):
            return snapshot.editing == nil && detail?.hasField(withRole: .totp) ?? false
        default:
            return true
        }
    }
}
