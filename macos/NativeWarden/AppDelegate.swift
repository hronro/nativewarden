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
    /// The system's side of typing a login into another app: the shortcut, what is in
    /// front, and the typing. A test brings its own.
    var typingSystem: any TypingSystem = SystemTyping()
    /// What sees a request to type a login into another app through.
    private(set) var typing: TypingController?
    /// What keeps the system's suggestions in step with the vault, in a copy of the app
    /// that provides logins.
    private(set) var fillSuggestions: FillSuggestions?
    /// What unlocks the vault with the device when the AutoFill extension asks for it.
    private(set) var fillUnlocker: FillUnlocker?
    private var fillClipboard: FillClipboard?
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
            startTyping()
            watchForBeingLeft()
            // Opened by the system at login, with an icon in the menu bar to be found by,
            // the app starts there and keeps its window to itself until it is asked for.
            // So it does when its own extension starts it, to have a login filled in
            // somewhere else: the vault is unlocked there, where the user is looking.
            // Whether it does is the core's to say, of an app its user did not start.
            let forAFill = FillPlace.takeQuietStart()
            if core.startsQuietly(byTheUser: !(Self.wasOpenedAtLogin || forAFill)) {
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
        fillClipboard = FillClipboard(core: core, clipboard: clipboard)
        statusItem.clicked = { [weak self] in self?.showMainWindow(nil) }
        statusItem.menu = { [weak core] in
            StatusItemController.menu(offeringToLock: core?.snapshot.can.contains(.lock) ?? false)
        }
        core.follow(self) { $0.coreDidChange() }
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

    /// Listens for the shortcut that asks for a login to be typed into another app, where
    /// the settings say so, and sees such a request through.
    func startTyping() {
        guard let core else { return }
        typing = TypingController(core: core, system: typingSystem) { [weak self] in
            self?.showMainWindow(nil)
        }
    }

    /// Back from somewhere else, which may have been System Settings, where the app is
    /// turned on for AutoFill and the system's list of suggestions is emptied when it is
    /// turned off.
    func applicationDidBecomeActive(_ notification: Notification) {
        fillSuggestions?.update(forgettingWhatWasWritten: true)
        settingsWindow?.refreshAutoFill()
        // And where the app is allowed to type into others.
        settingsWindow?.refreshTyping()
    }

    private func coreDidChange() {
        followQuitting()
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
            // Nor is what a login is typed into another app from: it floats over that
            // app's window, and is no window of this app's to come back to.
            window !== closing && window.styleMask.contains(.titled)
                && window !== typing?.chooser.window && window !== typing?.panel.window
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

    /// Tells the system whether the app quits after all, once that had to wait for an
    /// answer. The tests have no app to quit.
    var replyToQuitting: (Bool) -> Void = { quits in
        NSApp.reply(toApplicationShouldTerminate: quits)
    }
    /// Whether quitting is waiting for the core's question about the editor to be answered.
    private var isWaitingToQuit = false

    /// Quitting takes the editor with it, and what was changed there and not saved is gone:
    /// a password that was just made and already given to a website, for one. So quitting
    /// closes the editor first, as Cancel does, and the core asks before that loses
    /// something. Whether there is something to lose, and so whether to ask, is the core's
    /// to say; the app quits if the editor is closed once the core has no more to ask.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let core, core.snapshot.editing != nil else { return .terminateNow }
        core.cancelEdit()
        guard core.snapshot.confirm?.what == .discardEdits else {
            return core.snapshot.editing == nil ? .terminateNow : .terminateCancel
        }
        // So that what the question is about can be seen behind it.
        showMainWindow(nil)
        isWaitingToQuit = true
        return .terminateLater
    }

    /// Goes on with quitting, or calls it off, once the question about the editor is over.
    private func followQuitting() {
        guard isWaitingToQuit, let core, core.snapshot.confirm?.what != .discardEdits else {
            return
        }
        isWaitingToQuit = false
        replyToQuitting(core.snapshot.editing == nil)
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

    /// The system's own panel about the app, with the version as the core says it. The
    /// bundle counts its version in numbers only, which is what the panel would otherwise
    /// show: a pre-release would then be told from the release it comes before by nothing.
    @objc func showAbout(_ sender: Any?) {
        NSApp.orderFrontStandardAboutPanel(options: Self.aboutOptions)
    }

    static var aboutOptions: [NSApplication.AboutPanelOptionKey: Any] {
        [.applicationVersion: Core.version]
    }

    @objc func showSettings(_ sender: Any?) {
        guard let core, let clipboard, core.snapshot.can.contains(.changeSettings) else {
            return
        }
        let settings =
            settingsWindow
            ?? SettingsWindowController(
                core: core, deviceUnlocker: deviceUnlocker, clipboard: clipboard,
                loginItem: loginItem, autoFill: autoFill, typing: typingSystem,
                typingListens: { [weak self] in self?.typing?.listens })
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

    /// Logging out is asked about by the core, in the main window.
    @objc func logOut(_ sender: Any?) {
        guard let core else { return }
        showMainWindow(nil)
        core.logOut()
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
        mainWindow?.root.vault?.detail.moveToTrash()
    }

    @objc func restoreItem(_ sender: Any?) {
        core?.restoreSelected()
    }

    @objc func deleteItem(_ sender: Any?) {
        mainWindow?.root.vault?.detail.askToDelete()
    }

    @objc func copyUsername(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(for: .copyUsername)
    }

    @objc func copyPassword(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(for: .copyPassword)
    }

    @objc func copyVerificationCode(_ sender: Any?) {
        mainWindow?.root.vault?.detail.copyField(for: .copyCode)
    }

    /// The core's name for each command of this delegate that it has a say about. Whether
    /// one can be carried out is asked of the core, by that name: nothing here works it out.
    static let commands: [Selector: Command] = [
        #selector(syncVault(_:)): .sync,
        #selector(lockVault(_:)): .lock,
        #selector(logOut(_:)): .logOut,
        #selector(findInVault(_:)): .find,
        // The sidebar is there to be shown or hidden wherever there is something to find.
        #selector(toggleSidebar(_:)): .find,
        #selector(showScope(_:)): .choosePlace,
        #selector(newLogin(_:)): .newItem,
        #selector(newCard(_:)): .newItem,
        #selector(newIdentity(_:)): .newItem,
        #selector(newSecureNote(_:)): .newItem,
        #selector(newSSHKey(_:)): .newItem,
        #selector(newFolder(_:)): .newFolder,
        #selector(newTextSend(_:)): .newSend,
        #selector(newFileSend(_:)): .newSend,
        #selector(renameFolder(_:)): .renameFolder,
        #selector(deleteFolder(_:)): .deleteFolder,
        #selector(editItem(_:)): .edit,
        #selector(saveItem(_:)): .save,
        #selector(toggleFavorite(_:)): .toggleFavorite,
        #selector(attachFile(_:)): .attachFile,
        #selector(moveToTrash(_:)): .moveToTrash,
        #selector(restoreItem(_:)): .restore,
        #selector(deleteItem(_:)): .delete,
        #selector(copySendLink(_:)): .copySendLink,
        #selector(removeSendPassword(_:)): .removeSendPassword,
        #selector(copyUsername(_:)): .copyUsername,
        #selector(copyPassword(_:)): .copyPassword,
        #selector(copyVerificationCode(_:)): .copyCode,
        // The settings are there to be opened while one of them can be changed, which
        // is while the vault is open: when that is, the core says.
        #selector(showSettings(_:)): .changeSettings,
    ]

    /// Whether a command of this delegate can be carried out now. Menu items and toolbar
    /// buttons both ask here, and here asks the core, so no two of them disagree.
    func validateUserInterfaceItem(_ item: any NSValidatedUserInterfaceItem) -> Bool {
        guard let core else { return false }
        let snapshot = core.snapshot
        let menuItem = item as? NSMenuItem
        // What a menu item says beside whether it can be chosen.
        switch item.action {
        case #selector(showScope(_:)):
            if let menuItem, Self.menuScopes.indices.contains(menuItem.tag) {
                let isShown =
                    snapshot.screen == .unlocked && Self.menuScopes[menuItem.tag] == snapshot.scope
                menuItem.state = isShown ? .on : .off
            }
        case #selector(toggleFavorite(_:)):
            menuItem?.title =
                snapshot.detail?.isFavorite == true
                ? String(localized: "Remove from Favorites") : String(localized: "Add to Favorites")
        default:
            break
        }
        guard let action = item.action, let command = Self.commands[action] else { return true }
        if command == .moveToTrash {
            // Its shortcut is also how the text up to the cursor is deleted. While something
            // is being typed, in the search field for one, that is what the keys are for.
            let isTyping = mainWindow?.window?.firstResponder is NSText
            return snapshot.can.contains(.moveToTrash) && !isTyping
        }
        return snapshot.can.contains(command)
    }
}
