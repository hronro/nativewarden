import AppKit

/// Starts the core, owns the window, and carries out the menu and toolbar commands.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSUserInterfaceValidations {
    private var core: Core?
    private(set) var clipboard: Clipboard?
    private(set) var mainWindow: MainWindowController?
    /// The settings window, once it has been asked for.
    private(set) var settingsWindow: SettingsWindowController?
    /// The password generator's window, once it has been asked for.
    private(set) var generatorWindow: GeneratorWindowController?
    /// The quick look into the vault, which the menu bar's icon and a key bring up.
    private(set) var quickAccess: QuickAccessController?
    private let statusItem = StatusItemController()
    /// The key that brings up the quick look, and which one it is, while one is registered.
    private var quickAccessKey: (key: QuickAccessKey, registration: HotKey)?
    /// Whether the app is opened at login, which the system keeps. A test brings its own.
    var loginItem: any LoginItem = SystemLoginItem()
    /// What the settings were when the menu bar and the key were last brought in line.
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
            applyShellSettings()
            // Opened by the system at login, with an icon in the menu bar to be found by,
            // the app starts there and keeps its window to itself until it is asked for.
            if Self.wasOpenedAtLogin, core.setting(.statusIcon).value != 0 {
                return
            }
            showMainWindow(nil)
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
        let quickAccess = QuickAccessController(core: core, clipboard: clipboard)
        quickAccess.openMainWindow = { [weak self] itemID in self?.showItem(itemID) }
        self.quickAccess = quickAccess
        statusItem.clicked = { [weak self] in self?.quickAccess?.toggle() }
        statusItem.menu = { [weak core] in
            StatusItemController.menu(for: core?.snapshot.screen ?? .loggedOut)
        }
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
    }

    /// Whether the system opened the app because the user logged in, and not the user
    /// themselves. The system says so in the event it opens the app with.
    private static var wasOpenedAtLogin: Bool {
        let event = NSAppleEventManager.shared().currentAppleEvent
        return event?.eventID == kAEOpenApplication
            && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue
                == keyAELaunchedAsLogInItem
    }

    @objc private func coreDidChange() {
        // A test's app has no place in the user's menu bar, and takes none of their keys.
        if !isHostingTests {
            applyShellSettings()
        }
    }

    /// Brings the menu bar and the key in line with the settings: the icon is there or not,
    /// and the key that is chosen, and no other, brings up the quick look.
    private func applyShellSettings() {
        guard let core, appliedSettings != core.snapshot.settingsRevision else { return }
        appliedSettings = core.snapshot.settingsRevision
        statusItem.setVisible(core.setting(.statusIcon).value != 0)
        let wanted = QuickAccessKey(setting: core.setting(.quickAccessKey).value)
        if wanted != quickAccessKey?.key {
            // The old one is let go before the new one is asked for.
            quickAccessKey?.registration.release()
            quickAccessKey = nil
            if let wanted,
                let registration = HotKey(wanted, pressed: { [weak self] in
                    self?.quickAccess?.toggle()
                })
            {
                quickAccessKey = (wanted, registration)
            }
        }
    }

    /// Shows the main window, in front, with an item selected in it if one is named:
    /// everything, searched for nothing, so that the item is there to be selected.
    private func showItem(_ itemID: String?) {
        showMainWindow(nil)
        guard let core, let itemID, core.snapshot.screen == .unlocked else { return }
        core.setSearch("")
        core.setScope(.all)
        core.select(itemID: itemID)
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
        // A test's window is never put on the user's screen.
        guard !isHostingTests else { return }
        mainWindow?.showWindow(nil)
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    @objc func showQuickAccess(_ sender: Any?) {
        quickAccess?.show()
    }

    @objc func showSettings(_ sender: Any?) {
        guard let core, let clipboard else { return }
        let settings =
            settingsWindow
            ?? SettingsWindowController(
                core: core, deviceUnlocker: deviceUnlocker, clipboard: clipboard,
                loginItem: loginItem)
        settingsWindow = settings
        settings.showWindow(nil)
    }

    @objc func showGenerator(_ sender: Any?) {
        guard let core, let clipboard else { return }
        let generator = generatorWindow ?? GeneratorWindowController(core: core, clipboard: clipboard)
        generatorWindow = generator
        generator.showWindow(nil)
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
