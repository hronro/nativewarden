import AppKit

extension NSToolbarItem.Identifier {
    fileprivate static let search = NSToolbarItem.Identifier("search")
    fileprivate static let newItem = NSToolbarItem.Identifier("newItem")
    fileprivate static let lock = NSToolbarItem.Identifier("lock")
    fileprivate static let listSeparator = NSToolbarItem.Identifier("listSeparator")
}

/// Main window subclass that handles unhandled Escape keypresses to clear the current
/// item selection when no text field, sheet, or editor Cancel button claims Escape.
private final class MainWindow: NSWindow {
    /// Invoked on unhandled Escape; returns `true` if handled.
    var takeBack: () -> Bool = { false }

    override func cancelOperation(_ sender: Any?) {
        if !takeBack() {
            // Fall back to default NSWindow behavior (e.g. exiting full screen).
            super.cancelOperation(sender)
        }
    }
}

/// Controller for NativeWarden's main window and its unlocked-vault toolbar.
final class MainWindowController: NSWindowController, NSToolbarDelegate {
    private let core: Core
    let root: RootViewController
    /// Handles incoming SSH agent approval prompts on this window.
    private(set) var sshRequests: SshRequestController?
    /// Handles confirmation sheets requested by the core.
    private(set) var confirmations: ConfirmationController?
    private(set) var notices: NoticeController?

    private let searchItem = NSSearchToolbarItem(itemIdentifier: .search)
    private var shownScreen: Screen?

    /// Toolbar search field for filtering items in the active scope.
    var searchField: NSSearchField { searchItem.searchField }

    init(core: Core, clipboard: Clipboard, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        root = RootViewController(core: core, clipboard: clipboard, deviceUnlocker: deviceUnlocker)

        let window = MainWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1040, height: 640),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered, defer: false)
        window.title = "NativeWarden"
        window.isReleasedWhenClosed = false
        // NativeWarden is a single-window app without tabbing.
        window.tabbingMode = .disallowed
        window.contentMinSize = NSSize(width: 820, height: 460)
        window.contentViewController = root
        window.center()
        if !isHostingTests {
            window.setFrameAutosaveName("MainWindow")
        }
        super.init(window: window)

        window.takeBack = { [weak self] in self?.letGoOfSelection() ?? false }
        searchField.placeholderString = String(localized: "Search")
        searchField.sendsSearchStringImmediately = true
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.named("vault.search")

        window.toolbarStyle = .unified
        sshRequests = SshRequestController(
            core: core, deviceUnlocker: deviceUnlocker, window: window)
        if isHostingTests {
            // Prevent unit tests from stealing focus on the host Mac.
            sshRequests?.comeForward = {}
        }
        confirmations = ConfirmationController(core: core, window: window)
        if isHostingTests {
            // Suppress modal sheets in tests unless a test injects its own handler.
            confirmations?.ask = { _, _, _ in {} }
        }
        notices = NoticeController(core: core, window: window)
        if isHostingTests {
            // Suppress notice sheets in tests unless a test injects its own handler.
            notices?.tell = { _, _, _ in false }
        }
        core.follow(self) { $0.update() }
        update()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window controller is created programmatically.")
    }

    /// Focuses the toolbar search field (triggered by Edit > Find).
    func focusSearch() {
        guard core.snapshot.screen == .unlocked else { return }
        window?.makeFirstResponder(searchField)
    }

    /// Deselects the currently selected item if allowed by the core (e.g. not while editing).
    /// Returns `true` if a selection was cleared.
    @discardableResult
    func letGoOfSelection() -> Bool {
        guard core.snapshot.can.contains(.deselect) else { return false }
        core.select(itemID: nil)
        return true
    }

    @objc private func searchChanged() {
        core.setSearch(searchField.stringValue)
    }

    private func update() {
        guard let window else { return }
        let snapshot = core.snapshot
        let isUnlocked = snapshot.screen == .unlocked
        if shownScreen != snapshot.screen {
            root.update()
            shownScreen = snapshot.screen
            // Attach the vault toolbar only when unlocked so tracking separators bind to the
            // newly created split view; show a clean chromeless window when logged out or locked.
            if isUnlocked {
                let toolbar = NSToolbar(identifier: "VaultToolbar")
                toolbar.delegate = self
                toolbar.displayMode = .iconOnly
                window.toolbar = toolbar
            } else {
                window.toolbar = nil
            }
            window.titleVisibility = isUnlocked ? .visible : .hidden
            window.titlebarAppearsTransparent = !isUnlocked
            window.isMovableByWindowBackground = !isUnlocked
        }
        window.toolbar?.isVisible = isUnlocked

        if isUnlocked {
            // Show the active scope name and item count in the window title bar.
            window.title = snapshot.scopeLabel
            let count = snapshot.items.count
            window.subtitle =
                switch (snapshot.scope, count) {
                case (.sends, 1): String(localized: "1 Send")
                case (.sends, _): String(localized: "\(count) Sends")
                case (_, 1): String(localized: "1 item")
                default: String(localized: "\(count) items")
                }
        } else {
            window.title = "NativeWarden"
            window.subtitle = ""
        }

        // Sync search field text from the core when the user isn't actively editing it.
        if searchField.currentEditor() == nil, searchField.stringValue != snapshot.search {
            searchField.stringValue = snapshot.search
        }
        window.toolbar?.validateVisibleItems()
    }

    // MARK: Toolbar

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        toolbarDefaultItemIdentifiers(toolbar)
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        // Items aligned over the sidebar, item list, and detail panes.
        [
            .toggleSidebar, .sidebarTrackingSeparator, .flexibleSpace, .newItem, .listSeparator,
            .flexibleSpace, .lock, .search,
        ]
    }

    func toolbar(
        _ toolbar: NSToolbar, itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        switch itemIdentifier {
        case .search:
            return searchItem
        case .newItem:
            return newItemButton()
        case .lock:
            return button(
                itemIdentifier, symbol: .lock, label: String(localized: "Lock"),
                action: #selector(AppDelegate.lockVault(_:)))
        case .listSeparator:
            guard let splitView = root.vault?.splitView, splitView.subviews.count > 2 else {
                return nil
            }
            return NSTrackingSeparatorToolbarItem(
                identifier: itemIdentifier, splitView: splitView, dividerIndex: 1)
        default:
            return nil
        }
    }

    /// Creates the New Item toolbar menu button.
    private func newItemButton() -> NSToolbarItem {
        let label = String(localized: "New Item")
        let item = NSMenuToolbarItem(itemIdentifier: .newItem)
        item.label = label
        item.toolTip = label
        item.image = Symbol.add.image(label)
        item.isBordered = true
        item.showsIndicator = true
        item.menu = MainMenu.newItemMenu(withShortcuts: false)
        return item
    }

    /// Creates a standard toolbar button whose action travels up the responder chain to
    /// `AppDelegate`, sharing validation with the menu bar.
    private func button(
        _ identifier: NSToolbarItem.Identifier, symbol: Symbol, label: String, action: Selector
    ) -> NSToolbarItem {
        let item = NSToolbarItem(itemIdentifier: identifier)
        item.label = label
        item.toolTip = label
        item.image = symbol.image(label)
        item.isBordered = true
        item.action = action
        return item
    }
}
