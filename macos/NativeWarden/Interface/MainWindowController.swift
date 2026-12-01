import AppKit

extension NSToolbarItem.Identifier {
    fileprivate static let search = NSToolbarItem.Identifier("search")
    fileprivate static let newItem = NSToolbarItem.Identifier("newItem")
    fileprivate static let lock = NSToolbarItem.Identifier("lock")
    fileprivate static let listSeparator = NSToolbarItem.Identifier("listSeparator")
}

/// The app's one window, and the toolbar that goes with an open vault.
final class MainWindowController: NSWindowController, NSToolbarDelegate {
    private let core: Core
    let root: RootViewController
    /// What asks the user whether an SSH key may be used. It needs the window to ask in,
    /// so it is made once the window is.
    private(set) var sshRequests: SshRequestController?
    /// What asks the user what the core asks before it does something that cannot be
    /// taken back.
    private(set) var confirmations: ConfirmationController?
    private(set) var notices: NoticeController?

    private let searchItem = NSSearchToolbarItem(itemIdentifier: .search)
    private var shownScreen: Screen?

    /// The field in the toolbar that the item list is searched with.
    var searchField: NSSearchField { searchItem.searchField }

    init(core: Core, clipboard: Clipboard, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        root = RootViewController(core: core, clipboard: clipboard, deviceUnlocker: deviceUnlocker)

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1040, height: 640),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered, defer: false)
        window.title = "NativeWarden"
        window.isReleasedWhenClosed = false
        // One window, and no tabs in it: see where the app starts.
        window.tabbingMode = .disallowed
        window.contentMinSize = NSSize(width: 820, height: 460)
        window.contentViewController = root
        window.center()
        if !isHostingTests {
            window.setFrameAutosaveName("MainWindow")
        }
        super.init(window: window)

        searchField.placeholderString = String(localized: "Search")
        searchField.sendsSearchStringImmediately = true
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.named("vault.search")

        window.toolbarStyle = .unified
        sshRequests = SshRequestController(
            core: core, deviceUnlocker: deviceUnlocker, window: window)
        if isHostingTests {
            // A test has no front to come to, and must not take the user's.
            sshRequests?.comeForward = {}
        }
        confirmations = ConfirmationController(core: core, window: window)
        if isHostingTests {
            // A test's window gets no sheet: the tests answer the core, or put their own
            // answer here.
            confirmations?.ask = { _, _, _ in {} }
        }
        notices = NoticeController(core: core, window: window)
        if isHostingTests {
            // Nor is a test's window told anything in a sheet: a test that is about a
            // notice puts its own telling here.
            notices?.tell = { _, _, _ in false }
        }
        core.follow(self) { $0.update() }
        update()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window is made in code.")
    }

    /// Puts the cursor in the search field, as Find does.
    func focusSearch() {
        guard core.snapshot.screen == .unlocked else { return }
        window?.makeFirstResponder(searchField)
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
            // The toolbar belongs to an open vault, and follows the columns of the screen
            // that shows one, which is made anew each time the vault is opened. Without a
            // vault the window is one quiet surface.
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
            // The window is called what is being looked at, and says how much of it there is.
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

        // The search text is the core's. The field follows it, unless the user is typing.
        if searchField.currentEditor() == nil, searchField.stringValue != snapshot.search {
            searchField.stringValue = snapshot.search
        }
        window.toolbar?.validateVisibleItems()
    }

    // MARK: The toolbar

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        toolbarDefaultItemIdentifiers(toolbar)
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        // What is over the sidebar, over the list, and over the item.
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

    /// The button that makes a new item: a click makes a login, and its menu any other kind.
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

    /// A toolbar button. Its action goes up the responder chain to the app delegate, as the
    /// menu command of the same name does, and the app delegate says when it is available.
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
