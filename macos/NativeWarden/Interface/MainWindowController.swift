import AppKit

extension NSToolbarItem.Identifier {
    fileprivate static let search = NSToolbarItem.Identifier("search")
    fileprivate static let newLogin = NSToolbarItem.Identifier("newLogin")
    fileprivate static let sync = NSToolbarItem.Identifier("sync")
    fileprivate static let lock = NSToolbarItem.Identifier("lock")
}

/// The app's one window, and the toolbar that goes with an open vault.
final class MainWindowController: NSWindowController, NSToolbarDelegate {
    private let core: Core
    let root: RootViewController

    private let searchItem = NSSearchToolbarItem(itemIdentifier: .search)

    /// The field in the toolbar that the item list is searched with.
    var searchField: NSSearchField { searchItem.searchField }

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        root = RootViewController(core: core, clipboard: clipboard)

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 920, height: 580),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered, defer: false)
        window.title = "NativeWarden"
        window.isReleasedWhenClosed = false
        window.contentMinSize = NSSize(width: 640, height: 420)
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

        let toolbar = NSToolbar(identifier: "MainToolbar")
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        window.toolbar = toolbar
        window.toolbarStyle = .unified

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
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

    @objc private func coreDidChange() {
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        let isUnlocked = snapshot.screen == .unlocked
        window?.toolbar?.isVisible = isUnlocked
        window?.subtitle = isUnlocked ? snapshot.account?.email ?? "" : ""

        // The search text is the core's. The field follows it, unless the user is typing.
        if searchField.currentEditor() == nil, searchField.stringValue != snapshot.search {
            searchField.stringValue = snapshot.search
        }
        window?.toolbar?.validateVisibleItems()
    }

    // MARK: The toolbar

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [.newLogin, .flexibleSpace, .sync, .lock, .search]
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [.newLogin, .flexibleSpace, .sync, .lock, .search]
    }

    func toolbar(
        _ toolbar: NSToolbar, itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        switch itemIdentifier {
        case .search:
            return searchItem
        case .newLogin:
            return button(
                itemIdentifier, symbol: .add, label: String(localized: "New Login"),
                action: #selector(AppDelegate.newLogin(_:)))
        case .sync:
            return button(
                itemIdentifier, symbol: .sync, label: String(localized: "Sync"),
                action: #selector(AppDelegate.syncVault(_:)))
        case .lock:
            return button(
                itemIdentifier, symbol: .lock, label: String(localized: "Lock"),
                action: #selector(AppDelegate.lockVault(_:)))
        default:
            return nil
        }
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
