import AppKit

/// The quick look into the vault: a small panel that comes up over whatever is on screen,
/// takes a few letters, and hands over the password of the login they name.
///
/// It is for the moment in another app when a password is wanted: a key or a click on the
/// menu bar brings it up, Return copies the password, and it is gone again. A username or a
/// code is another key away, and so is the item itself, in the main window. Which items
/// answer what was typed is the core's to say; this shows them and passes on what is chosen.
///
/// While the vault is locked there is nothing to look at, and the panel says so and offers
/// the main window, where it is unlocked.
@MainActor
final class QuickAccessController: NSObject, NSTextFieldDelegate, NSTableViewDataSource,
    NSTableViewDelegate, NSWindowDelegate
{
    private let core: Core
    private let clipboard: Clipboard
    private let icons: IconStore

    let panel = QuickPanel(
        contentRect: NSRect(x: 0, y: 0, width: 560, height: 120),
        styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel], backing: .buffered,
        defer: true)
    private let searchField = NSTextField()
    private let table = NSTableView()
    private let scroll = NSScrollView()
    private let hint = NSTextField(labelWithString: "")
    private let message = NSTextField(labelWithString: "")
    private let openButton = NSButton()
    private var tableHeight: NSLayoutConstraint?

    /// The answers that are showing.
    private(set) var rows: [QuickRow] = []

    /// Shows the main window, with this item selected in it if one is named. The app's
    /// delegate does that; the tests look at what was asked for.
    var openMainWindow: (_ itemID: String?) -> Void = { _ in }
    /// Whether the panel goes away when another window takes the keys. A test's panel is
    /// never on screen, and would be put away before it was looked at.
    var hidesWhenNotKey = true

    private static let rowHeight: CGFloat = 46
    private static let mostRows = 8

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        self.clipboard = clipboard
        icons = IconStore(core: core)
        super.init()

        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            panel.standardWindowButton(button)?.isHidden = true
        }
        panel.isMovableByWindowBackground = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.delegate = self
        panel.handleKey = { [weak self] event in self?.handle(event) ?? false }
        panel.cancel = { [weak self] in self?.hide() }

        let background = NSVisualEffectView()
        background.material = .popover
        background.state = .active
        background.blendingMode = .behindWindow

        let glass = NSImageView()
        glass.image = Symbol.search.image(String(localized: "Search"))
        glass.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 18, weight: .regular)
        glass.contentTintColor = .secondaryLabelColor
        glass.setContentHuggingPriority(.required, for: .horizontal)

        searchField.placeholderString = String(localized: "Search your vault")
        searchField.font = .systemFont(ofSize: 20)
        searchField.isBordered = false
        searchField.drawsBackground = false
        searchField.focusRingType = .none
        searchField.delegate = self
        searchField.named("quick.search")

        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("item"))
        table.addTableColumn(column)
        table.headerView = nil
        table.rowHeight = Self.rowHeight
        table.style = .inset
        table.backgroundColor = .clear
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.doubleAction = #selector(doPrimary)
        table.refusesFirstResponder = true
        table.named("quick.results")
        scroll.documentView = table
        scroll.drawsBackground = false
        scroll.hasVerticalScroller = false

        for label in [hint, message] {
            label.font = .systemFont(ofSize: 11)
            label.textColor = .secondaryLabelColor
            label.lineBreakMode = .byTruncatingTail
        }
        hint.named("quick.hint")
        message.font = .systemFont(ofSize: 13)
        message.named("quick.message")
        openButton.bezelStyle = .rounded
        openButton.target = self
        openButton.action = #selector(openApp)
        openButton.named("quick.open")

        let top = row([glass, searchField], spacing: 10)
        top.edgeInsets = NSEdgeInsets(top: 14, left: 18, bottom: 10, right: 18)
        let closed = row([message, spacer(), openButton], spacing: 10)
        closed.edgeInsets = NSEdgeInsets(top: 4, left: 18, bottom: 12, right: 18)
        let bottom = row([hint, spacer()])
        bottom.edgeInsets = NSEdgeInsets(top: 6, left: 18, bottom: 10, right: 18)
        let stack = NSStackView(views: [top, scroll, closed, bottom])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 0
        stack.translatesAutoresizingMaskIntoConstraints = false
        background.addSubview(stack)
        let height = scroll.heightAnchor.constraint(equalToConstant: 0)
        tableHeight = height
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: background.topAnchor),
            stack.leadingAnchor.constraint(equalTo: background.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: background.trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: background.bottomAnchor),
            background.widthAnchor.constraint(equalToConstant: 560),
            height,
        ])
        for part in [top, scroll, closed, bottom] {
            part.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        }
        panel.contentView = background

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        refresh()
    }

    // MARK: Coming and going

    var isShown: Bool { panel.isVisible }

    /// Brings the panel up, empty, in the upper middle of the screen the pointer is on.
    func show() {
        searchField.stringValue = ""
        refresh()
        let screen =
            NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main
        if let visible = screen?.visibleFrame {
            let size = panel.frame.size
            panel.setFrameTopLeftPoint(
                NSPoint(
                    x: (visible.midX - size.width / 2).rounded(),
                    y: (visible.maxY - visible.height * 0.22).rounded()))
        }
        panel.makeKeyAndOrderFront(nil)
        panel.makeFirstResponder(searchField)
    }

    func hide() {
        panel.orderOut(nil)
    }

    func toggle() {
        if isShown {
            hide()
        } else {
            show()
        }
    }

    func windowDidResignKey(_ notification: Notification) {
        if hidesWhenNotKey {
            hide()
        }
    }

    // MARK: What is showing

    @objc private func coreDidChange() {
        refresh()
    }

    func controlTextDidChange(_ notification: Notification) {
        refresh()
    }

    /// Brings the panel in line with the vault and with what has been typed.
    func refresh() {
        let snapshot = core.snapshot
        let isOpen = snapshot.screen == .unlocked
        let chosen = selected?.id
        rows = isOpen ? core.quickSearch(searchField.stringValue, limit: Self.mostRows) : []
        table.reloadData()
        // What was chosen stays chosen if it is still an answer; otherwise the best one is.
        let index = rows.firstIndex { $0.id == chosen } ?? 0
        if !rows.isEmpty {
            table.selectRowIndexes([index], byExtendingSelection: false)
        }

        searchField.isEnabled = isOpen
        scroll.isHidden = rows.isEmpty
        // As tall as its rows, with the room the table keeps above the first of them kept
        // below the last as well.
        table.layoutSubtreeIfNeeded()
        tableHeight?.constant =
            rows.isEmpty
            ? 0 : table.rect(ofRow: rows.count - 1).maxY + max(table.rect(ofRow: 0).minY, 0)
        switch snapshot.screen {
        case .unlocked:
            message.stringValue =
                rows.isEmpty ? String(localized: "Nothing in your vault matches.") : ""
            openButton.isHidden = true
        case .locked:
            message.stringValue = String(localized: "Your vault is locked.")
            openButton.title = String(localized: "Unlock…")
            openButton.isHidden = false
        case .loggedOut:
            message.stringValue = String(localized: "Nobody is logged in.")
            openButton.title = String(localized: "Open NativeWarden")
            openButton.isHidden = false
        }
        message.superview?.isHidden = message.stringValue.isEmpty
        showHint()
        panel.layoutIfNeeded()
        if let content = panel.contentView {
            // The panel grows downwards from where it is.
            let top = panel.frame.maxY
            panel.setContentSize(content.fittingSize)
            panel.setFrameTopLeftPoint(NSPoint(x: panel.frame.minX, y: top))
        }
    }

    /// The answer that is chosen.
    var selected: QuickRow? {
        rows.indices.contains(table.selectedRow) ? rows[table.selectedRow] : nil
    }

    /// Says what the keys do for the answer that is chosen.
    private func showHint() {
        guard let row = selected else {
            hint.stringValue = ""
            hint.superview?.isHidden = true
            return
        }
        var keys: [String] = []
        if row.needsPassword {
            keys.append(String(localized: "↩ Open, which asks for the master password"))
        } else {
            if row.hasPassword {
                keys.append(String(localized: "↩ Copy Password"))
            } else {
                keys.append(String(localized: "↩ Open"))
            }
            if row.hasUsername { keys.append(String(localized: "⌘U Username")) }
            if row.hasCode { keys.append(String(localized: "⌘T Code")) }
            if row.hasPassword { keys.append(String(localized: "⌘O Open")) }
        }
        hint.stringValue = keys.joined(separator: "     ")
        hint.superview?.isHidden = false
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        rows.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int)
        -> NSView?
    {
        guard rows.indices.contains(row) else { return nil }
        let item = rows[row]
        let tile = IconTile(side: 30)
        tile.show(kind: item.kind, icon: icons.image(forHost: item.icon))
        let name = NSTextField(labelWithString: item.name)
        name.font = .systemFont(ofSize: 14, weight: .medium)
        name.lineBreakMode = .byTruncatingTail
        name.named("quick.row.\(row).name")
        let subtitle = NSTextField(
            labelWithString: item.subtitle.isEmpty ? item.kind.label : item.subtitle)
        subtitle.font = .systemFont(ofSize: 11)
        subtitle.textColor = .secondaryLabelColor
        subtitle.lineBreakMode = .byTruncatingTail
        let text = NSStackView(views: [name, subtitle])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 1
        let line = NativeWarden.row([tile, text, spacer()], spacing: 10)
        line.alignment = .centerY
        line.edgeInsets = NSEdgeInsets(top: 0, left: 4, bottom: 0, right: 4)
        return line
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        showHint()
    }

    // MARK: The keys

    /// The arrow keys move through the answers while the cursor stays in the field, Return
    /// does what the chosen answer is for, and Escape puts the panel away.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy command: Selector)
        -> Bool
    {
        switch command {
        case #selector(NSResponder.moveDown(_:)):
            move(by: 1)
        case #selector(NSResponder.moveUp(_:)):
            move(by: -1)
        case #selector(NSResponder.insertNewline(_:)):
            doPrimary()
        case #selector(NSResponder.cancelOperation(_:)):
            hide()
        default:
            return false
        }
        return true
    }

    private func move(by step: Int) {
        guard !rows.isEmpty else { return }
        let next = min(max(table.selectedRow + step, 0), rows.count - 1)
        table.selectRowIndexes([next], byExtendingSelection: false)
        table.scrollRowToVisible(next)
    }

    /// The keys that go with Command: the ones the main window's menu has for the same
    /// things. Says whether the key was one of them.
    func handle(_ event: NSEvent) -> Bool {
        guard event.type == .keyDown,
            event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command
        else { return false }
        switch event.charactersIgnoringModifiers?.lowercased() {
        case "u": return copy(.username)
        case "p": return copy(.password)
        case "t": return copy(.code)
        case "o":
            openSelected()
            return true
        default: return false
        }
    }

    // MARK: What the answers are for

    /// What Return does: the password of a login that has one and may give it, and
    /// otherwise the item itself, in the main window.
    @objc func doPrimary() {
        guard let row = selected else {
            if core.snapshot.screen != .unlocked {
                openApp()
            }
            return
        }
        if row.hasPassword, !row.needsPassword {
            _ = copy(.password)
        } else {
            openSelected()
        }
    }

    /// Copies one thing out of the chosen answer and puts the panel away. Says whether
    /// there was such a thing to copy.
    @discardableResult
    func copy(_ value: Core.QuickValue) -> Bool {
        guard let row = selected, !row.needsPassword,
            let text = core.quickValue(value, ofItem: row.id)
        else { return false }
        // A username is no secret. The rest is taken off the clipboard again after a while.
        clipboard.copy(text, isSecret: value != .username)
        hide()
        return true
    }

    /// Shows the chosen answer in the main window.
    func openSelected() {
        guard let row = selected else { return }
        hide()
        openMainWindow(row.id)
    }

    /// Shows the main window as it is: to unlock the vault, or to log in.
    @objc func openApp() {
        hide()
        openMainWindow(nil)
    }
}

/// A panel that takes the keys without bringing its app's other windows forward, which is
/// what lets it come up over another app and leave that app where it was.
final class QuickPanel: NSPanel {
    /// Given every key that is pressed with Command. Says whether it was dealt with.
    var handleKey: (NSEvent) -> Bool = { _ in false }
    /// Called for Escape.
    var cancel: () -> Void = {}

    override var canBecomeKey: Bool { true }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        handleKey(event) || super.performKeyEquivalent(with: event)
    }

    override func cancelOperation(_ sender: Any?) {
        cancel()
    }
}
