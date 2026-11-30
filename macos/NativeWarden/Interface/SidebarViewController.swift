import AppKit

/// The sidebar: the places there are to look in, and under them who is logged in and when the
/// vault was last fetched.
///
/// Which places there are, in which order, and how many items each has, is the core's to say.
/// The sidebar puts them under headings, gives each a symbol, and tells the core which one
/// was chosen.
final class SidebarViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate,
    NSMenuDelegate
{
    private let core: Core

    /// One line of the sidebar.
    private enum Line: Equatable {
        case heading(String)
        case place(Place)
    }

    private let tableView = NSTableView()
    private let accountLabel = NSTextField(labelWithString: "")
    private let statusLabel = NSTextField.footnote()
    private let syncButton = NSButton()

    private var lines: [Line] = []
    private var shownPlacesRevision: UInt64?
    /// Set while the table is being brought in line with the core, so that the selection
    /// this makes is not reported back to the core as the user's.
    private var isApplyingSnapshot = false

    init(core: Core) {
        self.core = core
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func loadView() {
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("place"))
        column.resizingMask = .autoresizingMask
        tableView.addTableColumn(column)
        tableView.headerView = nil
        tableView.style = .sourceList
        tableView.rowSizeStyle = .default
        tableView.floatsGroupRows = false
        tableView.allowsEmptySelection = true
        tableView.allowsMultipleSelection = false
        tableView.dataSource = self
        tableView.delegate = self
        tableView.setAccessibilityLabel(String(localized: "Vault"))
        tableView.named("vault.sidebar")
        let menu = NSMenu()
        menu.delegate = self
        tableView.menu = menu

        let scrollView = NSScrollView()
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.translatesAutoresizingMaskIntoConstraints = false

        accountLabel.font = .systemFont(ofSize: 11, weight: .medium)
        accountLabel.textColor = .secondaryLabelColor
        accountLabel.lineBreakMode = .byTruncatingMiddle
        accountLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        accountLabel.named("vault.account")
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        statusLabel.named("vault.status")

        syncButton.image = Symbol.sync.image(String(localized: "Sync"))
        syncButton.isBordered = false
        syncButton.contentTintColor = .secondaryLabelColor
        syncButton.toolTip = String(localized: "Sync Now")
        syncButton.setAccessibilityLabel(String(localized: "Sync Now"))
        syncButton.target = nil
        syncButton.action = #selector(AppDelegate.syncVault(_:))
        syncButton.setContentHuggingPriority(.required, for: .horizontal)
        syncButton.named("vault.sync")

        let text = NSStackView(views: [accountLabel, statusLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 1
        let footer = row([text, spacer(), syncButton], spacing: 6)
        footer.alignment = .centerY
        footer.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView()
        container.addSubview(scrollView)
        container.addSubview(footer)
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: container.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: footer.topAnchor, constant: -6),
            footer.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            footer.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -12),
            footer.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -10),
        ])
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    @objc private func coreDidChange() {
        update()
    }

    // MARK: What the core says

    private func update() {
        let snapshot = core.snapshot
        isApplyingSnapshot = true
        defer { isApplyingSnapshot = false }

        if shownPlacesRevision != snapshot.placesRevision {
            shownPlacesRevision = snapshot.placesRevision
            lines = Self.lines(for: snapshot.places)
            tableView.reloadData()
        }
        // While the editor is open, what is being looked at stays as it is.
        tableView.isEnabled = snapshot.can.contains(.choosePlace)

        let selected = lines.firstIndex { line in
            if case .place(let place) = line { place.scope == snapshot.scope } else { false }
        }
        if let selected {
            if tableView.selectedRow != selected {
                tableView.selectRowIndexes([selected], byExtendingSelection: false)
            }
        } else if tableView.selectedRow >= 0 {
            tableView.deselectAll(nil)
        }

        accountLabel.stringValue = snapshot.account?.email ?? ""
        accountLabel.toolTip = snapshot.account.map { "\($0.email)\n\($0.server)" }
        syncButton.isEnabled = snapshot.can.contains(.sync)
        updateStatus(for: snapshot)
    }

    /// The places under their headings: what holds everything first, then the kinds, then
    /// the folders, and the trash last.
    private static func lines(for places: [Place]) -> [Line] {
        var first: [Line] = []
        var kinds: [Line] = []
        var folders: [Line] = []
        var collections: [Line] = []
        var last: [Line] = []
        for place in places {
            switch place.scope {
            case .all, .favorites: first.append(.place(place))
            case .kind: kinds.append(.place(place))
            case .folder, .noFolder: folders.append(.place(place))
            case .collection: collections.append(.place(place))
            case .sends, .trash: last.append(.place(place))
            }
        }
        var lines = first
        if !kinds.isEmpty {
            lines += [.heading(String(localized: "Types"))] + kinds
        }
        if !folders.isEmpty {
            lines += [.heading(String(localized: "Folders"))] + folders
        }
        if !collections.isEmpty {
            lines += [.heading(String(localized: "Collections"))] + collections
        }
        if !last.isEmpty {
            // What is shared, and the trash, stand apart from what is kept.
            lines += [.heading("")] + last
        }
        return lines
    }

    private func updateStatus(for snapshot: Snapshot) {
        statusLabel.textColor = .tertiaryLabelColor
        statusLabel.toolTip = nil
        // There is one line, and which of the things there are to say goes in it is the
        // core's to say.
        switch snapshot.status {
        case .busy:
            statusLabel.stringValue = snapshot.activity.label ?? ""
        case .problem:
            statusLabel.stringValue = snapshot.problem?.summary ?? ""
            statusLabel.textColor = .systemRed
            statusLabel.toolTip = snapshot.problem?.detail
        case .synced:
            let when = snapshot.lastSync.map(Self.syncTime.string(from:)) ?? ""
            statusLabel.stringValue = String(localized: "Synced \(when)")
        case .nothing:
            statusLabel.stringValue = ""
        }
    }

    /// "Today at 14:05", "Yesterday at 09:30", and a date for anything older.
    private static let syncTime: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        return formatter
    }()

    /// The names of the places listed, in order, for the tests to read.
    var placeLabels: [String] {
        lines.compactMap { line in
            if case .place(let place) = line { place.label } else { nil }
        }
    }

    /// Chooses the place with this label, as a click on it does. Returns whether there is one.
    @discardableResult
    func choosePlace(labelled label: String) -> Bool {
        let index = lines.firstIndex { line in
            if case .place(let place) = line { place.label == label } else { false }
        }
        guard let index, tableView.isEnabled else { return false }
        tableView.selectRowIndexes([index], byExtendingSelection: false)
        return true
    }

    // MARK: The table

    func numberOfRows(in tableView: NSTableView) -> Int {
        lines.count
    }

    func tableView(_ tableView: NSTableView, isGroupRow row: Int) -> Bool {
        if case .heading = lines[row] { true } else { false }
    }

    func tableView(_ tableView: NSTableView, shouldSelectRow row: Int) -> Bool {
        if case .place = lines[row] { true } else { false }
    }

    func tableView(_ tableView: NSTableView, heightOfRow row: Int) -> CGFloat {
        switch lines[row] {
        case .heading(let title): title.isEmpty ? 10 : 24
        case .place: 28
        }
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int)
        -> NSView?
    {
        switch lines[row] {
        case .heading(let title):
            let identifier = NSUserInterfaceItemIdentifier("Heading")
            let cell =
                tableView.makeView(withIdentifier: identifier, owner: self) as? NSTableCellView
                ?? {
                    let cell = NSTableCellView()
                    cell.identifier = identifier
                    let label = NSTextField(labelWithString: "")
                    label.translatesAutoresizingMaskIntoConstraints = false
                    cell.addSubview(label)
                    cell.textField = label
                    NSLayoutConstraint.activate([
                        label.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                        label.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                    ])
                    return cell
                }()
            cell.textField?.stringValue = title
            return cell
        case .place(let place):
            let identifier = NSUserInterfaceItemIdentifier("Place")
            let cell =
                tableView.makeView(withIdentifier: identifier, owner: self) as? PlaceCellView
                ?? PlaceCellView(identifier: identifier)
            cell.show(place)
            return cell
        }
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard !isApplyingSnapshot else { return }
        let row = tableView.selectedRow
        if lines.indices.contains(row), case .place(let place) = lines[row] {
            core.setScope(place.scope)
        }
    }

    // MARK: Folders

    /// What can be done with the line that was clicked: a folder is renamed or deleted, and a
    /// new one can be made from anywhere.
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let snapshot = core.snapshot
        // A folder is made, renamed and deleted where the core says one can be made: in a
        // vault that can be changed, with nothing else going on.
        guard snapshot.can.contains(.newFolder) else { return }
        let row = tableView.clickedRow
        if lines.indices.contains(row), case .place(let place) = lines[row],
            case .folder(let name) = place.scope
        {
            let rename = menu.addItem(
                withTitle: String(localized: "Rename…"), action: #selector(renameClicked(_:)),
                keyEquivalent: "")
            rename.target = self
            rename.representedObject = name
            let delete = menu.addItem(
                withTitle: String(localized: "Delete…"), action: #selector(deleteClicked(_:)),
                keyEquivalent: "")
            delete.target = self
            delete.representedObject = name
            menu.addItem(.separator())
        }
        menu.addItem(
            withTitle: String(localized: "New Folder…"),
            action: #selector(AppDelegate.newFolder(_:)), keyEquivalent: "")
    }

    @objc private func renameClicked(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String {
            askToRename(folder: name)
        }
    }

    @objc private func deleteClicked(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String {
            askToDelete(folder: name)
        }
    }

    /// Asks what a new folder is to be called, and makes it.
    func askForNewFolder() {
        guard let window = view.window else { return }
        let alert = NSAlert.folderNamePrompt(renaming: nil)
        alert.beginSheetModal(for: window) { [core] response in
            let name = (alert.accessoryView as? NSTextField)?.stringValue ?? ""
            if response == .alertFirstButtonReturn {
                core.createFolder(named: name)
            }
        }
    }

    /// Asks what a folder is to be called from now on, and renames it.
    func askToRename(folder name: String) {
        guard let window = view.window else { return }
        let alert = NSAlert.folderNamePrompt(renaming: name)
        alert.beginSheetModal(for: window) { [core] response in
            let newName = (alert.accessoryView as? NSTextField)?.stringValue ?? ""
            if response == .alertFirstButtonReturn, newName != name {
                core.renameFolder(name, to: newName)
            }
        }
    }

    /// A folder goes without what is in it, which is said before it does.
    func askToDelete(folder name: String) {
        guard let window = view.window else { return }
        let alert = NSAlert.deleteFolderConfirmation(folderName: name)
        alert.beginSheetModal(for: window) { [core] response in
            if response == .alertFirstButtonReturn {
                core.deleteFolder(name)
            }
        }
    }
}

/// One place in the sidebar: its symbol, its name, and how many items it has.
private final class PlaceCellView: NSTableCellView {
    private let icon = NSImageView()
    private let nameLabel = NSTextField(labelWithString: "")
    private let countLabel = NSTextField(labelWithString: "")

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        icon.setContentHuggingPriority(.required, for: .horizontal)
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        countLabel.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        countLabel.textColor = .tertiaryLabelColor
        countLabel.setContentHuggingPriority(.required, for: .horizontal)
        countLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

        let line = row([icon, nameLabel, spacer(), countLabel], spacing: 6)
        line.alignment = .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            icon.widthAnchor.constraint(equalToConstant: 20),
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            line.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -4),
            line.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
        imageView = icon
        textField = nameLabel
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    func show(_ place: Place) {
        let label = place.label
        icon.image = place.scope.mark.image(label)
        nameLabel.stringValue = label
        // Nothing is said about a place with nothing in it.
        countLabel.stringValue = place.count > 0 ? "\(place.count)" : ""
        setAccessibilityLabel(
            place.count > 0 ? String(localized: "\(label), \(place.count) items") : label)
    }
}
