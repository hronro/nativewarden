import AppKit

/// The list of items: which part of the vault it shows, and the items in it that match the
/// search. Choosing one selects it in the core.
final class ItemListViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate {
    private let core: Core

    /// Chooses which part of the vault is listed.
    private let scopeButton = NSPopUpButton()
    private let tableView = NSTableView()
    private let emptyLabel = NSTextField.paragraph()
    /// Under the list: when the vault was last fetched, that it is being fetched, or why
    /// fetching it failed.
    private let statusLabel = NSTextField(labelWithString: "")

    private var rows: [ItemRow] = []
    private var shownItemsRevision: UInt64?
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
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("item"))
        column.resizingMask = .autoresizingMask
        tableView.addTableColumn(column)
        tableView.headerView = nil
        tableView.style = .inset
        tableView.rowHeight = 44
        tableView.allowsEmptySelection = true
        tableView.allowsMultipleSelection = false
        tableView.dataSource = self
        tableView.delegate = self
        tableView.setAccessibilityLabel(String(localized: "Items"))
        tableView.named("vault.list")

        scopeButton.addItems(withTitles: Scope.allCases.map(\.label))
        scopeButton.isBordered = false
        scopeButton.font = .preferredFont(forTextStyle: .headline)
        scopeButton.target = self
        scopeButton.action = #selector(scopeChosen)
        scopeButton.setAccessibilityLabel(String(localized: "Show"))
        scopeButton.named("vault.scope")
        scopeButton.translatesAutoresizingMaskIntoConstraints = false

        let scrollView = NSScrollView()
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false

        emptyLabel.alignment = .center
        emptyLabel.textColor = .secondaryLabelColor
        emptyLabel.named("vault.empty")
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false

        statusLabel.font = .preferredFont(forTextStyle: .subheadline)
        statusLabel.lineBreakMode = .byTruncatingTail
        statusLabel.alignment = .center
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        statusLabel.named("vault.status")
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        let separator = NSBox()
        separator.boxType = .separator
        separator.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView()
        container.addSubview(scopeButton)
        container.addSubview(scrollView)
        container.addSubview(emptyLabel)
        container.addSubview(separator)
        container.addSubview(statusLabel)
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            scopeButton.topAnchor.constraint(
                equalTo: container.safeAreaLayoutGuide.topAnchor, constant: 8),
            scopeButton.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 12),
            scopeButton.trailingAnchor.constraint(
                lessThanOrEqualTo: container.trailingAnchor, constant: -12),
            scrollView.topAnchor.constraint(equalTo: scopeButton.bottomAnchor, constant: 6),
            scrollView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: separator.topAnchor),
            separator.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            separator.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            statusLabel.topAnchor.constraint(equalTo: separator.bottomAnchor, constant: 6),
            statusLabel.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 10),
            statusLabel.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -10),
            statusLabel.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -6),
            emptyLabel.centerYAnchor.constraint(equalTo: container.centerYAnchor),
            emptyLabel.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            emptyLabel.trailingAnchor.constraint(
                equalTo: container.trailingAnchor, constant: -16),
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

    @objc private func scopeChosen() {
        let index = scopeButton.indexOfSelectedItem
        if Scope.allCases.indices.contains(index) {
            core.setScope(Scope.allCases[index])
        }
    }

    private func update() {
        let snapshot = core.snapshot
        isApplyingSnapshot = true
        defer { isApplyingSnapshot = false }

        // Which part of the vault is showing is the core's to say, and while the editor is
        // open neither that nor the selection is to change.
        scopeButton.selectItem(at: Scope.allCases.firstIndex(of: snapshot.scope) ?? 0)
        scopeButton.isEnabled = snapshot.editing == nil
        tableView.isEnabled = snapshot.editing == nil

        if shownItemsRevision != snapshot.itemsRevision {
            shownItemsRevision = snapshot.itemsRevision
            rows = snapshot.items
            tableView.reloadData()
        }

        // The core knows which item is selected; the table follows.
        let selected = snapshot.detail.flatMap { detail in
            rows.firstIndex { $0.id == detail.id }
        }
        if let selected {
            if tableView.selectedRow != selected {
                tableView.selectRowIndexes([selected], byExtendingSelection: false)
            }
        } else if tableView.selectedRow >= 0 {
            tableView.deselectAll(nil)
        }

        if rows.isEmpty {
            let search = snapshot.search.trimmingCharacters(in: .whitespaces)
            emptyLabel.stringValue =
                search.isEmpty
                ? snapshot.scope.emptyLabel
                : String(localized: "No Results for “\(search)”")
        }
        emptyLabel.isHidden = !rows.isEmpty
        updateStatus(for: snapshot)
    }

    private func updateStatus(for snapshot: Snapshot) {
        if snapshot.activity == .syncing || snapshot.activity == .saving {
            statusLabel.stringValue =
                snapshot.activity == .syncing
                ? String(localized: "Syncing…") : String(localized: "Saving…")
            statusLabel.textColor = .secondaryLabelColor
            statusLabel.toolTip = nil
        } else if let problem = snapshot.problem, snapshot.editing == nil {
            // A problem with what is being edited is the editor's to show.
            statusLabel.stringValue = problem.summary
            statusLabel.textColor = .systemRed
            statusLabel.toolTip = problem.detail
        } else if let lastSync = snapshot.lastSync {
            let when = Self.syncTime.string(from: lastSync)
            statusLabel.stringValue = String(localized: "Synced \(when)")
            statusLabel.textColor = .secondaryLabelColor
            statusLabel.toolTip = nil
        } else {
            statusLabel.stringValue = ""
            statusLabel.toolTip = nil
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

    // MARK: The table

    func numberOfRows(in tableView: NSTableView) -> Int {
        rows.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int)
        -> NSView?
    {
        let identifier = NSUserInterfaceItemIdentifier("ItemCell")
        let cell =
            tableView.makeView(withIdentifier: identifier, owner: self) as? ItemCellView
            ?? ItemCellView(identifier: identifier)
        cell.show(rows[row])
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard !isApplyingSnapshot else { return }
        let row = tableView.selectedRow
        core.select(itemID: rows.indices.contains(row) ? rows[row].id : nil)
    }
}

/// One line of the list: a symbol for the kind of item, its name, and a second line.
private final class ItemCellView: NSTableCellView {
    private let icon = NSImageView()
    private let nameLabel = NSTextField(labelWithString: "")
    private let subtitleLabel = NSTextField(labelWithString: "")
    private let star = NSImageView()

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        icon.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 16, weight: .regular)
        icon.contentTintColor = .secondaryLabelColor
        icon.setContentHuggingPriority(.required, for: .horizontal)
        nameLabel.lineBreakMode = .byTruncatingTail
        subtitleLabel.lineBreakMode = .byTruncatingTail
        subtitleLabel.font = .preferredFont(forTextStyle: .subheadline)
        subtitleLabel.textColor = .secondaryLabelColor
        star.image = Symbol.favorite.image(String(localized: "Favorite"))
        star.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 10, weight: .regular)
        star.contentTintColor = .systemYellow
        star.setContentHuggingPriority(.required, for: .horizontal)

        let text = NSStackView(views: [nameLabel, subtitleLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 1
        text.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let line = row([icon, text, spacer(), star], spacing: 8)
        line.alignment = .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            icon.widthAnchor.constraint(equalToConstant: 22),
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 4),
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

    func show(_ item: ItemRow) {
        icon.image = item.kind.symbol
        nameLabel.stringValue = item.name
        subtitleLabel.stringValue = item.subtitle
        subtitleLabel.isHidden = item.subtitle.isEmpty
        star.isHidden = !item.isFavorite
    }
}
