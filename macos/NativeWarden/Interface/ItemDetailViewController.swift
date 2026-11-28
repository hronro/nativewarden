import AppKit

/// The selected item: its name, what can be done with it, and its fields, each with what
/// can be done with that.
///
/// The snapshot holds no secrets. A concealed field shows dots until the user asks to see it,
/// and its value is fetched from the core at that moment, as it is when the user copies it.
final class ItemDetailViewController: NSViewController {
    private let core: Core
    /// Where copied values go.
    private let clipboard: Clipboard

    private let scrollView = NSScrollView()
    private let content = NSStackView()
    private let placeholder = NSTextField(labelWithString: String(localized: "No Item Selected"))

    private var shownDetailRevision: UInt64?
    private var shownItemID: String?
    /// The positions of the concealed fields the user has asked to see.
    private var revealedFields: Set<Int> = []
    private var fieldRows: [FieldRowView] = []
    /// The buttons in the header, which come and go with the item and are available or not
    /// with what the core is doing.
    private var changeButtons: [NSButton] = []
    private var otherButtons: [NSButton] = []

    /// Ticks once a second while a verification code is on screen.
    private var codeTimer: Timer?
    private var codeExpiry: Date?

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        self.clipboard = clipboard
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func loadView() {
        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 0
        content.edgeInsets = NSEdgeInsets(top: 20, left: 24, bottom: 24, right: 24)
        content.translatesAutoresizingMaskIntoConstraints = false

        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(content)
        content.pinEdges(to: document)

        scrollView.documentView = document
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.named("vault.detail")

        placeholder.textColor = .secondaryLabelColor
        placeholder.font = .preferredFont(forTextStyle: .title3)
        placeholder.translatesAutoresizingMaskIntoConstraints = false
        placeholder.named("vault.noSelection")

        let container = NSView()
        container.addSubview(scrollView)
        container.addSubview(placeholder)
        scrollView.pinEdges(to: container)
        NSLayoutConstraint.activate([
            // The content is as wide as the pane and as tall as it needs to be.
            document.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
            document.trailingAnchor.constraint(equalTo: scrollView.contentView.trailingAnchor),
            document.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
            placeholder.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            placeholder.centerYAnchor.constraint(equalTo: container.centerYAnchor),
        ])
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        stopCodeTimer()
    }

    // MARK: What the core says

    @objc private func coreDidChange() {
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        if shownDetailRevision != snapshot.detailRevision {
            shownDetailRevision = snapshot.detailRevision

            // Another item, or none, or this one changed: whatever was revealed is concealed
            // again. A field is known by its position, and after a change the position may
            // be another field's.
            let detail = snapshot.detail
            shownItemID = detail?.id
            revealedFields = []
            rebuild(for: detail)
        }

        // One thing at a time, and nothing that would add to a vault that is only read.
        let isFree = snapshot.activity == .idle && snapshot.editing == nil
        for button in changeButtons {
            button.isEnabled = isFree && snapshot.canChange
        }
        for button in otherButtons {
            button.isEnabled = isFree
        }
    }

    private func rebuild(for detail: ItemDetail?) {
        stopCodeTimer()
        for view in content.arrangedSubviews {
            content.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        fieldRows = []
        changeButtons = []
        otherButtons = []
        placeholder.isHidden = detail != nil
        scrollView.isHidden = detail == nil
        guard let detail else { return }

        let header = header(for: detail)
        content.addArrangedSubview(header)
        content.setCustomSpacing(16, after: header)

        for (index, field) in detail.fields.enumerated() {
            let row = FieldRowView(field: field, index: index, owner: self)
            fieldRows.append(row)
            content.addArrangedSubview(row)
            row.widthAnchor.constraint(
                equalTo: content.widthAnchor, constant: -(content.edgeInsets.left + content.edgeInsets.right)
            ).isActive = true
            showValue(of: row)
        }
        if detail.fields.contains(where: { $0.role == .totp }) {
            startCodeTimer()
        }
    }

    private func header(for detail: ItemDetail) -> NSView {
        let icon = NSImageView()
        icon.image = detail.kind.symbol
        icon.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 26, weight: .regular)
        icon.contentTintColor = .controlAccentColor
        icon.setContentHuggingPriority(.required, for: .horizontal)

        let name = NSTextField(labelWithString: detail.name)
        name.font = .preferredFont(forTextStyle: .title1)
        name.lineBreakMode = .byTruncatingTail
        name.isSelectable = true
        name.named("detail.name")

        var places: [String] = []
        if let folder = detail.folder { places.append(folder) }
        if let organization = detail.organization { places.append(organization) }
        if detail.isTrashed { places.append(String(localized: "In Trash")) }
        let place = NSTextField(
            labelWithString: ([detail.kind.label] + places).joined(separator: " · "))
        place.textColor = .secondaryLabelColor
        place.lineBreakMode = .byTruncatingTail
        place.named("detail.place")

        let text = NSStackView(views: [name, place])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 2

        // What can be done with the item. In the trash that is to take it out again or to
        // delete it; anywhere else, to mark it, throw it away or change it.
        var buttons: [NSButton] = []
        if detail.isTrashed {
            let restore = NSButton(
                title: String(localized: "Restore"), target: self, action: #selector(restore))
            restore.named("detail.restore")
            let delete = NSButton(
                title: String(localized: "Delete…"), target: self, action: #selector(askToDelete))
            delete.hasDestructiveAction = true
            delete.named("detail.delete")
            buttons = [restore, delete]
            otherButtons = buttons
        } else {
            let marking =
                detail.isFavorite
                ? String(localized: "Remove from Favorites") : String(localized: "Add to Favorites")
            let favorite = NSButton.symbol(
                detail.isFavorite ? .favorite : .notFavorite, described: marking, target: self,
                action: #selector(toggleFavorite))
            favorite.contentTintColor = detail.isFavorite ? .systemYellow : .secondaryLabelColor
            favorite.named("detail.favorite")
            let trash = NSButton.symbol(
                .trash, described: String(localized: "Move to Trash"), target: self,
                action: #selector(moveToTrash))
            trash.named("detail.trash")
            let edit = NSButton(
                title: String(localized: "Edit"), target: self, action: #selector(edit))
            edit.named("detail.edit")
            buttons = [favorite, trash, edit]
            changeButtons = [favorite, edit]
            otherButtons = [trash]
        }
        for button in buttons {
            if button.isBordered {
                button.bezelStyle = .rounded
            }
            button.setContentHuggingPriority(.required, for: .horizontal)
        }

        let line = row([icon, text, spacer()] + buttons, spacing: 12)
        line.alignment = .centerY
        return line
    }

    // MARK: The item as a whole

    @objc private func edit() {
        core.editSelected()
    }

    /// Marks the item as a favourite, or no longer one.
    @objc func toggleFavorite() {
        guard let detail = core.snapshot.detail else { return }
        core.setFavorite(!detail.isFavorite)
    }

    @objc private func moveToTrash() {
        core.trashSelected()
    }

    @objc private func restore() {
        core.restoreSelected()
    }

    /// Deleting cannot be undone, so it is asked about first.
    @objc func askToDelete() {
        guard let detail = core.snapshot.detail, detail.isTrashed, let window = view.window
        else { return }
        let alert = NSAlert.deleteConfirmation(itemName: detail.name)
        alert.beginSheetModal(for: window) { [core] response in
            if response == .alertFirstButtonReturn {
                core.deleteSelected()
            }
        }
    }

    // MARK: A field's value

    /// Puts into a row what its field should show right now.
    private func showValue(of row: FieldRowView) {
        let field = row.field
        if field.role == .totp {
            showCode(in: row)
        } else if !field.isConcealed {
            row.show(value: field.value ?? "", isRevealed: true)
        } else if revealedFields.contains(row.index), let itemID = shownItemID,
            let value = core.reveal(itemID: itemID, field: row.index)
        {
            row.show(value: value, isRevealed: true)
        } else {
            revealedFields.remove(row.index)
            row.show(value: String(repeating: "•", count: 10), isRevealed: false)
        }
    }

    fileprivate func toggleReveal(of row: FieldRowView) {
        if revealedFields.contains(row.index) {
            revealedFields.remove(row.index)
        } else {
            revealedFields.insert(row.index)
        }
        showValue(of: row)
    }

    fileprivate func copyValue(of row: FieldRowView) {
        guard let itemID = shownItemID else { return }
        let value: String?
        if row.field.role == .totp {
            value = core.authenticatorCode(itemID: itemID)?.code
        } else if row.field.isConcealed {
            value = core.reveal(itemID: itemID, field: row.index)
        } else {
            value = row.field.value
        }
        guard let value else { return }
        clipboard.copy(value, isSecret: row.field.isConcealed)
        row.confirmCopied()
    }

    fileprivate func openAddress(of row: FieldRowView) {
        if let address = row.field.value.flatMap(Self.webAddress) {
            NSWorkspace.shared.open(address)
        }
    }

    /// Copies the first field with this role, as the menu commands do. Returns whether there
    /// was one.
    @discardableResult
    func copyField(withRole role: FieldRole) -> Bool {
        guard let row = fieldRows.first(where: { $0.field.role == role }) else { return false }
        copyValue(of: row)
        return true
    }

    /// Whether the item on screen has a field with this role, for enabling menu commands.
    func hasField(withRole role: FieldRole) -> Bool {
        core.snapshot.detail?.fields.contains { $0.role == role } ?? false
    }

    /// The address as something a browser can open, or `nil` if it is not a web address.
    /// Only `http` and `https` are opened: an item's address is data from the vault, and
    /// could name any scheme a program on this Mac has registered.
    static func webAddress(_ text: String) -> URL? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
            scheme == "http" || scheme == "https", url.host != nil
        else { return nil }
        return url
    }

    // MARK: Verification codes

    /// Shows the current code. Asking the core for it does not count as use of the vault, so
    /// doing it every half minute does not keep an unattended vault open.
    private func showCode(in row: FieldRowView) {
        guard let itemID = shownItemID, let code = core.authenticatorCode(itemID: itemID) else {
            row.show(value: "", isRevealed: true)
            codeExpiry = nil
            return
        }
        codeExpiry = Date().addingTimeInterval(TimeInterval(code.secondsLeft))
        row.show(value: Self.grouped(code.code), isRevealed: true)
        row.show(secondsLeft: code.secondsLeft)
    }

    /// A code with a space in the middle, as authenticator apps show it.
    static func grouped(_ code: String) -> String {
        guard code.count > 4, code.count.isMultiple(of: 2) else { return code }
        let half = code.index(code.startIndex, offsetBy: code.count / 2)
        return code[..<half] + " " + code[half...]
    }

    private func startCodeTimer() {
        codeTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] timer in
            // A screen that has gone away takes its timer with it.
            guard let self else { return timer.invalidate() }
            MainActor.assumeIsolated {
                self.codeTimerFired()
            }
        }
    }

    private func stopCodeTimer() {
        codeTimer?.invalidate()
        codeTimer = nil
    }

    private func codeTimerFired() {
        for row in fieldRows where row.field.role == .totp {
            let secondsLeft = codeExpiry.map { Int($0.timeIntervalSinceNow.rounded(.up)) } ?? 0
            if secondsLeft > 0 {
                row.show(secondsLeft: secondsLeft)
            } else {
                showCode(in: row)
            }
        }
    }
}

/// One field of an item: its caption, its value, and buttons for what can be done with it.
final class FieldRowView: NSView {
    let field: ItemField
    /// The field's position among the item's fields, which is how the core knows it.
    let index: Int

    private weak var owner: ItemDetailViewController?
    private let valueLabel: NSTextField
    private let countdown = NSTextField(labelWithString: "")
    private var revealButton: NSButton?
    private var copyButton: NSButton?

    fileprivate init(field: ItemField, index: Int, owner: ItemDetailViewController) {
        self.field = field
        self.index = index
        self.owner = owner
        valueLabel =
            field.role == .notes
            ? NSTextField(wrappingLabelWithString: "") : NSTextField(labelWithString: "")
        super.init(frame: .zero)

        let title = field.role == .custom && !field.label.isEmpty ? field.label : field.role.label
        let caption = NSTextField.caption(title)

        valueLabel.isSelectable = true
        valueLabel.lineBreakMode = field.role == .notes ? .byWordWrapping : .byTruncatingMiddle
        valueLabel.font =
            field.role.prefersFixedWidth || field.isConcealed
            ? .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
            : .preferredFont(forTextStyle: .body)
        valueLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        valueLabel.setAccessibilityLabel(title)
        valueLabel.named("field.\(index).value")

        countdown.font = .monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
        countdown.textColor = .secondaryLabelColor
        countdown.isHidden = true
        countdown.named("field.\(index).countdown")

        var buttons: [NSView] = [countdown]
        if field.isConcealed && field.role != .totp {
            let button = NSButton.symbol(
                .show, described: String(localized: "Show"), target: self,
                action: #selector(toggleReveal))
            button.named("field.\(index).reveal")
            revealButton = button
            buttons.append(button)
        }
        if field.role == .uri, field.value.flatMap(ItemDetailViewController.webAddress) != nil {
            let button = NSButton.symbol(
                .openInBrowser, described: String(localized: "Open in Browser"), target: self,
                action: #selector(openAddress))
            button.named("field.\(index).open")
            buttons.append(button)
        }
        let copy = NSButton.symbol(
            .copy, described: String(localized: "Copy"), target: self,
            action: #selector(copyValue))
        copy.named("field.\(index).copy")
        copyButton = copy
        buttons.append(copy)
        for button in buttons {
            button.setContentHuggingPriority(.required, for: .horizontal)
        }

        let text = NSStackView(views: [caption, valueLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 3

        let line = row([text, spacer()] + buttons, spacing: 6)
        line.alignment = .centerY
        let separator = NSBox()
        separator.boxType = .separator

        addSubview(line)
        addSubview(separator)
        line.translatesAutoresizingMaskIntoConstraints = false
        separator.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: leadingAnchor),
            line.trailingAnchor.constraint(equalTo: trailingAnchor),
            line.topAnchor.constraint(equalTo: topAnchor, constant: 10),
            separator.topAnchor.constraint(equalTo: line.bottomAnchor, constant: 10),
            separator.leadingAnchor.constraint(equalTo: leadingAnchor),
            separator.trailingAnchor.constraint(equalTo: trailingAnchor),
            separator.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
        named("field.\(index)")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    /// Shows a value, or the dots that stand for one. `isRevealed` sets what the eye offers.
    fileprivate func show(value: String, isRevealed: Bool) {
        valueLabel.stringValue = value
        // What stands in for a secret is not worth selecting or reading out.
        valueLabel.isSelectable = isRevealed
        guard let revealButton else { return }
        let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
        revealButton.image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
        revealButton.toolTip = description
        revealButton.setAccessibilityLabel(description)
    }

    /// Shows how long the verification code on this row stays valid.
    fileprivate func show(secondsLeft: Int) {
        countdown.stringValue = String(localized: "\(secondsLeft) s")
        countdown.textColor = secondsLeft <= 5 ? .systemRed : .secondaryLabelColor
        countdown.isHidden = false
    }

    /// Turns the copy button into a tick for a moment.
    fileprivate func confirmCopied() {
        guard let copyButton else { return }
        copyButton.image = Symbol.copied.image(String(localized: "Copied"))
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak copyButton] in
            copyButton?.image = Symbol.copy.image(String(localized: "Copy"))
        }
    }

    @objc private func toggleReveal() {
        owner?.toggleReveal(of: self)
    }

    @objc private func copyValue() {
        owner?.copyValue(of: self)
    }

    @objc private func openAddress() {
        owner?.openAddress(of: self)
    }
}
