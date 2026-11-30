import AppKit

/// The selected item: its name, what can be done with it, and its fields in groups, each
/// field with what can be done with that.
///
/// The snapshot holds no secrets. A concealed field shows dots until the user asks to see it,
/// and its value is fetched from the core at that moment, as it is when the user copies it.
final class ItemDetailViewController: NSViewController {
    private let core: Core
    /// Where copied values go.
    private let clipboard: Clipboard
    private let icons: IconStore

    private let scrollView = NSScrollView()
    private let content = NSStackView()
    private let emptyView = EmptyStateView(named: "vault.noSelection")

    private var shownDetailRevision: UInt64?
    private var shownIconsRevision: UInt64?
    private var shownItemID: String?
    /// The positions of the concealed fields the user has asked to see.
    private var revealedFields: Set<Int> = []
    private var fieldRows: [FieldRowView] = []
    private var historyRows: [PastPasswordRowView] = []
    private var headerTile: IconTile?
    /// The buttons that come and go with the item and are available or not with what the
    /// core is doing.
    /// The buttons that carry out a command, each with the command it is for: whether one
    /// can be pressed is the core's to say, by that name.
    private var commandButtons: [(button: NSButton, command: Command)] = []

    /// Ticks once a second while a verification code is on screen.
    private var codeTimer: Timer?
    private var codeExpiry: Date?
    private var codePeriod = 30

    /// What was wanted of an item that asks for the master password first, to be done once
    /// the core has been given it, and the item it was wanted of.
    private var afterPassword: (itemID: String, action: () -> Void)?
    /// Takes back the question that is on screen, while one is.
    private var withdrawPasswordQuestion: (() -> Void)?

    /// Asks for the master password: the item's name, whether the last answer was wrong,
    /// the window to ask in, and what to call with the answer. It returns the way to take
    /// the question back, which answers it with nothing. The tests answer for themselves.
    var askForPassword: (String, Bool, NSWindow, @escaping (String?) -> Void) -> () -> Void = {
        name, wasWrong, window, answer in
        let alert = NSAlert.masterPasswordPrompt(itemName: name, wasWrong: wasWrong)
        alert.beginSheetModal(for: window) { response in
            let typed = (alert.accessoryView as? NSTextField)?.stringValue
            answer(response == .alertFirstButtonReturn ? typed : nil)
        }
        return { [weak window] in window?.endSheet(alert.window, returnCode: .cancel) }
    }

    /// Asks where a file is to be saved: the name to suggest, the window to ask in, and what
    /// to call with the answer. The tests answer for themselves.
    var chooseDestination: (String, NSWindow, @escaping (URL?) -> Void) -> Void = {
        name, window, answer in
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    /// Asks which file is to be attached: the window to ask in, and what to call with the
    /// answer. The tests answer for themselves.
    var chooseFileToAttach: (NSWindow, @escaping (URL?) -> Void) -> Void = { window, answer in
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = String(localized: "Attach")
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    /// Asks whether an attachment is really to be removed: its name, the window to ask in,
    /// and what to call with the answer. The tests answer for themselves.
    var confirmRemovingAttachment: (String, NSWindow, @escaping (Bool) -> Void) -> Void = {
        name, window, answer in
        let alert = NSAlert()
        alert.messageText = String(localized: "Remove “\(name)” from this item?")
        alert.informativeText = String(
            localized: "The file is deleted from your vault. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Remove"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        alert.buttons.first?.hasDestructiveAction = true
        alert.beginSheetModal(for: window) { response in
            answer(response == .alertFirstButtonReturn)
        }
    }

    /// Asks where the public half of an SSH key is to be saved, which is where `ssh` looks
    /// for such files unless it is told otherwise: the name to suggest, the window to ask
    /// in, and what to call with the answer. The tests answer for themselves.
    var choosePublicKeyDestination: (String, NSWindow, @escaping (URL?) -> Void) -> Void = {
        name, window, answer in
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        // The folder's name begins with a dot, which a panel leaves out unless it is told.
        panel.showsHiddenFiles = true
        let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        if FileManager.default.fileExists(atPath: folder.path) {
            panel.directoryURL = folder
        }
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    init(core: Core, clipboard: Clipboard, icons: IconStore) {
        self.core = core
        self.clipboard = clipboard
        self.icons = icons
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func loadView() {
        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 8
        content.translatesAutoresizingMaskIntoConstraints = false

        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(content)

        scrollView.documentView = document
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.named("vault.detail")

        // A file dropped on an item is attached to it.
        let container = FileDropView()
        container.accepts = { [weak self] in self?.canAttach ?? false }
        container.dropped = { [weak self] file in self?.core.attachFile(at: file) }
        container.addSubview(scrollView)
        container.addSubview(emptyView)
        scrollView.pinEdges(to: container)
        emptyView.pinEdges(to: container)
        emptyView.show(
            .nothingSelected, title: String(localized: "No Item Selected"),
            message: String(localized: "Choose an item to see what is in it."))

        NSLayoutConstraint.activate(
            [
                document.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
                document.trailingAnchor.constraint(
                    equalTo: scrollView.contentView.trailingAnchor),
                document.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
                content.topAnchor.constraint(equalTo: document.topAnchor, constant: 22),
                content.bottomAnchor.constraint(equalTo: document.bottomAnchor, constant: -24),
            ]
                // The fields keep to a column in the middle of the pane, however wide that is.
                + content.columnConstraints(
                    in: document, margin: Metrics.margin, upTo: Metrics.contentWidth))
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
            shownIconsRevision = snapshot.iconsRevision

            // Another item, or none, or this one changed: whatever was revealed is concealed
            // again. A field is known by its position, and after a change the position may
            // be another field's.
            let detail = snapshot.detail
            let isAnotherItem = shownItemID != detail?.id
            shownItemID = detail?.id
            revealedFields = []
            rebuild(for: detail)
            if isAnotherItem {
                scrollView.documentView?.scroll(.zero)
            }
        } else if shownIconsRevision != snapshot.iconsRevision {
            shownIconsRevision = snapshot.iconsRevision
            if let detail = snapshot.detail {
                headerTile?.show(kind: detail.kind, icon: icons.image(forHost: detail.icon))
            }
        }

        followPasswordAsk(snapshot)

        // Whether each can be done just now, the core says.
        for (button, command) in commandButtons {
            button.isEnabled = snapshot.can.contains(command)
        }
    }

    private func rebuild(for detail: ItemDetail?) {
        stopCodeTimer()
        for view in content.arrangedSubviews {
            content.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        fieldRows = []
        historyRows = []
        commandButtons = []
        headerTile = nil
        emptyView.isHidden = detail != nil
        scrollView.isHidden = detail == nil
        guard let detail else { return }

        let header = header(for: detail)
        add(header)
        content.setCustomSpacing(20, after: header)

        // Fields that follow one another under the same heading share a box.
        var group: (title: String?, card: CardView)?
        for (index, field) in detail.fields.enumerated() {
            let title = field.role.groupTitle
            if group == nil || group?.title != title {
                if let finished = group?.card {
                    content.setCustomSpacing(18, after: finished)
                }
                if let title {
                    add(NSTextField.heading(title), indented: true)
                }
                let card = CardView()
                add(card)
                group = (title, card)
            }
            let row = FieldRowView(field: field, index: index, owner: self)
            fieldRows.append(row)
            group?.card.add(row)
            showValue(of: row)
        }
        if let last = group?.card {
            content.setCustomSpacing(18, after: last)
        }

        if core.snapshot.offers.contains(.setUpSsh) {
            add(NSTextField.heading(String(localized: "With ssh")), indented: true)
            let card = sshSetupCard()
            add(card)
            content.setCustomSpacing(18, after: card)
        }

        if !detail.pastPasswords.isEmpty {
            add(NSTextField.heading(String(localized: "Earlier Passwords")), indented: true)
            let card = CardView()
            for (index, replaced) in detail.pastPasswords.enumerated() {
                let row = PastPasswordRowView(replaced: replaced, index: index, owner: self)
                historyRows.append(row)
                card.add(row)
            }
            add(card)
            content.setCustomSpacing(18, after: card)
        }

        if !detail.attachments.isEmpty {
            add(NSTextField.heading(String(localized: "Attachments")), indented: true)
            let card = CardView()
            for (index, attachment) in detail.attachments.enumerated() {
                let row = AttachmentRowView(
                    attachment: attachment, index: index, owner: self,
                    canBeRemoved: core.snapshot.offers.contains(.removeAttachment))
                commandButtons.append((row.saveButton, .saveAttachment))
                if let remove = row.removeButton {
                    commandButtons.append((remove, .removeAttachment))
                }
                card.add(row)
            }
            add(card)
            content.setCustomSpacing(18, after: card)
        }

        if let dates = Self.dates(of: detail) {
            let footnote = NSTextField.footnote(dates)
            footnote.alignment = .center
            footnote.named("detail.dates")
            add(footnote)
        }
        if detail.fields.contains(where: { $0.role == .totp }) {
            startCodeTimer()
        }
    }

    /// What helps to have `ssh` use this item's key for one server and offer it no other.
    ///
    /// `ssh` offers a server every key an agent lists, one after another, and a server
    /// gives up after a few. It is told which one to use by a file that holds the public
    /// half, which is no secret, and by a few lines in its configuration that are easy to
    /// get wrong. Both are made here.
    private func sshSetupCard() -> CardView {
        let note = NSTextField.paragraph(
            String(
                localized:
                    "To have ssh use this key for one server and offer no other, save the public key and paste the lines into ~/.ssh/config, with the server's name in place of example.com. The private key stays in the vault: the SSH agent, turned on in Settings, signs with it."
            ))
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        let save = NSButton(
            title: String(localized: "Save Public Key…"), target: self,
            action: #selector(saveSshPublicKey))
        save.named("detail.ssh.savePublicKey")
        let copy = NSButton(
            title: String(localized: "Copy Lines for ~/.ssh/config"), target: self,
            action: #selector(copySshConfig))
        copy.named("detail.ssh.copyConfig")
        commandButtons += [(save, .setUpSsh), (copy, .setUpSsh)]

        let body = column([note, row([save, copy, spacer()])], spacing: 8)
        let holder = NSView()
        holder.addSubview(body)
        body.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            body.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            body.trailingAnchor.constraint(
                equalTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            body.topAnchor.constraint(equalTo: holder.topAnchor, constant: 10),
            body.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -10),
        ])
        return CardView(rows: [holder])
    }

    /// Saves the public half of the selected SSH key to a file, for `ssh` to be pointed at.
    @objc func saveSshPublicKey() {
        guard let detail = core.snapshot.detail, let window = view.window,
            let setup = core.sshHostSetup(itemID: detail.id)
        else { return }
        choosePublicKeyDestination(setup.fileName, window) { [weak window] destination in
            guard let destination else { return }
            do {
                try setup.publicKey.write(to: destination, atomically: true, encoding: .utf8)
            } catch {
                window?.presentError(error)
            }
        }
    }

    /// Copies the lines that make `ssh` use the selected SSH key for one server.
    @objc func copySshConfig() {
        guard let detail = core.snapshot.detail,
            let setup = core.sshHostSetup(itemID: detail.id)
        else { return }
        clipboard.copy(setup.config, isSecret: false)
    }

    /// Adds a view under the ones there are, as wide as the column.
    private func add(_ view: NSView, indented: Bool = false) {
        content.addArrangedSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        if indented {
            // A heading starts where the text in the box under it starts.
            let holder = view
            holder.leadingAnchor.constraint(
                equalTo: content.leadingAnchor, constant: Metrics.rowInset
            ).isActive = true
        } else {
            view.widthAnchor.constraint(equalTo: content.widthAnchor).isActive = true
        }
    }

    private func header(for detail: ItemDetail) -> NSView {
        let tile = IconTile(side: 52)
        tile.show(kind: detail.kind, icon: icons.image(forHost: detail.icon))
        headerTile = tile

        let name = NSTextField(labelWithString: detail.name)
        name.font = .systemFont(ofSize: 22, weight: .semibold)
        name.lineBreakMode = .byTruncatingTail
        name.isSelectable = true
        name.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        name.named("detail.name")

        var places: [String] = []
        if let folder = detail.folder { places.append(folder) }
        if let organization = detail.organization { places.append(organization) }
        places += detail.collections
        if detail.isTrashed { places.append(String(localized: "In Trash")) }
        let place = NSTextField(
            labelWithString: ([detail.kind.label] + places).joined(separator: " · "))
        place.textColor = .secondaryLabelColor
        place.lineBreakMode = .byTruncatingTail
        place.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        place.named("detail.place")

        let text = NSStackView(views: [name, place])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 2

        // What can be done with what is showing, each as a button: which of them there
        // are, the core says, and they are laid out in one order whatever is showing. In
        // the trash that leaves taking the item out again and deleting it, for a Send its
        // link, editing and deleting, and anywhere else marking it, attaching to it,
        // throwing it away and changing it.
        let offers = core.snapshot.offers
        var buttons: [NSButton] = []
        func offer(_ command: Command, _ button: () -> NSButton) {
            guard offers.contains(command) else { return }
            let button = button()
            buttons.append(button)
            commandButtons.append((button, command))
        }
        func small(_ button: NSButton) -> NSButton {
            button.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
            return button
        }
        offer(.toggleFavorite) {
            let marking =
                detail.isFavorite
                ? String(localized: "Remove from Favorites") : String(localized: "Add to Favorites")
            let favorite = NSButton.symbol(
                detail.isFavorite ? .favorite : .favorites, described: marking, target: self,
                action: #selector(toggleFavorite))
            favorite.contentTintColor = detail.isFavorite ? .systemYellow : .secondaryLabelColor
            favorite.named("detail.favorite")
            return small(favorite)
        }
        offer(.attachFile) {
            let attach = NSButton.symbol(
                .attachment, described: String(localized: "Attach a File…"), target: self,
                action: #selector(attachFile))
            attach.named("detail.attach")
            return small(attach)
        }
        offer(.moveToTrash) {
            let trash = NSButton.symbol(
                .trash, described: String(localized: "Move to Trash"), target: self,
                action: #selector(moveToTrash))
            trash.named("detail.trash")
            return small(trash)
        }
        offer(.restore) {
            let restore = NSButton(
                title: String(localized: "Restore"), target: self, action: #selector(restore))
            restore.named("detail.restore")
            return restore
        }
        offer(.delete) {
            // In the trash it is one of two things to do, and is spelt out. Beside a
            // Send's own buttons it is the small one at the side.
            let delete: NSButton
            if detail.isTrashed {
                delete = NSButton(
                    title: String(localized: "Delete…"), target: self,
                    action: #selector(askToDelete))
                delete.hasDestructiveAction = true
            } else {
                delete = small(
                    NSButton.symbol(
                        .trash, described: String(localized: "Delete…"), target: self,
                        action: #selector(askToDelete)))
            }
            delete.named("detail.delete")
            return delete
        }
        offer(.copySendLink) {
            // A Send is for handing its link to someone.
            let copy = NSButton(
                title: String(localized: "Copy Link"), target: self, action: #selector(copyLink))
            copy.image = Symbol.link.image(String(localized: "Copy Link"))
            copy.imagePosition = .imageLeading
            copy.named("detail.copyLink")
            return copy
        }
        offer(.edit) {
            let edit = NSButton(
                title: String(localized: "Edit"), target: self, action: #selector(edit))
            edit.named("detail.edit")
            return edit
        }
        for button in buttons {
            if button.isBordered {
                button.bezelStyle = .rounded
            }
            button.setContentHuggingPriority(.required, for: .horizontal)
            button.setContentCompressionResistancePriority(.required, for: .horizontal)
        }

        let line = row([tile, text, spacer()] + buttons, spacing: 12)
        line.setCustomSpacing(14, after: tile)
        line.alignment = .centerY
        return line
    }

    /// When the item was last changed and when it was made, as far as the server said.
    static func dates(of detail: ItemDetail) -> String? {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        var parts: [String] = []
        if let revised = detail.revised {
            parts.append(String(localized: "Modified \(formatter.string(from: revised))"))
        }
        if let created = detail.created {
            parts.append(String(localized: "Created \(formatter.string(from: created))"))
        }
        return parts.isEmpty ? nil : parts.joined(separator: "  ·  ")
    }

    // MARK: The item as a whole

    /// Opens the editor on the item, which shows every secret it has.
    @objc func edit() {
        having(.editor) { [core] in core.editSelected() }
    }

    // MARK: An item that asks for the master password again

    /// Does something with what the item has, once the core says it can be had: at once, or
    /// after the master password, when the item keeps the thing for after that. Which
    /// things those are is the core's to say, so whatever shows, copies or opens something
    /// of the item goes through here.
    fileprivate func having(_ wanted: Wanted, _ action: @escaping () -> Void) {
        guard let itemID = core.snapshot.detail?.id else { return }
        guard !core.isReady(for: wanted) else { return action() }
        // The core is asking for the master password now, unless that was declined at once.
        if core.snapshot.passwordAsk != nil {
            afterPassword = (itemID, action)
        }
    }

    /// Asks for the master password when the core says to, and goes on with what was wanted
    /// once the core has been given it. Whether to ask, whether the last answer was wrong
    /// and when the asking is over are the core's to say.
    private func followPasswordAsk(_ snapshot: Snapshot) {
        guard let ask = snapshot.passwordAsk else {
            // Over: given, declined, or the item was left. A question still on screen is
            // one nobody is waiting for.
            withdrawPasswordQuestion?()
            guard let wanted = afterPassword else { return }
            afterPassword = nil
            // Done only for the item it was wanted of, and only if that is open now.
            if let detail = snapshot.detail, detail.id == wanted.itemID, !detail.needsPassword {
                wanted.action()
            }
            return
        }
        guard !ask.isBeingChecked, withdrawPasswordQuestion == nil, let window = view.window
        else { return }
        var isAnswered = false
        let withdraw = askForPassword(ask.itemName, ask.wasWrong, window) { [weak self] password in
            isAnswered = true
            guard let self else { return }
            self.withdrawPasswordQuestion = nil
            if let password {
                self.core.confirmPassword(password)
            } else {
                self.core.declinePassword()
            }
        }
        // The tests answer before this returns.
        if !isAnswered {
            withdrawPasswordQuestion = withdraw
        }
    }

    /// Shows one of the passwords the item had before, in the row for it. Once the master
    /// password has been given the item is drawn again, so the row is found by its place.
    fileprivate func revealPastPassword(at index: Int) {
        having(.pastPassword) { [weak self] in
            guard let self, let itemID = self.shownItemID,
                self.historyRows.indices.contains(index),
                let password = self.core.pastPassword(itemID: itemID, index: index)
            else { return }
            self.historyRows[index].show(password)
        }
    }

    fileprivate func copyPastPassword(at index: Int) {
        having(.pastPassword) { [weak self] in
            guard let self, let itemID = self.shownItemID,
                let password = self.core.pastPassword(itemID: itemID, index: index)
            else { return }
            self.clipboard.copy(password, isSecret: true)
        }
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

    /// Copies the link of the Send on screen, which is what a Send is for.
    @objc func copyLink() {
        copyField(withRole: .sendLink)
    }

    /// Deleting cannot be undone, so it is asked about first. An item is deleted from the
    /// trash; a Send has none, and is deleted from where it is.
    @objc func askToDelete() {
        guard let detail = core.snapshot.detail, detail.isTrashed || detail.kind.isSend,
            let window = view.window
        else { return }
        let alert =
            detail.kind.isSend
            ? NSAlert.deleteSendConfirmation(sendName: detail.name)
            : NSAlert.deleteConfirmation(itemName: detail.name)
        alert.beginSheetModal(for: window) { [core] response in
            if response == .alertFirstButtonReturn {
                core.deleteSelected()
            }
        }
    }

    /// Whether a file can be attached to what is showing just now, which the core says.
    var canAttach: Bool {
        core.snapshot.can.contains(.attachFile)
    }

    /// Asks for a file and attaches it to the item.
    @objc func attachFile() {
        guard canAttach, let window = view.window else { return }
        chooseFileToAttach(window) { [weak self] file in
            guard let self, let file, self.canAttach else { return }
            self.core.attachFile(at: file)
        }
    }

    /// Takes one of the item's attached files off it, once the user has said so.
    fileprivate func removeAttachment(at index: Int) {
        guard let detail = core.snapshot.detail, detail.attachments.indices.contains(index),
            let window = view.window
        else { return }
        let itemID = detail.id
        confirmRemovingAttachment(detail.attachments[index].name, window) { [weak self] remove in
            // The item that is showing now is still the one that was asked about.
            guard remove, let self, self.core.snapshot.detail?.id == itemID else { return }
            self.core.removeAttachment(index)
        }
    }

    /// Saves one of the item's attached files to wherever the user says. The core is asked
    /// first whether the file can be had, so that the master password is asked for before
    /// a place to put it is.
    fileprivate func saveAttachment(at index: Int) {
        having(.attachment) { [weak self] in self?.chooseWhereToSaveAttachment(at: index) }
    }

    private func chooseWhereToSaveAttachment(at index: Int) {
        guard let detail = core.snapshot.detail, detail.attachments.indices.contains(index),
            let window = view.window
        else { return }
        // The name is whatever the file was attached as, which could be a path. Only its
        // last part is suggested as a name.
        let name = (detail.attachments[index].name as NSString).lastPathComponent
        chooseDestination(name.isEmpty ? String(localized: "Attachment") : name, window) {
            [core] destination in
            if let destination {
                core.saveAttachment(index, to: destination)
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
            row.show(value: Self.displayed(field), isRevealed: true)
        } else if revealedFields.contains(row.index), let itemID = shownItemID,
            let value = core.reveal(itemID: itemID, field: row.index)
        {
            row.show(value: value, isRevealed: true)
        } else {
            revealedFields.remove(row.index)
            row.show(value: String(repeating: "•", count: 10), isRevealed: false)
        }
    }

    /// A field's value as it is shown. What the value is, the core says: text, a yes or a
    /// no, a moment, a count, a month, or another field it stands for. Here it is put in
    /// words.
    static func displayed(_ field: ItemField) -> String {
        displayed(field.value ?? "", kind: field.kind, role: field.role)
    }

    static func displayed(_ value: String, kind: ValueKind, role: FieldRole) -> String {
        switch kind {
        case .text: return value
        case .month: return role.choiceLabel(value)
        case .moment: return FieldRole.momentLabel(value)
        case .standsFor:
            // It stands for one of the item's own fields, and says which.
            return String(
                localized:
                    "Same as \(Core.linkedRole(value)?.label ?? String(localized: "Another Field"))")
        case .count:
            let atMost = role == .sendMaxAccessCount
            if value == "1" {
                return atMost ? String(localized: "Once at Most") : String(localized: "Once")
            }
            return atMost
                ? String(localized: "\(value) Times at Most") : String(localized: "\(value) Times")
        case .yesOrNo:
            let isSo = value == "true"
            // What a Send says about itself is only there when it is so, and says more
            // than yes.
            switch role {
            case .sendPassword where isSo: return String(localized: "Needed to Open It")
            case .sendHideEmail where isSo: return String(localized: "Hidden from Whoever Opens It")
            case .sendDisabled where isSo: return String(localized: "Nobody Can Open It")
            default: return isSo ? String(localized: "Yes") : String(localized: "No")
            }
        }
    }

    fileprivate func toggleReveal(of row: FieldRowView) {
        if revealedFields.contains(row.index) {
            revealedFields.remove(row.index)
            return showValue(of: row)
        }
        // Once the password has been given the item is drawn again, so the field is
        // found by where it is, not by the row that was clicked.
        let index = row.index
        having(.field(index)) { [weak self] in
            guard let self, self.fieldRows.indices.contains(index) else { return }
            self.revealedFields.insert(index)
            self.showValue(of: self.fieldRows[index])
        }
    }

    fileprivate func copyValue(of row: FieldRowView) {
        guard row.field.copies else { return }
        // Found again by where it is, as above.
        let index = row.index
        having(.field(index)) { [weak self] in
            guard let self, let itemID = self.shownItemID, self.fieldRows.indices.contains(index)
            else { return }
            let row = self.fieldRows[index]
            // What the snapshot does not have, the core hands out: a value that is
            // concealed, and the code of the moment.
            guard let value = row.field.value ?? self.core.reveal(itemID: itemID, field: index)
            else { return }
            self.clipboard.copy(value, isSecret: row.field.isConcealed)
            row.confirmCopied()
        }
    }

    /// Opens what the core says a browser is to open for the field, and nothing else: an
    /// item's address is data, and could name any scheme a program on this Mac answers to.
    fileprivate func openAddress(of row: FieldRowView) {
        if let address = row.field.opens {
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

    // MARK: Verification codes

    /// Shows the current code. Asking the core for it does not count as use of the vault, so
    /// doing it every half minute does not keep an unattended vault open.
    private func showCode(in row: FieldRowView) {
        guard let itemID = shownItemID, let code = core.authenticatorCode(itemID: itemID) else {
            // No code is made for an item that still wants the master password.
            let isWithheld = core.snapshot.detail?.needsPassword == true
            row.show(value: isWithheld ? "••• •••" : "", isRevealed: !isWithheld)
            codeExpiry = nil
            return
        }
        codeExpiry = Date().addingTimeInterval(TimeInterval(code.secondsLeft))
        // How long a code lasts in all, the core says with it.
        codePeriod = max(code.period, 1)
        row.show(value: Self.grouped(code.code), isRevealed: true)
        row.show(secondsLeft: code.secondsLeft, of: codePeriod)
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
        codePeriod = 30
    }

    private func codeTimerFired() {
        for row in fieldRows where row.field.role == .totp {
            let secondsLeft = codeExpiry.map { Int($0.timeIntervalSinceNow.rounded(.up)) } ?? 0
            if secondsLeft > 0 {
                row.show(secondsLeft: secondsLeft, of: codePeriod)
            } else {
                showCode(in: row)
            }
        }
    }
}

/// One field of an item: its caption, its value, and buttons for what can be done with it.
/// A click anywhere on it that is not on a button copies the value.
final class FieldRowView: NSView {
    let field: ItemField
    /// The field's position among the item's fields, which is how the core knows it.
    let index: Int

    private weak var owner: ItemDetailViewController?
    private let valueLabel: NSTextField
    private let countdown = NSTextField(labelWithString: "")
    private let ring = CountdownRing()
    private var revealButton: NSButton?
    private var copyButton: NSButton?
    private var isRevealed = true
    private var isHovered = false { didSet { needsDisplay = true } }
    private var isPressed = false { didSet { needsDisplay = true } }
    private var copiedUntil: Date?

    /// Whether the value runs over several lines, as notes and keys do.
    private var isLong: Bool {
        switch field.role {
        case .notes, .sshPublicKey, .sshPrivateKey, .sendText, .sendLink: true
        default: false
        }
    }

    fileprivate init(field: ItemField, index: Int, owner: ItemDetailViewController) {
        self.field = field
        self.index = index
        self.owner = owner
        valueLabel = NSTextField(wrappingLabelWithString: "")
        super.init(frame: .zero)

        // A field with a name of its own, as every kind of custom field has, goes by it.
        var title = field.label.isEmpty ? field.role.label : field.label
        if field.role == .uri, field.matching != .default {
            title += " · " + field.matching.label
        }
        let caption = NSTextField(labelWithString: title)
        caption.font = .systemFont(ofSize: 11)
        caption.textColor = .secondaryLabelColor
        caption.lineBreakMode = .byTruncatingTail
        caption.named("field.\(index).caption")

        // Notes are read and selected from; anything else is copied whole with a click.
        valueLabel.isSelectable = field.role == .notes
        valueLabel.maximumNumberOfLines = isLong ? 0 : 1
        valueLabel.lineBreakMode = isLong ? .byCharWrapping : .byTruncatingMiddle
        if field.role == .notes || field.role == .sendText {
            valueLabel.lineBreakMode = .byWordWrapping
        }
        valueLabel.font = Self.font(for: field)
        valueLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        valueLabel.setAccessibilityLabel(title)
        valueLabel.named("field.\(index).value")

        countdown.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        countdown.textColor = .secondaryLabelColor
        countdown.isHidden = true
        countdown.named("field.\(index).countdown")
        ring.isHidden = true

        var buttons: [NSView] = [countdown, ring]
        if field.isConcealed && field.role != .totp {
            let button = NSButton.symbol(
                .show, described: String(localized: "Show"), target: self,
                action: #selector(toggleReveal))
            button.named("field.\(index).reveal")
            revealButton = button
            buttons.append(button)
        }
        if field.opens != nil {
            let button = NSButton.symbol(
                .openInBrowser, described: String(localized: "Open in Browser"), target: self,
                action: #selector(openAddress))
            button.named("field.\(index).open")
            buttons.append(button)
        }
        if field.copies {
            let copy = NSButton.symbol(
                .copy, described: String(localized: "Copy"), target: self,
                action: #selector(copyValue))
            copy.named("field.\(index).copy")
            copyButton = copy
            buttons.append(copy)
        }
        for button in buttons {
            button.setContentHuggingPriority(.required, for: .horizontal)
            button.setContentCompressionResistancePriority(.required, for: .horizontal)
            (button as? NSButton)?.contentTintColor = .tertiaryLabelColor
        }

        // The notes are under a heading that says what they are, and need no caption too.
        let text = NSStackView(views: field.role == .notes ? [valueLabel] : [caption, valueLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 3

        let line = row([text, spacer()] + buttons, spacing: 8)
        line.alignment = isLong ? .top : .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: Metrics.rowInset),
            line.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -Metrics.rowInset),
            line.topAnchor.constraint(equalTo: topAnchor, constant: 9),
            line.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -10),
        ])
        named("field.\(index)")
        setAccessibilityElement(true)
        setAccessibilityRole(.group)
        setAccessibilityLabel(title)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    private static func font(for field: ItemField) -> NSFont {
        switch field.role {
        case .totp: .monospacedDigitSystemFont(ofSize: 20, weight: .medium)
        case .sshPublicKey, .sshPrivateKey, .sshFingerprint:
            .monospacedSystemFont(ofSize: 11, weight: .regular)
        case let role where role.prefersFixedWidth || field.isConcealed:
            .monospacedSystemFont(ofSize: 13, weight: .regular)
        default: .systemFont(ofSize: 13)
        }
    }

    /// Shows a value, or the dots that stand for one. `isRevealed` sets what the eye offers.
    fileprivate func show(value: String, isRevealed: Bool) {
        self.isRevealed = isRevealed
        // A typed secret is told apart character by character. A code is all digits, and a
        // key, a link and a text are read, not typed.
        let isTyped: Bool =
            switch field.role {
            case .totp, .sshPrivateKey, .sendLink, .sendText: false
            default: true
            }
        if isRevealed, field.isConcealed, isTyped {
            valueLabel.attributedStringValue = Self.colored(value, font: Self.font(for: field))
        } else {
            valueLabel.stringValue = value
            valueLabel.textColor = isRevealed ? .labelColor : .secondaryLabelColor
        }
        guard let revealButton else { return }
        let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
        revealButton.image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
        revealButton.toolTip = description
        revealButton.setAccessibilityLabel(description)
    }

    /// A secret with its digits and its punctuation set apart by colour, so that a zero is
    /// not taken for an O nor a one for an l.
    static func colored(_ secret: String, font: NSFont) -> NSAttributedString {
        let text = NSMutableAttributedString()
        for character in secret {
            // Which kind a character is, the core says, so that it is the same everywhere.
            let color: NSColor =
                switch Core.kind(of: character) {
                case .digit: .systemBlue
                case .letter: .labelColor
                case .other: .systemOrange
                }
            text.append(
                NSAttributedString(
                    string: String(character), attributes: [.foregroundColor: color, .font: font]))
        }
        return text
    }

    /// Shows how long the verification code on this row stays valid.
    fileprivate func show(secondsLeft: Int, of period: Int) {
        countdown.stringValue = String(localized: "\(secondsLeft) s")
        countdown.textColor = secondsLeft <= 5 ? .systemRed : .secondaryLabelColor
        countdown.isHidden = false
        ring.isHidden = false
        ring.show(secondsLeft: secondsLeft, of: period)
    }

    /// Turns the copy button into a tick for a moment.
    fileprivate func confirmCopied() {
        guard let copyButton else { return }
        let until = Date().addingTimeInterval(1.2)
        copiedUntil = until
        copyButton.image = Symbol.copied.image(String(localized: "Copied"))
        copyButton.contentTintColor = .systemGreen
        NSAccessibility.post(
            element: self, notification: .announcementRequested,
            userInfo: [.announcement: String(localized: "Copied")])
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            guard let self, self.copiedUntil == until else { return }
            self.copyButton?.image = Symbol.copy.image(String(localized: "Copy"))
            self.copyButton?.contentTintColor = self.isHovered ? .secondaryLabelColor : .tertiaryLabelColor
        }
    }

    // MARK: The pointer

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        for area in trackingAreas {
            removeTrackingArea(area)
        }
        addTrackingArea(
            NSTrackingArea(
                rect: bounds, options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
                owner: self))
    }

    override func mouseEntered(with event: NSEvent) {
        // What is only read does not answer to the pointer.
        guard field.copies else { return }
        isHovered = true
        tintButtons(.secondaryLabelColor)
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
        isPressed = false
        tintButtons(.tertiaryLabelColor)
    }

    private func tintButtons(_ color: NSColor) {
        for button in [revealButton, copyButton].compactMap({ $0 }) {
            if button === copyButton, copiedUntil.map({ $0 > Date() }) == true { continue }
            button.contentTintColor = color
        }
    }

    override func mouseDown(with event: NSEvent) {
        isPressed = field.copies
    }

    override func mouseUp(with event: NSEvent) {
        let wasPressed = isPressed
        isPressed = false
        if wasPressed, bounds.contains(convert(event.locationInWindow, from: nil)) {
            owner?.copyValue(of: self)
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        guard isHovered || isPressed else { return }
        NSColor.labelColor.withAlphaComponent(isPressed ? 0.08 : 0.035).setFill()
        bounds.fill()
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

/// One of the passwords an item had before: when it was replaced, and the password, which is
/// shown and copied like any other.
private final class PastPasswordRowView: NSView {
    private let index: Int
    private weak var owner: ItemDetailViewController?
    private let valueLabel = NSTextField(labelWithString: String(repeating: "•", count: 10))
    private let revealButton: NSButton
    private var isRevealed = false

    init(replaced: Date?, index: Int, owner: ItemDetailViewController) {
        self.index = index
        self.owner = owner
        revealButton = NSButton()
        super.init(frame: .zero)

        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        let when =
            replaced.map { String(localized: "Until \(formatter.string(from: $0))") }
            ?? String(localized: "Earlier")
        let caption = NSTextField(labelWithString: when)
        caption.font = .systemFont(ofSize: 11)
        caption.textColor = .secondaryLabelColor
        caption.named("history.\(index).caption")
        valueLabel.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        valueLabel.textColor = .secondaryLabelColor
        valueLabel.lineBreakMode = .byTruncatingMiddle
        valueLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        valueLabel.named("history.\(index).value")

        let show = String(localized: "Show")
        revealButton.image = Symbol.show.image(show)
        revealButton.isBordered = false
        revealButton.toolTip = show
        revealButton.setAccessibilityLabel(show)
        revealButton.target = self
        revealButton.action = #selector(toggleReveal)
        revealButton.named("history.\(index).reveal")
        let copy = NSButton.symbol(
            .copy, described: String(localized: "Copy"), target: self, action: #selector(copyValue))
        copy.named("history.\(index).copy")
        for button in [revealButton, copy] {
            button.contentTintColor = .tertiaryLabelColor
            button.setContentHuggingPriority(.required, for: .horizontal)
        }

        let text = NSStackView(views: [caption, valueLabel])
        text.orientation = .vertical
        text.alignment = .leading
        text.spacing = 3
        let line = row([text, spacer(), revealButton, copy], spacing: 8)
        line.alignment = .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: Metrics.rowInset),
            line.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -Metrics.rowInset),
            line.topAnchor.constraint(equalTo: topAnchor, constant: 9),
            line.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -10),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    @objc private func toggleReveal() {
        if isRevealed {
            isRevealed = false
            valueLabel.stringValue = String(repeating: "•", count: 10)
            valueLabel.textColor = .secondaryLabelColor
            return
        }
        owner?.revealPastPassword(at: index)
    }

    /// Shows the password this row is for.
    func show(_ password: String) {
        isRevealed = true
        valueLabel.attributedStringValue = FieldRowView.colored(
            password, font: .monospacedSystemFont(ofSize: 13, weight: .regular))
    }

    @objc private func copyValue() {
        owner?.copyPastPassword(at: index)
    }
}

/// One file attached to an item: its name, its size, a button that saves it and, where the
/// item can be changed, one that removes it.
private final class AttachmentRowView: NSView {
    let saveButton: NSButton
    let removeButton: NSButton?
    private let index: Int
    private weak var owner: ItemDetailViewController?

    init(
        attachment: Attachment, index: Int, owner: ItemDetailViewController, canBeRemoved: Bool
    ) {
        self.index = index
        self.owner = owner
        saveButton = NSButton()
        removeButton = canBeRemoved ? NSButton() : nil
        super.init(frame: .zero)

        let clip = NSImageView()
        clip.image = Symbol.attachment.image(String(localized: "Attachment"))
        clip.contentTintColor = .secondaryLabelColor
        clip.setContentHuggingPriority(.required, for: .horizontal)

        let name = NSTextField(labelWithString: attachment.name)
        name.lineBreakMode = .byTruncatingMiddle
        name.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        name.named("attachment.\(index).name")
        let size = NSTextField(labelWithString: "")
        if let bytes = attachment.size {
            size.stringValue = ByteCountFormatter.string(
                fromByteCount: Int64(bytes), countStyle: .file)
        }
        size.font = .systemFont(ofSize: 11)
        size.textColor = .secondaryLabelColor
        size.setContentHuggingPriority(.required, for: .horizontal)

        let description = String(localized: "Save…")
        saveButton.image = Symbol.download.image(description)
        saveButton.isBordered = false
        saveButton.contentTintColor = .secondaryLabelColor
        saveButton.toolTip = description
        saveButton.setAccessibilityLabel(description)
        saveButton.target = self
        saveButton.action = #selector(save)
        saveButton.setContentHuggingPriority(.required, for: .horizontal)
        saveButton.named("attachment.\(index).save")

        if let removeButton {
            let description = String(localized: "Remove…")
            removeButton.image = Symbol.trash.image(description)
            removeButton.isBordered = false
            removeButton.contentTintColor = .secondaryLabelColor
            removeButton.toolTip = description
            removeButton.setAccessibilityLabel(description)
            removeButton.target = self
            removeButton.action = #selector(remove)
            removeButton.setContentHuggingPriority(.required, for: .horizontal)
            removeButton.named("attachment.\(index).remove")
        }

        let line = row(
            [clip, name, spacer(), size, saveButton] + (removeButton.map { [$0] } ?? []),
            spacing: 8)
        line.alignment = .centerY
        addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: leadingAnchor, constant: Metrics.rowInset),
            line.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -Metrics.rowInset),
            line.topAnchor.constraint(equalTo: topAnchor, constant: 10),
            line.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -10),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    @objc private func save() {
        owner?.saveAttachment(at: index)
    }

    @objc private func remove() {
        owner?.removeAttachment(at: index)
    }
}

/// A view that takes one file dropped on it, where its owner says a file is wanted.
private final class FileDropView: NSView {
    /// Whether a file is wanted just now.
    var accepts: () -> Bool = { false }
    /// What to do with the file that was dropped.
    var dropped: (URL) -> Void = { _ in }

    override init(frame: NSRect) {
        super.init(frame: frame)
        registerForDraggedTypes([.fileURL])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    /// The one file that is being dragged, if it is one file and not a folder or several.
    private func file(in dragging: any NSDraggingInfo) -> URL? {
        let files =
            dragging.draggingPasteboard.readObjects(
                forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
        guard files.count == 1, let file = files.first else { return nil }
        var isDirectory: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: file.path, isDirectory: &isDirectory)
        return exists && !isDirectory.boolValue ? file : nil
    }

    override func draggingEntered(_ sender: any NSDraggingInfo) -> NSDragOperation {
        accepts() && file(in: sender) != nil ? .copy : []
    }

    override func performDragOperation(_ sender: any NSDraggingInfo) -> Bool {
        guard accepts(), let file = file(in: sender) else { return false }
        dropped(file)
        return true
    }
}
