import AppKit

/// The editor: an item's fields as controls, and Cancel and Save.
///
/// What is being edited is a draft that the core keeps. This screen puts a control on each
/// of its fields and passes on what is typed, as it is typed. Which fields there are, where a
/// new one goes, what a field can be, whether anything has changed and whether it can be
/// saved are the core's to say, and it says so in the draft and in the snapshot.
///
/// The controls are built from the draft when the editor opens, and again whenever the core
/// says the draft's rows have changed: a field was added or removed, or the core filled one
/// in itself. Typing is not such a change, so nothing is rebuilt under the user's hands.
final class ItemEditorViewController: NSViewController, NSTextFieldDelegate, NSTextViewDelegate {
    private let core: Core
    private let clipboard: Clipboard
    private let icons: IconStore

    private let scrollView = NSScrollView()
    private let form = NSStackView()
    private let titleLabel = NSTextField(labelWithString: "")
    private let nameField = NSTextField()
    private let problemView = ProblemView(named: "editor.problem")
    private let spinner = NSProgressIndicator()
    private let cancelButton = NSButton()
    private let saveButton = NSButton()

    private var shownDraftRevision: UInt64?
    private var shownProblem: Problem?
    /// Which field of the draft each control is for. A field's position is how the core
    /// knows it.
    private var valueFields: [ObjectIdentifier: Int] = [:]
    private var labelFields: [ObjectIdentifier: Int] = [:]
    /// The fields that are typed into over several lines: the notes, and a private key.
    private var longFields: [(view: NSTextView, index: Int)] = []
    private var secretFields: [Int: SecretField] = [:]
    private var secretAreas: [Int: SecretArea] = [:]
    /// The secrets there is one of in an item, if the user has asked to see them. Each
    /// keeps its place, so it can stay in sight when the rows are built again. A custom
    /// field that was being looked at is concealed again.
    private var shownSecrets: Set<FieldRole> = []
    /// Everything that takes input, to be put out of reach while the item is being saved.
    private var inputs: [NSControl] = []
    private var roles: [FieldRole] = []
    private var folders: [String] = []

    /// Asks which file is to be shared: the window to ask in, and what to call with the
    /// answer. The tests answer for themselves.
    var chooseFile: (NSWindow, @escaping (URL?) -> Void) -> Void = { window, answer in
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.beginSheetModal(for: window) { response in
            answer(response == .OK ? panel.url : nil)
        }
    }

    /// Whether the editor is on something that exists, where a field that is chosen from
    /// can be left as it is.
    private var isEditingExisting = false

    /// What to do once the rows have been built again after a change the user asked for.
    private enum Afterwards {
        case focusLastWebsite
        case focusLastCustomField
        case showPassword
    }
    private var afterwards: Afterwards?
    /// The choices for generated passwords, while they are up next to the password field.
    private(set) var generatorOptions: NSPopover?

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
        form.orientation = .vertical
        form.alignment = .leading
        form.spacing = 8
        form.translatesAutoresizingMaskIntoConstraints = false

        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(form)

        scrollView.documentView = document
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.named("editor")

        titleLabel.font = .systemFont(ofSize: 11)
        titleLabel.textColor = .secondaryLabelColor
        titleLabel.named("editor.title")
        nameField.font = .systemFont(ofSize: 20, weight: .semibold)
        nameField.placeholderString = String(localized: "Name")
        nameField.isBordered = false
        nameField.drawsBackground = false
        nameField.focusRingType = .none
        nameField.lineBreakMode = .byTruncatingTail
        nameField.cell?.usesSingleLineMode = true
        nameField.delegate = self
        nameField.setAccessibilityLabel(String(localized: "Name"))
        nameField.named("editor.name")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        cancelButton.title = String(localized: "Cancel")
        cancelButton.bezelStyle = .rounded
        cancelButton.target = self
        cancelButton.action = #selector(cancel)
        cancelButton.keyEquivalent = "\u{1b}"
        cancelButton.named("editor.cancel")
        saveButton.title = String(localized: "Save")
        saveButton.bezelStyle = .rounded
        saveButton.target = self
        saveButton.action = #selector(save)
        saveButton.keyEquivalent = "\r"
        saveButton.named("editor.save")

        // Under the form, and always in sight: why the item could not be saved, when it
        // could not, and what to do about the editor.
        let buttonRow = row([spacer(), spinner, cancelButton, saveButton])
        buttonRow.alignment = .centerY
        let buttons = column([problemView, buttonRow], spacing: 8)
        buttons.translatesAutoresizingMaskIntoConstraints = false
        let separator = NSBox()
        separator.boxType = .separator
        separator.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView()
        container.addSubview(scrollView)
        container.addSubview(separator)
        container.addSubview(buttons)
        let fill = form.widthAnchor.constraint(
            equalTo: document.widthAnchor, constant: -2 * Metrics.margin)
        fill.priority = .defaultHigh
        let barFill = buttons.widthAnchor.constraint(
            equalTo: container.widthAnchor, constant: -2 * Metrics.margin)
        barFill.priority = .defaultHigh
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: container.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: separator.topAnchor),
            separator.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            separator.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            separator.bottomAnchor.constraint(equalTo: buttons.topAnchor, constant: -10),
            buttons.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            buttons.widthAnchor.constraint(lessThanOrEqualToConstant: Metrics.contentWidth),
            barFill,
            buttons.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -12),
            // The form keeps to a column in the middle of the pane, as an item's fields do.
            document.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
            document.trailingAnchor.constraint(equalTo: scrollView.contentView.trailingAnchor),
            document.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
            form.topAnchor.constraint(equalTo: document.topAnchor, constant: 22),
            form.bottomAnchor.constraint(equalTo: document.bottomAnchor, constant: -24),
            form.centerXAnchor.constraint(equalTo: document.centerXAnchor),
            form.widthAnchor.constraint(lessThanOrEqualToConstant: Metrics.contentWidth),
            fill,
        ])
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        // A new item starts with its name. An existing one is left for the user to say
        // which part of it is to change.
        if core.snapshot.editing == .newItem {
            view.window?.makeFirstResponder(nameField)
        }
    }

    // MARK: What the core says

    @objc private func coreDidChange() {
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        // When the editor closes, this screen is on its way out.
        guard snapshot.editing != nil else { return }

        if shownDraftRevision != snapshot.draftRevision {
            shownDraftRevision = snapshot.draftRevision
            if let draft = core.draft() {
                rebuild(from: draft, editing: snapshot.editing)
            }
        }

        let isSaving = snapshot.activity == .saving
        saveButton.isEnabled = snapshot.draftCanSave && snapshot.activity == .idle
        cancelButton.isEnabled = !isSaving
        for input in inputs {
            input.isEnabled = !isSaving
        }
        for long in longFields {
            long.view.isEditable = !isSaving
        }
        if isSaving {
            spinner.startAnimation(nil)
        } else {
            spinner.stopAnimation(nil)
        }
        if shownProblem != snapshot.problem {
            shownProblem = snapshot.problem
            problemView.show(snapshot.problem)
        }
    }

    // MARK: The form

    /// The fields of a draft as the groups they are edited in: fields that follow one
    /// another under the same heading, and a group for the addresses and one for the custom
    /// fields even when there are none yet, if one could be added.
    private struct Group {
        var title: String?
        var fields: [Int] = []
        var adds: FieldRole?
    }

    private static func groups(of draft: Draft) -> [Group] {
        var groups: [Group] = []
        for (index, field) in draft.fields.enumerated() {
            let title = field.role.groupTitle
            if groups.isEmpty || groups[groups.count - 1].title != title {
                groups.append(Group(title: title))
            }
            groups[groups.count - 1].fields.append(index)
        }
        let websites = FieldRole.uri.groupTitle
        let custom = FieldRole.custom.groupTitle
        let notes = FieldRole.notes.groupTitle
        if draft.canAddWebsite {
            if let index = groups.firstIndex(where: { $0.title == websites }) {
                groups[index].adds = .uri
            } else {
                // After what else a login has, which comes first.
                let position = groups.first?.title == nil ? 1 : 0
                groups.insert(Group(title: websites, adds: .uri), at: min(position, groups.count))
            }
        }
        if draft.canAddField {
            if let index = groups.firstIndex(where: { $0.title == custom }) {
                groups[index].adds = .custom
            } else {
                // Where the first one would go: before the notes.
                let position = groups.firstIndex { $0.title == notes } ?? groups.count
                groups.insert(Group(title: custom, adds: .custom), at: position)
            }
        }
        return groups
    }

    private func rebuild(from draft: Draft, editing: Editing?) {
        // Where the cursor was, to put it back: the rows are about to be made anew.
        let focused = focusedField()
        for (index, secret) in secretFields where draft.fields.indices.contains(index) {
            remember(whether: secret.isRevealed, for: draft.fields[index].role)
        }
        for (index, area) in secretAreas where draft.fields.indices.contains(index) {
            remember(whether: area.isRevealed, for: draft.fields[index].role)
        }
        for view in form.arrangedSubviews {
            form.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        valueFields = [:]
        labelFields = [:]
        longFields = []
        secretFields = [:]
        secretAreas = [:]
        inputs = [nameField]
        roles = draft.fields.map(\.role)
        folders = draft.folders
        isEditingExisting = editing == .item

        let header = header(for: draft, editing: editing)
        add(header)
        form.setCustomSpacing(20, after: header)

        for group in Self.groups(of: draft) {
            if let title = group.title {
                let heading = NSTextField.heading(title)
                form.addArrangedSubview(heading)
                heading.translatesAutoresizingMaskIntoConstraints = false
                heading.leadingAnchor.constraint(
                    equalTo: form.leadingAnchor, constant: Metrics.rowInset
                ).isActive = true
            }
            // A group whose rows can be taken away keeps a place at the front of each row
            // for the button that does it.
            let card = CardView()
            for index in group.fields {
                card.add(fieldRow(for: draft.fields[index], at: index, removable: group.adds != nil))
            }
            switch group.adds {
            case .uri:
                card.add(
                    addRow(
                        String(localized: "Add Website"), named: "editor.addWebsite",
                        #selector(addWebsite)))
            case .custom:
                card.add(addFieldRow(for: draft))
            default:
                break
            }
            add(card)
            form.setCustomSpacing(18, after: card)
        }

        // A Send is not filed: folders are for the items of the vault. Nor does it ask
        // for the master password: whoever has its link has it.
        if !draft.kind.isSend {
            add(CardView(rows: [folderRow(for: draft), askAgainRow(for: draft)]))
        }

        let done = afterwards
        afterwards = nil
        switch done {
        case .focusLastWebsite:
            focusValue(ofFieldAt: draft.fields.lastIndex { $0.role == .uri })
        case .focusLastCustomField:
            let isCustom = { (role: FieldRole) in
                role == .custom || role == .customBoolean || role == .customLinked
            }
            if let last = draft.fields.lastIndex(where: { isCustom($0.role) }),
                let label = labelField(forFieldAt: last)
            {
                view.window?.makeFirstResponder(label)
            }
        case .showPassword:
            // A password nobody typed is one the user has yet to see.
            shownSecrets.insert(.password)
        case nil:
            if let focused, roles.indices.contains(focused.index),
                roles[focused.index] == focused.role
            {
                restoreFocus(to: focused)
            }
        }
        for (index, secret) in secretFields where shownSecrets.contains(draft.fields[index].role) {
            secret.isRevealed = true
        }
        for (index, area) in secretAreas where shownSecrets.contains(draft.fields[index].role) {
            area.isRevealed = true
        }
    }

    private func remember(whether isRevealed: Bool, for role: FieldRole) {
        guard role == .password || role == .totp || role == .sshPrivateKey else { return }
        if isRevealed {
            shownSecrets.insert(role)
        } else {
            shownSecrets.remove(role)
        }
    }

    /// Adds a view to the form, as wide as the form.
    private func add(_ view: NSView) {
        form.addArrangedSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        view.widthAnchor.constraint(equalTo: form.widthAnchor).isActive = true
    }

    private func header(for draft: Draft, editing: Editing?) -> NSView {
        titleLabel.stringValue =
            editing == .newItem
            ? String(localized: "New \(draft.kind.label)")
            : String(localized: "Edit \(draft.kind.label)")
        // The name is typed here and kept there. It is only written back when the rows are
        // built again, and by then the core has every keystroke.
        nameField.stringValue = draft.name

        let tile = IconTile(side: 52)
        let icon = editing == .item ? icons.image(forHost: core.snapshot.detail?.icon) : nil
        tile.show(kind: draft.kind, icon: icon)

        let marking = String(localized: "Favorite")
        let favorite = NSButton(
            image: Symbol.favorites.image(marking) ?? NSImage(), target: self,
            action: #selector(favoriteToggled(_:)))
        favorite.setButtonType(.toggle)
        favorite.alternateImage = Symbol.favorite.image(marking)
        favorite.isBordered = false
        favorite.state = draft.isFavorite ? .on : .off
        favorite.contentTintColor = draft.isFavorite ? .systemYellow : .secondaryLabelColor
        favorite.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
        favorite.toolTip = marking
        favorite.setAccessibilityLabel(marking)
        favorite.setContentHuggingPriority(.required, for: .horizontal)
        favorite.named("editor.favorite")
        // Nor is a Send a favourite.
        favorite.isHidden = draft.kind.isSend
        inputs.append(favorite)

        let naming = NSStackView(views: [titleLabel, nameField])
        naming.orientation = .vertical
        naming.alignment = .leading
        naming.spacing = 2
        nameField.widthAnchor.constraint(equalTo: naming.widthAnchor).isActive = true
        let line = row([tile, naming, favorite], spacing: 14)
        line.alignment = .centerY
        return line
    }

    /// A row of a group: a caption, a control, and whatever goes after the control.
    private func formRow(
        removeButton: NSButton?, reservesRemoveSlot: Bool, label: NSView, control: NSView,
        trailing: [NSView], alignment: NSLayoutConstraint.Attribute = .firstBaseline
    ) -> NSView {
        var views: [NSView] = []
        if reservesRemoveSlot {
            let slot = removeButton ?? NSView()
            slot.translatesAutoresizingMaskIntoConstraints = false
            slot.widthAnchor.constraint(equalToConstant: 18).isActive = true
            views.append(slot)
        }
        label.translatesAutoresizingMaskIntoConstraints = false
        label.widthAnchor.constraint(equalToConstant: 132).isActive = true
        views += [label, control] + trailing
        for view in trailing {
            view.setContentHuggingPriority(.required, for: .horizontal)
            view.setContentCompressionResistancePriority(.required, for: .horizontal)
        }
        control.setContentHuggingPriority(.defaultLow, for: .horizontal)
        control.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let line = row(views, spacing: 8)
        line.alignment = alignment
        let holder = NSView()
        holder.addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            line.trailingAnchor.constraint(
                equalTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            line.topAnchor.constraint(equalTo: holder.topAnchor, constant: 9),
            line.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -9),
        ])
        return holder
    }

    private func caption(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.textColor = .secondaryLabelColor
        label.lineBreakMode = .byTruncatingTail
        return label
    }

    /// A field to type into that looks like part of the row it is in.
    private func plainField(_ value: String, placeholder: String = "") -> NSTextField {
        let field = NSTextField()
        field.stringValue = value
        field.placeholderString = placeholder
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.lineBreakMode = .byTruncatingTail
        field.cell?.usesSingleLineMode = true
        field.cell?.isScrollable = true
        field.delegate = self
        return field
    }

    private func addButton(_ title: String, named name: String, _ action: Selector) -> NSButton {
        let button = NSButton(title: title, target: self, action: action)
        button.isBordered = false
        button.image = Symbol.addRow.image(title)
        button.imagePosition = .imageLeading
        button.imageHugsTitle = true
        button.contentTintColor = .systemGreen
        button.alignment = .left
        button.named(name)
        inputs.append(button)
        return button
    }

    private func addRow(_ title: String, named name: String, _ action: Selector) -> NSView {
        addRow([addButton(title, named: name, action)])
    }

    private func addRow(_ buttons: [NSButton]) -> NSView {
        let line = row(buttons + [spacer()], spacing: 16)
        let holder = NSView()
        holder.addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            line.trailingAnchor.constraint(
                equalTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            line.topAnchor.constraint(equalTo: holder.topAnchor, constant: 8),
            line.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -8),
        ])
        return holder
    }

    /// The ways to add a field of the user's own: one for text, one that is a checkbox,
    /// and, where the item has fields of its own to stand for, one that stands for one.
    private func addFieldRow(for draft: Draft) -> NSView {
        var buttons = [
            addButton(String(localized: "Add Field"), named: "editor.addField", #selector(addField)),
            addButton(
                String(localized: "Add Checkbox"), named: "editor.addCheckbox",
                #selector(addCheckbox)),
        ]
        if draft.canAddLinkedField {
            buttons.append(
                addButton(
                    String(localized: "Add Linked Field"), named: "editor.addLinkedField",
                    #selector(addLinkedField)))
        }
        return addRow(buttons)
    }

    /// Whether the item is to ask for the master password again before its secrets are
    /// shown.
    private func askAgainRow(for draft: Draft) -> NSView {
        let box = NSButton(
            checkboxWithTitle: String(
                localized: "Ask for the master password before showing this item's secrets"),
            target: self, action: #selector(askAgainToggled(_:)))
        box.state = draft.asksForPassword ? .on : .off
        box.named("editor.askAgain")
        inputs.append(box)
        let holder = NSView()
        holder.addSubview(box)
        box.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            box.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            box.trailingAnchor.constraint(
                lessThanOrEqualTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            box.topAnchor.constraint(equalTo: holder.topAnchor, constant: 9),
            box.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -9),
        ])
        return holder
    }

    /// One field of the draft as controls.
    private func fieldRow(for field: DraftField, at index: Int, removable: Bool) -> NSView {
        let name = "editor.field.\(index)"
        if field.role == .notes {
            return notesRow(for: field, at: index, named: name)
        }
        if field.role == .sshPrivateKey {
            return privateKeyRow(for: field, at: index, named: name)
        }
        if field.role == .sendText {
            return sharedTextRow(for: field, at: index, named: name)
        }
        if field.role == .sendFile, !field.isFixed {
            return fileRow(for: field, at: index, named: name)
        }
        if field.role.isYesOrNo {
            return yesOrNoRow(for: field, at: index, named: name)
        }

        // What the row is called: its own name for a custom field, which is edited like
        // its value, and the name of its kind for anything else.
        let label: NSView
        let described: String
        let isCustom =
            field.role == .custom || field.role == .customBoolean || field.role == .customLinked
        if isCustom {
            let labelField = plainField(field.label, placeholder: String(localized: "Field Name"))
            labelField.textColor = .secondaryLabelColor
            labelField.setAccessibilityLabel(String(localized: "Field Name"))
            labelField.named(name + ".label")
            labelFields[ObjectIdentifier(labelField)] = index
            inputs.append(labelField)
            label = labelField
            described = field.label.isEmpty ? String(localized: "Custom Field") : field.label
        } else {
            described = field.role.editingLabel
            label = caption(described)
        }

        var trailing: [NSView] = []
        let control: NSView
        if field.role == .customBoolean {
            // A checkbox of the user's own: ticked or not, under the name beside it.
            let box = NSButton(
                checkboxWithTitle: "", target: self, action: #selector(yesOrNoToggled(_:)))
            box.state = field.value == "true" ? .on : .off
            box.tag = index
            box.setAccessibilityLabel(described)
            box.named(name)
            inputs.append(box)
            control = row([box, spacer()])
        } else if field.isFixed {
            // What follows from another field is shown, and can be copied from.
            let shown = NSTextField(wrappingLabelWithString: field.value)
            if field.role != .sendFile {
                shown.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            }
            shown.textColor = .secondaryLabelColor
            shown.isSelectable = true
            shown.lineBreakMode = .byCharWrapping
            shown.setAccessibilityLabel(described)
            shown.named(name)
            control = shown
        } else if !field.choices.isEmpty {
            control = choiceControl(for: field, at: index, named: name, described: described)
        } else if field.isConcealed {
            let secret = SecretField(
                value: field.value, named: name, described: described, delegate: self)
            for inner in secret.fields {
                valueFields[ObjectIdentifier(inner)] = index
                inputs.append(inner)
            }
            secretFields[index] = secret
            control = secret
            let reveal = NSButton.symbol(
                .show, described: String(localized: "Show"), target: secret,
                action: #selector(SecretField.toggle))
            reveal.named(name + ".reveal")
            secret.revealButton = reveal
            trailing.append(reveal)
        } else {
            let value = plainField(
                field.value, placeholder: field.role == .custom ? String(localized: "Value") : "")
            value.setAccessibilityLabel(described)
            if field.role.prefersFixedWidth {
                value.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
            }
            value.named(name)
            valueFields[ObjectIdentifier(value)] = index
            inputs.append(value)
            control = value
        }

        if field.role == .password {
            let generate = NSButton.symbol(
                .generate, described: String(localized: "Generate Password"), target: self,
                action: #selector(generatePassword))
            generate.named("editor.generate")
            inputs.append(generate)
            trailing.append(generate)
            // What a generated password is made of, chosen right here: the same choices the
            // password generator's window has, without its window.
            let options = NSButton.symbol(
                .generatorOptions, described: String(localized: "What a Generated Password Is Made Of"),
                target: self, action: #selector(showGeneratorOptions(_:)))
            options.named("editor.generatorOptions")
            inputs.append(options)
            trailing.append(options)
        }
        if field.role == .uri {
            trailing.append(matchingControl(for: field, at: index, named: name + ".matching"))
        }
        if field.role == .custom {
            let conceal = String(localized: "Conceal the Value")
            let concealed = NSButton(
                image: Symbol.unlocked.image(conceal) ?? NSImage(), target: self,
                action: #selector(concealedToggled(_:)))
            concealed.setButtonType(.toggle)
            concealed.alternateImage = Symbol.locked.image(conceal)
            concealed.isBordered = false
            concealed.state = field.isConcealed ? .on : .off
            concealed.contentTintColor = field.isConcealed ? .controlAccentColor : .secondaryLabelColor
            concealed.toolTip = conceal
            concealed.setAccessibilityLabel(conceal)
            concealed.tag = index
            concealed.named(name + ".concealed")
            inputs.append(concealed)
            trailing.append(concealed)
        }

        var removeButton: NSButton?
        if field.canRemove {
            let remove = NSButton.symbol(
                .removeRow, described: String(localized: "Remove"), target: self,
                action: #selector(removeField(_:)))
            remove.contentTintColor = .systemRed
            remove.tag = index
            remove.named(name + ".remove")
            inputs.append(remove)
            removeButton = remove
        }
        return formRow(
            removeButton: removeButton, reservesRemoveSlot: removable, label: label,
            control: control, trailing: trailing,
            alignment: field.isFixed ? .top : .centerY)
    }

    /// A field that is one of a few things, as a menu of them.
    private func choiceControl(
        for field: DraftField, at index: Int, named name: String, described: String
    ) -> NSView {
        let popUp = NSPopUpButton()
        popUp.isBordered = false
        // Nothing can be chosen too, except where something has to be: when a Send that is
        // not there yet is to go.
        let isLifetime = field.role == .sendDeletion || field.role == .sendExpiration
        if !isLifetime || isEditingExisting {
            popUp.addItem(withTitle: field.role.noChoiceLabel)
            popUp.menu?.addItem(.separator())
        }
        for choice in field.choices {
            popUp.addItem(withTitle: field.role.choiceLabel(choice))
            popUp.lastItem?.representedObject = choice
        }
        if let chosen = field.choices.firstIndex(of: field.value) {
            popUp.selectItem(at: popUp.numberOfItems - field.choices.count + chosen)
        }
        popUp.tag = index
        popUp.target = self
        popUp.action = #selector(choiceChosen(_:))
        popUp.setAccessibilityLabel(described)
        popUp.named(name)
        inputs.append(popUp)
        return row([popUp, spacer()])
    }

    /// How an address is matched, as a small menu at the end of its row.
    private func matchingControl(for field: DraftField, at index: Int, named name: String) -> NSView {
        let popUp = NSPopUpButton()
        popUp.isBordered = false
        popUp.controlSize = .small
        popUp.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        popUp.addItems(withTitles: UriMatch.allCases.map(\.label))
        popUp.selectItem(at: UriMatch.allCases.firstIndex(of: field.matching) ?? 0)
        popUp.contentTintColor = .secondaryLabelColor
        popUp.tag = index
        popUp.target = self
        popUp.action = #selector(matchingChosen(_:))
        popUp.toolTip = String(localized: "How this address is matched when a login is filled in")
        popUp.setAccessibilityLabel(String(localized: "Match"))
        popUp.named(name)
        inputs.append(popUp)
        return popUp
    }

    private func textView(_ value: String, named name: String, described: String) -> NSTextView {
        let text = NSTextView()
        text.string = value
        text.isRichText = false
        text.allowsUndo = true
        text.drawsBackground = false
        text.font = .systemFont(ofSize: NSFont.systemFontSize)
        text.textContainerInset = NSSize(width: 0, height: 2)
        text.textContainer?.lineFragmentPadding = 0
        text.isVerticallyResizable = true
        text.isHorizontallyResizable = false
        text.autoresizingMask = [.width]
        text.textContainer?.widthTracksTextView = true
        // These hold codes, keys and addresses as often as prose, which are not to be improved.
        text.isAutomaticQuoteSubstitutionEnabled = false
        text.isAutomaticDashSubstitutionEnabled = false
        text.isAutomaticTextReplacementEnabled = false
        text.isAutomaticSpellingCorrectionEnabled = false
        text.delegate = self
        text.setAccessibilityLabel(described)
        text.named(name)
        return text
    }

    private func notesRow(for field: DraftField, at index: Int, named name: String) -> NSView {
        let text = textView(field.value, named: name, described: field.role.editingLabel)
        longFields.append((text, index))

        let scroll = NSScrollView()
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        let holder = NSView()
        holder.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            scroll.trailingAnchor.constraint(equalTo: holder.trailingAnchor, constant: -6),
            scroll.topAnchor.constraint(equalTo: holder.topAnchor, constant: 8),
            scroll.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -8),
            scroll.heightAnchor.constraint(equalToConstant: 96),
        ])
        return holder
    }

    /// The text a Send shares, and under it whether whoever opens the Send sees the text
    /// at once or has to ask for it.
    private func sharedTextRow(for field: DraftField, at index: Int, named name: String) -> NSView {
        let text = textView(field.value, named: name, described: field.role.editingLabel)
        longFields.append((text, index))
        let scroll = NSScrollView()
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.heightAnchor.constraint(equalToConstant: 96).isActive = true

        let hidden = NSButton(
            checkboxWithTitle: String(localized: "Show the text only when it is asked for"),
            target: self, action: #selector(concealedToggled(_:)))
        hidden.state = field.isConcealed ? .on : .off
        hidden.tag = index
        hidden.named(name + ".concealed")
        inputs.append(hidden)

        let stack = column([scroll, hidden], spacing: 8)
        stack.translatesAutoresizingMaskIntoConstraints = false
        let holder = NSView()
        holder.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            stack.trailingAnchor.constraint(equalTo: holder.trailingAnchor, constant: -6),
            stack.topAnchor.constraint(equalTo: holder.topAnchor, constant: 8),
            stack.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -10),
        ])
        return holder
    }

    /// The file a new Send shares: its name once one has been chosen, and the button that
    /// asks for one. What the core is told is the file's path.
    private func fileRow(for field: DraftField, at index: Int, named name: String) -> NSView {
        let chosen = NSTextField(labelWithString: "")
        chosen.lineBreakMode = .byTruncatingMiddle
        chosen.named(name)
        show(file: field.value, in: chosen)
        let choose = NSButton(
            title: String(localized: "Choose…"), target: self, action: #selector(chooseFileClicked(_:)))
        choose.bezelStyle = .rounded
        choose.controlSize = .small
        choose.tag = index
        choose.named("editor.chooseFile")
        inputs.append(choose)
        return formRow(
            removeButton: nil, reservesRemoveSlot: false,
            label: caption(field.role.editingLabel), control: chosen, trailing: [choose],
            alignment: .centerY)
    }

    private func show(file path: String, in label: NSTextField) {
        label.stringValue =
            path.isEmpty
            ? String(localized: "No File Chosen") : (path as NSString).lastPathComponent
        label.textColor = path.isEmpty ? .tertiaryLabelColor : .labelColor
        label.toolTip = path.isEmpty ? nil : path
    }

    /// A yes or a no, as a checkbox that says what yes means.
    private func yesOrNoRow(for field: DraftField, at index: Int, named name: String) -> NSView {
        let box = NSButton(
            checkboxWithTitle: field.role.editingLabel, target: self,
            action: #selector(yesOrNoToggled(_:)))
        box.state = field.value == "true" ? .on : .off
        box.tag = index
        box.named(name)
        inputs.append(box)
        let holder = NSView()
        holder.addSubview(box)
        box.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            box.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            box.trailingAnchor.constraint(
                lessThanOrEqualTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            box.topAnchor.constraint(equalTo: holder.topAnchor, constant: 9),
            box.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -9),
        ])
        return holder
    }

    /// The private key of an SSH key item: where one is pasted or typed, out of sight
    /// until it is asked for, and under it a way to have one made and one to take what is
    /// on the clipboard.
    private func privateKeyRow(for field: DraftField, at index: Int, named name: String) -> NSView {
        let described = field.role.editingLabel
        let text = textView(field.value, named: name, described: described)
        text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        longFields.append((text, index))
        let area = SecretArea(textView: text)
        secretAreas[index] = area

        let reveal = NSButton.symbol(
            .show, described: String(localized: "Show"), target: area,
            action: #selector(SecretArea.toggle))
        reveal.named(name + ".reveal")
        area.revealButton = reveal

        let generate = NSButton(
            title: String(localized: "Generate New Key"), target: self,
            action: #selector(generateKey))
        generate.named("editor.generateKey")
        let paste = NSButton(
            title: String(localized: "Paste from Clipboard"), target: self,
            action: #selector(pasteKey(_:)))
        paste.tag = index
        paste.named("editor.pasteKey")
        for button in [generate, paste] {
            button.bezelStyle = .rounded
            button.controlSize = .small
            inputs.append(button)
        }
        let control = column([area, row([generate, paste, spacer()], spacing: 6)], spacing: 8)
        return formRow(
            removeButton: nil, reservesRemoveSlot: false, label: caption(described),
            control: control, trailing: [reveal], alignment: .top)
    }

    private func folderRow(for draft: Draft) -> NSView {
        let folder = NSPopUpButton()
        folder.isBordered = false
        folder.addItem(withTitle: String(localized: "No Folder"))
        if !draft.folders.isEmpty {
            folder.menu?.addItem(.separator())
            folder.addItems(withTitles: draft.folders)
        }
        if let current = draft.folder, let index = draft.folders.firstIndex(of: current) {
            // The folders come after "No Folder" and the line under it.
            folder.selectItem(at: index + 2)
        }
        folder.target = self
        folder.action = #selector(folderChosen(_:))
        folder.setAccessibilityLabel(String(localized: "Folder"))
        folder.named("editor.folder")
        inputs.append(folder)
        return formRow(
            removeButton: nil, reservesRemoveSlot: false,
            label: caption(String(localized: "Folder")), control: row([folder, spacer()]),
            trailing: [], alignment: .centerY)
    }

    // MARK: Where the cursor is

    private struct Focus {
        let index: Int
        let role: FieldRole
        let selection: NSRange
        let isLabel: Bool
    }

    /// The field that is being typed into, if one is.
    private func focusedField() -> Focus? {
        guard let editor = view.window?.firstResponder as? NSTextView else { return nil }
        if let long = longFields.first(where: { $0.view === editor }) {
            guard roles.indices.contains(long.index) else { return nil }
            return Focus(
                index: long.index, role: roles[long.index], selection: editor.selectedRange(),
                isLabel: false)
        }
        // A field is typed into through an editor the window lends it.
        guard let field = editor.delegate as? NSTextField else { return nil }
        let identifier = ObjectIdentifier(field)
        let isLabel = labelFields[identifier] != nil
        guard let index = valueFields[identifier] ?? labelFields[identifier],
            roles.indices.contains(index)
        else { return nil }
        return Focus(
            index: index, role: roles[index], selection: editor.selectedRange(), isLabel: isLabel)
    }

    private func restoreFocus(to focus: Focus) {
        if let long = longFields.first(where: { $0.index == focus.index }) {
            view.window?.makeFirstResponder(long.view)
            let length = (long.view.string as NSString).length
            long.view.setSelectedRange(
                NSRange(location: min(focus.selection.location, length), length: 0))
            return
        }
        let field = focus.isLabel ? labelField(forFieldAt: focus.index) : valueField(forFieldAt: focus.index)
        guard let field else { return }
        view.window?.makeFirstResponder(field)
        let length = (field.stringValue as NSString).length
        field.currentEditor()?.selectedRange = NSRange(
            location: min(focus.selection.location, length), length: 0)
    }

    private func labelField(forFieldAt index: Int) -> NSTextField? {
        func search(_ view: NSView) -> NSTextField? {
            if let field = view as? NSTextField, labelFields[ObjectIdentifier(field)] == index {
                return field
            }
            return view.subviews.lazy.compactMap(search).first
        }
        return search(form)
    }

    private func valueField(forFieldAt index: Int) -> NSTextField? {
        func search(_ view: NSView) -> NSTextField? {
            if let field = view as? NSTextField, !field.isHidden,
                valueFields[ObjectIdentifier(field)] == index
            {
                return field
            }
            return view.subviews.lazy.compactMap(search).first
        }
        return search(form)
    }

    private func focusValue(ofFieldAt index: Int?) {
        if let index, let field = valueField(forFieldAt: index) {
            view.window?.makeFirstResponder(field)
        }
    }

    // MARK: What the user does

    func controlTextDidChange(_ notification: Notification) {
        guard let field = notification.object as? NSTextField else { return }
        if field === nameField {
            core.setDraftName(field.stringValue)
        } else if let index = valueFields[ObjectIdentifier(field)] {
            core.setDraftValue(field.stringValue, ofField: index)
        } else if let index = labelFields[ObjectIdentifier(field)] {
            core.setDraftLabel(field.stringValue, ofField: index)
        }
    }

    func textDidChange(_ notification: Notification) {
        guard let text = notification.object as? NSTextView,
            let long = longFields.first(where: { $0.view === text })
        else { return }
        core.setDraftValue(text.string, ofField: long.index)
    }

    @objc private func addWebsite() {
        afterwards = .focusLastWebsite
        core.addDraftWebsite()
    }

    @objc private func addField() {
        afterwards = .focusLastCustomField
        core.addDraftField()
    }

    @objc private func addCheckbox() {
        afterwards = .focusLastCustomField
        core.addDraftCheckbox()
    }

    @objc private func addLinkedField() {
        afterwards = .focusLastCustomField
        core.addDraftLinkedField()
    }

    @objc private func askAgainToggled(_ sender: NSButton) {
        core.setDraftAsksForPassword(sender.state == .on)
    }

    @objc private func removeField(_ sender: NSButton) {
        core.removeDraftField(sender.tag)
    }

    @objc private func concealedToggled(_ sender: NSButton) {
        core.setDraftConcealed(sender.state == .on, ofField: sender.tag)
    }

    @objc private func generatePassword() {
        afterwards = .showPassword
        core.generateDraftPassword()
    }

    /// The choices go when the editor does.
    override func viewWillDisappear() {
        super.viewWillDisappear()
        generatorOptions?.close()
        generatorOptions = nil
    }

    /// The choices that say what a generated password is made of, as a popover on the
    /// button that was clicked. They are only the choices: what is in the password field
    /// stays as it is until a password is generated.
    @objc func showGeneratorOptions(_ sender: NSButton) {
        generatorOptions?.close()
        let options = GeneratorOptionsView(core: core)
        options.translatesAutoresizingMaskIntoConstraints = false
        let holder = NSView()
        holder.addSubview(options)
        NSLayoutConstraint.activate([
            options.topAnchor.constraint(equalTo: holder.topAnchor, constant: 14),
            options.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: 14),
            options.trailingAnchor.constraint(equalTo: holder.trailingAnchor, constant: -14),
            options.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -14),
            holder.widthAnchor.constraint(equalToConstant: 400),
        ])
        let controller = NSViewController()
        controller.view = holder
        let popover = NSPopover()
        popover.behavior = .transient
        popover.contentViewController = controller
        generatorOptions = popover
        // A window that is not on screen, as a test's is not, has nowhere to show it.
        if sender.window?.isVisible == true {
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .maxY)
        }
    }

    @objc private func generateKey() {
        core.generateDraftSSHKey()
    }

    /// Takes what is on the clipboard as the private key. The core says what it makes of it.
    @objc private func pasteKey(_ sender: NSButton) {
        guard let pasted = clipboard.string,
            let long = longFields.first(where: { $0.index == sender.tag })
        else { return }
        long.view.string = pasted
        core.setDraftValue(pasted, ofField: sender.tag)
    }

    @objc private func yesOrNoToggled(_ sender: NSButton) {
        core.setDraftValue(sender.state == .on ? "true" : "false", ofField: sender.tag)
    }

    /// Asks for the file to share, and tells the core where it is.
    @objc private func chooseFileClicked(_ sender: NSButton) {
        guard let window = view.window else { return }
        let index = sender.tag
        chooseFile(window) { [weak self] file in
            guard let self, let file else { return }
            self.core.setDraftValue(file.path, ofField: index)
            // Telling the core is like typing: it rebuilds nothing, so the name is put up here.
            func search(_ view: NSView) -> NSTextField? {
                if view.identifier?.rawValue == "editor.field.\(index)", let label = view as? NSTextField {
                    return label
                }
                return view.subviews.lazy.compactMap(search).first
            }
            if let label = search(self.form) {
                self.show(file: file.path, in: label)
            }
        }
    }

    @objc private func choiceChosen(_ sender: NSPopUpButton) {
        let choice = sender.selectedItem?.representedObject as? String
        core.setDraftValue(choice ?? "", ofField: sender.tag)
    }

    @objc private func matchingChosen(_ sender: NSPopUpButton) {
        let all = UriMatch.allCases
        let index = sender.indexOfSelectedItem
        if all.indices.contains(index) {
            core.setDraftMatching(all[index], ofField: sender.tag)
        }
    }

    @objc private func folderChosen(_ sender: NSPopUpButton) {
        // "No Folder", a line, then the folders.
        let index = sender.indexOfSelectedItem - 2
        core.setDraftFolder(folders.indices.contains(index) ? folders[index] : nil)
    }

    @objc private func favoriteToggled(_ sender: NSButton) {
        let isFavorite = sender.state == .on
        sender.contentTintColor = isFavorite ? .systemYellow : .secondaryLabelColor
        core.setDraftFavorite(isFavorite)
    }

    @objc func save() {
        core.save()
    }

    /// Closes the editor. If that would lose something, it is asked about first.
    @objc func cancel() {
        guard core.snapshot.draftChanged, let window = view.window else {
            return core.cancelEdit()
        }
        let alert = NSAlert.discardConfirmation()
        alert.beginSheetModal(for: window) { [core] response in
            if response == .alertFirstButtonReturn {
                core.cancelEdit()
            }
        }
    }
}

/// A field for a secret: dots, until the user asks to see what is being typed.
///
/// It is two fields, one that conceals and one that does not, of which one shows. They hold
/// the same text, and whichever is showing is the one that is typed into.
final class SecretField: NSView {
    private let concealing = NSSecureTextField()
    private let showing = NSTextField()
    /// The button that toggles this field, which shows an open or a struck-out eye.
    weak var revealButton: NSButton?

    /// The two fields, for whoever needs to know them: both report typing to the delegate.
    var fields: [NSTextField] { [concealing, showing] }

    var isRevealed = false {
        didSet {
            guard isRevealed != oldValue else { return }
            let (from, to) = isRevealed ? (concealing, showing) : (showing, concealing)
            let hadFocus = window?.firstResponder === from.currentEditor()
            to.stringValue = from.stringValue
            from.isHidden = true
            to.isHidden = false
            if hadFocus {
                window?.makeFirstResponder(to)
            }
            let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
            revealButton?.image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
            revealButton?.toolTip = description
            revealButton?.setAccessibilityLabel(description)
        }
    }

    init(
        value: String, named name: String, described description: String,
        delegate: any NSTextFieldDelegate
    ) {
        super.init(frame: .zero)
        showing.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        showing.isHidden = true
        for field in fields {
            field.stringValue = value
            field.isBordered = false
            field.drawsBackground = false
            field.focusRingType = .none
            field.lineBreakMode = .byTruncatingTail
            field.cell?.usesSingleLineMode = true
            field.cell?.isScrollable = true
            field.delegate = delegate
            field.setAccessibilityLabel(description)
            // Only one of the two is ever showing, so the name finds the one that is.
            field.named(name)
            addSubview(field)
            field.pinEdges(to: self)
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    @objc func toggle() {
        isRevealed.toggle()
    }
}

/// A place to type or paste a secret of several lines, which is out of sight until the user
/// asks to see it. What stands in for it says so, rather than leaving an empty space.
final class SecretArea: NSView {
    private let scroll = NSScrollView()
    private let cover = NSTextField(labelWithString: "")
    private let textView: NSTextView
    /// The button that toggles this area.
    weak var revealButton: NSButton?

    var isRevealed = false {
        didSet {
            guard isRevealed != oldValue else { return }
            show()
        }
    }

    init(textView: NSTextView) {
        self.textView = textView
        super.init(frame: .zero)
        scroll.documentView = textView
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        cover.textColor = .tertiaryLabelColor
        cover.named((textView.identifier?.rawValue ?? "secret") + ".cover")
        addSubview(scroll)
        addSubview(cover)
        scroll.pinEdges(to: self)
        cover.translatesAutoresizingMaskIntoConstraints = false
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            cover.leadingAnchor.constraint(equalTo: leadingAnchor),
            cover.topAnchor.constraint(equalTo: topAnchor, constant: 2),
            heightAnchor.constraint(equalToConstant: 84),
        ])
        show()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    private func show() {
        scroll.isHidden = !isRevealed
        cover.isHidden = isRevealed
        cover.stringValue =
            textView.string.isEmpty
            ? String(localized: "None. Show the field to paste or type a key.")
            : String(repeating: "•", count: 24)
        let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
        revealButton?.image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
        revealButton?.toolTip = description
        revealButton?.setAccessibilityLabel(description)
    }

    @objc func toggle() {
        isRevealed.toggle()
    }
}
