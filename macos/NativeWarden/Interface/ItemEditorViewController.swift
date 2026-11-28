import AppKit

/// The editor: an item's fields as controls, and Cancel and Save.
///
/// What is being edited is a draft that the core keeps. This screen puts a control on each
/// of its fields and passes on what is typed, as it is typed. Which fields there are, where a
/// new one goes, whether anything has changed and whether it can be saved are the core's to
/// say, and it says so in the snapshot.
///
/// The controls are built from the draft when the editor opens, and again whenever the core
/// says the draft's rows have changed: a field was added or removed, or the core filled one
/// in itself. Typing is not such a change, so nothing is rebuilt under the user's hands.
final class ItemEditorViewController: NSViewController, NSTextFieldDelegate, NSTextViewDelegate {
    private let core: Core

    private let scrollView = NSScrollView()
    private let form = NSStackView()
    private let titleLabel = NSTextField.caption("")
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
    private var notesField: (view: NSTextView, index: Int)?
    private var secretFields: [Int: SecretField] = [:]
    /// The password and the authenticator key, if the user has asked to see them. Each is
    /// one of a kind and keeps its place, so it can stay in sight when the rows are built
    /// again. A custom field that was being looked at is concealed again.
    private var shownSecrets: Set<FieldRole> = []
    /// Everything that takes input, to be put out of reach while the item is being saved.
    private var inputs: [NSControl] = []
    private var folders: [String] = []

    /// What to do once the rows have been built again after a change the user asked for.
    private enum Afterwards {
        case focusLastWebsite
        case focusLastCustomField
        case showPassword
    }
    private var afterwards: Afterwards?

    init(core: Core) {
        self.core = core
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func loadView() {
        form.orientation = .vertical
        form.alignment = .leading
        form.spacing = 14
        form.edgeInsets = NSEdgeInsets(top: 20, left: 24, bottom: 20, right: 24)
        form.translatesAutoresizingMaskIntoConstraints = false

        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(form)
        form.pinEdges(to: document)

        scrollView.documentView = document
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.named("editor")

        titleLabel.named("editor.title")
        nameField.font = .preferredFont(forTextStyle: .title2)
        nameField.placeholderString = String(localized: "Name")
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
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: container.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: separator.topAnchor),
            separator.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            separator.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            separator.bottomAnchor.constraint(equalTo: buttons.topAnchor, constant: -10),
            buttons.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 24),
            buttons.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -24),
            buttons.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -12),
            // The form is as wide as the pane and as tall as it needs to be.
            document.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
            document.trailingAnchor.constraint(equalTo: scrollView.contentView.trailingAnchor),
            document.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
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
        if core.snapshot.editing == .newLogin {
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
        notesField?.view.isEditable = !isSaving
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

    private func rebuild(from draft: Draft, editing: Editing?) {
        for view in form.arrangedSubviews {
            form.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        for (index, secret) in secretFields where draft.fields.indices.contains(index) {
            let role = draft.fields[index].role
            if role == .password || role == .totp {
                if secret.isRevealed {
                    shownSecrets.insert(role)
                } else {
                    shownSecrets.remove(role)
                }
            }
        }
        valueFields = [:]
        labelFields = [:]
        notesField = nil
        secretFields = [:]
        inputs = [nameField]
        folders = draft.folders

        titleLabel.stringValue =
            editing == .newLogin
            ? String(localized: "New Login")
            : String(localized: "Edit \(draft.kind.label)")
        // The name is typed here and kept there. It is only written back when the rows are
        // built again, and by then the core has every keystroke.
        nameField.stringValue = draft.name
        let icon = NSImageView()
        icon.image = draft.kind.symbol
        icon.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 26, weight: .regular)
        icon.contentTintColor = .controlAccentColor
        icon.setContentHuggingPriority(.required, for: .horizontal)
        let naming = NSStackView(views: [titleLabel, nameField])
        naming.orientation = .vertical
        naming.alignment = .leading
        naming.spacing = 4
        nameField.widthAnchor.constraint(equalTo: naming.widthAnchor).isActive = true
        let header = row([icon, naming], spacing: 12)
        header.alignment = .centerY
        add(header)
        form.setCustomSpacing(20, after: header)

        // The rows, in the core's order, with a way to add another after the last of each
        // kind there can be more of.
        let lastWebsite = draft.fields.lastIndex { $0.role == .uri }
        let lastCustom = draft.fields.lastIndex { $0.role == .custom }
        // The addresses follow what else a login has, and so does the way to add one.
        let lastOfTheLogin = draft.fields.lastIndex {
            [.username, .password, .totp, .uri].contains($0.role)
        }
        let addWebsite = { [unowned self] in
            self.addButton(
                String(localized: "Add Website"), named: "editor.addWebsite",
                #selector(self.addWebsite))
        }
        let addField = { [unowned self] in
            self.addButton(
                String(localized: "Add Field"), named: "editor.addField", #selector(self.addField))
        }
        for (index, field) in draft.fields.enumerated() {
            if field.role == .notes, lastCustom == nil, draft.canAddField {
                // No custom field yet: the button goes where the first one would.
                add(addField())
            }
            add(fieldRow(for: field, at: index))
            if index == lastOfTheLogin, draft.canAddWebsite {
                add(addWebsite())
            }
            if index == lastCustom, draft.canAddField {
                add(addField())
            }
        }

        let folder = NSPopUpButton()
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
        folder.named("editor.folder")
        inputs.append(folder)
        let favorite = NSButton(
            checkboxWithTitle: String(localized: "Favorite"), target: self,
            action: #selector(favoriteToggled(_:)))
        favorite.state = draft.isFavorite ? .on : .off
        favorite.named("editor.favorite")
        inputs.append(favorite)
        let filing = captioned(String(localized: "Folder"), row([folder, spacer(), favorite]))
        add(filing)

        let done = afterwards
        afterwards = nil
        switch done {
        case .focusLastWebsite:
            focusValue(ofFieldAt: lastWebsite)
        case .focusLastCustomField:
            if let lastCustom, let label = labelField(forFieldAt: lastCustom) {
                view.window?.makeFirstResponder(label)
            }
        case .showPassword:
            // A password nobody typed is one the user has yet to see.
            shownSecrets.insert(.password)
        case nil:
            break
        }
        for (index, secret) in secretFields where shownSecrets.contains(draft.fields[index].role) {
            secret.isRevealed = true
        }
    }

    /// Adds a view to the form, as wide as the form.
    private func add(_ view: NSView) {
        form.addArrangedSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        view.widthAnchor.constraint(
            equalTo: form.widthAnchor, constant: -(form.edgeInsets.left + form.edgeInsets.right)
        ).isActive = true
    }

    private func addButton(_ title: String, named name: String, _ action: Selector) -> NSView {
        let button = NSButton(title: title, target: self, action: action)
        button.bezelStyle = .rounded
        button.controlSize = .small
        button.image = Symbol.add.image(title)
        button.imagePosition = .imageLeading
        button.named(name)
        inputs.append(button)
        return row([button, spacer()])
    }

    /// One field of the draft as controls.
    private func fieldRow(for field: DraftField, at index: Int) -> NSView {
        let name = "editor.field.\(index)"
        if field.role == .notes {
            return captioned(
                field.role.editingLabel, notesControl(for: field, at: index, named: name))
        }

        var controls: [NSView] = []
        let caption: String
        if field.role == .custom {
            // A custom field has a name of its own, which is edited like its value.
            let label = NSTextField()
            label.stringValue = field.label
            label.placeholderString = String(localized: "Field Name")
            label.delegate = self
            label.setAccessibilityLabel(String(localized: "Field Name"))
            label.named(name + ".label")
            label.widthAnchor.constraint(equalToConstant: 140).isActive = true
            labelFields[ObjectIdentifier(label)] = index
            inputs.append(label)
            controls.append(label)
            caption = field.label.isEmpty ? String(localized: "Custom Field") : field.label
        } else {
            caption = field.role.editingLabel
        }

        if field.isConcealed {
            let secret = SecretField(
                value: field.value, named: name, described: caption, delegate: self)
            for inner in secret.fields {
                valueFields[ObjectIdentifier(inner)] = index
                inputs.append(inner)
            }
            secretFields[index] = secret
            controls.append(secret)
            let reveal = NSButton.symbol(
                .show, described: String(localized: "Show"), target: secret,
                action: #selector(SecretField.toggle))
            reveal.named(name + ".reveal")
            secret.revealButton = reveal
            controls.append(reveal)
        } else {
            let value = NSTextField()
            value.stringValue = field.value
            value.delegate = self
            value.setAccessibilityLabel(caption)
            if field.role == .custom {
                value.placeholderString = String(localized: "Value")
            }
            if field.role.prefersFixedWidth {
                value.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
            }
            value.named(name)
            valueFields[ObjectIdentifier(value)] = index
            inputs.append(value)
            controls.append(value)
        }

        if field.role == .password {
            let generate = NSButton.symbol(
                .generate, described: String(localized: "Generate Password"), target: self,
                action: #selector(generatePassword))
            generate.named("editor.generate")
            inputs.append(generate)
            controls.append(generate)
        }
        if field.role == .custom {
            let concealed = NSButton(
                checkboxWithTitle: String(localized: "Concealed"), target: self,
                action: #selector(concealedToggled(_:)))
            concealed.state = field.isConcealed ? .on : .off
            concealed.tag = index
            concealed.named(name + ".concealed")
            inputs.append(concealed)
            controls.append(concealed)
        }
        if field.canRemove {
            let remove = NSButton.symbol(
                .remove, described: String(localized: "Remove"), target: self,
                action: #selector(removeField(_:)))
            remove.tag = index
            remove.named(name + ".remove")
            inputs.append(remove)
            controls.append(remove)
        }
        for control in controls.dropFirst(field.role == .custom ? 2 : 1) {
            control.setContentHuggingPriority(.required, for: .horizontal)
        }

        let line = row(controls, spacing: 6)
        line.alignment = .centerY
        // A custom field is captioned by its own name field.
        return field.role == .custom ? line : captioned(field.role.editingLabel, line)
    }

    private func notesControl(for field: DraftField, at index: Int, named name: String) -> NSView {
        let text = NSTextView()
        text.string = field.value
        text.isRichText = false
        text.allowsUndo = true
        text.font = .preferredFont(forTextStyle: .body)
        text.textContainerInset = NSSize(width: 2, height: 5)
        text.isVerticallyResizable = true
        text.isHorizontallyResizable = false
        text.autoresizingMask = [.width]
        text.textContainer?.widthTracksTextView = true
        // Notes hold codes and addresses as often as prose, and those are not to be improved.
        text.isAutomaticQuoteSubstitutionEnabled = false
        text.isAutomaticDashSubstitutionEnabled = false
        text.isAutomaticTextReplacementEnabled = false
        text.isAutomaticSpellingCorrectionEnabled = false
        text.delegate = self
        text.setAccessibilityLabel(field.role.editingLabel)
        text.named(name)
        notesField = (text, index)

        let scroll = NSScrollView()
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.heightAnchor.constraint(equalToConstant: 96).isActive = true
        return scroll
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

    private func focusValue(ofFieldAt index: Int?) {
        guard let index else { return }
        func search(_ view: NSView) -> NSTextField? {
            if let field = view as? NSTextField, !field.isHidden,
                valueFields[ObjectIdentifier(field)] == index
            {
                return field
            }
            return view.subviews.lazy.compactMap(search).first
        }
        if let field = search(form) {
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
        guard let notesField, notification.object as? NSTextView === notesField.view else { return }
        core.setDraftValue(notesField.view.string, ofField: notesField.index)
    }

    @objc private func addWebsite() {
        afterwards = .focusLastWebsite
        core.addDraftWebsite()
    }

    @objc private func addField() {
        afterwards = .focusLastCustomField
        core.addDraftField()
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

    @objc private func folderChosen(_ sender: NSPopUpButton) {
        // "No Folder", a line, then the folders.
        let index = sender.indexOfSelectedItem - 2
        core.setDraftFolder(folders.indices.contains(index) ? folders[index] : nil)
    }

    @objc private func favoriteToggled(_ sender: NSButton) {
        core.setDraftFavorite(sender.state == .on)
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
