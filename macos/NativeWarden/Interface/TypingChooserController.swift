import AppKit

/// Borderless floating panel that can become key to accept keyboard input and cancels on Escape.
private final class KeyPanel: NSPanel {
    override var canBecomeKey: Bool { true }

    /// Dismisses the chooser when Escape is pressed from any control.
    override func cancelOperation(_ sender: Any?) {
        (delegate as? TypingChooserController)?.cancel()
    }
}

/// Interactive floating window used during auto-type when user input is needed: choosing a
/// login, entering the master password for a protected login, or informing the user that
/// Accessibility permission is required.
///
/// Unlike `TypingPanelController`, this window activates and takes keyboard focus. All
/// matching, filtering, validation, and stage transitions are driven by the core.
@MainActor
final class TypingChooserController: NSObject, NSTableViewDataSource, NSTableViewDelegate,
    NSSearchFieldDelegate, NSWindowDelegate
{
    let window: NSPanel

    /// Callbacks for search input, login selection (with optional remember-window text),
    /// master password submission, cancellation, and opening Accessibility settings.
    var onSearch: (String) -> Void = { _ in }
    var onChoose: (String, String?) -> Void = { _, _ in }
    var onPassword: (String) -> Void = { _ in }
    var onCancel: () -> Void = {}
    var onOpenSettings: () -> Void = {}

    /// Whether the chooser window is currently shown for an active request.
    private(set) var isShown = false

    private let intoLabel = NSTextField(labelWithString: "")
    private let caution = NSTextField.paragraph()
    // Login picker controls.
    private let searchField = NSSearchField()
    private let table = NSTableView()
    private let scroll = NSScrollView()
    private let emptyLabel = NSTextField.paragraph()
    private let chooseButton = NSButton()
    // Controls for remembering the selected login for matching window titles.
    private let rememberBox = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let rememberField = NSTextField()
    private var remembering = NSView()
    // Validation errors for the remember-window text.
    private let problemView = ProblemView(named: "typing.problem")
    // Master password reprompt controls.
    private let asksLabel = NSTextField.paragraph()
    private let passwordField = NSSecureTextField()
    private let wrongLabel = NSTextField.paragraph()
    private let spinner = NSProgressIndicator()
    private let submitButton = NSButton()
    // Accessibility permission guidance.
    private let unreachableLabel = NSTextField.paragraph()
    private let settingsButton = NSButton()
    private let cancelButton = NSButton()

    private var choosing = NSView()
    private var asking = NSView()
    private var logins: [Typing.Login] = []
    private var shown: (request: UInt64, stage: Typing.Stage)?
    /// Initial window-title match text suggested by the core; once populated, user edits take over.
    private var offered: String?
    private var shownProblem: Problem?

    override init() {
        window = KeyPanel(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 380),
            styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: true)
        super.init()
        window.title = String(localized: "Auto-Type Login")
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.isFloatingPanel = true
        window.level = .floating
        window.hidesOnDeactivate = false
        window.isReleasedWhenClosed = false
        // Recalculate Tab order automatically as stages show and hide controls.
        window.autorecalculatesKeyViewLoop = true
        window.delegate = self
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            window.standardWindowButton(button)?.isHidden = true
        }

        let title = NSTextField(labelWithString: String(localized: "Auto-Type Login"))
        title.font = .systemFont(ofSize: 17, weight: .semibold)
        intoLabel.textColor = .secondaryLabelColor
        intoLabel.font = .preferredFont(forTextStyle: .subheadline)
        intoLabel.lineBreakMode = .byTruncatingMiddle
        intoLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        intoLabel.named("typing.into")
        caution.font = .preferredFont(forTextStyle: .subheadline)
        caution.textColor = .secondaryLabelColor
        caution.named("typing.caution")

        // Search field and login list.
        searchField.placeholderString = String(localized: "Search Logins")
        searchField.sendsSearchStringImmediately = true
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.delegate = self
        searchField.named("typing.search")
        table.addTableColumn(NSTableColumn(identifier: NSUserInterfaceItemIdentifier("login")))
        table.headerView = nil
        table.rowHeight = 40
        table.style = .inset
        table.backgroundColor = .clear
        table.allowsEmptySelection = false
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.doubleAction = #selector(chooseSelected)
        table.setAccessibilityLabel(String(localized: "Logins"))
        table.named("typing.logins")
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.borderType = .noBorder
        emptyLabel.alignment = .center
        emptyLabel.textColor = .secondaryLabelColor
        emptyLabel.named("typing.empty")
        let list = NSView()
        for view in [scroll, emptyLabel] {
            view.translatesAutoresizingMaskIntoConstraints = false
            list.addSubview(view)
        }
        NSLayoutConstraint.activate([
            list.heightAnchor.constraint(equalToConstant: 200),
            scroll.topAnchor.constraint(equalTo: list.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: list.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: list.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: list.trailingAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: list.centerYAnchor),
            emptyLabel.leadingAnchor.constraint(equalTo: list.leadingAnchor, constant: 24),
            emptyLabel.trailingAnchor.constraint(equalTo: list.trailingAnchor, constant: -24),
        ])
        // Option to save an `apptitle://` match rule for this window.
        rememberBox.title = String(
            localized: "Remember this login for windows whose title contains:")
        rememberBox.target = self
        rememberBox.action = #selector(rememberToggled)
        rememberBox.named("typing.remember")
        rememberField.placeholderString = String(localized: "Window Title Text")
        rememberField.setAccessibilityLabel(String(localized: "Window title text"))
        rememberField.lineBreakMode = .byTruncatingTail
        rememberField.isEnabled = false
        rememberField.delegate = self
        rememberField.named("typing.remember.words")
        // Indent the text field under the checkbox title.
        let words = row([rememberField])
        words.edgeInsets = NSEdgeInsets(top: 0, left: 20, bottom: 0, right: 0)
        remembering = column([rememberBox, words], spacing: 6)
        choosing = column([searchField, list, remembering, problemView], spacing: 10)

        // Master password prompt for protected logins.
        asksLabel.named("typing.asks")
        passwordField.placeholderString = String(localized: "Master Password")
        passwordField.target = self
        passwordField.action = #selector(submitPassword)
        passwordField.setAccessibilityLabel(String(localized: "Master Password"))
        passwordField.named("typing.password")
        wrongLabel.stringValue = String(localized: "Incorrect master password.")
        wrongLabel.textColor = .systemRed
        wrongLabel.font = .preferredFont(forTextStyle: .subheadline)
        wrongLabel.named("typing.wrong")
        asking = column([asksLabel, passwordField, wrongLabel], spacing: 10)

        unreachableLabel.stringValue = String(
            localized:
                "NativeWarden needs Accessibility permission to read window titles and type into other apps. Allow NativeWarden in System Settings under Privacy & Security > Accessibility, then press the shortcut again."
        )
        unreachableLabel.named("typing.unreachable")

        // Action buttons.
        func button(_ button: NSButton, _ title: String, _ action: Selector, _ name: String) {
            button.title = title
            button.bezelStyle = .rounded
            button.target = self
            button.action = action
            button.named(name)
        }
        button(chooseButton, String(localized: "Choose"), #selector(chooseSelected), "typing.choose")
        button(submitButton, String(localized: "Continue"), #selector(submitPassword), "typing.submit")
        button(
            settingsButton, String(localized: "Open System Settings…"), #selector(openSettings),
            "typing.openSettings")
        button(cancelButton, String(localized: "Cancel"), #selector(cancel), "typing.cancel")
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        let buttons = row([
            spacer(), spinner, cancelButton, settingsButton, submitButton, chooseButton,
        ])

        let form = column(
            [title, intoLabel, caution, choosing, asking, unreachableLabel, buttons], spacing: 12)
        form.setCustomSpacing(2, after: title)
        form.translatesAutoresizingMaskIntoConstraints = false
        // Use standard macOS popover vibrancy for floating panels.
        let backing = NSVisualEffectView()
        backing.material = .popover
        backing.blendingMode = .behindWindow
        backing.state = .active
        backing.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: backing.topAnchor, constant: 22),
            form.leadingAnchor.constraint(equalTo: backing.leadingAnchor, constant: 22),
            form.trailingAnchor.constraint(equalTo: backing.trailingAnchor, constant: -22),
            form.bottomAnchor.constraint(equalTo: backing.bottomAnchor, constant: -18),
            backing.widthAnchor.constraint(equalToConstant: 460),
        ])
        window.contentView = backing
        // Cancel automatically if the user switches away from NativeWarden.
        NotificationCenter.default.addObserver(
            self, selector: #selector(appWasLeft), name: NSApplication.didResignActiveNotification,
            object: nil)
    }

    @objc private func appWasLeft() {
        if isShown {
            cancel()
        }
    }

    // MARK: Rendering

    /// Updates the chooser UI for the current auto-type stage.
    /// `isChecking` indicates whether a submitted master password is being verified.
    func show(_ typing: Typing, isChecking: Bool) {
        let isAnother = shown?.request != typing.request || !isShown
        let isAnotherStage = shown?.stage != typing.stage
        shown = (typing.request, typing.stage)
        isShown = true

        intoLabel.stringValue = String(localized: "Into “\(typing.window)”")
        let isChoosing = typing.stage == .choose
        let isAsking = typing.stage == .password
        let isUnreachable = typing.stage == .unreachable
        // Warn when targeting a web browser because Auto-Type cannot verify the page URL.
        caution.stringValue =
            isChoosing && typing.isBrowser
            ? String(
                localized:
                    "This is a web browser. NativeWarden cannot verify which website is open, so make sure you are on the right page."
            ) : ""
        caution.isHidden = caution.stringValue.isEmpty
        choosing.isHidden = !isChoosing
        asking.isHidden = !isAsking
        unreachableLabel.isHidden = !isUnreachable
        chooseButton.isHidden = !isChoosing
        submitButton.isHidden = !isAsking
        settingsButton.isHidden = !isUnreachable
        cancelButton.title = isUnreachable ? String(localized: "Close") : String(localized: "Cancel")
        // Assign Return to the primary button for the active stage.
        chooseButton.keyEquivalent = isChoosing ? "\r" : ""
        submitButton.keyEquivalent = isAsking ? "\r" : ""
        settingsButton.keyEquivalent = isUnreachable ? "\r" : ""

        // Track whether layout height needs to be recalculated.
        var isAnotherSize = isAnother || isAnotherStage
        if isAnother {
            searchField.stringValue = ""
            rememberBox.state = .off
            offered = nil
        }
        if isAnother || isAnotherStage {
            passwordField.stringValue = ""
        }
        // Populate the remember-window suggestion when offered by the core.
        let offer = isChoosing ? typing.remember : nil
        if offer != offered || isAnother {
            isAnotherSize = isAnotherSize || (offer == nil) != remembering.isHidden
            offered = offer
            rememberField.stringValue = offer ?? ""
        }
        remembering.isHidden = offered == nil
        rememberField.isEnabled = rememberBox.state == .on
        // Display any validation error for the remember-window text from this request.
        let refused = isChoosing ? typing.rememberProblem : nil
        if refused != shownProblem || isAnother {
            isAnotherSize = isAnotherSize || (refused == nil) != problemView.isHidden
                || refused?.detail != shownProblem?.detail
            shownProblem = refused
            problemView.show(refused)
        }
        if isChoosing {
            // Only reload the table when the list changes so selection is preserved.
            if logins != typing.logins || isAnother {
                logins = typing.logins
                table.reloadData()
                if !logins.isEmpty {
                    table.selectRowIndexes([0], byExtendingSelection: false)
                }
            }
            emptyLabel.stringValue =
                typing.search.isEmpty
                ? String(localized: "No login matches this window. Search for one to auto-type.")
                : String(localized: "No matching logins found.")
            emptyLabel.isHidden = !logins.isEmpty
            scroll.isHidden = logins.isEmpty
            chooseButton.isEnabled = !logins.isEmpty
        } else {
            logins = []
        }
        if isAsking {
            asksLabel.stringValue = String(
                localized:
                    "“\(typing.login ?? "")” requires your master password before auto-typing.")
            let wasWrong = typing.wasWrong && !isChecking
            if wasWrong, wrongLabel.isHidden {
                // Clear the incorrect password so the user can retype immediately.
                passwordField.stringValue = ""
            }
            wrongLabel.isHidden = !wasWrong
            passwordField.isEnabled = !isChecking
            submitButton.isEnabled = !isChecking
            if isChecking {
                spinner.startAnimation(nil)
            } else {
                spinner.stopAnimation(nil)
            }
        } else {
            wrongLabel.isHidden = true
            spinner.stopAnimation(nil)
        }

        if isAnotherSize, let content = window.contentView {
            content.layoutSubtreeIfNeeded()
            let top = window.frame.maxY
            window.setContentSize(content.fittingSize)
            if !isAnother {
                // Keep the top edge anchored when resizing between stages.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
        if isAnother || isAnotherStage {
            // Move keyboard focus to the active stage's primary control.
            window.makeFirstResponder(
                isChoosing ? searchField : isAsking ? passwordField : cancelButton)
        }
    }

    /// Hides the chooser window and resets transient UI state.
    func hide() {
        guard isShown else { return }
        isShown = false
        shown = nil
        logins = []
        passwordField.stringValue = ""
        rememberBox.state = .off
        rememberField.stringValue = ""
        offered = nil
        shownProblem = nil
        problemView.show(nil)
        window.orderOut(nil)
    }

    // MARK: User Actions

    @objc private func searchChanged() {
        onSearch(searchField.stringValue)
    }

    @objc private func rememberToggled() {
        rememberField.isEnabled = rememberBox.state == .on
    }

    /// Confirms the selected login, passing the remember-window text if the checkbox is checked.
    @objc private func chooseSelected() {
        guard shown?.stage == .choose, logins.indices.contains(table.selectedRow) else { return }
        let remember =
            offered != nil && rememberBox.state == .on ? rememberField.stringValue : nil
        onChoose(logins[table.selectedRow].id, remember)
    }

    @objc private func submitPassword() {
        guard shown?.stage == .password, passwordField.isEnabled,
            !passwordField.stringValue.isEmpty
        else { return }
        onPassword(passwordField.stringValue)
    }

    @objc private func openSettings() {
        onOpenSettings()
    }

    @objc func cancel() {
        onCancel()
    }

    /// Handles arrow-key navigation in the login list from the search field, Return to confirm,
    /// and Escape to cancel.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy command: Selector) -> Bool {
        switch command {
        case #selector(NSResponder.moveDown(_:)), #selector(NSResponder.moveUp(_:)):
            guard control === searchField else { return false }
            guard !logins.isEmpty else { return true }
            let step = command == #selector(NSResponder.moveDown(_:)) ? 1 : -1
            let next = min(max(table.selectedRow + step, 0), logins.count - 1)
            table.selectRowIndexes([next], byExtendingSelection: false)
            table.scrollRowToVisible(next)
            return true
        case #selector(NSResponder.insertNewline(_:)):
            chooseSelected()
            return true
        case #selector(NSResponder.cancelOperation(_:)):
            cancel()
            return true
        default:
            return false
        }
    }

    // MARK: Table Data Source & Delegate

    func numberOfRows(in tableView: NSTableView) -> Int {
        logins.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard logins.indices.contains(row) else { return nil }
        let login = logins[row]
        let name = NSTextField(labelWithString: login.name)
        name.lineBreakMode = .byTruncatingTail
        let username = NSTextField(labelWithString: login.username)
        username.font = .preferredFont(forTextStyle: .subheadline)
        username.textColor = .secondaryLabelColor
        username.lineBreakMode = .byTruncatingMiddle
        username.isHidden = login.username.isEmpty
        let texts = NSStackView(views: [name, username])
        texts.orientation = .vertical
        texts.alignment = .leading
        texts.spacing = 1
        texts.translatesAutoresizingMaskIntoConstraints = false
        let cell = NSTableCellView()
        cell.addSubview(texts)
        cell.setAccessibilityLabel(login.name)
        NSLayoutConstraint.activate([
            texts.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
            texts.trailingAnchor.constraint(lessThanOrEqualTo: cell.trailingAnchor, constant: -4),
            texts.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
        ])
        return cell
    }
}
