import AppKit

/// A panel that takes the keyboard, which a panel does not do by itself where it has no
/// title bar to speak of.
private final class KeyPanel: NSPanel {
    override var canBecomeKey: Bool { true }

    /// Escape says no, wherever in the window the keyboard is.
    override func cancelOperation(_ sender: Any?) {
        (delegate as? TypingChooserController)?.cancel()
    }
}

/// The small window that a request to type a login is seen through in, where there is
/// something to ask or to say: which login is meant, the master password for one that asks
/// for it, or that nothing typed would reach the window.
///
/// It comes up over whatever is in front and takes the keyboard, which is what sets it
/// apart from the panel the login is then typed from. It draws what the core says of the
/// request and passes on what is chosen. Which logins there are to choose from, why the
/// user is asked, what a window can be remembered by and whether the words for that will
/// do, and what a choice comes to are the core's.
@MainActor
final class TypingChooserController: NSObject, NSTableViewDataSource, NSTableViewDelegate,
    NSSearchFieldDelegate, NSWindowDelegate
{
    let window: NSPanel

    /// What is passed on: what is looked for, the login that was chosen by its id with
    /// the words it is to be remembered for the window by, if it is to be, the master
    /// password that was given, that the user would not say, and that they want to be
    /// shown where the system's permission is given.
    var onSearch: (String) -> Void = { _ in }
    var onChoose: (String, String?) -> Void = { _, _ in }
    var onPassword: (String) -> Void = { _ in }
    var onCancel: () -> Void = {}
    var onOpenSettings: () -> Void = {}

    /// Whether the window is up for a request just now.
    private(set) var isShown = false

    private let intoLabel = NSTextField(labelWithString: "")
    private let caution = NSTextField.paragraph()
    // Choosing a login.
    private let searchField = NSSearchField()
    private let table = NSTableView()
    private let scroll = NSScrollView()
    private let emptyLabel = NSTextField.paragraph()
    private let chooseButton = NSButton()
    // Remembering the login for the window: whether to, and by what. The core offers the
    // words, and says whether what was made of them will do.
    private let rememberBox = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let rememberField = NSTextField()
    private var remembering = NSView()
    // Why the core would not have the words, said where they were entered.
    private let problemView = ProblemView(named: "typing.problem")
    // The master password, for a login that asks for it.
    private let asksLabel = NSTextField.paragraph()
    private let passwordField = NSSecureTextField()
    private let wrongLabel = NSTextField.paragraph()
    private let spinner = NSProgressIndicator()
    private let submitButton = NSButton()
    // A window nothing typed would reach.
    private let unreachableLabel = NSTextField.paragraph()
    private let settingsButton = NSButton()
    private let cancelButton = NSButton()

    private var choosing = NSView()
    private var asking = NSView()
    private var logins: [Typing.Login] = []
    private var shown: (request: UInt64, stage: Typing.Stage)?
    /// The words that were offered to remember the window by: they are put in the field
    /// when they are offered, and what is in it from then on is the user's.
    private var offered: String?
    private var shownProblem: Problem?

    override init() {
        window = KeyPanel(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 380),
            styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: true)
        super.init()
        window.title = String(localized: "Type a Login")
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.isFloatingPanel = true
        window.level = .floating
        window.hidesOnDeactivate = false
        window.isReleasedWhenClosed = false
        // What is in it comes and goes with the stage, and Tab goes through what is there.
        window.autorecalculatesKeyViewLoop = true
        window.delegate = self
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            window.standardWindowButton(button)?.isHidden = true
        }

        let title = NSTextField(labelWithString: String(localized: "Type a Login"))
        title.font = .systemFont(ofSize: 17, weight: .semibold)
        intoLabel.textColor = .secondaryLabelColor
        intoLabel.font = .preferredFont(forTextStyle: .subheadline)
        intoLabel.lineBreakMode = .byTruncatingMiddle
        intoLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        intoLabel.named("typing.into")
        caution.font = .preferredFont(forTextStyle: .subheadline)
        caution.textColor = .secondaryLabelColor
        caution.named("typing.caution")

        // Choosing: what is looked for, and the logins there are.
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
        // Remembering it for the window: a box to tick, and under it the words the
        // window is remembered by, which are the user's to change once it is ticked.
        rememberBox.title = String(
            localized: "Remember this login for windows whose title contains:")
        rememberBox.target = self
        rememberBox.action = #selector(rememberToggled)
        rememberBox.named("typing.remember")
        rememberField.placeholderString = String(localized: "Words in the Title")
        rememberField.setAccessibilityLabel(String(localized: "Words in the title"))
        rememberField.lineBreakMode = .byTruncatingTail
        rememberField.isEnabled = false
        rememberField.delegate = self
        rememberField.named("typing.remember.words")
        // Set in under the box's title, as what depends on a box is.
        let words = row([rememberField])
        words.edgeInsets = NSEdgeInsets(top: 0, left: 20, bottom: 0, right: 0)
        remembering = column([rememberBox, words], spacing: 6)
        choosing = column([searchField, list, remembering, problemView], spacing: 10)

        // The master password, for a login that asks for it before it gives anything.
        asksLabel.named("typing.asks")
        passwordField.placeholderString = String(localized: "Master Password")
        passwordField.target = self
        passwordField.action = #selector(submitPassword)
        passwordField.setAccessibilityLabel(String(localized: "Master Password"))
        passwordField.named("typing.password")
        wrongLabel.stringValue = String(localized: "That is not the master password.")
        wrongLabel.textColor = .systemRed
        wrongLabel.font = .preferredFont(forTextStyle: .subheadline)
        wrongLabel.named("typing.wrong")
        asking = column([asksLabel, passwordField, wrongLabel], spacing: 10)

        unreachableLabel.stringValue = String(
            localized:
                "NativeWarden types into other apps, and reads the titles of their windows, only once you have allowed it. Allow NativeWarden under Privacy & Security and Accessibility in System Settings, and then press the shortcut again."
        )
        unreachableLabel.named("typing.unreachable")

        // What there is to do, and not doing it.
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
        // The system's own material for something that comes up over other windows.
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
        // Going to another app leaves the question where it was: it is taken off the
        // screen, and nothing is typed.
        NotificationCenter.default.addObserver(
            self, selector: #selector(appWasLeft), name: NSApplication.didResignActiveNotification,
            object: nil)
    }

    @objc private func appWasLeft() {
        if isShown {
            cancel()
        }
    }

    // MARK: Drawing what the core says

    /// Draws what the core says of the request: which login, the master password, or
    /// that nothing typed would reach the window. `isChecking` is whether a master
    /// password that was given is being checked.
    func show(_ typing: Typing, isChecking: Bool) {
        let isAnother = shown?.request != typing.request || !isShown
        let isAnotherStage = shown?.stage != typing.stage
        shown = (typing.request, typing.stage)
        isShown = true

        intoLabel.stringValue = String(localized: "Into “\(typing.window)”")
        let isChoosing = typing.stage == .choose
        let isAsking = typing.stage == .password
        let isUnreachable = typing.stage == .unreachable
        // Why the user is asked, where that is for a reason of the window's own.
        caution.stringValue =
            isChoosing && typing.isBrowser
            ? String(
                localized:
                    "This is a web browser. NativeWarden cannot tell which website it is showing, so make sure the page is the one you mean."
            ) : ""
        caution.isHidden = caution.stringValue.isEmpty
        choosing.isHidden = !isChoosing
        asking.isHidden = !isAsking
        unreachableLabel.isHidden = !isUnreachable
        chooseButton.isHidden = !isChoosing
        submitButton.isHidden = !isAsking
        settingsButton.isHidden = !isUnreachable
        cancelButton.title = isUnreachable ? String(localized: "Close") : String(localized: "Cancel")
        // Return does what is usual at each stage.
        chooseButton.keyEquivalent = isChoosing ? "\r" : ""
        submitButton.keyEquivalent = isAsking ? "\r" : ""
        settingsButton.keyEquivalent = isUnreachable ? "\r" : ""

        // Whether what is in the window takes another amount of room than it did.
        var isAnotherSize = isAnother || isAnotherStage
        if isAnother {
            searchField.stringValue = ""
            rememberBox.state = .off
            offered = nil
        }
        if isAnother || isAnotherStage {
            passwordField.stringValue = ""
        }
        // Remembering the login for the window, where the core offers to: the words it
        // offers are put in the field as they are offered, and are the user's from then.
        let offer = isChoosing ? typing.remember : nil
        if offer != offered || isAnother {
            isAnotherSize = isAnotherSize || (offer == nil) != remembering.isHidden
            offered = offer
            rememberField.stringValue = offer ?? ""
        }
        remembering.isHidden = offered == nil
        rememberField.isEnabled = rememberBox.state == .on
        // Why the core would not have the words the window was to be remembered by,
        // the last time a login was chosen with them. The request says it for itself:
        // the problem the app has may be of something else, and older than the request.
        let refused = isChoosing ? typing.rememberProblem : nil
        if refused != shownProblem || isAnother {
            isAnotherSize = isAnotherSize || (refused == nil) != problemView.isHidden
                || refused?.detail != shownProblem?.detail
            shownProblem = refused
            problemView.show(refused)
        }
        if isChoosing {
            // Drawn again only when the logins are others: the one that is selected
            // stays so.
            if logins != typing.logins || isAnother {
                logins = typing.logins
                table.reloadData()
                if !logins.isEmpty {
                    table.selectRowIndexes([0], byExtendingSelection: false)
                }
            }
            emptyLabel.stringValue =
                typing.search.isEmpty
                ? String(localized: "No login is set up for this window. Search for the one to type.")
                : String(localized: "No login found.")
            emptyLabel.isHidden = !logins.isEmpty
            scroll.isHidden = logins.isEmpty
            chooseButton.isEnabled = !logins.isEmpty
        } else {
            logins = []
        }
        if isAsking {
            asksLabel.stringValue = String(
                localized:
                    "“\(typing.login ?? "")” asks for your master password before it is typed.")
            let wasWrong = typing.wasWrong && !isChecking
            if wasWrong, wrongLabel.isHidden {
                // The one that was given was not it: the field is empty for the next.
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
                // The top stays where it is, and the bottom moves.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
        if isAnother || isAnotherStage {
            // The keyboard is where the next thing is typed.
            window.makeFirstResponder(
                isChoosing ? searchField : isAsking ? passwordField : cancelButton)
        }
    }

    /// Takes the window off the screen: the request has moved on, or is over.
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

    // MARK: What the user does

    @objc private func searchChanged() {
        onSearch(searchField.stringValue)
    }

    @objc private func rememberToggled() {
        rememberField.isEnabled = rememberBox.state == .on
    }

    /// Chooses the login that is selected, to be remembered for the window by the words
    /// as they stand if that is ticked. Whether those words will do is the core's to say.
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

    /// The arrows go through the logins from the field that looks for them, and Return
    /// there, or in the field for the words, chooses the one that is selected.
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

    // MARK: The list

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
