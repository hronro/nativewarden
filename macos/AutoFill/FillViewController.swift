import AppKit

/// What the system's AutoFill shows when it needs the user: the vault to be unlocked, a
/// login to be chosen, or the master password for a login that asks for it again.
///
/// It holds no vault. Everything it shows it has asked the app for, through a `Filler`, and
/// the same goes for what it gives back. So it also has something to say when the app is
/// not there to be asked.
///
/// It is the same view whoever puts it up: the extension, for the system, and the tests,
/// which answer for the system.
@MainActor
final class FillViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate,
    NSSearchFieldDelegate
{
    /// What is asked for.
    enum Wanted: Equatable, Sendable {
        /// A username and a password.
        case password
        /// A one-time code, from a login's authenticator key.
        case code
    }

    /// How it ended.
    enum Outcome: Equatable, Sendable {
        case password(username: String, password: String)
        case code(String)
        case cancelled
        /// The login that was asked for by name is not there any more.
        case notFound
    }

    /// What is showing.
    enum Screen: Equatable {
        case waiting
        /// The app is not running.
        case unreachable
        /// The app is another version than the extension.
        case incompatible
        /// Something answers where the app is expected, and is not the app.
        case untrusted
        case loggedOut
        case locked
        case list
        /// A login asks for the master password again: the one with this id.
        case asksAgain(String)
    }

    private let filler: Filler
    private let wanted: Wanted
    /// What the outcome is told to, which is told once: see `finish`.
    private let report: (Outcome) -> Void
    /// Whether the outcome has been said. Whatever was still under way when it was, a
    /// login being fetched or a vault being unlocked, has nothing left to say.
    private var isFinished = false
    /// Whether a login is being fetched, to be given: what a search then comes back with
    /// is for a list that is no longer being looked at.
    private var isGiving = false
    /// The login that was asked for by name, where a suggestion was chosen. Without one,
    /// the logins for what asks are listed.
    private let record: String?
    /// What asks, in a word or two, to say whose logins these are.
    private let subject: String?

    /// Whether the code of a login that was filled in is copied, for the user to paste
    /// where the site asks for it next. That is for a system whose AutoFill has no place
    /// for codes of its own. It is the app that copies it, when it gives the login: this
    /// extension does not touch the clipboard.
    var copiesCode = FillViewController.systemHasNoCodes
    /// Starts the app, when the user asks for that. The extension knows how.
    var openApp: () -> Void = {}

    private(set) var screen: Screen = .waiting
    private(set) var rows: [FillCandidate] = []
    private(set) var isBusy = false
    private var account: String?
    /// Whether the vault can be unlocked with the device, which is then offered.
    private var offersDevice = false
    /// Whether the device was asked for without the user having to: once, when the lock
    /// screen first shows, as the app's own lock screen does.
    private var askedDeviceUnprompted = false
    /// What follows how things stand while the user is asked to do something about it.
    private var watcher: Task<Void, Never>?

    private let titleLabel = NSTextField(labelWithString: "NativeWarden")
    private let messageLabel = NSTextField.paragraph()
    private let problemLabel = NSTextField.paragraph()
    private let passwordField = NSSecureTextField()
    private let deviceButton = NSButton()
    private let searchField = NSSearchField()
    private let tableView = NSTableView()
    private let scrollView = NSScrollView()
    private let emptyLabel = NSTextField.paragraph()
    private let spinner = NSProgressIndicator()
    private let primaryButton = NSButton()
    private let cancelButton = NSButton()

    /// Whether this system's AutoFill takes no one-time codes from an app like this one.
    static var systemHasNoCodes: Bool {
        if #available(macOS 15.0, *) { false } else { true }
    }

    init(
        filler: Filler, wanted: Wanted, record: String? = nil, subject: String? = nil,
        finish: @escaping (Outcome) -> Void
    ) {
        self.filler = filler
        self.wanted = wanted
        self.record = record
        self.subject = subject
        report = finish
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    // MARK: The view

    override func loadView() {
        titleLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        titleLabel.named("fill.title")
        messageLabel.textColor = .secondaryLabelColor
        messageLabel.named("fill.message")
        problemLabel.textColor = .systemRed
        problemLabel.font = .systemFont(ofSize: 12)
        problemLabel.named("fill.problem")

        let icon = NSImageView()
        icon.image = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: nil)
        icon.symbolConfiguration = .init(pointSize: 26, weight: .regular)
        icon.contentTintColor = .controlAccentColor
        icon.setContentHuggingPriority(.required, for: .horizontal)
        let header = row([icon, column([titleLabel, messageLabel], spacing: 2)], spacing: 12)
        header.alignment = .centerY

        passwordField.placeholderString = String(localized: "Master Password")
        passwordField.target = self
        passwordField.action = #selector(primaryClicked)
        passwordField.setAccessibilityLabel(String(localized: "Master Password"))
        passwordField.named("fill.password")

        deviceButton.title = String(localized: "Use Touch ID or Apple Watch")
        deviceButton.image = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)
        deviceButton.imagePosition = .imageLeading
        deviceButton.bezelStyle = .rounded
        deviceButton.target = self
        deviceButton.action = #selector(deviceClicked)
        deviceButton.named("fill.device")

        searchField.placeholderString = String(localized: "Search the Vault")
        searchField.sendsSearchStringImmediately = true
        searchField.delegate = self
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.named("fill.search")

        let nameColumn = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("login"))
        nameColumn.resizingMask = .autoresizingMask
        tableView.addTableColumn(nameColumn)
        tableView.headerView = nil
        tableView.style = .inset
        tableView.rowHeight = 44
        tableView.allowsEmptySelection = true
        tableView.dataSource = self
        tableView.delegate = self
        tableView.target = self
        tableView.doubleAction = #selector(primaryClicked)
        tableView.setAccessibilityLabel(String(localized: "Logins"))
        tableView.named("fill.list")
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder
        emptyLabel.alignment = .center
        emptyLabel.textColor = .secondaryLabelColor
        emptyLabel.named("fill.empty")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.named("fill.busy")
        primaryButton.bezelStyle = .rounded
        primaryButton.keyEquivalent = "\r"
        primaryButton.target = self
        primaryButton.action = #selector(primaryClicked)
        primaryButton.named("fill.primary")
        cancelButton.title = String(localized: "Cancel")
        cancelButton.bezelStyle = .rounded
        cancelButton.keyEquivalent = "\u{1b}"
        cancelButton.target = self
        cancelButton.action = #selector(cancelClicked)
        cancelButton.named("fill.cancel")
        let footer = row([problemLabel, spacer(), spinner, cancelButton, primaryButton])
        footer.alignment = .centerY

        let list = NSView()
        list.addSubview(scrollView)
        list.addSubview(emptyLabel)
        scrollView.pinEdges(to: list)
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            emptyLabel.centerYAnchor.constraint(equalTo: list.centerYAnchor),
            emptyLabel.leadingAnchor.constraint(equalTo: list.leadingAnchor, constant: 24),
            emptyLabel.trailingAnchor.constraint(equalTo: list.trailingAnchor, constant: -24),
        ])
        list.setContentHuggingPriority(.init(1), for: .vertical)
        self.list = list

        // A button is as wide as what it says, and not as the sheet.
        let device = row([deviceButton, spacer()])
        self.device = device
        let stack = column([header, passwordField, device, searchField, list, footer], spacing: 12)
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 440))
        root.addSubview(stack)
        stack.pinEdges(to: root, inset: 18)
        view = root
        preferredContentSize = root.frame.size
        show(.waiting)
    }

    private var list = NSView()
    private var device = NSView()

    /// Starts: asks the app how things stand, and goes on from there.
    func start() {
        Task { await refresh() }
    }

    // MARK: What is showing

    private func show(_ screen: Screen, problem: String? = nil) {
        self.screen = screen
        _ = view
        let asksPassword: Bool
        switch screen {
        case .locked, .asksAgain: asksPassword = true
        default: asksPassword = false
        }
        passwordField.isHidden = !asksPassword
        // The device opens a locked vault. A login that asks for the master password again
        // asks for that, and nothing else will do.
        device.isHidden = !(screen == .locked && offersDevice)
        searchField.isHidden = screen != .list
        list.isHidden = false
        scrollView.isHidden = screen != .list
        emptyLabel.isHidden = true
        problemLabel.stringValue = problem ?? ""
        problemLabel.isHidden = problem == nil
        primaryButton.isHidden = false

        switch screen {
        case .waiting:
            messageLabel.stringValue = String(localized: "Asking NativeWarden…")
            primaryButton.isHidden = true
        case .unreachable:
            messageLabel.stringValue = String(
                localized:
                    "NativeWarden is not running. It has to be, for its logins to be filled in: open it, and let it open at login if you like."
            )
            primaryButton.title = String(localized: "Open NativeWarden")
        case .incompatible:
            messageLabel.stringValue = String(
                localized:
                    "NativeWarden was updated while it was running. Quit it and open it again.")
            primaryButton.isHidden = true
        case .untrusted:
            messageLabel.stringValue = String(
                localized:
                    "Something else answers where NativeWarden should, and nothing was sent to it. Open NativeWarden, which takes its place. If this stays, NativeWarden and its AutoFill extension were not made by the same developer: install NativeWarden again."
            )
            primaryButton.title = String(localized: "Open NativeWarden")
        case .loggedOut:
            messageLabel.stringValue = String(
                localized: "Nobody is logged in to NativeWarden. Open it and log in.")
            primaryButton.title = String(localized: "Open NativeWarden")
        case .locked:
            messageLabel.stringValue =
                account.map { String(localized: "Unlock the vault of \($0).") }
                ?? String(localized: "Unlock your vault.")
            primaryButton.title = String(localized: "Unlock")
        case .list:
            messageLabel.stringValue =
                switch (wanted, subject) {
                case (.password, let subject?): String(localized: "Logins for \(subject)")
                case (.password, nil): String(localized: "Choose a login")
                case (.code, let subject?): String(localized: "Verification codes for \(subject)")
                case (.code, nil): String(localized: "Choose a verification code")
                }
            primaryButton.title =
                wanted == .code ? String(localized: "Fill Code") : String(localized: "Fill")
            tableView.reloadData()
            if !rows.isEmpty {
                tableView.selectRowIndexes([0], byExtendingSelection: false)
            }
            emptyLabel.isHidden = !rows.isEmpty
            emptyLabel.stringValue =
                searchField.stringValue.isEmpty
                ? String(
                    localized:
                        "No login in your vault is for this. Search to look through all of them.")
                : String(localized: "Nothing in your vault matches.")
        case .asksAgain:
            messageLabel.stringValue = String(
                localized: "This login asks for your master password again.")
            primaryButton.title =
                wanted == .code ? String(localized: "Fill Code") : String(localized: "Fill")
        }
        setBusy(false)
        if asksPassword {
            passwordField.stringValue = ""
            view.window?.makeFirstResponder(passwordField)
        } else if screen == .list, searchField.currentEditor() == nil {
            // Not while it is being typed into. The list is shown again after every
            // search, and a field that is made first responder has all of its text
            // selected: the next key would replace what was typed so far.
            view.window?.makeFirstResponder(searchField)
        }
        watch()
    }

    /// While the user is asked to do something about how things stand, to unlock the vault
    /// or to open the app, they may do it somewhere else: in the app's own window, from
    /// the command line, or with a fingerprint that the app asks for. So how things stand
    /// is asked again every moment, and when it is no longer what is showing, this goes on
    /// from there by itself.
    private func watch() {
        watcher?.cancel()
        watcher = nil
        let watched = screen
        let shown: FillerState
        switch watched {
        case .locked: shown = .locked
        case .loggedOut: shown = .loggedOut
        case .unreachable: shown = .unreachable
        case .incompatible: shown = .incompatible
        case .untrusted: shown = .untrusted
        case .waiting, .list, .asksAgain: return
        }
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 600_000_000)
                guard let self, !Task.isCancelled, self.screen == watched else { return }
                // Not while something is under way here: that has an answer of its own.
                if self.isBusy { continue }
                let state = await self.filler.state()
                guard !Task.isCancelled, self.screen == watched else { return }
                if state != shown, !self.isBusy {
                    await self.refresh()
                    return
                }
            }
        }
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        watcher?.cancel()
        watcher = nil
    }

    private func setBusy(_ busy: Bool) {
        isBusy = busy
        if busy { spinner.startAnimation(nil) } else { spinner.stopAnimation(nil) }
        for control in [passwordField, searchField, primaryButton, deviceButton] as [NSControl] {
            control.isEnabled = !busy
        }
        tableView.isEnabled = !busy
        if !busy, screen == .list {
            primaryButton.isEnabled = tableView.selectedRow >= 0
        }
    }

    // MARK: Asking the app

    private func refresh() async {
        setBusy(true)
        switch await filler.state() {
        case .unreachable: show(.unreachable)
        case .incompatible: show(.incompatible)
        case .untrusted: show(.untrusted)
        case .loggedOut: show(.loggedOut)
        case .locked:
            account = await filler.account()
            offersDevice = await filler.offersDeviceUnlock()
            show(.locked)
            if offersDevice, !askedDeviceUnprompted {
                askedDeviceUnprompted = true
                await askDevice()
            }
        case .unlocked: await proceed()
        }
    }

    /// Asks the app to unlock the vault with Touch ID or the watch. The app does that and
    /// holds what comes of it. Here it is only seen, a moment later, that the vault is
    /// open. The password field stays as it is: the user may say no to the device.
    private func askDevice() async {
        guard screen == .locked, offersDevice else { return }
        if await filler.askDeviceUnlock() != nil {
            // The app cannot do it after all, and it is not offered again.
            offersDevice = false
            device.isHidden = true
        }
    }

    /// With the vault open: gives the login that was asked for by name, or lists the ones
    /// there are to choose from.
    private func proceed() async {
        if let record {
            await give(record, password: nil)
        } else {
            await list(search: "")
        }
    }

    private func list(search: String) async {
        // Where a code is what was asked for, the core gives only the logins that have one.
        guard let found = await filler.candidates(search: search, withCode: wanted == .code)
        else {
            // No list is what a vault gives that has been locked meanwhile, or an app that
            // has gone: asking how things stand says which.
            await refresh()
            return
        }
        // The field may have moved on while the app was asked, or a login been chosen.
        guard search == searchField.stringValue, !isGiving, !isFinished else { return }
        rows = found
        show(.list)
    }

    /// Says how it ended, once. Cancel is always there to be clicked, also while a login
    /// is on its way, and the system is given one answer, not that one and then another.
    private func finish(_ outcome: Outcome) {
        guard !isFinished else { return }
        isFinished = true
        report(outcome)
    }

    private func give(_ id: String, password: String?) async {
        isGiving = true
        defer { isGiving = false }
        setBusy(true)
        // With a password, the code that goes with it is copied where the system has no
        // place for codes: by the app, which is asked to as it gives the login.
        let copiesCode = wanted == .password && copiesCode
        switch await filler.credential(id: id, password: password, copyingCode: copiesCode) {
        case .success(let credential):
            switch wanted {
            case .password:
                finish(.password(username: credential.username, password: credential.password))
            case .code:
                if let code = credential.code {
                    finish(.code(code))
                } else {
                    showProblem(String(localized: "This login has no verification code."))
                }
            }
        case .failure(.passwordRequired):
            show(.asksAgain(id))
        case .failure(.wrongPassword):
            show(.asksAgain(id), problem: String(localized: "That is not the master password."))
        case .failure(.locked), .failure(.unreachable):
            await refresh()
        case .failure(.notFound) where record != nil:
            finish(.notFound)
        case .failure(.notFound):
            showProblem(String(localized: "That login is not in the vault any more."))
        case .failure(.other(let message)):
            showProblem(message.isEmpty ? String(localized: "NativeWarden could not do that.") : message)
        }
    }

    /// Says what went wrong, where things are.
    private func showProblem(_ problem: String) {
        problemLabel.stringValue = problem
        problemLabel.isHidden = false
        setBusy(false)
    }

    private func unlock() async {
        let password = passwordField.stringValue
        guard !password.isEmpty else { return }
        setBusy(true)
        switch await filler.unlock(password: password) {
        case nil:
            passwordField.stringValue = ""
            await proceed()
        case .wrongPassword:
            show(.locked, problem: String(localized: "That is not the master password."))
        case .unreachable:
            show(.unreachable)
        case .other(let message)?:
            show(.locked, problem: message)
        default:
            await refresh()
        }
    }

    /// Waits for the app to be there after it was asked to start, and goes on once it is.
    /// What answered in its place, if something did, is there until the app has taken the
    /// place, so that is waited out as well.
    private func waitForApp() async {
        setBusy(true)
        // How long the app is waited for is the core's to say.
        switch await filler.waitForApp() {
        case .untrusted:
            show(.untrusted)
        case .unreachable:
            show(.unreachable, problem: String(localized: "NativeWarden did not start."))
        default:
            await refresh()
        }
    }

    /// Gives the login with this id without showing anything, which is what the system
    /// asks for first when a suggestion was chosen. Nil if it cannot be done without the
    /// user: the vault is not open, the login asks for the master password again, or the
    /// app is not there to be asked. The system then asks again, with leave to show
    /// something.
    static func withoutInterface(
        filler: Filler, wanted: Wanted, record: String,
        copiesCode: Bool = FillViewController.systemHasNoCodes
    ) async -> Outcome? {
        guard await filler.state() == .unlocked else { return nil }
        let copiesCode = wanted == .password && copiesCode
        switch await filler.credential(id: record, copyingCode: copiesCode) {
        case .success(let credential):
            switch wanted {
            case .password:
                return .password(username: credential.username, password: credential.password)
            case .code:
                return credential.code.map(Outcome.code) ?? .notFound
            }
        case .failure(.notFound):
            return .notFound
        case .failure:
            return nil
        }
    }

    // MARK: What the user does

    /// The login that is selected in the list.
    var selected: FillCandidate? {
        rows.indices.contains(tableView.selectedRow) ? rows[tableView.selectedRow] : nil
    }

    @objc func primaryClicked() {
        guard !isBusy else { return }
        switch screen {
        case .unreachable, .untrusted, .loggedOut:
            openApp()
            Task { await waitForApp() }
        case .locked:
            Task { await unlock() }
        case .list:
            if let selected {
                Task { await give(selected.id, password: nil) }
            }
        case .asksAgain(let id):
            let password = passwordField.stringValue
            if !password.isEmpty {
                Task { await give(id, password: password) }
            }
        case .waiting, .incompatible:
            break
        }
    }

    @objc func cancelClicked() {
        finish(.cancelled)
    }

    @objc func deviceClicked() {
        guard !isBusy else { return }
        Task { await askDevice() }
    }

    @objc private func searchChanged() {
        let search = searchField.stringValue
        Task { await list(search: search) }
    }

    /// The arrow keys move through the list while the cursor stays in the search field.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        let step: Int
        switch selector {
        case #selector(NSResponder.moveDown(_:)): step = 1
        case #selector(NSResponder.moveUp(_:)): step = -1
        default: return false
        }
        guard !rows.isEmpty else { return true }
        let row = min(max(tableView.selectedRow + step, 0), rows.count - 1)
        tableView.selectRowIndexes([row], byExtendingSelection: false)
        tableView.scrollRowToVisible(row)
        return true
    }

    // MARK: The list

    func numberOfRows(in tableView: NSTableView) -> Int {
        rows.count
    }

    func tableView(
        _ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row index: Int
    ) -> NSView? {
        guard rows.indices.contains(index) else { return nil }
        let login = rows[index]
        let name = NSTextField(labelWithString: login.name)
        name.font = .systemFont(ofSize: 13, weight: .medium)
        name.lineBreakMode = .byTruncatingTail
        let username = NSTextField(
            labelWithString: login.username ?? String(localized: "No username"))
        username.font = .systemFont(ofSize: 11)
        username.textColor = .secondaryLabelColor
        username.lineBreakMode = .byTruncatingMiddle
        let text = column([name, username], spacing: 1)
        var parts: [NSView] = [text, spacer()]
        if login.asksAgain {
            let guarded = NSImageView()
            guarded.image = NSImage(
                systemSymbolName: "lock",
                accessibilityDescription: String(localized: "Asks for the master password"))
            guarded.contentTintColor = .tertiaryLabelColor
            parts.append(guarded)
        }
        let line = row(parts, spacing: 8)
        line.alignment = .centerY
        let cell = NSTableCellView()
        cell.textField = name
        cell.addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
            line.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
            line.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
        ])
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        if !isBusy, screen == .list {
            primaryButton.isEnabled = tableView.selectedRow >= 0
        }
    }
}
