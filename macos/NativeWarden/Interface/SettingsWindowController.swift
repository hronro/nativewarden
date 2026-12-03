import AppKit

/// The settings window: how the app behaves, as far as that is the user's to say.
///
/// Which settings there are, what each is set to and what there is to choose from are the
/// core's to say. This window puts a control on each, and tells the core what was chosen,
/// which takes effect at once and is written down for the next time.
///
/// The settings are on three pages, chosen from the window's toolbar as the system's own
/// settings windows have it: what the app does in general, what guards the vault, and the
/// SSH agent.
final class SettingsWindowController: NSWindowController, NSToolbarDelegate {
    /// A page of settings.
    enum Pane: String, CaseIterable {
        case general, security, ssh

        var label: String {
            switch self {
            case .general: String(localized: "General")
            case .security: String(localized: "Security")
            case .ssh: String(localized: "SSH Agent")
            }
        }

        fileprivate var symbol: Symbol {
            switch self {
            case .general: .settings
            case .security: .lock
            case .ssh: .sshKeys
            }
        }

        fileprivate var identifier: NSToolbarItem.Identifier {
            NSToolbarItem.Identifier("settings.pane.\(rawValue)")
        }
    }

    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private let clipboard: Clipboard
    private let loginItem: any LoginItem
    private let autoFill: any AutoFillSystem
    private let typing: any TypingSystem
    /// Whether the system gave the app the shortcut it listens for, or `nil` while it
    /// listens for none: what listens says so.
    private let typingListens: () -> Bool?
    private let typeBox = NSButton()
    private let shortcutField = ShortcutField()
    private let shortcutNote = NSTextField.paragraph()
    private let trustStatus = NSTextField(labelWithString: "")
    private let trustNote = NSTextField.paragraph()
    private let trustButton = NSButton()
    private let autoFillStatus = NSTextField(labelWithString: "")
    private let autoFillNote = NSTextField.paragraph()
    private let autoFillButton = NSButton()
    private let browserBox = NSButton()
    private let browserOnceBox = NSButton()
    private var popUps: [Setting: NSPopUpButton] = [:]
    private let iconsBox = NSButton()
    private let statusBox = NSButton()
    private let awayBox = NSButton()
    private let loginBox = NSButton()
    private let loginNote = NSTextField.paragraph()
    private let sshBox = NSButton()
    private let sshAddress = NSTextField(labelWithString: "")
    /// A box for each way the device has of knowing its owner is there, and under each
    /// what it does, or why it cannot be changed.
    private var proofBoxes: [DeviceProof: NSButton] = [:]
    private var proofNotes: [DeviceProof: NSTextField] = [:]
    /// What the boxes were last drawn for.
    private var shownDevice: DeviceState?
    private let problemView = ProblemView(named: "settings.problem")
    private var shownRevision: UInt64?
    /// Whether the controls were last drawn as ones that can be used.
    private var shownCanChange: Bool?
    private var panes: [Pane: NSView] = [:]
    /// The page that is showing.
    private(set) var pane = Pane.general

    init(
        core: Core, deviceUnlocker: any DeviceUnlocker, clipboard: Clipboard,
        loginItem: any LoginItem, autoFill: any AutoFillSystem, typing: any TypingSystem,
        typingListens: @escaping () -> Bool? = { nil }
    ) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.clipboard = clipboard
        self.loginItem = loginItem
        self.autoFill = autoFill
        self.typing = typing
        self.typingListens = typingListens
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = String(localized: "Settings")
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        super.init(window: window)

        // A control for each setting that is one of a few values.
        var rows: [Setting: NSView] = [:]
        for setting in [
            Setting.lockTimeout, .clearClipboard, .syncInterval, .sshAgentAsk,
        ] {
            let popUp = NSPopUpButton()
            popUp.target = self
            popUp.action = #selector(valueChosen(_:))
            popUp.tag = Setting.allCases.firstIndex(of: setting) ?? 0
            popUp.setAccessibilityLabel(setting.label)
            popUp.named("settings.\(setting)")
            popUps[setting] = popUp
            let label = NSTextField(labelWithString: setting.label)
            rows[setting] = row([label, spacer(), popUp])
        }
        func chosen(_ setting: Setting) -> NSView {
            Self.padded(rows[setting] ?? NSView())
        }
        func note(_ text: String) -> NSTextField {
            let note = NSTextField.paragraph(text)
            note.font = .systemFont(ofSize: 11)
            note.textColor = .secondaryLabelColor
            return note
        }
        func box(_ box: NSButton, for setting: Setting, action: Selector) {
            box.setButtonType(.switch)
            box.title = setting.label
            box.target = self
            box.action = action
            box.named("settings.\(setting)")
        }

        // MARK: General

        box(statusBox, for: .statusIcon, action: #selector(statusToggled))
        let statusNote = note(
            String(
                localized:
                    "With its window closed, NativeWarden goes on running and leaves the Dock. A click on its icon in the menu bar brings the window back, and a right click offers to quit."
            ))
        loginBox.setButtonType(.switch)
        loginBox.title = String(localized: "Open NativeWarden at login")
        loginBox.target = self
        loginBox.action = #selector(loginToggled)
        loginBox.named("settings.openAtLogin")
        loginNote.font = .systemFont(ofSize: 11)
        loginNote.textColor = .secondaryLabelColor
        loginNote.named("settings.openAtLogin.note")
        let presence = CardView(rows: [
            Self.padded(column([statusBox, statusNote], spacing: 6)),
            Self.padded(column([loginBox, loginNote], spacing: 6)),
        ])

        // Filling logins in where they are asked for is turned on in the system's own
        // settings, so here is how that stands and the way there.
        autoFillStatus.textColor = .secondaryLabelColor
        autoFillStatus.named("settings.autoFill.status")
        autoFillNote.font = .systemFont(ofSize: 11)
        autoFillNote.textColor = .secondaryLabelColor
        autoFillNote.named("settings.autoFill.note")
        autoFillButton.bezelStyle = .rounded
        autoFillButton.controlSize = .small
        autoFillButton.target = self
        autoFillButton.action = #selector(autoFillClicked)
        autoFillButton.named("settings.autoFill.open")
        let autoFillLine = row([
            NSTextField(labelWithString: String(localized: "AutoFill")), spacer(), autoFillStatus,
            autoFillButton,
        ])
        autoFillLine.alignment = .centerY
        // Safari is filled in by the system. The other browsers have an extension of
        // their own for this app, which asks the app. Whether it is answered is a setting
        // the core keeps, and telling the browsers where the app is, is the core's too.
        box(browserBox, for: .browser, action: #selector(browserToggled))
        let browserNote = note(
            String(
                localized:
                    "Chrome, Edge, Firefox and their relatives have a NativeWarden extension. With this on, the browsers on this Mac are told where NativeWarden is, and the extension is given the logins for the page you call it at, while the vault is open. Safari needs none of it: AutoFill fills in there."
            ))
        // Whether the extension fills in at once is a setting of the core's as well. It
        // says nothing while the extension is not answered.
        box(browserOnceBox, for: .browserFillsAtOnce, action: #selector(browserOnceToggled))
        let browserOnceNote = note(
            String(
                localized:
                    "Called at a page with one login, the extension fills it in without listing it. Call it there again to choose another, or to look for one."
            ))
        let filling = CardView(rows: [
            Self.padded(column([autoFillLine, autoFillNote], spacing: 6)),
            Self.padded(column([browserBox, browserNote], spacing: 6)),
            Self.padded(column([browserOnceBox, browserOnceNote], spacing: 6)),
        ])

        // Typing a login into another app, where nothing fills it in. Whether it is done,
        // and with which shortcut, are settings the core keeps. Whether the system lets
        // the app type into others is the system's to say, so here is how that stands
        // and the way there.
        box(typeBox, for: .autotype, action: #selector(typeToggled))
        let typeNote = note(
            String(
                localized:
                    "Press the shortcut in another app, and NativeWarden lists what the login for its window has to type. Put the cursor where each one goes and click Type, or press the shortcut’s keys with the row’s number. The shortcut again closes the list. Where no login is set up for a window, you choose one, and can have it remembered for that window. A login is also for a window when one of its addresses begins with apptitle:// followed by words from the window's title or the app's name, such as apptitle://Remote Desktop."
            ))
        shortcutField.controlSize = .small
        shortcutField.setAccessibilityLabel(String(localized: "Shortcut"))
        shortcutField.named("settings.autotype.shortcut")
        shortcutField.onRecorded = { [weak self] in self?.shortcutRecorded($0) }
        // Which letter a key is the one for is asked of the system when it is pressed.
        shortcutField.keyboard = { [typing] in typing.keyboard }
        shortcutNote.font = .systemFont(ofSize: 11)
        shortcutNote.textColor = .secondaryLabelColor
        shortcutNote.named("settings.autotype.shortcut.note")
        let shortcutLine = row([
            NSTextField(labelWithString: String(localized: "Shortcut")), spacer(), shortcutField,
        ])
        shortcutLine.alignment = .centerY
        trustStatus.textColor = .secondaryLabelColor
        trustStatus.named("settings.autotype.trust.status")
        trustNote.font = .systemFont(ofSize: 11)
        trustNote.textColor = .secondaryLabelColor
        trustNote.named("settings.autotype.trust.note")
        trustButton.title = String(localized: "Open System Settings…")
        trustButton.bezelStyle = .rounded
        trustButton.controlSize = .small
        trustButton.target = self
        trustButton.action = #selector(trustClicked)
        trustButton.named("settings.autotype.trust.open")
        let trustLine = row([
            NSTextField(labelWithString: String(localized: "Accessibility")), spacer(),
            trustStatus, trustButton,
        ])
        trustLine.alignment = .centerY
        let typingCard = CardView(rows: [
            Self.padded(column([typeBox, typeNote], spacing: 6)),
            Self.padded(column([shortcutLine, shortcutNote], spacing: 6)),
            Self.padded(column([trustLine, trustNote], spacing: 6)),
        ])

        box(iconsBox, for: .websiteIcons, action: #selector(iconsToggled))
        let icons = CardView(rows: [
            Self.padded(
                column(
                    [
                        iconsBox,
                        note(
                            String(
                                localized:
                                    "The icons come from your server's icon service, which is told the host names of the sites you have logins for. Nothing is asked about addresses that are not on the public internet."
                            )),
                    ], spacing: 6))
        ])
        let syncing = CardView(rows: [chosen(.syncInterval)])
        let kept = note(
            String(
                localized:
                    "These are kept in settings.json, next to the vault. The nw command line reads them when it starts."
            ))
        kept.textColor = .tertiaryLabelColor
        panes[.general] = column(
            [presence, filling, typingCard, icons, syncing, kept], spacing: 14)

        // MARK: Security

        // Unlocking with the device is not a setting like the others: it is set up for the
        // account whose vault is open, and what it keeps is the core's.
        var proofs: [NSView] = []
        for (index, proof) in DeviceProof.allCases.enumerated() {
            let box = NSButton()
            box.setButtonType(.switch)
            box.title = String(localized: "Unlock with \(proof.name)")
            box.target = self
            box.action = #selector(proofToggled(_:))
            box.tag = index
            box.named("settings.unlock.\(proof.rawValue)")
            let note = NSTextField.paragraph()
            note.font = .systemFont(ofSize: 11)
            note.textColor = .secondaryLabelColor
            note.named("settings.unlock.\(proof.rawValue).note")
            proofBoxes[proof] = box
            proofNotes[proof] = note
            proofs.append(Self.padded(column([box, note], spacing: 6)))
        }
        box(awayBox, for: .lockWhenAway, action: #selector(awayToggled))
        let awayNote = note(
            String(
                localized:
                    "Otherwise the vault stays open behind this Mac's own lock, for as long as it would have stayed open in use."
            ))
        let locking = CardView(rows: [
            chosen(.lockTimeout), Self.padded(column([awayBox, awayNote], spacing: 6)),
            chosen(.clearClipboard),
        ])
        panes[.security] = column([locking, CardView(rows: proofs)], spacing: 14)

        // MARK: The SSH agent: whether it is one, when it asks, and how `ssh` is told
        // where it is.

        box(sshBox, for: .sshAgent, action: #selector(sshToggled))
        let sshExplanation = note(
            String(
                localized:
                    "The keys stay in the vault. ssh is given the list of public keys and, each time it asks and is allowed, a signature. Keys are added and removed as items here, not with ssh-add."
            ))
        let sshSetup = note(
            String(localized: "ssh looks for the agent where it is told to. It listens at:"))
        sshAddress.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        sshAddress.textColor = .secondaryLabelColor
        sshAddress.isSelectable = true
        sshAddress.lineBreakMode = .byTruncatingMiddle
        sshAddress.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        sshAddress.named("settings.ssh.address")
        let copyShell = NSButton(
            title: String(localized: "Copy Line for a Shell"), target: self,
            action: #selector(copySshShell))
        copyShell.controlSize = .small
        copyShell.toolTip = String(
            localized: "A line that makes every program started from a shell use the agent")
        copyShell.named("settings.ssh.copyShell")
        let copyConfig = NSButton(
            title: String(localized: "Copy Lines for ~/.ssh/config"), target: self,
            action: #selector(copySshConfig))
        copyConfig.controlSize = .small
        copyConfig.toolTip = String(
            localized: "Lines that make ssh use the agent for every server, from every program")
        copyConfig.named("settings.ssh.copyConfig")
        panes[.ssh] = column(
            [
                CardView(rows: [
                    Self.padded(column([sshBox, sshExplanation], spacing: 6)),
                    chosen(.sshAgentAsk),
                    Self.padded(
                        column(
                            [sshSetup, sshAddress, row([copyShell, copyConfig, spacer()])],
                            spacing: 6)),
                ])
            ], spacing: 14)

        // The pages are all there, one under the other, and all but one are hidden, which
        // takes them out of the layout: the window is as tall as the page that shows.
        let form = column(Pane.allCases.compactMap { panes[$0] } + [problemView], spacing: 14)
        form.translatesAutoresizingMaskIntoConstraints = false
        for view in form.arrangedSubviews {
            view.widthAnchor.constraint(equalTo: form.widthAnchor).isActive = true
        }
        let content = NSView()
        content.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            form.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            form.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            form.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
            content.widthAnchor.constraint(equalToConstant: 460),
        ])
        window.contentView = content

        let toolbar = NSToolbar(identifier: "SettingsToolbar")
        toolbar.delegate = self
        toolbar.displayMode = .iconAndLabel
        toolbar.allowsUserCustomization = false
        window.toolbar = toolbar
        window.toolbarStyle = .preference
        show(.general)
        window.center()

        core.follow(self) { $0.update() }
        NotificationCenter.default.addObserver(
            self, selector: #selector(windowBecameKey), name: NSWindow.didBecomeKeyNotification,
            object: window)
        update()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window is made in code.")
    }

    /// A row with room around it, as the rows of an item have.
    private static func padded(_ view: NSView) -> NSView {
        let holder = NSView.rowHolding(view, top: 9)
        return holder
    }

    // MARK: The pages

    /// Shows one page of settings, and makes the window as tall as it.
    func show(_ pane: Pane) {
        self.pane = pane
        for (other, view) in panes {
            view.isHidden = other != pane
        }
        guard let window, let content = window.contentView else { return }
        window.toolbar?.selectedItemIdentifier = pane.identifier
        window.title = pane.label
        content.layoutSubtreeIfNeeded()
        // The top of the window stays where it is, and the bottom moves.
        let top = window.frame.maxY
        window.setContentSize(content.fittingSize)
        window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
    }

    @objc private func paneChosen(_ sender: NSToolbarItem) {
        if let pane = Pane.allCases.first(where: { $0.identifier == sender.itemIdentifier }) {
            show(pane)
        }
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        Pane.allCases.map(\.identifier)
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        Pane.allCases.map(\.identifier)
    }

    func toolbarSelectableItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        Pane.allCases.map(\.identifier)
    }

    func toolbar(
        _ toolbar: NSToolbar, itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        guard let pane = Pane.allCases.first(where: { $0.identifier == itemIdentifier }) else {
            return nil
        }
        let item = NSToolbarItem(itemIdentifier: itemIdentifier)
        item.label = pane.label
        item.image = pane.symbol.image(pane.label)
        item.target = self
        item.action = #selector(paneChosen(_:))
        return item
    }

    private func update() {
        let snapshot = core.snapshot
        // Why a setting could not be written down, if one could not.
        problemView.show(shownRevision == nil ? nil : snapshot.problem)
        if shownDevice != DeviceState(snapshot) {
            refreshDevice()
        }
        settleAwaited()
        // Whether a setting can be changed just now is the core's to say: only while the
        // vault is open. The window is not there at any other time. It goes when the
        // vault is locked or logged out of, and what is in it is greyed as it goes.
        let canChange = snapshot.can.contains(.changeSettings)
        guard shownRevision != snapshot.settingsRevision || shownCanChange != canChange else {
            return
        }
        if !canChange, shownCanChange != false {
            window?.close()
        }
        shownRevision = snapshot.settingsRevision
        shownCanChange = canChange
        for box in [iconsBox, statusBox, awayBox, sshBox, browserBox] {
            box.isEnabled = canChange
        }

        for (setting, popUp) in popUps {
            let (value, choices) = core.setting(setting)
            popUp.removeAllItems()
            for choice in choices {
                popUp.addItem(withTitle: setting.valueLabel(choice))
                popUp.lastItem?.representedObject = choice
            }
            popUp.selectItem(at: choices.firstIndex(of: value) ?? 0)
            popUp.isEnabled = canChange
        }
        iconsBox.state = core.setting(.websiteIcons).value != 0 ? .on : .off
        let answersBrowsers = core.setting(.browser).value != 0
        browserBox.state = answersBrowsers ? .on : .off
        browserOnceBox.state = core.setting(.browserFillsAtOnce).value != 0 ? .on : .off
        // How the extension fills in is a question only while it is answered.
        browserOnceBox.isEnabled = answersBrowsers && canChange
        awayBox.state = core.setting(.lockWhenAway).value != 0 ? .on : .off
        let hasStatusIcon = core.setting(.statusIcon).value != 0
        statusBox.state = hasStatusIcon ? .on : .off
        refreshLoginItem()
        refreshAutoFill()
        refreshTyping()
        let isAgent = core.setting(.sshAgent).value != 0
        sshBox.state = isAgent ? .on : .off
        // When it asks is a question only while it is one.
        popUps[.sshAgentAsk]?.isEnabled = isAgent && canChange
        sshAddress.stringValue = core.sshSetup.address
    }

    @objc private func valueChosen(_ sender: NSPopUpButton) {
        guard Setting.allCases.indices.contains(sender.tag),
            let value = sender.selectedItem?.representedObject as? UInt64
        else { return }
        core.set(Setting.allCases[sender.tag], to: value)
    }

    // MARK: Unlocking with the device

    /// What decides how the boxes for the device are drawn, as far as the core knows it.
    /// Whether a watch is in reach it does not know, so that is looked at again whenever
    /// the window comes to the front.
    private struct DeviceState: Equatable {
        let isOpen: Bool
        let isSetUp: Bool

        init(_ snapshot: Snapshot) {
            isOpen = snapshot.screen == .unlocked
            isSetUp = snapshot.deviceUnlock
        }
    }

    /// The proofs that unlock this account's vault now.
    private var enrolledProofs: Set<DeviceProof> {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return [] }
        return deviceUnlocker.proofs(for: handle)
    }

    @objc private func windowBecameKey() {
        refreshDevice()
        refreshLoginItem()
        refreshAutoFill()
        refreshTyping()
    }

    /// Draws the boxes for the device again: which proofs unlock the vault, whether each
    /// can be changed just now, and if not, why not.
    func refreshDevice() {
        let state = DeviceState(core.snapshot)
        shownDevice = state
        let enrolled = enrolledProofs
        for proof in DeviceProof.allCases {
            guard let box = proofBoxes[proof], let note = proofNotes[proof] else { continue }
            let isOn = enrolled.contains(proof)
            let unavailability = deviceUnlocker.unavailability(of: proof)
            box.state = isOn ? .on : .off
            if isOn {
                // How the vault is opened is changed by whoever has opened it, like every
                // other setting: turning one off takes the open vault as turning one on does.
                box.isEnabled = state.isOpen
            } else {
                box.isEnabled = state.isOpen && unavailability == nil
            }
            if let unavailability {
                note.stringValue = unavailability
            } else if state.isOpen {
                note.stringValue = proof.explanation
            } else {
                note.stringValue =
                    isOn
                    ? String(localized: "Unlock the vault to change this.")
                    : String(localized: "Unlock the vault to turn this on.")
            }
        }
    }

    /// Asks for the master password before a proof is turned on: the window to ask in, and
    /// what to call with what was typed, or with `nil` if it was called off. The tests
    /// answer for themselves.
    var askForPassword: (NSWindow, @escaping (String?) -> Void) -> Void = { window, answer in
        let alert = NSAlert.masterPasswordPromptForDeviceUnlock()
        alert.beginSheetModal(for: window) { response in
            let typed = (alert.accessoryView as? NSTextField)?.stringValue
            answer(response == .alertFirstButtonReturn ? typed : nil)
        }
    }

    /// The change to the proofs that the core has been asked to make and has not answered
    /// yet: what they were to become, and the box that was clicked.
    private var awaited: (wanted: Set<DeviceProof>, clicked: DeviceProof)?

    @objc private func proofToggled(_ sender: NSButton) {
        guard DeviceProof.allCases.indices.contains(sender.tag) else { return }
        let proof = DeviceProof.allCases[sender.tag]
        let turningOn = sender.state == .on
        var wanted = enrolledProofs
        if turningOn {
            wanted.insert(proof)
        } else {
            wanted.remove(proof)
        }
        if wanted.isEmpty {
            core.disableDeviceUnlock()
            refreshDevice()
            return
        }
        // One key answers to every proof that is on, so any change means a new key, and a
        // new key is a new way into the vault: the core makes none without the master
        // password. Until it is given, the boxes say what is so, not what was clicked.
        refreshDevice()
        guard let window else { return }
        askForPassword(window) { [weak self] password in
            guard let self, let password else { return }
            self.change(to: wanted, clicked: proof, turningOn: turningOn, password: password)
        }
    }

    private func change(
        to wanted: Set<DeviceProof>, clicked proof: DeviceProof, turningOn: Bool, password: String
    ) {
        // What did not come to be as it was clicked, said under the box it is about.
        var failures: [DeviceProof: String] = [:]
        do {
            var (secret, handle) = try deviceUnlocker.enroll(for: wanted)
            awaited = (wanted, proof)
            core.enableDeviceUnlock(secret: secret, handle: handle, password: password)
            secret.resetBytes(in: 0..<secret.count)
        } catch {
            var why = error.localizedDescription
            if case DeviceUnlockError.failed(let reason) = error {
                why = reason
            }
            if turningOn {
                failures[proof] = why
            } else {
                // Off is off. The key that answers to this proof is not kept because
                // the one to take its place could not be made. The others go with it,
                // and are turned on again when they can be.
                core.disableDeviceUnlock()
                for other in wanted {
                    failures[other] = String(
                        localized:
                            "\(other.name) was turned off as well, because a new key could not be made for it: \(why)"
                    )
                }
            }
        }
        // The boxes say what is so, not what was clicked.
        refreshDevice()
        for (proof, failure) in failures {
            proofNotes[proof]?.stringValue = failure
        }
        settleAwaited()
    }

    /// Once the core has answered what it was asked about the proofs: if they did not come
    /// to be what was wanted, says why under the box that was clicked.
    private func settleAwaited() {
        guard let awaited, core.snapshot.activity == .idle else { return }
        self.awaited = nil
        refreshDevice()
        if enrolledProofs != awaited.wanted {
            proofNotes[awaited.clicked]?.stringValue =
                core.snapshot.problem.map { $0.detail ?? $0.summary }
                ?? String(localized: "\(awaited.clicked.name) could not be changed.")
        }
    }

    @objc private func iconsToggled() {
        core.set(.websiteIcons, to: iconsBox.state == .on ? 1 : 0)
    }

    @objc private func browserToggled() {
        core.set(.browser, to: browserBox.state == .on ? 1 : 0)
    }

    @objc private func browserOnceToggled() {
        core.set(.browserFillsAtOnce, to: browserOnceBox.state == .on ? 1 : 0)
    }

    @objc private func statusToggled() {
        core.set(.statusIcon, to: statusBox.state == .on ? 1 : 0)
    }

    @objc private func awayToggled() {
        core.set(.lockWhenAway, to: awayBox.state == .on ? 1 : 0)
    }

    // MARK: Opening at login

    /// Whether the app is opened at login is the system's to keep, so it is asked of the
    /// system, here and whenever the window comes to the front: the user can change it in
    /// the system's own settings as well.
    func refreshLoginItem() {
        let unavailability = loginItem.unavailability
        loginBox.state = loginItem.isEnabled ? .on : .off
        // The system keeps this one, and it is a setting of the app's like the others:
        // not changed while the vault is locked.
        loginBox.isEnabled = unavailability == nil && core.snapshot.can.contains(.changeSettings)
        let quiet =
            core.startsQuietly(byTheUser: false)
            ? String(localized: "It then starts in the menu bar, without a window.") : ""
        loginNote.stringValue = unavailability ?? loginItem.note ?? quiet
        loginNote.isHidden = loginNote.stringValue.isEmpty
    }

    /// How AutoFill stands is the system's to say, like opening at login: asked here, and
    /// whenever the app comes back to the front, which is where the user returns to from
    /// System Settings.
    func refreshAutoFill() {
        guard autoFill.isAvailable else {
            autoFillStatus.stringValue = String(localized: "Not in This Copy")
            autoFillNote.stringValue = String(
                localized:
                    "This copy of NativeWarden was built without AutoFill. The system only takes logins from an app that Apple has let its developer sign for that."
            )
            autoFillButton.isHidden = true
            return
        }
        if autoFill.isListening == false {
            autoFillStatus.stringValue = String(localized: "Not Working")
            autoFillNote.stringValue = String(
                localized:
                    "NativeWarden could not start listening for its AutoFill extension, so no login is filled in. Quit NativeWarden and open it again."
            )
            autoFillButton.isHidden = true
            return
        }
        Task { [autoFill] in
            let isOn = await autoFill.isEnabled()
            autoFillStatus.stringValue = isOn ? String(localized: "On") : String(localized: "Off")
            autoFillNote.stringValue =
                isOn
                ? String(
                    localized:
                        "Safari and apps offer NativeWarden's logins under the field that asks for one. NativeWarden has to be running for that, which opening it at login takes care of."
                )
                : String(
                    localized:
                        "Turn NativeWarden on under AutoFill & Passwords in System Settings, and Safari and apps offer its logins under the field that asks for one."
                )
            autoFillButton.title =
                isOn ? String(localized: "AutoFill Settings…") : String(localized: "Turn On…")
            autoFillButton.isHidden = !autoFill.canShowSettings
        }
    }

    @objc private func autoFillClicked() {
        autoFill.showSettings()
    }

    // MARK: Typing logins into other apps

    /// Draws how typing logins into other apps stands. Whether it is done and with which
    /// shortcut are the core's settings. Whether the system gave the app that shortcut,
    /// and whether it lets the app type into others, are the system's to say, and are
    /// asked here and whenever the window or the app comes back to the front: both can
    /// change in System Settings and in other apps.
    func refreshTyping() {
        let canChange = core.snapshot.can.contains(.changeSettings)
        let isOn = core.setting(.autotype).value != 0
        typeBox.state = isOn ? .on : .off
        typeBox.isEnabled = canChange
        shortcutField.shortcut = core.typingShortcut
        // Which shortcut is a question only while there is one to listen for.
        shortcutField.isEnabled = canChange && isOn
        // The system gives a shortcut to one app at a time, and another may have this one.
        let isRefused = isOn && typingListens() == false
        shortcutNote.stringValue =
            isRefused
            ? String(
                localized:
                    "macOS would not give NativeWarden this shortcut. Another app may be using it: choose another one."
            ) : ""
        shortcutNote.isHidden = !isRefused
        let isTrusted = typing.isTrusted
        trustStatus.stringValue =
            isTrusted ? String(localized: "Allowed") : String(localized: "Not Allowed")
        trustNote.stringValue =
            isTrusted
            ? String(
                localized:
                    "macOS lets NativeWarden type into other apps and read the titles of their windows."
            )
            : String(
                localized:
                    "NativeWarden types into other apps, and reads the titles of their windows, only once you have allowed it under Privacy & Security and Accessibility in System Settings."
            )
        trustButton.isHidden = isTrusted
    }

    @objc private func typeToggled() {
        let turnsOn = typeBox.state == .on
        core.set(.autotype, to: turnsOn ? 1 : 0)
        // Turned on, it needs the system's leave to type into other apps, which the
        // system asks the user for in its own words, once.
        if turnsOn, core.setting(.autotype).value != 0, !typing.isTrusted {
            typing.askToBeTrusted()
        }
        refreshTyping()
    }

    /// Other keys were pressed for the shortcut. Whether they make one is the core's to
    /// say: what it refuses is the problem shown under the settings, and the shortcut
    /// that is shown is the one there is.
    private func shortcutRecorded(_ shortcut: TypingShortcut) {
        core.setTypingShortcut(shortcut)
        refreshTyping()
    }

    @objc private func trustClicked() {
        typing.showTrustSettings()
    }

    @objc private func loginToggled() {
        guard core.snapshot.can.contains(.changeSettings) else {
            refreshLoginItem()
            return
        }
        var failure: String?
        do {
            try loginItem.setEnabled(loginBox.state == .on)
        } catch {
            failure = error.localizedDescription
        }
        // The box says what is so, not what was clicked.
        refreshLoginItem()
        if let failure {
            loginNote.stringValue = failure
            loginNote.isHidden = false
        }
    }

    @objc private func sshToggled() {
        core.set(.sshAgent, to: sshBox.state == .on ? 1 : 0)
    }

    @objc private func copySshShell() {
        clipboard.copy(core.sshSetup.shell, isSecret: false)
    }

    @objc private func copySshConfig() {
        clipboard.copy(core.sshSetup.config, isSecret: false)
    }
}

extension DeviceProof {
    /// What turning it on does, for under its box.
    fileprivate var explanation: String {
        switch self {
        case .fingerprint:
            return String(
                localized:
                    "A fingerprint unlocks the vault. The key for that stays in this Mac's Secure Enclave, and stops working when fingerprints are added or removed. The master password always works."
            )
        case .watch:
            return String(
                localized:
                    "Pressing the side button of your Apple Watch twice unlocks the vault, while the watch is unlocked and on your wrist. The key for that stays in this Mac's Secure Enclave. The master password always works."
            )
        }
    }
}
