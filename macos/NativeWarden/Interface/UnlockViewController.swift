import AppKit

/// The screen for a vault that is locked: the master password, the device where that has
/// been set up to unlock it, or logging out.
final class UnlockViewController: NSViewController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    /// Whether this is the screen the app started with. Whoever started the app has come
    /// to it, which the core is told; whoever locked the vault a moment ago has not.
    private let cameWithTheApp: Bool
    private let deviceButton = NSButton()
    private let deviceProblem = NSTextField.paragraph()
    /// Says that `ssh` is waiting to use a key, when it is.
    private let sshNote = NSTextField.paragraph()
    /// Says that a login is waiting to be typed into another app, when one is.
    private let typingNote = NSTextField.paragraph()
    /// Whether the device is being asked for its secret right now.
    private(set) var isAskingDevice = false

    private let accountLabel = NSTextField(labelWithString: "")
    private let serverLabel = NSTextField(labelWithString: "")
    private let passwordField = NSSecureTextField()
    private let problemView = ProblemView(named: "unlock.problem")
    private let spinner = NSProgressIndicator()
    private let logOutButton = NSButton()
    private let unlockButton = NSButton()

    init(core: Core, deviceUnlocker: any DeviceUnlocker, cameWithTheApp: Bool) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.cameWithTheApp = cameWithTheApp
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func loadView() {
        let lock = centered(
            Emblem(symbol: .locked, described: String(localized: "Locked"), isMuted: true))

        accountLabel.font = .systemFont(ofSize: 20, weight: .semibold)
        accountLabel.alignment = .center
        accountLabel.lineBreakMode = .byTruncatingMiddle
        accountLabel.named("unlock.account")
        serverLabel.textColor = .secondaryLabelColor
        serverLabel.alignment = .center
        serverLabel.lineBreakMode = .byTruncatingMiddle
        serverLabel.named("unlock.server")

        passwordField.contentType = .password
        passwordField.named("unlock.password")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        logOutButton.title = String(localized: "Log Out…")
        logOutButton.bezelStyle = .rounded
        logOutButton.target = self
        logOutButton.action = #selector(askToLogOut)
        logOutButton.named("unlock.logOut")
        unlockButton.title = String(localized: "Unlock")
        unlockButton.bezelStyle = .rounded
        unlockButton.target = self
        unlockButton.action = #selector(unlock)
        unlockButton.keyEquivalent = "\r"
        unlockButton.named("unlock.submit")

        passwordField.controlSize = .large
        passwordField.font = .systemFont(ofSize: NSFont.systemFontSize(for: .large))
        passwordField.placeholderString = String(localized: "Master Password")
        for button in [logOutButton, unlockButton] {
            button.controlSize = .large
        }
        // What it says, and with which picture, depends on what has been set up.
        deviceButton.imagePosition = .imageLeading
        deviceButton.bezelStyle = .rounded
        deviceButton.controlSize = .large
        deviceButton.target = self
        deviceButton.action = #selector(useDevice)
        deviceButton.named("unlock.device")
        deviceProblem.textColor = .secondaryLabelColor
        deviceProblem.font = .preferredFont(forTextStyle: .subheadline)
        deviceProblem.isHidden = true
        deviceProblem.named("unlock.deviceProblem")
        sshNote.font = .preferredFont(forTextStyle: .subheadline)
        sshNote.isHidden = true
        sshNote.named("unlock.sshRequest")
        typingNote.font = .preferredFont(forTextStyle: .subheadline)
        typingNote.isHidden = true
        typingNote.named("unlock.typing")

        let buttons = row([logOutButton, spacer(), spinner, deviceButton, unlockButton])
        let form = column(
            [
                lock, accountLabel, serverLabel, sshNote, typingNote,
                captioned(String(localized: "Master Password"), passwordField), problemView,
                deviceProblem, buttons,
            ], spacing: 12)
        form.setCustomSpacing(18, after: lock)
        form.setCustomSpacing(4, after: accountLabel)
        form.setCustomSpacing(26, after: serverLabel)
        form.setCustomSpacing(18, after: sshNote)
        form.setCustomSpacing(18, after: typingNote)
        form.setCustomSpacing(18, after: problemView)
        form.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView()
        container.addSubview(form)
        NSLayoutConstraint.activate([
            form.widthAnchor.constraint(equalToConstant: 340),
            form.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            form.centerYAnchor.constraint(equalTo: container.centerYAnchor),
            form.topAnchor.constraint(greaterThanOrEqualTo: container.topAnchor, constant: 36),
            form.bottomAnchor.constraint(
                lessThanOrEqualTo: container.bottomAnchor, constant: -24),
        ])
        view = container
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        core.follow(self) { $0.update() }
        NotificationCenter.default.addObserver(
            self, selector: #selector(appBecameActive),
            name: NSApplication.didBecomeActiveNotification, object: nil)
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeFirstResponder(passwordField)
        if cameWithTheApp, NSApp.isActive {
            core.notePresent()
        }
    }

    /// Whoever comes back to the app has come to it, which the core is told. If it is a
    /// reason to ask for a fingerprint, or on their watch, without their having to say so
    /// first, the core says so: see `update`.
    ///
    /// That it is asked once is the core's rule, and this is why. The prompt is the
    /// system's and takes the app's place in front while it is up. When it goes away the
    /// app is handed its place back, which looks just like the user coming back to the
    /// app. Asking every time that happens would bring the prompt straight back to
    /// whoever had just called it off.
    @objc func appBecameActive() {
        // A watch comes and goes, and so can a keyboard with a sensor.
        update()
        if view.window?.isVisible == true {
            core.notePresent()
        }
    }

    /// The proofs that have been set up to unlock this account's vault, in the order they
    /// are named in. While there are any, the button is there.
    var offeredProofs: [DeviceProof] {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return [] }
        return deviceUnlocker.proofs(for: handle).inOrder
    }

    /// Those of them that can be given just now.
    var usableProofs: [DeviceProof] {
        offeredProofs.filter { deviceUnlocker.unavailability(of: $0) == nil }
    }

    /// Asks the device for its secret, which asks the user for a fingerprint or on their
    /// watch, and unlocks the vault with it. Calling it off says nothing; anything else that
    /// goes wrong does.
    ///
    /// The device is asked even when it looks as if no proof could be given. Whether one
    /// can is the enclave's to say, and what the system says beforehand about a watch being
    /// in reach is a guess that this must not turn into a locked door. If it then fails, the
    /// guess is the better explanation, and is what is shown.
    @objc func useDevice() {
        let offered = offeredProofs
        guard !offered.isEmpty, !isAskingDevice, core.snapshot.activity == .idle,
            let handle = core.deviceUnlockHandle
        else { return }
        isAskingDevice = true
        deviceProblem.isHidden = true
        update()
        // What is waiting for the vault to be unlocked, if anything is. Then the proof is
        // asked for in so many words, and the core is told what it was asked about.
        let waiting = core.snapshot.sshRequest
        // A request that has to be answered in words is not what the proof is for: the
        // proof opens the vault, and the question follows.
        let reason =
            waiting.flatMap { $0.inWords ? nil : $0.proofReason }
            ?? String(localized: "unlock your vault")
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var failure: String?
            // What the answer comes to is the core's to say: a proof opens the vault, and
            // is the yes to what was waiting for it where the core lets a proof be one.
            do {
                var secret = try await deviceUnlocker.secret(for: handle, reason: reason)
                core.deviceAnswered(.proved, secret: secret, about: waiting?.id)
                secret.resetBytes(in: 0..<secret.count)
            } catch DeviceUnlockError.cancelled {
                core.deviceAnswered(.declined, about: waiting?.id)
            } catch DeviceUnlockError.failed(let why) {
                failure = why
                core.deviceAnswered(.failed, about: waiting?.id)
            } catch {
                failure = error.localizedDescription
                core.deviceAnswered(.failed, about: waiting?.id)
            }
            guard let self else { return }
            self.isAskingDevice = false
            if let failure {
                // Why none of what was set up can be given says more than how it failed.
                let reasons = offered.compactMap(deviceUnlocker.unavailability)
                self.deviceProblem.stringValue =
                    reasons.count == offered.count ? reasons.joined(separator: " ") : failure
                self.deviceProblem.isHidden = false
            }
            self.update()
        }
    }

    @objc private func unlock() {
        core.unlock(password: passwordField.stringValue)
    }

    /// Logging out removes the copy of the vault on this Mac, so the core asks about it
    /// first.
    @objc private func askToLogOut() {
        core.logOut()
    }

    private func update() {
        let snapshot = core.snapshot
        let isBusy = snapshot.activity == .unlocking

        accountLabel.stringValue = snapshot.account?.email ?? ""
        serverLabel.stringValue = snapshot.account?.server ?? ""
        problemView.show(snapshot.problem)
        if snapshot.problem?.kind == .wrongPassword, !isBusy {
            // The password was wrong: ready to type it again.
            passwordField.selectText(nil)
        }

        if isBusy {
            spinner.startAnimation(nil)
        } else {
            spinner.stopAnimation(nil)
        }
        passwordField.isEnabled = !isBusy
        unlockButton.isEnabled = !isBusy
        logOutButton.isEnabled = !isBusy
        // The button is named for what the user can do now: the first proof that can be
        // given, or failing that the first that was set up. With both a finger and a watch
        // to hand, the system's prompt offers both, whichever the button says.
        let offered = offeredProofs
        let shown = offered.first { deviceUnlocker.unavailability(of: $0) == nil } ?? offered.first
        deviceButton.isHidden = shown == nil
        deviceButton.isEnabled = !isBusy && !isAskingDevice

        // `ssh` waiting to use a key is a reason to unlock that the user should be told,
        // and one to ask the device for: it is why the app came forward. Coming to the
        // app and finding it locked is another. When the device is to be asked for either,
        // and that it is asked once, the core says.
        let waiting = snapshot.sshRequest
        sshNote.stringValue = waiting?.waitingNote ?? ""
        sshNote.isHidden = waiting == nil
        // So is a login that is to be typed into another app, which waits for the vault
        // as the core says it does.
        let typing = snapshot.typing.flatMap { $0.stage == .unlock ? $0 : nil }
        typingNote.stringValue = typing?.waitingNote ?? ""
        typingNote.isHidden = typing == nil
        let asked = waiting.flatMap { snapshot.sshQuestion == .device ? $0 : nil }
        // Only the screen that is up asks: one that has been taken down may still be
        // told of changes for a moment, and is nobody's lock screen any more.
        let isUp = view.window != nil
        if asked != nil || snapshot.asksDevice, isUp, !isAskingDevice, !isBusy {
            if usableProofs.isEmpty {
                // No proof can be given just now, which the core is told. Nobody is
                // bothered with what cannot work, and the core asks again another time.
                core.deviceAnswered(.unavailable, about: asked?.id)
            } else {
                useDevice()
            }
        }
        if let shown, deviceButton.title != shown.name {
            deviceButton.title = shown.name
            deviceButton.image = shown.symbol.image(shown.name)
            deviceButton.toolTip = String(localized: "Unlock with \(shown.name)")
        }
    }
}

extension NSAlert {
    /// The question asked before logging out.
    static func logOutConfirmation(email: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        if email.isEmpty {
            alert.messageText = String(localized: "Log out?")
        } else {
            alert.messageText = String(localized: "Log out of \(email)?")
        }
        alert.informativeText = String(
            localized:
                "The copy of your vault on this Mac will be removed. Nothing is deleted on the server, and you can log in again at any time."
        )
        alert.addButton(withTitle: String(localized: "Log Out")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }
}
