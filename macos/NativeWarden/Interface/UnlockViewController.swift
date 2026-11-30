import AppKit

/// The screen for a vault that is locked: the master password, the device where that has
/// been set up to unlock it, or logging out.
final class UnlockViewController: NSViewController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    /// Whether to ask the device as soon as the screen is up: when the app has just been
    /// started, and not when the vault was locked a moment ago on purpose.
    private let asksAtOnce: Bool
    private let deviceButton = NSButton()
    private let deviceProblem = NSTextField.paragraph()
    /// Says that `ssh` is waiting to use a key, when it is.
    private let sshNote = NSTextField.paragraph()
    /// The request to use an SSH key that the device was last asked about, so that it is
    /// asked once for each.
    private var deviceAskedAbout: UInt64?
    /// Whether the device is being asked for its secret right now.
    private(set) var isAskingDevice = false
    /// Whether the device is still asked without the user saying so; see `askUnprompted`.
    private(set) var asksUnprompted = true

    private let accountLabel = NSTextField(labelWithString: "")
    private let serverLabel = NSTextField(labelWithString: "")
    private let passwordField = NSSecureTextField()
    private let problemView = ProblemView(named: "unlock.problem")
    private let spinner = NSProgressIndicator()
    private let logOutButton = NSButton()
    private let unlockButton = NSButton()

    init(core: Core, deviceUnlocker: any DeviceUnlocker, asksAtOnce: Bool) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.asksAtOnce = asksAtOnce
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

        let buttons = row([logOutButton, spacer(), spinner, deviceButton, unlockButton])
        let form = column(
            [
                lock, accountLabel, serverLabel, sshNote,
                captioned(String(localized: "Master Password"), passwordField), problemView,
                deviceProblem, buttons,
            ], spacing: 12)
        form.setCustomSpacing(18, after: lock)
        form.setCustomSpacing(4, after: accountLabel)
        form.setCustomSpacing(26, after: serverLabel)
        form.setCustomSpacing(18, after: sshNote)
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
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        NotificationCenter.default.addObserver(
            self, selector: #selector(appBecameActive),
            name: NSApplication.didBecomeActiveNotification, object: nil)
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeFirstResponder(passwordField)
        if asksAtOnce, NSApp.isActive {
            askUnprompted()
        }
    }

    /// Whoever comes back to the app and finds the vault locked is asked for a fingerprint,
    /// or on their watch, without having to say so first.
    @objc func appBecameActive() {
        // A watch comes and goes, and so can a keyboard with a sensor.
        update()
        if view.window?.isVisible == true {
            askUnprompted()
        }
    }

    /// Asks the device without the user having said so, which this screen does once.
    ///
    /// Once, because the prompt is the system's and takes the app's place in front while it
    /// is up. When it goes away the app is handed its place back, which looks just like the
    /// user coming back to the app. Asking every time that happens would bring the prompt
    /// straight back to whoever had just called it off. So whatever the first asking came to,
    /// the next one is the user's to start, with the button.
    ///
    /// Nothing is asked while no proof can be given, and that does not use the once up:
    /// whoever comes back with their watch on is asked then.
    func askUnprompted() {
        guard asksUnprompted, !usableProofs.isEmpty else { return }
        useDevice()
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
        asksUnprompted = false
        deviceProblem.isHidden = true
        update()
        // What is waiting for the vault to be unlocked, if anything is. Then the proof is
        // asked for in so many words, and giving it is also the yes to the request.
        let waiting = core.snapshot.sshRequest
        deviceAskedAbout = waiting?.id
        // A request that has to be answered in words is not what the proof is for: the
        // proof opens the vault, and the question follows.
        let reason =
            waiting.flatMap { $0.inWords ? nil : $0.proofReason }
            ?? String(localized: "unlock your vault")
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var failure: String?
            do {
                var secret = try await deviceUnlocker.secret(for: handle, reason: reason)
                // If the vault was unlocked some other way in the meantime, it is unlocked.
                if core.snapshot.screen == .locked {
                    core.unlock(withDeviceSecret: secret)
                }
                secret.resetBytes(in: 0..<secret.count)
                // The proof is also the yes to what was waiting for it, where the core
                // lets a proof be one. Otherwise the vault is open now, and the question is
                // put in words by what asks such questions.
                if let waiting, !waiting.inWords, core.snapshot.screen == .unlocked,
                    core.snapshot.sshRequest?.id == waiting.id
                {
                    core.answer(sshRequest: waiting.id, allow: true)
                }
            } catch DeviceUnlockError.cancelled {
            } catch DeviceUnlockError.failed(let why) {
                failure = why
            } catch {
                failure = error.localizedDescription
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

    /// Logging out removes the copy of the vault on this Mac, so it is asked about first.
    @objc private func askToLogOut() {
        guard let window = view.window else { return }
        let alert = NSAlert.logOutConfirmation(account: core.snapshot.account)
        alert.beginSheetModal(for: window) { [core] response in
            if response == .alertFirstButtonReturn {
                core.logOut()
            }
        }
    }

    @objc private func coreDidChange() {
        update()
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
        // and one to ask the device for, once: it is why the app came forward.
        let waiting = snapshot.sshRequest
        sshNote.stringValue = waiting?.waitingNote ?? ""
        sshNote.isHidden = waiting == nil
        if let waiting, waiting.id != deviceAskedAbout, !isAskingDevice, !isBusy,
            !usableProofs.isEmpty
        {
            deviceAskedAbout = waiting.id
            useDevice()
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
    static func logOutConfirmation(account: Account?) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        if let account {
            alert.messageText = String(localized: "Log out of \(account.email)?")
        } else {
            alert.messageText = String(localized: "Log out?")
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
