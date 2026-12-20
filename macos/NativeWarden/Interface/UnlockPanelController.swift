import AppKit

/// Compact unlock panel shown over the app the person is using while something waits for the
/// vault to unlock: the browser extension, whose popup offered to open NativeWarden
/// (`Snapshot.browserUnlock`), or Auto-Type (`Typing.Stage.unlock`).
///
/// The panel appears on the Space in front, also over a full-screen browser, so the person is not
/// taken to the desktop where NativeWarden's main window is (see `KeyPanel`). It closes once the
/// vault unlocks, and Cancel or Escape stops what waited and leaves the vault locked; either way,
/// the app the person was using gets the keyboard back. Touch ID or Apple Watch is offered with a
/// button and never prompted for on its own: any local process can ask the app to unlock for the
/// browser, just as it can run `nw`.
@MainActor
final class UnlockPanelController: NSObject {
    let window: KeyPanel

    /// Whether the panel is shown for a waiting request.
    private(set) var isShown = false
    /// Whether a Touch ID / Apple Watch prompt is currently up.
    private(set) var isAskingDevice = false
    /// Shows the panel where the person is and gives it the keyboard. Overridden in tests.
    var present: (KeyPanel) -> Void = { $0.comeForward() }
    /// Gives the keyboard back to the app the person was using. Overridden in tests.
    var giveBack: (NSRunningApplication) -> Void = { _ = $0.activate(options: []) }

    /// The requests the panel is shown for; a new one brings it to where the person is again.
    private struct Waiting: Equatable {
        var browser: UInt64?
        var typing: UInt64?
    }

    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private var shownFor: Waiting?
    /// The app that was in front when the panel came, unless that was NativeWarden.
    private var cameFrom: NSRunningApplication?

    private let accountLabel = NSTextField(labelWithString: "")
    private let note = NSTextField.paragraph()
    private let passwordField = NSSecureTextField()
    private let problemView = ProblemView(named: "unlockPanel.problem")
    private let deviceProblem = NSTextField.paragraph()
    private let spinner = NSProgressIndicator()
    private let deviceButton = NSButton()
    private let cancelButton = NSButton()
    private let unlockButton = NSButton()

    init(core: Core, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        window = KeyPanel(width: 380, title: String(localized: "Unlock NativeWarden"))
        super.init()
        if isHostingTests {
            present = { _ in }
            giveBack = { _ in }
        }
        window.onEscape = { [weak self] in self?.cancel() }

        let title = NSTextField(labelWithString: String(localized: "Vault Locked"))
        title.font = .systemFont(ofSize: 17, weight: .semibold)
        accountLabel.font = .preferredFont(forTextStyle: .subheadline)
        accountLabel.textColor = .secondaryLabelColor
        accountLabel.lineBreakMode = .byTruncatingMiddle
        accountLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        accountLabel.named("unlockPanel.account")
        note.font = .preferredFont(forTextStyle: .subheadline)
        note.named("unlockPanel.note")

        passwordField.placeholderString = String(localized: "Master Password")
        passwordField.setAccessibilityLabel(String(localized: "Master Password"))
        passwordField.target = self
        passwordField.action = #selector(unlock)
        passwordField.named("unlockPanel.password")
        deviceProblem.textColor = .secondaryLabelColor
        deviceProblem.font = .preferredFont(forTextStyle: .subheadline)
        deviceProblem.isHidden = true
        deviceProblem.named("unlockPanel.deviceProblem")

        // Title and icon follow the enrolled unlock methods (see `update`).
        deviceButton.imagePosition = .imageLeading
        deviceButton.bezelStyle = .rounded
        deviceButton.target = self
        deviceButton.action = #selector(useDevice)
        deviceButton.named("unlockPanel.device")
        cancelButton.title = String(localized: "Cancel")
        cancelButton.bezelStyle = .rounded
        cancelButton.target = self
        cancelButton.action = #selector(cancel)
        cancelButton.named("unlockPanel.cancel")
        unlockButton.title = String(localized: "Unlock")
        unlockButton.bezelStyle = .rounded
        unlockButton.target = self
        unlockButton.action = #selector(unlock)
        unlockButton.keyEquivalent = "\r"
        unlockButton.named("unlockPanel.submit")
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        let buttons = row([deviceButton, spacer(), spinner, cancelButton, unlockButton])

        let form = column(
            [title, accountLabel, note, passwordField, problemView, deviceProblem, buttons],
            spacing: 10)
        form.setCustomSpacing(2, after: title)
        form.setCustomSpacing(12, after: accountLabel)
        form.setCustomSpacing(12, after: note)
        form.setCustomSpacing(14, after: deviceProblem)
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
            backing.widthAnchor.constraint(equalToConstant: 380),
        ])
        window.contentView = backing

        core.follow(self) { $0.update() }
        update()
    }

    // MARK: Rendering

    private func update() {
        let snapshot = core.snapshot
        let typing = snapshot.typing.flatMap { $0.stage == .unlock ? $0 : nil }
        let waiting = Waiting(browser: snapshot.browserUnlock, typing: typing?.request)
        guard snapshot.screen == .locked, waiting.browser != nil || waiting.typing != nil else {
            return hide()
        }
        let isBusy = snapshot.activity == .unlocking

        accountLabel.stringValue = snapshot.account?.email ?? ""
        note.stringValue =
            typing?.waitingNote
            ?? String(localized: "Unlock the vault to fill logins in your browser.")
        problemView.show(snapshot.problem)
        if snapshot.problem?.kind == .wrongPassword, !isBusy {
            // Select the password so it can be typed again at once.
            passwordField.selectText(nil)
        }
        if isBusy {
            spinner.startAnimation(nil)
        } else {
            spinner.stopAnimation(nil)
        }
        passwordField.isEnabled = !isBusy
        unlockButton.isEnabled = !isBusy
        // Name the button after the first method available now, or else the first enrolled one;
        // the system's sheet offers every enrolled method.
        let offered = offeredProofs
        let shown = offered.first { deviceUnlocker.unavailability(of: $0) == nil } ?? offered.first
        deviceButton.isHidden = shown == nil
        deviceButton.isEnabled = !isBusy && !isAskingDevice
        if let shown, deviceButton.title != shown.name {
            deviceButton.title = shown.name
            deviceButton.image = shown.symbol.image(shown.name)
            deviceButton.toolTip = String(localized: "Unlock with \(shown.name)")
        }

        guard waiting != shownFor else { return fit(keepingTop: true) }
        let isNew = !isShown
        isShown = true
        shownFor = waiting
        if isNew {
            passwordField.stringValue = ""
            deviceProblem.isHidden = true
            cameFrom = NSWorkspace.shared.frontmostApplication.flatMap {
                $0 == NSRunningApplication.current ? nil : $0
            }
        }
        fit(keepingTop: !isNew)
        // A new request is shown where the person is now, which may be another Space.
        present(window)
        window.makeFirstResponder(passwordField)
    }

    /// Sizes the panel to its contents, which grow with a problem to say; an open panel keeps its
    /// top edge where it is.
    private func fit(keepingTop: Bool) {
        guard let content = window.contentView else { return }
        content.layoutSubtreeIfNeeded()
        guard content.fittingSize != window.contentLayoutRect.size else { return }
        let top = window.frame.maxY
        window.setContentSize(content.fittingSize)
        if keepingTop {
            window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
        }
    }

    /// Hides the panel, forgets what was typed into it, and goes back to the app the person was
    /// using, unless they went to another app or another of NativeWarden's windows meanwhile, or
    /// Auto-Type goes on to ask which login to type.
    private func hide() {
        guard isShown else { return }
        isShown = false
        shownFor = nil
        passwordField.stringValue = ""
        deviceProblem.isHidden = true
        problemView.show(nil)
        // The panel itself may not be the key window just after the system's Touch ID sheet.
        let isStillHere = NSApp.isActive && (NSApp.keyWindow == nil || NSApp.keyWindow === window)
        window.orderOut(nil)
        if let app = cameFrom, isStillHere, core.snapshot.typing == nil, !app.isTerminated {
            giveBack(app)
        }
        cameFrom = nil
    }

    /// Enrolled device unlock methods in display order.
    private var offeredProofs: [DeviceProof] {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return [] }
        return deviceUnlocker.proofs(for: handle).inOrder
    }

    // MARK: User Actions

    @objc private func unlock() {
        guard isShown, passwordField.isEnabled, !passwordField.stringValue.isEmpty else { return }
        core.unlock(password: passwordField.stringValue)
    }

    /// Stops whatever waited for the vault; it stays locked.
    @objc func cancel() {
        let snapshot = core.snapshot
        if snapshot.typing?.stage == .unlock {
            core.typingCancel()
        }
        if snapshot.browserUnlock != nil {
            core.dismissBrowserUnlock()
        }
    }

    /// Asks for Touch ID or Apple Watch, which unlocks the vault. Canceling is silent; a failure
    /// is said below the password.
    ///
    /// The prompt is tried even when no method seems available, because Apple Watch proximity is
    /// only a guess; if it then fails, the reason found beforehand explains it better.
    @objc func useDevice() {
        let offered = offeredProofs
        guard isShown, !offered.isEmpty, !isAskingDevice, core.snapshot.activity == .idle,
            let handle = core.deviceUnlockHandle
        else { return }
        isAskingDevice = true
        deviceProblem.isHidden = true
        update()
        let reason =
            core.snapshot.typing?.stage == .unlock
            ? String(localized: "unlock your vault to type a login")
            : String(localized: "unlock your vault to fill a login")
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var failure: String?
            do {
                var secret = try await deviceUnlocker.secret(for: handle, reason: reason)
                core.deviceAnswered(.proved, secret: secret, about: nil)
                secret.resetBytes(in: 0..<secret.count)
            } catch DeviceUnlockError.cancelled {
                core.deviceAnswered(.declined, about: nil)
            } catch DeviceUnlockError.failed(let why) {
                failure = why
                core.deviceAnswered(.failed, about: nil)
            } catch {
                failure = error.localizedDescription
                core.deviceAnswered(.failed, about: nil)
            }
            guard let self else { return }
            self.isAskingDevice = false
            if let failure {
                let reasons = offered.compactMap(deviceUnlocker.unavailability)
                self.deviceProblem.stringValue =
                    reasons.count == offered.count ? reasons.joined(separator: " ") : failure
                self.deviceProblem.isHidden = false
            }
            self.update()
        }
    }
}
