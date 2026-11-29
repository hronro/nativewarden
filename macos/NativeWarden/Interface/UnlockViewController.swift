import AppKit

/// The screen for a vault that is locked: the master password, or logging out.
final class UnlockViewController: NSViewController {
    private let core: Core

    private let accountLabel = NSTextField(labelWithString: "")
    private let serverLabel = NSTextField(labelWithString: "")
    private let passwordField = NSSecureTextField()
    private let problemView = ProblemView(named: "unlock.problem")
    private let spinner = NSProgressIndicator()
    private let logOutButton = NSButton()
    private let unlockButton = NSButton()

    init(core: Core) {
        self.core = core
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
        let buttons = row([logOutButton, spacer(), spinner, unlockButton])
        let form = column(
            [
                lock, accountLabel, serverLabel,
                captioned(String(localized: "Master Password"), passwordField), problemView,
                buttons,
            ], spacing: 12)
        form.setCustomSpacing(18, after: lock)
        form.setCustomSpacing(4, after: accountLabel)
        form.setCustomSpacing(26, after: serverLabel)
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
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeFirstResponder(passwordField)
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
