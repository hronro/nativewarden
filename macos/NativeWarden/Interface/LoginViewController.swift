import AppKit

/// The screen for when nobody is logged in: a server, an email address and a master password,
/// and then, if the server asks for one, a code.
///
/// Which of the two steps is showing is the core's to say, through `Snapshot.challenge`. So is
/// what went wrong, through `Snapshot.problem`, and so is how the form stands, through
/// `Snapshot.login`: whether the address is one to warn about and whether that was said to
/// be meant, which method the code is to come from, and whether a code can be entered at
/// all. What is here draws that, and passes on what is typed and chosen.
final class LoginViewController: NSViewController, NSTextFieldDelegate {
    private let core: Core

    private let serverField = NSTextField()
    private let serverWarning = NSTextField.paragraph(
        String(
            localized:
                "This address is plain HTTP. Your login would cross the network unencrypted."))
    /// Ticked by someone who means to log in over plain HTTP all the same. Without it the
    /// core refuses such a login, and says why.
    private let unencryptedBox = NSButton()
    private let emailField = NSTextField()
    private let passwordField = NSSecureTextField()

    private let instructions = NSTextField.paragraph()
    private let providerPopUp = NSPopUpButton()
    private let codeField = NSTextField()
    private let sendEmailButton = NSButton()

    private let problemView = ProblemView(named: "login.problem")
    private let spinner = NSProgressIndicator()
    private let cancelButton = NSButton()
    private let submitButton = NSButton()

    private var credentialRows: [NSView] = []
    private var challengeRows: [NSView] = []
    private var providerRow = NSView()
    private var sendEmailRow = NSView()

    /// The challenge the form is laid out for, to notice when the core moves to another.
    private var shownChallenge: Challenge?
    private var hasShownOnce = false

    init(core: Core) {
        self.core = core
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func loadView() {
        let emblem = centered(Emblem(symbol: .vault, described: "NativeWarden"))
        let title = NSTextField(labelWithString: String(localized: "Log In to Your Vault"))
        title.font = .systemFont(ofSize: 22, weight: .semibold)
        title.alignment = .center
        let subtitle = NSTextField.paragraph(
            String(localized: "On Bitwarden, or on a server of your own."))
        subtitle.alignment = .center
        subtitle.textColor = .secondaryLabelColor

        serverField.stringValue = core.snapshot.login.server
        serverField.placeholderString = Core.defaultServer
        serverField.delegate = self
        serverField.named("login.server")
        serverWarning.textColor = .systemOrange
        serverWarning.font = .preferredFont(forTextStyle: .subheadline)
        serverWarning.named("login.serverWarning")
        unencryptedBox.setButtonType(.switch)
        unencryptedBox.title = String(localized: "Log in over plain HTTP all the same")
        unencryptedBox.target = self
        unencryptedBox.action = #selector(unencryptedChanged)
        unencryptedBox.named("login.allowUnencrypted")

        emailField.placeholderString = String(localized: "you@example.com")
        emailField.contentType = .username
        emailField.named("login.email")
        passwordField.contentType = .password
        passwordField.named("login.password")

        providerPopUp.target = self
        providerPopUp.action = #selector(providerChanged)
        providerPopUp.named("login.provider")
        codeField.contentType = .oneTimeCode
        codeField.named("login.code")
        sendEmailButton.title = String(localized: "Email Me a Code")
        sendEmailButton.bezelStyle = .rounded
        sendEmailButton.target = self
        sendEmailButton.action = #selector(sendEmailCode)
        sendEmailButton.named("login.sendEmail")

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        cancelButton.title = String(localized: "Cancel")
        cancelButton.bezelStyle = .rounded
        cancelButton.target = self
        cancelButton.action = #selector(cancel)
        cancelButton.keyEquivalent = "\u{1b}"
        cancelButton.named("login.cancel")
        submitButton.bezelStyle = .rounded
        submitButton.target = self
        submitButton.action = #selector(submit)
        submitButton.keyEquivalent = "\r"
        submitButton.named("login.submit")

        let serverRow = captioned(String(localized: "Server"), serverField)
        let emailRow = captioned(String(localized: "Email"), emailField)
        let passwordRow = captioned(String(localized: "Master Password"), passwordField)
        credentialRows = [serverRow, serverWarning, unencryptedBox, emailRow, passwordRow]

        providerRow = captioned(String(localized: "Method"), providerPopUp)
        let codeRow = captioned(String(localized: "Code"), codeField)
        sendEmailRow = row([sendEmailButton, spacer()])
        challengeRows = [instructions, providerRow, codeRow, sendEmailRow]

        for control in [serverField, emailField, passwordField, codeField] as [NSControl] {
            control.controlSize = .large
            (control as? NSTextField)?.font = .systemFont(
                ofSize: NSFont.systemFontSize(for: .large))
        }
        for button in [cancelButton, submitButton, sendEmailButton] {
            button.controlSize = .large
        }
        providerPopUp.controlSize = .large

        let buttons = row([spacer(), spinner, cancelButton, submitButton])
        let form = column(
            [emblem, title, subtitle] + credentialRows + challengeRows + [problemView, buttons],
            spacing: 12)
        form.setCustomSpacing(18, after: emblem)
        form.setCustomSpacing(4, after: title)
        form.setCustomSpacing(26, after: subtitle)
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
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        focusFirstField()
    }

    // MARK: What the user does

    @objc private func submit() {
        if core.snapshot.challenge == nil {
            // Where the login goes, and whether it may go unencrypted, the core has already.
            core.login(email: emailField.stringValue, password: passwordField.stringValue)
        } else {
            core.answerCode(codeField.stringValue)
        }
    }

    @objc private func cancel() {
        core.cancelLogin()
    }

    @objc private func sendEmailCode() {
        core.requestEmailCode()
    }

    @objc private func providerChanged() {
        core.chooseTwoFactor(providerPopUp.indexOfSelectedItem)
    }

    @objc private func unencryptedChanged() {
        core.setLoginAllowsUnencrypted(unencryptedBox.state == .on)
    }

    func controlTextDidChange(_ notification: Notification) {
        // Only the field for the address has this as its delegate.
        core.setLoginServer(serverField.stringValue)
    }

    // MARK: What the core says

    private func update() {
        let snapshot = core.snapshot
        if !hasShownOnce || snapshot.challenge != shownChallenge {
            hasShownOnce = true
            shownChallenge = snapshot.challenge
            startStep(for: snapshot.challenge)
        }
        problemView.show(snapshot.problem)
        updateControls()
    }

    /// Lays the form out for a step that has just begun: the first, or the one for a code.
    private func startStep(for challenge: Challenge?) {
        codeField.stringValue = ""
        providerPopUp.removeAllItems()
        if case .twoFactor(let providers) = challenge {
            // Which of the account's methods to list, the core has already decided.
            providerPopUp.addItems(withTitles: providers.map(\.label))
        }

        for row in credentialRows { row.isHidden = challenge != nil }
        for row in challengeRows { row.isHidden = challenge == nil }
        cancelButton.isHidden = challenge == nil
        if isViewLoaded, view.window != nil {
            focusFirstField()
        }
    }

    /// Brings the controls in line with what is going on and with how the core says the
    /// form stands.
    private func updateControls() {
        let snapshot = core.snapshot
        let form = snapshot.login
        let isBusy = snapshot.activity == .loggingIn

        // The first step has nothing to wait for: it is sent as it is.
        var takesCode = true
        switch snapshot.challenge {
        case nil:
            // Whether the address is one to warn about, and whether that was said to be
            // meant, are the core's: a yes is for one address and one login.
            serverWarning.isHidden = !form.warnsUnencrypted
            unencryptedBox.isHidden = !form.warnsUnencrypted
            unencryptedBox.state = form.allowsUnencrypted ? .on : .off
        case .twoFactor(let providers):
            if providers.indices.contains(form.chosenMethod) {
                providerPopUp.selectItem(at: form.chosenMethod)
                instructions.stringValue = providers[form.chosenMethod].instructions
            }
            providerRow.isHidden = !form.offersMethods
            sendEmailRow.isHidden = !form.offersEmailCode
            takesCode = form.takesCode
        case .deviceVerification:
            instructions.stringValue = String(
                localized:
                    "The server has not seen this device before. Enter the code it sent to your email address."
            )
            providerRow.isHidden = true
            sendEmailRow.isHidden = true
            takesCode = form.takesCode
        }

        submitButton.title =
            snapshot.challenge == nil
            ? String(localized: "Log In") : String(localized: "Continue")
        if isBusy {
            spinner.startAnimation(nil)
        } else {
            spinner.stopAnimation(nil)
        }
        for control: NSControl in [
            serverField, unencryptedBox, emailField, passwordField, providerPopUp, sendEmailButton,
        ] {
            control.isEnabled = !isBusy
        }
        codeField.isEnabled = !isBusy && takesCode
        submitButton.isEnabled = !isBusy && takesCode
    }

    private func focusFirstField() {
        let field: NSTextField
        if core.snapshot.challenge != nil {
            field = codeField
        } else if emailField.stringValue.isEmpty {
            field = emailField
        } else {
            field = passwordField
        }
        view.window?.makeFirstResponder(field)
    }
}
