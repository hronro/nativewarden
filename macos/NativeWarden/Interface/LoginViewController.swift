import AppKit

/// The screen for when nobody is logged in: a server, an email address and a master password,
/// and then, if the server asks for one, a code.
///
/// Which of the two steps is showing is the core's to say, through `Snapshot.challenge`. So is
/// what went wrong, through `Snapshot.problem`.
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
    /// The providers in the pop-up, in its order.
    private var offeredProviders: [TwoFactorProvider] = []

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

        serverField.stringValue = Core.defaultServer
        serverField.placeholderString = Core.defaultServer
        serverField.delegate = self
        serverField.named("login.server")
        serverWarning.textColor = .systemOrange
        serverWarning.font = .preferredFont(forTextStyle: .subheadline)
        serverWarning.named("login.serverWarning")
        unencryptedBox.setButtonType(.switch)
        unencryptedBox.title = String(localized: "Log in over plain HTTP all the same")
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
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        focusFirstField()
    }

    // MARK: What the user does

    @objc private func submit() {
        switch core.snapshot.challenge {
        case nil:
            // Whether the box is ticked is all that is passed on. The box is only there to
            // be ticked for an address the core says is plain HTTP, and the core is what
            // refuses the login without it.
            core.login(
                server: serverField.stringValue, email: emailField.stringValue,
                password: passwordField.stringValue,
                allowingUnencrypted: !unencryptedBox.isHidden && unencryptedBox.state == .on)
        case .twoFactor:
            guard let provider = selectedProvider else { return }
            core.answerTwoFactor(provider: provider, code: codeField.stringValue)
        case .deviceVerification:
            core.answerDeviceVerification(code: codeField.stringValue)
        }
    }

    @objc private func cancel() {
        core.cancelLogin()
    }

    @objc private func sendEmailCode() {
        core.requestEmailCode()
    }

    @objc private func providerChanged() {
        updateControls()
    }

    func controlTextDidChange(_ notification: Notification) {
        updateServerWarning()
    }

    // MARK: What the core says

    @objc private func coreDidChange() {
        update()
    }

    private var selectedProvider: TwoFactorProvider? {
        let index = providerPopUp.indexOfSelectedItem
        return offeredProviders.indices.contains(index) ? offeredProviders[index] : nil
    }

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
        if case .twoFactor(let providers) = challenge {
            offeredProviders = SecondStep.providers(toOfferFrom: providers)
        } else {
            offeredProviders = []
        }
        providerPopUp.removeAllItems()
        providerPopUp.addItems(withTitles: offeredProviders.map(\.label))

        for row in credentialRows { row.isHidden = challenge != nil }
        for row in challengeRows { row.isHidden = challenge == nil }
        cancelButton.isHidden = challenge == nil
        updateServerWarning()
        if isViewLoaded, view.window != nil {
            focusFirstField()
        }
    }

    /// Brings the controls in line with what is going on, and with the method chosen for a
    /// two-step login.
    private func updateControls() {
        let snapshot = core.snapshot
        let isBusy = snapshot.activity == .loggingIn

        var takesCode = true
        if let challenge = snapshot.challenge {
            let step = SecondStep(
                challenge: challenge, offered: offeredProviders, chosen: selectedProvider)
            instructions.stringValue = step.instructions
            providerRow.isHidden = !step.offersChoice
            sendEmailRow.isHidden = !step.offersEmail
            takesCode = step.takesCode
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

    private func updateServerWarning() {
        let isPlain =
            core.snapshot.challenge == nil && Core.isUnencrypted(server: serverField.stringValue)
        serverWarning.isHidden = !isPlain
        unencryptedBox.isHidden = !isPlain
        if !isPlain {
            // A yes to one address is not a yes to the next one that is typed.
            unencryptedBox.state = .off
        }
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

/// What the second step of the login form shows. It follows from the challenge and from the
/// method chosen for it and from nothing else, so it can be checked without a server that
/// offers every method.
struct SecondStep: Equatable {
    /// What to tell the user to do.
    let instructions: String
    /// Whether there is more than one method to choose between.
    let offersChoice: Bool
    /// Whether to offer to have a code sent by email.
    let offersEmail: Bool
    /// Whether a code can be entered at all. Not for a method the core cannot use.
    let takesCode: Bool

    /// The methods to list for a two-step login: the ones the core can complete a login
    /// with or, if the account has none of those, all of them, so that the user can see why
    /// this goes no further.
    static func providers(toOfferFrom providers: [TwoFactorProvider]) -> [TwoFactorProvider] {
        let supported = providers.filter(\.isSupported)
        return supported.isEmpty ? providers : supported
    }

    init(challenge: Challenge, offered: [TwoFactorProvider], chosen: TwoFactorProvider?) {
        switch challenge {
        case .twoFactor:
            instructions = chosen?.instructions ?? ""
            offersChoice = offered.count > 1
            offersEmail = chosen == .email
            takesCode = chosen?.isSupported == true
        case .deviceVerification:
            instructions = String(
                localized:
                    "The server has not seen this device before. Enter the code it sent to your email address."
            )
            offersChoice = false
            offersEmail = false
            takesCode = true
        }
    }
}
