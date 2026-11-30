import AuthenticationServices

/// What the system's AutoFill talks to: the one class of the extension that the system
/// knows by name.
///
/// The system asks in two ways. For a suggestion that the user chose under a field, it
/// first asks for that login without anything being shown, and only if that cannot be done,
/// since the vault is locked or the login asks for the master password again, does it ask
/// again with leave to show something. And from its own list of passwords the user can ask
/// for all the logins there are for the page, which is a list to choose from.
///
/// Either way the answering is `FillViewController`'s, which asks the app. Here is only
/// what the system says and what it is told.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 440))
        preferredContentSize = view.frame.size
    }

    // MARK: A list to choose from

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(.password, record: nil, for: serviceIdentifiers)
    }

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        show(.code, record: nil, for: serviceIdentifiers)
    }

    // MARK: One login, without anything being shown

    // What the system calls before macOS 14, which knew of passwords only.
    override func provideCredentialWithoutUserInteraction(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        giveQuietly(.password, record: credentialIdentity.recordIdentifier)
    }

    @available(macOS 14.0, *)
    override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        guard let wanted = Self.wanted(by: credentialRequest) else {
            return cancel(.failed)
        }
        giveQuietly(wanted, record: credentialRequest.credentialIdentity.recordIdentifier)
    }

    // MARK: One login, with the user

    override func prepareInterfaceToProvideCredential(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        show(
            .password, record: credentialIdentity.recordIdentifier,
            for: [credentialIdentity.serviceIdentifier])
    }

    @available(macOS 14.0, *)
    override func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        guard let wanted = Self.wanted(by: credentialRequest) else {
            return cancel(.failed)
        }
        let identity = credentialRequest.credentialIdentity
        show(wanted, record: identity.recordIdentifier, for: [identity.serviceIdentifier])
    }

    // MARK: Answering

    /// What a request is for, if it is for something this provides: passkeys are not.
    @available(macOS 14.0, *)
    private static func wanted(by request: any ASCredentialRequest) -> FillViewController.Wanted? {
        if request.type == .password {
            return .password
        }
        if #available(macOS 15.0, *), request.type == .oneTimeCode {
            return .code
        }
        return nil
    }

    /// A client of the app, told what asks. Nil in a build that was not signed to have a
    /// place to meet the app in.
    private func filler(for identifiers: [ASCredentialServiceIdentifier]) -> Filler? {
        // Nothing is said to whatever answers there unless it is the app this came with.
        guard let socket = FillPlace.socket,
            let filler = Filler(socket: socket.path, peers: .ownCode)
        else {
            return nil
        }
        for identifier in identifiers {
            filler.addTarget(identifier.identifier, isURL: identifier.type == .URL)
        }
        return filler
    }

    private func giveQuietly(_ wanted: FillViewController.Wanted, record: String?) {
        guard let record, let filler = filler(for: []) else {
            return cancel(.failed)
        }
        Task { @MainActor in
            let outcome = await FillViewController.withoutInterface(
                filler: filler, wanted: wanted, record: record)
            if let outcome {
                complete(outcome)
            } else {
                cancel(.userInteractionRequired)
            }
        }
    }

    private func show(
        _ wanted: FillViewController.Wanted, record: String?,
        for identifiers: [ASCredentialServiceIdentifier]
    ) {
        guard let filler = filler(for: identifiers) else {
            return cancel(.failed)
        }
        let fill = FillViewController(
            filler: filler, wanted: wanted, record: record,
            subject: identifiers.first.map(Self.subject)
        ) { [weak self] outcome in
            self?.complete(outcome)
        }
        fill.openApp = Self.openApp
        addChild(fill)
        view.addSubview(fill.view)
        fill.view.pinEdges(to: view)
        fill.start()
    }

    private func complete(_ outcome: FillViewController.Outcome) {
        switch outcome {
        case .password(let username, let password):
            extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: username, password: password),
                completionHandler: nil)
        case .code(let code):
            if #available(macOS 15.0, *) {
                extensionContext.completeOneTimeCodeRequest(
                    using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
            } else {
                cancel(.failed)
            }
        case .cancelled:
            cancel(.userCanceled)
        case .notFound:
            cancel(.credentialIdentityNotFound)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(
            withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    /// What asks, in a word: the host of a page's address, or the domain as it is.
    static func subject(of identifier: ASCredentialServiceIdentifier) -> String {
        if identifier.type == .URL, let host = URL(string: identifier.identifier)?.host {
            return host
        }
        return identifier.identifier
    }

    /// Starts the app this extension is inside of: three directories up from its own bundle.
    /// It is asked to start without a window, since the user is somewhere else and wants
    /// only to have their login, and the place to unlock the vault is right here.
    static func openApp() {
        let app = Bundle.main.bundleURL
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        FillPlace.askForQuietStart()
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = false
        NSWorkspace.shared.openApplication(at: app, configuration: configuration)
    }
}
