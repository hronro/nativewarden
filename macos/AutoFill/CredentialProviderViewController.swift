import AuthenticationServices

/// AutoFill credential provider entry point loaded by macOS (`NSExtensionPrincipalClass`).
///
/// The system interacts with the extension in two ways:
/// - **QuickType / inline suggestion:** Requests a specific login without UI first, falling back
///   to UI if the vault is locked or the item requires master password reprompt.
/// - **Credential list:** Prompts the user to pick from matching logins or verification codes.
///
/// All UI and app communication are handled by `FillViewController`; this class bridges
/// AuthenticationServices requests and responses.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    override func loadView() {
        // Prevent macOS AutoFill from suggesting credentials inside the extension's own password
        // fields. Must run before any text field becomes first responder.
        OwnFields.keepAutoFillOut()
        view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 440))
        preferredContentSize = view.frame.size
    }

    // MARK: Credential Lists

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(.password, record: nil, for: serviceIdentifiers)
    }

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        show(.code, record: nil, for: serviceIdentifiers)
    }

    // MARK: Silent Fulfillment

    // Legacy macOS 13 entry point (passwords only).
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

    // MARK: Interactive Fulfillment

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

    // MARK: Request Handling

    /// Maps an `ASCredentialRequest` to a supported credential type (passkeys are not supported).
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

    /// Creates a `Filler` client configured with the requesting service identifiers, or `nil`
    /// if this build lacks an App Group container.
    private func filler(for identifiers: [ASCredentialServiceIdentifier]) -> Filler? {
        // Verify that the peer process is our signed host app before sending any request.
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

    /// Extracts a short display label (hostname for URLs, or the domain string directly).
    static func subject(of identifier: ASCredentialServiceIdentifier) -> String {
        if identifier.type == .URL, let host = URL(string: identifier.identifier)?.host {
            return host
        }
        return identifier.identifier
    }

    /// Launches the enclosing NativeWarden app bundle (`../../../` from the `.appex`) in the
    /// background without opening a window, since unlocking happens inside the AutoFill sheet.
    static func openApp() {
        let app = Bundle.main.bundleURL
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        FillPlace.askForQuietStart()
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = false
        NSWorkspace.shared.openApplication(at: app, configuration: configuration)
    }
}
