import AppKit

extension Problem {
    /// Localized summary sentence for this error kind.
    var summary: String {
        switch kind {
        case .notLoggedIn: String(localized: "You are not logged in.")
        case .locked: String(localized: "Your vault is locked.")
        case .invalidCredentials:
            String(localized: "Incorrect email address or master password.")
        case .wrongPassword: String(localized: "Incorrect master password.")
        case .twoFactorRequired: String(localized: "Two-step login code required.")
        case .deviceVerificationRequired:
            String(localized: "Device verification required.")
        case .invalidCode: String(localized: "The verification code was not accepted.")
        case .sessionExpired: String(localized: "Your session has expired. Please log in again.")
        case .notFound: String(localized: "This item is no longer in your vault.")
        case .ambiguous: String(localized: "Multiple items match.")
        case .noSuchField: String(localized: "This item does not have that field.")
        case .network: String(localized: "Could not reach the server.")
        case .systemProxy: String(localized: "Could not connect through the system proxy.")
        case .manualProxy: String(localized: "Could not connect through your proxy.")
        case .server: String(localized: "The server rejected the request.")
        case .unsupported: String(localized: "This feature is not supported yet.")
        case .invalidInput: String(localized: "Please check the information you entered.")
        case .internal: String(localized: "An internal error occurred in NativeWarden.")
        }
    }
}

extension Problem {
    /// What to do about this error, where that takes more than the summary says.
    var advice: String? {
        switch kind {
        case .systemProxy:
            String(
                localized:
                    "The proxy may be down, or it may need a user name and password, which NativeWarden can’t take from the system settings. In that case, choose a manual proxy instead."
            )
        case .manualProxy:
            String(
                localized:
                    "Check that the proxy is running, and that its address, user name, and password are correct."
            )
        default: nil
        }
    }
}

/// Displays an error summary along with what to do about it and optional smaller detail text.
final class ProblemView: NSStackView {
    private let summaryLabel = NSTextField.paragraph()
    private let adviceLabel = NSTextField.paragraph()
    private let detailLabel = NSTextField.paragraph()

    /// - Parameter name: Accessibility identifier prefix (`name` for the summary label,
    ///   `nameAdvice` for the advice label, and `nameDetail` for the detail label).
    init(named name: String) {
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        spacing = 2

        summaryLabel.textColor = .systemRed
        summaryLabel.named(name)
        detailLabel.textColor = .secondaryLabelColor
        detailLabel.font = .preferredFont(forTextStyle: .subheadline)
        // Allow copying technical details into bug reports.
        detailLabel.isSelectable = true
        detailLabel.named(name + "Detail")
        adviceLabel.named(name + "Advice")

        for label in [summaryLabel, adviceLabel, detailLabel] {
            addArrangedSubview(label)
            label.widthAnchor.constraint(equalTo: widthAnchor).isActive = true
        }
        isHidden = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    func show(_ problem: Problem?) {
        isHidden = problem == nil
        summaryLabel.stringValue = problem?.summary ?? ""
        adviceLabel.stringValue = problem?.advice ?? ""
        adviceLabel.isHidden = problem?.advice == nil
        detailLabel.stringValue = problem?.detail ?? ""
        detailLabel.isHidden = problem?.detail == nil
        if let problem {
            // Announce errors to VoiceOver immediately when they appear.
            NSAccessibility.post(
                element: self, notification: .announcementRequested,
                userInfo: [
                    .announcement: [problem.summary, problem.advice]
                        .compactMap { $0 }.joined(separator: " "),
                    .priority: NSAccessibilityPriorityLevel.high.rawValue,
                ])
        }
    }
}
