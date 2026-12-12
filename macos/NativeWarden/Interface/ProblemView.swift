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
        case .server: String(localized: "The server rejected the request.")
        case .unsupported: String(localized: "This feature is not supported yet.")
        case .invalidInput: String(localized: "Please check the information you entered.")
        case .internal: String(localized: "An internal error occurred in NativeWarden.")
        }
    }
}

/// Displays an error summary along with optional smaller detail text.
final class ProblemView: NSStackView {
    private let summaryLabel = NSTextField.paragraph()
    private let detailLabel = NSTextField.paragraph()

    /// - Parameter name: Accessibility identifier prefix (`name` for the summary label and
    ///   `nameDetail` for the detail label).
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

        for label in [summaryLabel, detailLabel] {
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
        detailLabel.stringValue = problem?.detail ?? ""
        detailLabel.isHidden = problem?.detail == nil
        if let problem {
            // Announce errors to VoiceOver immediately when they appear.
            NSAccessibility.post(
                element: self, notification: .announcementRequested,
                userInfo: [
                    .announcement: problem.summary,
                    .priority: NSAccessibilityPriorityLevel.high.rawValue,
                ])
        }
    }
}
