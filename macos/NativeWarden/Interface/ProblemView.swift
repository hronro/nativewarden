import AppKit

extension Problem {
    /// What went wrong, in a sentence. The core says which kind of problem it is; how to
    /// put that to the user, and in which language, is the shell's to say.
    var summary: String {
        switch kind {
        case .notLoggedIn: String(localized: "Nobody is logged in.")
        case .locked: String(localized: "The vault is locked.")
        case .invalidCredentials:
            String(localized: "The email address or the master password is not right.")
        case .wrongPassword: String(localized: "That is not the master password.")
        case .twoFactorRequired: String(localized: "The server wants a two-step login code.")
        case .deviceVerificationRequired:
            String(localized: "The server wants to verify this device.")
        case .invalidCode: String(localized: "That code was not accepted.")
        case .sessionExpired: String(localized: "The server ended the session. Log in again.")
        case .notFound: String(localized: "That item is no longer in the vault.")
        case .ambiguous: String(localized: "More than one item matches.")
        case .noSuchField: String(localized: "The item has no such field.")
        case .network: String(localized: "The server could not be reached.")
        case .server: String(localized: "The server refused.")
        case .unsupported: String(localized: "This is not supported yet.")
        case .invalidInput: String(localized: "Something that was entered is not right.")
        case .internal: String(localized: "Something went wrong in NativeWarden.")
        }
    }

    /// The core's own account of the problem, for the kinds where it says more than the
    /// summary does: what the server answered, which address made no sense.
    var detail: String? {
        switch kind {
        // For a refused code, what the server said may explain it: some give their own time,
        // which shows up a clock that is wrong.
        case .invalidCode, .network, .server, .unsupported, .invalidInput, .internal: message
        default: nil
        }
    }
}

/// Shows why the last command failed: a sentence, and the particulars in smaller type.
final class ProblemView: NSStackView {
    private let summaryLabel = NSTextField.paragraph()
    private let detailLabel = NSTextField.paragraph()

    /// - Parameter name: What the tests and assistive tools find the two labels by: `name`
    ///   for the sentence and `nameDetail` for the particulars.
    init(named name: String) {
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        spacing = 2

        summaryLabel.textColor = .systemRed
        summaryLabel.named(name)
        detailLabel.textColor = .secondaryLabelColor
        detailLabel.font = .preferredFont(forTextStyle: .subheadline)
        // Worth being able to copy into a bug report.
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
        fatalError("This view is made in code.")
    }

    func show(_ problem: Problem?) {
        isHidden = problem == nil
        summaryLabel.stringValue = problem?.summary ?? ""
        detailLabel.stringValue = problem?.detail ?? ""
        detailLabel.isHidden = problem?.detail == nil
        if let problem {
            // Said aloud to someone who cannot see it appear.
            NSAccessibility.post(
                element: self, notification: .announcementRequested,
                userInfo: [
                    .announcement: problem.summary,
                    .priority: NSAccessibilityPriorityLevel.high.rawValue,
                ])
        }
    }
}
