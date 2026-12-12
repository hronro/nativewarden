import AppKit

// Localized descriptions and warnings for SSH agent signing requests.
// The core supplies the structured request details; this file formats them for macOS prompts.

extension SshRequest {
    /// Short description of the requesting process, including its parent when the core
    /// provides one for extra context.
    var asker: String {
        switch (process, parent) {
        case (let process?, let parent?):
            String(localized: "“\(process)” (started by “\(parent)”)")
        case (let process?, _):
            "“\(process)”"
        default:
            String(localized: "An application on this Mac")
        }
    }

    /// Full sentence describing who is requesting the key and what they want to do with it.
    var purpose: String {
        switch use {
        case .login(let user) where !user.isEmpty:
            String(localized: "\(asker) wants to log in to a server as “\(user)”.")
        case .login:
            String(localized: "\(asker) wants to log in to a server.")
        case .git:
            String(localized: "\(asker) wants to sign a Git commit or tag.")
        case .signature(let namespace) where !namespace.isEmpty:
            String(localized: "\(asker) wants to sign data in the “\(namespace)” namespace.")
        case .signature, .unknown:
            String(localized: "\(asker) wants to create a signature for an unspecified purpose.")
        }
    }

    /// Message shown on the lock screen while an SSH request is waiting for the vault to unlock.
    /// If the core requires an explicit confirmation after unlock (such as for forwarded requests),
    /// this explains that unlocking will prompt for approval rather than approving immediately.
    var waitingNote: String {
        if asksAfterUnlock {
            return [
                String(
                    localized:
                        "\(purpose) Unlock the vault to review and approve using the SSH key “\(keyName)”, or leave it locked to deny."
                ), forwardedWarning,
            ]
            .compactMap { $0 }.joined(separator: " ")
        }
        return String(
            localized:
                "\(purpose) Unlock the vault to allow using the SSH key “\(keyName)”, or leave it locked to deny."
        )
    }

    /// Reason string passed to Touch ID / Apple Watch authentication. Completes the system
    /// prompt "NativeWarden is trying to…" with the requester, action, and key name.
    var proofReason: String {
        let asker =
            switch (process, parent) {
            case (let process?, let parent?):
                String(localized: "“\(process)” (started by “\(parent)”)")
            case (let process?, _): "“\(process)”"
            default: String(localized: "an application on this Mac")
            }
        return switch use {
        case .login(let user) where !user.isEmpty:
            String(
                localized:
                    "allow \(asker) to log in to a server as “\(user)” with the SSH key “\(keyName)”")
        case .login:
            String(localized: "allow \(asker) to log in to a server with the SSH key “\(keyName)”")
        case .git:
            String(
                localized: "allow \(asker) to sign a Git commit or tag with the SSH key “\(keyName)”")
        case .signature(let namespace) where !namespace.isEmpty:
            String(
                localized:
                    "allow \(asker) to sign “\(namespace)” data with the SSH key “\(keyName)”"
            )
        case .signature, .unknown:
            String(localized: "allow \(asker) to create a signature with the SSH key “\(keyName)”")
        }
    }

    /// Warning shown when the SSH request arrived over a forwarded agent connection.
    var forwardedWarning: String? {
        guard isForwarded else { return nil }
        return String(
            localized:
                "This request comes from another computer over SSH agent forwarding. Anyone with access to that computer can make this request."
        )
    }
}
