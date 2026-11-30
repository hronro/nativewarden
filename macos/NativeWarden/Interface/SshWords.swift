import AppKit

// What is said about a request to use one of the vault's SSH keys: who asks, what for,
// and what there is to be wary of. The core says what the request is; the words for it
// are found here.

extension SshRequest {
    /// Who is asking, in a few words: the program, and the one that started it where the
    /// core names one, which it does where that says more.
    var asker: String {
        switch (process, parent) {
        case (let process?, let parent?):
            String(localized: "“\(process)”, started by “\(parent)”,")
        case (let process?, _):
            "“\(process)”"
        default:
            String(localized: "A program on this Mac")
        }
    }

    /// What the key is wanted for, as a sentence that begins with who is asking.
    var purpose: String {
        switch use {
        case .login(let user) where !user.isEmpty:
            String(localized: "\(asker) wants to log in to a server as “\(user)”.")
        case .login:
            String(localized: "\(asker) wants to log in to a server.")
        case .git:
            String(localized: "\(asker) wants to sign a commit or a tag for git.")
        case .signature(let namespace) where !namespace.isEmpty:
            String(localized: "\(asker) wants to sign something of the kind “\(namespace)”.")
        case .signature, .unknown:
            String(localized: "\(asker) wants a signature, and does not say what for.")
        }
    }

    /// What is said where the vault is locked and the request waits for that to change.
    /// One that will be asked about once the vault is open says so, with the warning that
    /// goes with a request from another machine: unlocking is then not yet a yes. Whether
    /// unlocking is the yes or only leads to the question is the core's to say.
    var waitingNote: String {
        if asksAfterUnlock {
            return [
                String(
                    localized:
                        "\(purpose) Unlock the vault to be asked whether it may use the SSH key “\(keyName)”, or leave it locked to refuse."
                ), forwardedWarning,
            ]
            .compactMap { $0 }.joined(separator: " ")
        }
        return String(
            localized:
                "\(purpose) Unlock the vault to let it use the SSH key “\(keyName)”, or leave it locked to refuse."
        )
    }

    /// What the system is told a fingerprint, or a press on the watch, is for: it finishes
    /// the system's sentence "NativeWarden is trying to…", and is all that sentence says,
    /// so it says who asks and what for as well as which key.
    var proofReason: String {
        let asker =
            switch (process, parent) {
            case (let process?, let parent?):
                String(localized: "“\(process)”, started by “\(parent)”,")
            case (let process?, _): "“\(process)”"
            default: String(localized: "a program on this Mac")
            }
        return switch use {
        case .login(let user) where !user.isEmpty:
            String(
                localized:
                    "let \(asker) log in to a server as “\(user)” with the SSH key “\(keyName)”")
        case .login:
            String(localized: "let \(asker) log in to a server with the SSH key “\(keyName)”")
        case .git:
            String(
                localized: "let \(asker) sign a commit or a tag for git with the SSH key “\(keyName)”")
        case .signature(let namespace) where !namespace.isEmpty:
            String(
                localized:
                    "let \(asker) sign something of the kind “\(namespace)” with the SSH key “\(keyName)”"
            )
        case .signature, .unknown:
            String(localized: "let \(asker) make a signature with the SSH key “\(keyName)”")
        }
    }

    /// The warning that goes with a request from another machine.
    var forwardedWarning: String? {
        guard isForwarded else { return nil }
        return String(
            localized:
                "This comes from another computer, over a connection that forwards your SSH agent. Whoever is in charge of that computer can ask this."
        )
    }
}
