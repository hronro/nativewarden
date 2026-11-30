import AuthenticationServices

/// A login as the system may be told of it, so that it can suggest it under a field: where
/// it belongs and whose it is. Nothing in it is secret.
struct FillIdentity: Equatable, Sendable {
    /// The item's id, which the system hands back when the suggestion is chosen.
    let id: String
    /// Where the login belongs: a domain, or an address if `serviceIsURL`.
    let service: String
    let serviceIsURL: Bool
    let username: String
    /// Whether the login has an authenticator key, and so a one-time code to give as well.
    let hasCode: Bool
}

/// The system's side of AutoFill, as the app needs it: whether the user has turned the app
/// on there, the list of what the system may suggest, and the way to its settings. The
/// tests bring their own, and touch nothing of the system's.
@MainActor
protocol AutoFillSystem: AnyObject {
    /// Whether this copy of the app can provide logins at all: it has to have been signed
    /// for that, with its extension inside it.
    var isAvailable: Bool { get }
    /// Whether the app is listening for its extension, once that was tried: without it no
    /// login is filled in, however the system is set up. `nil` before it was tried.
    var isListening: Bool? { get set }
    /// Whether the user has turned the app on under AutoFill in System Settings.
    func isEnabled() async -> Bool
    /// Makes the system's list of what it may suggest exactly this.
    func replaceSuggestions(with identities: [FillIdentity]) async
    /// Empties the system's list.
    func removeSuggestions() async
    /// Whether the system can be asked to show where the app is turned on.
    var canShowSettings: Bool { get }
    /// Asks the system to show where the app is turned on, or to offer turning it on.
    func showSettings()
}

/// The real one: `ASCredentialIdentityStore` and `ASSettingsHelper`.
@MainActor
final class SystemAutoFill: AutoFillSystem {
    var isAvailable: Bool { FillPlace.isProvider && FillPlace.socket != nil }
    var isListening: Bool?

    func isEnabled() async -> Bool {
        guard isAvailable else { return false }
        return await withCheckedContinuation { continuation in
            ASCredentialIdentityStore.shared.getState { state in
                continuation.resume(returning: state.isEnabled)
            }
        }
    }

    private static func service(of identity: FillIdentity) -> ASCredentialServiceIdentifier {
        ASCredentialServiceIdentifier(
            identifier: identity.service, type: identity.serviceIsURL ? .URL : .domain)
    }

    func replaceSuggestions(with identities: [FillIdentity]) async {
        guard isAvailable else { return }
        let passwords = identities.map { identity in
            ASPasswordCredentialIdentity(
                serviceIdentifier: Self.service(of: identity), user: identity.username,
                recordIdentifier: identity.id)
        }
        let store = ASCredentialIdentityStore.shared
        if #available(macOS 14.0, *) {
            var all: [any ASCredentialIdentity] = passwords
            // A system that has a place for one-time codes is told which logins have one.
            if #available(macOS 15.0, *) {
                all += identities.filter(\.hasCode).map { identity in
                    ASOneTimeCodeCredentialIdentity(
                        serviceIdentifier: Self.service(of: identity), label: identity.username,
                        recordIdentifier: identity.id)
                }
            }
            // A list that could not be written is one the system goes on without: it is
            // written again the next time the vault changes.
            try? await store.replaceCredentialIdentities(all)
        } else {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                store.replaceCredentialIdentities(with: passwords) { _, _ in
                    continuation.resume()
                }
            }
        }
    }

    func removeSuggestions() async {
        guard isAvailable else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in
                continuation.resume()
            }
        }
    }

    var canShowSettings: Bool {
        if #available(macOS 14.0, *) { isAvailable } else { false }
    }

    func showSettings() {
        if #available(macOS 15.0, *) {
            // Where the app is not turned on yet, the system offers to do it right there.
            ASSettingsHelper.requestToTurnOnCredentialProviderExtension { turnedOn in
                if !turnedOn {
                    ASSettingsHelper.openCredentialProviderAppSettings()
                }
            }
        } else if #available(macOS 14.0, *) {
            ASSettingsHelper.openCredentialProviderAppSettings()
        }
    }
}

/// Keeps the system's list of what it may suggest in step with the vault.
///
/// While the vault is open the list is the vault's logins, written again whenever they are
/// other than what was last written. A locked vault changes nothing: the suggestions stay,
/// and choosing one asks for the vault to be unlocked. With nobody logged in the list is
/// emptied. Nothing is written while the user has not turned the app on in System
/// Settings, which is asked again whenever the app comes to the front, since that is where
/// the user comes back to from there.
@MainActor
final class FillSuggestions {
    private let core: Core
    private let system: any AutoFillSystem
    /// What the system's list was last made, if this has made it anything.
    private var written: [FillIdentity]?
    private var isWriting = false
    private var wantsAnother = false

    init(core: Core, system: any AutoFillSystem) {
        self.core = core
        self.system = system
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    @objc private func coreDidChange() {
        update()
    }

    /// Brings the system's list in step, if it is not. Forgetting what was written makes
    /// it written again, for a list the system may have emptied meanwhile, as it does when
    /// the app is turned off there.
    func update(forgettingWhatWasWritten: Bool = false) {
        guard system.isAvailable else { return }
        if forgettingWhatWasWritten {
            written = nil
        }
        // One at a time, and the last word wins.
        if isWriting {
            wantsAnother = true
            return
        }
        isWriting = true
        Task {
            repeat {
                wantsAnother = false
                await write()
            } while wantsAnother
            isWriting = false
        }
    }

    private func write() async {
        let wanted: [FillIdentity]
        switch core.snapshot.screen {
        case .unlocked:
            guard let identities = core.fillIdentities() else { return }
            wanted = identities
        case .loggedOut:
            wanted = []
        case .locked:
            return
        }
        guard wanted != written, await system.isEnabled() else { return }
        if wanted.isEmpty {
            await system.removeSuggestions()
        } else {
            await system.replaceSuggestions(with: wanted)
        }
        written = wanted
    }
}
