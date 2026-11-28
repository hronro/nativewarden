import CNativeWarden
import Foundation

extension Notification.Name {
    /// Posted on the main thread, with the `Core` as its object, when its snapshot has changed.
    static let coreDidChange = Notification.Name("NativeWardenCoreDidChange")
}

/// The Rust core, as the app holds it.
///
/// Commands return at once. What comes of them shows up in `snapshot`, and a
/// `coreDidChange` notification says when to look. Everything happens on the main thread:
/// the core is told how to get there, and announces its changes that way.
@MainActor
final class Core {
    /// Why the core could not be started.
    struct StartFailure: LocalizedError {
        let reason: String
        var errorDescription: String? { reason }
    }

    /// The state as of the last change.
    private(set) var snapshot: Snapshot

    private let handle: Handle

    /// Starts the core.
    ///
    /// - Parameters:
    ///   - dataDirectory: Where the core keeps its files, or `nil` for the usual place, which
    ///     is also where the `nw` command line looks.
    ///   - hostsAgent: Whether this process answers the `nw` command line, so that the app
    ///     and the command line share one unlocked vault.
    init(dataDirectory: URL? = nil, hostsAgent: Bool) throws {
        let relay = Relay()
        let context = Unmanaged.passRetained(relay)

        var options = NwAppOptions()
        options.host_agent = hostsAgent
        options.on_change = coreChanged
        options.dispatch = runOnMainThread
        options.context = context.toOpaque()

        var failure: UnsafeMutablePointer<CChar>?
        let app: OpaquePointer?
        if let dataDirectory {
            app = dataDirectory.path.withCString { path in
                options.data_dir = path
                return nw_app_new(&options, &failure)
            }
        } else {
            app = nw_app_new(&options, &failure)
        }
        guard let app else {
            context.release()
            let reason = failure.map { String(cString: $0) }
            nw_string_free(failure)
            throw StartFailure(reason: reason ?? "The core did not say why it could not start.")
        }

        handle = Handle(app: app, context: context)
        snapshot = Snapshot(readingFrom: app, after: nil)
        relay.core = self
    }

    // MARK: Commands

    /// The address of Bitwarden's own hosted service, which a login goes to by default.
    static var defaultServer: String { String(cString: nw_default_server()) }

    /// Whether a login to `server` would cross a network unencrypted.
    static func isUnencrypted(server: String) -> Bool {
        nw_server_is_unencrypted(server)
    }

    func login(server: String, email: String, password: String) {
        nw_app_login(handle.app, server, email, password)
        refresh()
    }

    func answerTwoFactor(provider: TwoFactorProvider, code: String) {
        nw_app_answer_two_factor(handle.app, provider.wireValue, code)
        refresh()
    }

    /// Asks the server to email a two-step login code.
    func requestEmailCode() {
        nw_app_request_email_code(handle.app)
        refresh()
    }

    func answerDeviceVerification(code: String) {
        nw_app_answer_device_verification(handle.app, code)
        refresh()
    }

    /// Abandons a login that is waiting for a code.
    func cancelLogin() {
        nw_app_cancel_login(handle.app)
        refresh()
    }

    func unlock(password: String) {
        nw_app_unlock(handle.app, password)
        refresh()
    }

    func lock() {
        nw_app_lock(handle.app)
        refresh()
    }

    /// Logs out, which removes the account's data from this Mac.
    func logOut() {
        nw_app_logout(handle.app)
        refresh()
    }

    func sync() {
        nw_app_sync(handle.app)
        refresh()
    }

    func setSearch(_ text: String) {
        nw_app_set_search(handle.app, text)
        refresh()
    }

    /// Chooses which of the vault's items the list shows.
    func setScope(_ scope: Scope) {
        nw_app_set_scope(handle.app, scope.wireValue)
        refresh()
    }

    /// Selects the item to show in detail, or none.
    func select(itemID: String?) {
        nw_app_select(handle.app, itemID)
        refresh()
    }

    // MARK: Changing the vault

    /// Marks the selected item as a favourite, or as no longer one.
    func setFavorite(_ isFavorite: Bool) {
        nw_app_set_favorite(handle.app, isFavorite)
        refresh()
    }

    /// Moves the selected item to the trash.
    func trashSelected() {
        nw_app_trash_selected(handle.app)
        refresh()
    }

    /// Takes the selected item back out of the trash.
    func restoreSelected() {
        nw_app_restore_selected(handle.app)
        refresh()
    }

    /// Deletes the selected item, which has to be in the trash, for good.
    func deleteSelected() {
        nw_app_delete_selected(handle.app)
        refresh()
    }

    /// Opens the editor on a login that does not exist yet.
    func newLogin() {
        nw_app_new_login(handle.app)
        refresh()
    }

    /// Opens the editor on the selected item.
    func editSelected() {
        nw_app_edit_selected(handle.app)
        refresh()
    }

    /// Starts saving the item being edited. The editor closes when it has been saved.
    func save() {
        nw_app_save(handle.app)
        refresh()
    }

    /// Closes the editor and forgets what was in it.
    func cancelEdit() {
        nw_app_cancel_edit(handle.app)
        refresh()
    }

    // MARK: The item being edited

    /// The item being edited as it stands, secrets included, or `nil` if the editor is not
    /// open.
    func draft() -> Draft? {
        guard let raw = nw_app_draft(handle.app) else { return nil }
        defer { nw_draft_free(raw) }
        return Draft(readingFrom: raw)
    }

    func setDraftName(_ name: String) {
        nw_app_draft_set_name(handle.app, name)
        refresh()
    }

    /// Sets the value of a field, by its position in `Draft.fields`.
    func setDraftValue(_ value: String, ofField field: Int) {
        nw_app_draft_set_value(handle.app, field, value)
        refresh()
    }

    /// Sets the name of a custom field.
    func setDraftLabel(_ label: String, ofField field: Int) {
        nw_app_draft_set_label(handle.app, field, label)
        refresh()
    }

    /// Says whether the value of a custom field is to be concealed.
    func setDraftConcealed(_ isConcealed: Bool, ofField field: Int) {
        nw_app_draft_set_concealed(handle.app, field, isConcealed)
        refresh()
    }

    /// Adds an empty address after the last one.
    func addDraftWebsite() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_URI.rawValue)
        refresh()
    }

    /// Adds an empty custom field after the last one.
    func addDraftField() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_CUSTOM.rawValue)
        refresh()
    }

    /// Takes away a field that `DraftField.canRemove` says can go.
    func removeDraftField(_ field: Int) {
        nw_app_draft_remove_field(handle.app, field)
        refresh()
    }

    /// Puts the item into the folder with this name, or into none.
    func setDraftFolder(_ folder: String?) {
        nw_app_draft_set_folder(handle.app, folder)
        refresh()
    }

    func setDraftFavorite(_ isFavorite: Bool) {
        nw_app_draft_set_favorite(handle.app, isFavorite)
        refresh()
    }

    /// Replaces the password of the login being edited with a newly generated one.
    func generateDraftPassword() {
        nw_app_draft_generate_password(handle.app)
        refresh()
    }

    // MARK: Secrets, on request

    /// How long a copied secret may stay on the clipboard, or `nil` if it is to be left there.
    /// It is the user's setting, and the same for as long as the app runs.
    var clearsClipboardAfter: TimeInterval? {
        let seconds = nw_app_clear_clipboard_seconds(handle.app)
        return seconds == 0 ? nil : TimeInterval(seconds)
    }

    /// The value of one field of an item, by its position in `ItemDetail.fields`. This is how
    /// a concealed value is shown or copied. `nil` if the vault is locked or there is no such
    /// field.
    func reveal(itemID: String, field: Int) -> String? {
        guard let value = nw_app_reveal(handle.app, itemID, field) else { return nil }
        defer { nw_string_free(value) }
        return String(cString: value)
    }

    /// The current authenticator code of a login and how many seconds it stays valid. Unlike
    /// `reveal`, asking does not count as use of the vault, so it can be done on a timer.
    func authenticatorCode(itemID: String) -> (code: String, secondsLeft: Int)? {
        var secondsLeft: UInt32 = 0
        guard let code = nw_app_totp(handle.app, itemID, &secondsLeft) else { return nil }
        defer { nw_string_free(code) }
        return (String(cString: code), Int(secondsLeft))
    }

    // MARK: Changes

    /// Called on the main thread when the core says its state has changed.
    fileprivate func coreDidChange() {
        refresh()
    }

    /// Takes a new snapshot and, if it differs from the last, tells whoever is watching.
    ///
    /// A command changes the state before it returns, so each one ends by calling this: what
    /// the user just did is then on screen at once, without waiting for the announcement to
    /// come round the main queue.
    private func refresh() {
        let next = Snapshot(readingFrom: handle.app, after: snapshot)
        guard next.revision != snapshot.revision else { return }
        snapshot = next
        NotificationCenter.default.post(name: .coreDidChange, object: self)
    }
}

// MARK: - The core's side of the conversation

/// Owns the core, and frees it when the last reference goes.
private final class Handle: @unchecked Sendable {
    let app: OpaquePointer
    private let context: Unmanaged<Relay>

    init(app: OpaquePointer, context: Unmanaged<Relay>) {
        self.app = app
        self.context = context
    }

    deinit {
        // Once this returns the core calls nothing more. Calls it had already queued for the
        // main thread hold the relay themselves, and find no core behind it when they run.
        nw_app_free(app)
        context.release()
    }
}

/// What the core is given as its `context`: the way from one of its callbacks back to the
/// `Core` object, if that still exists.
private final class Relay: Sendable {
    @MainActor weak var core: Core?
}

/// A call the core wants made on the main thread.
private struct QueuedCall: @unchecked Sendable {
    let relay: Relay
    let function: @convention(c) (UnsafeMutableRawPointer?) -> Void
    let argument: UnsafeMutableRawPointer?
}

/// The core's `dispatch`: runs `function(argument)` on the main thread, later.
private func runOnMainThread(
    _ context: UnsafeMutableRawPointer?,
    _ function: (@convention(c) (UnsafeMutableRawPointer?) -> Void)?,
    _ argument: UnsafeMutableRawPointer?
) {
    guard let context, let function else { return }
    // The core calls this only while it exists, so the relay is alive here. The queued call
    // keeps it alive from now on, because it may well run after the core has been freed.
    let relay = Unmanaged<Relay>.fromOpaque(context).takeUnretainedValue()
    let call = QueuedCall(relay: relay, function: function, argument: argument)
    DispatchQueue.main.async {
        withExtendedLifetime(call.relay) {
            call.function(call.argument)
        }
    }
}

/// The core's `on_change`. It arrives through `runOnMainThread`, so on the main thread.
private func coreChanged(_ context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let relay = Unmanaged<Relay>.fromOpaque(context).takeUnretainedValue()
    MainActor.assumeIsolated {
        relay.core?.coreDidChange()
    }
}

// MARK: - Reading a snapshot

extension Snapshot {
    /// Copies the core's current state out of it.
    ///
    /// The item list and the selected item are copied only if they have changed since
    /// `previous`, which is what their revision numbers are for: a vault can hold thousands
    /// of items, and most changes do not touch the list.
    fileprivate init(readingFrom app: OpaquePointer, after previous: Snapshot?) {
        let raw = nw_app_snapshot(app)
        defer { nw_snapshot_free(raw) }

        revision = nw_snapshot_revision(raw)
        screen =
            switch nw_snapshot_screen(raw) {
            case NW_SCREEN_LOCKED: .locked
            case NW_SCREEN_UNLOCKED: .unlocked
            default: .loggedOut
            }
        activity =
            switch nw_snapshot_activity(raw) {
            case NW_ACTIVITY_LOGGING_IN: .loggingIn
            case NW_ACTIVITY_UNLOCKING: .unlocking
            case NW_ACTIVITY_SYNCING: .syncing
            case NW_ACTIVITY_SAVING: .saving
            default: .idle
            }
        problem = Problem.Kind(nw_snapshot_problem(raw)).map { kind in
            Problem(kind: kind, message: string(nw_snapshot_problem_message(raw)) ?? "")
        }
        challenge =
            switch nw_snapshot_challenge(raw) {
            case NW_CHALLENGE_TWO_FACTOR:
                .twoFactor(
                    (0..<nw_snapshot_two_factor_count(raw)).map { index in
                        TwoFactorProvider(nw_snapshot_two_factor_provider(raw, index))
                    })
            case NW_CHALLENGE_DEVICE_VERIFICATION: .deviceVerification
            default: nil
            }
        if let email = string(nw_snapshot_email(raw)), let server = string(nw_snapshot_server(raw)) {
            account = Account(email: email, server: server)
        } else {
            account = nil
        }
        let syncedAt = nw_snapshot_last_sync(raw)
        lastSync = syncedAt < 0 ? nil : Date(timeIntervalSince1970: TimeInterval(syncedAt))
        search = string(nw_snapshot_search(raw)) ?? ""
        scope =
            switch nw_snapshot_scope(raw) {
            case NW_SCOPE_FAVORITES: .favorites
            case NW_SCOPE_TRASH: .trash
            default: .all
            }
        canChange = nw_snapshot_can_change(raw)
        editing =
            switch nw_snapshot_editing(raw) {
            case NW_EDITING_ITEM: .item
            case NW_EDITING_NEW_LOGIN: .newLogin
            default: nil
            }
        draftRevision = nw_snapshot_draft_revision(raw)
        draftChanged = nw_snapshot_draft_changed(raw)
        draftCanSave = nw_snapshot_draft_can_save(raw)

        itemsRevision = nw_snapshot_items_revision(raw)
        if let previous, previous.itemsRevision == itemsRevision {
            items = previous.items
        } else {
            items = (0..<nw_snapshot_item_count(raw)).map { index in
                ItemRow(
                    id: string(nw_snapshot_item_id(raw, index)) ?? "",
                    name: string(nw_snapshot_item_name(raw, index)) ?? "",
                    subtitle: string(nw_snapshot_item_subtitle(raw, index)) ?? "",
                    kind: ItemKind(nw_snapshot_item_kind(raw, index)),
                    isFavorite: nw_snapshot_item_favorite(raw, index))
            }
        }

        detailRevision = nw_snapshot_detail_revision(raw)
        if let previous, previous.detailRevision == detailRevision {
            detail = previous.detail
        } else if nw_snapshot_has_detail(raw) {
            detail = ItemDetail(
                id: string(nw_snapshot_detail_id(raw)) ?? "",
                name: string(nw_snapshot_detail_name(raw)) ?? "",
                kind: ItemKind(nw_snapshot_detail_kind(raw)),
                isFavorite: nw_snapshot_detail_favorite(raw),
                folder: string(nw_snapshot_detail_folder(raw)),
                organization: string(nw_snapshot_detail_organization(raw)),
                isTrashed: nw_snapshot_detail_trashed(raw),
                fields: (0..<nw_snapshot_detail_field_count(raw)).map { index in
                    ItemField(
                        role: FieldRole(nw_snapshot_detail_field_role(raw, index)),
                        label: string(nw_snapshot_detail_field_label(raw, index)) ?? "",
                        value: string(nw_snapshot_detail_field_value(raw, index)),
                        isConcealed: nw_snapshot_detail_field_concealed(raw, index))
                })
        } else {
            detail = nil
        }
    }
}

extension Draft {
    /// Copies the item being edited out of what the core returned.
    fileprivate init(readingFrom raw: OpaquePointer) {
        kind = ItemKind(nw_draft_kind(raw))
        name = string(nw_draft_name(raw)) ?? ""
        folder = string(nw_draft_folder(raw))
        isFavorite = nw_draft_favorite(raw)
        fields = (0..<nw_draft_field_count(raw)).map { index in
            DraftField(
                role: FieldRole(nw_draft_field_role(raw, index)),
                label: string(nw_draft_field_label(raw, index)) ?? "",
                value: string(nw_draft_field_value(raw, index)) ?? "",
                isConcealed: nw_draft_field_concealed(raw, index),
                canRemove: nw_draft_field_can_remove(raw, index))
        }
        folders = (0..<nw_draft_folder_count(raw)).compactMap { index in
            string(nw_draft_folder_name(raw, index))
        }
        canAddWebsite = nw_draft_can_add(raw, NW_FIELD_ROLE_URI.rawValue)
        canAddField = nw_draft_can_add(raw, NW_FIELD_ROLE_CUSTOM.rawValue)
    }
}

extension Scope {
    /// The scope's number, which is what the core takes.
    fileprivate var wireValue: UInt32 {
        let scope =
            switch self {
            case .all: NW_SCOPE_ALL
            case .favorites: NW_SCOPE_FAVORITES
            case .trash: NW_SCOPE_TRASH
            }
        return scope.rawValue
    }
}

/// A string the core returned, copied. Null becomes `nil`.
private func string(_ pointer: UnsafePointer<CChar>?) -> String? {
    pointer.map { String(cString: $0) }
}

extension Problem.Kind {
    fileprivate init?(_ code: NwProblem) {
        switch code {
        case NW_PROBLEM_NONE: return nil
        case NW_PROBLEM_NOT_LOGGED_IN: self = .notLoggedIn
        case NW_PROBLEM_LOCKED: self = .locked
        case NW_PROBLEM_INVALID_CREDENTIALS: self = .invalidCredentials
        case NW_PROBLEM_WRONG_PASSWORD: self = .wrongPassword
        case NW_PROBLEM_TWO_FACTOR_REQUIRED: self = .twoFactorRequired
        case NW_PROBLEM_DEVICE_VERIFICATION_REQUIRED: self = .deviceVerificationRequired
        case NW_PROBLEM_INVALID_CODE: self = .invalidCode
        case NW_PROBLEM_SESSION_EXPIRED: self = .sessionExpired
        case NW_PROBLEM_NOT_FOUND: self = .notFound
        case NW_PROBLEM_AMBIGUOUS: self = .ambiguous
        case NW_PROBLEM_NO_SUCH_FIELD: self = .noSuchField
        case NW_PROBLEM_NETWORK: self = .network
        case NW_PROBLEM_SERVER: self = .server
        case NW_PROBLEM_UNSUPPORTED: self = .unsupported
        case NW_PROBLEM_INVALID_INPUT: self = .invalidInput
        default: self = .internal
        }
    }
}

extension TwoFactorProvider {
    fileprivate init(_ provider: NwTwoFactorProvider) {
        self =
            switch provider {
            case NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR: .authenticator
            case NW_TWO_FACTOR_PROVIDER_EMAIL: .email
            case NW_TWO_FACTOR_PROVIDER_DUO: .duo
            case NW_TWO_FACTOR_PROVIDER_YUBIKEY: .yubiKey
            case NW_TWO_FACTOR_PROVIDER_ORGANIZATION_DUO: .organizationDuo
            case NW_TWO_FACTOR_PROVIDER_WEB_AUTHN: .webAuthn
            default: .other
            }
    }

    /// The provider's number in the Bitwarden protocol, which is what the core takes.
    fileprivate var wireValue: UInt32 {
        let provider =
            switch self {
            case .authenticator: NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR
            case .email: NW_TWO_FACTOR_PROVIDER_EMAIL
            case .duo: NW_TWO_FACTOR_PROVIDER_DUO
            case .yubiKey: NW_TWO_FACTOR_PROVIDER_YUBIKEY
            case .organizationDuo: NW_TWO_FACTOR_PROVIDER_ORGANIZATION_DUO
            case .webAuthn: NW_TWO_FACTOR_PROVIDER_WEB_AUTHN
            case .other: NW_TWO_FACTOR_PROVIDER_OTHER
            }
        return provider.rawValue
    }
}

extension ItemKind {
    fileprivate init(_ kind: NwItemKind) {
        self =
            switch kind {
            case NW_ITEM_KIND_LOGIN: .login
            case NW_ITEM_KIND_SECURE_NOTE: .secureNote
            case NW_ITEM_KIND_CARD: .card
            case NW_ITEM_KIND_IDENTITY: .identity
            case NW_ITEM_KIND_SSH_KEY: .sshKey
            default: .other
            }
    }
}

extension FieldRole {
    fileprivate init(_ role: NwFieldRole) {
        self =
            switch role {
            case NW_FIELD_ROLE_USERNAME: .username
            case NW_FIELD_ROLE_PASSWORD: .password
            case NW_FIELD_ROLE_TOTP: .totp
            case NW_FIELD_ROLE_URI: .uri
            case NW_FIELD_ROLE_NOTES: .notes
            case NW_FIELD_ROLE_CARDHOLDER_NAME: .cardholderName
            case NW_FIELD_ROLE_CARD_BRAND: .cardBrand
            case NW_FIELD_ROLE_CARD_NUMBER: .cardNumber
            case NW_FIELD_ROLE_CARD_EXPIRY_MONTH: .cardExpiryMonth
            case NW_FIELD_ROLE_CARD_EXPIRY_YEAR: .cardExpiryYear
            case NW_FIELD_ROLE_CARD_SECURITY_CODE: .cardSecurityCode
            case NW_FIELD_ROLE_IDENTITY_TITLE: .identityTitle
            case NW_FIELD_ROLE_IDENTITY_FIRST_NAME: .identityFirstName
            case NW_FIELD_ROLE_IDENTITY_MIDDLE_NAME: .identityMiddleName
            case NW_FIELD_ROLE_IDENTITY_LAST_NAME: .identityLastName
            case NW_FIELD_ROLE_IDENTITY_USERNAME: .identityUsername
            case NW_FIELD_ROLE_IDENTITY_COMPANY: .identityCompany
            case NW_FIELD_ROLE_IDENTITY_SSN: .identitySSN
            case NW_FIELD_ROLE_IDENTITY_PASSPORT_NUMBER: .identityPassportNumber
            case NW_FIELD_ROLE_IDENTITY_LICENSE_NUMBER: .identityLicenseNumber
            case NW_FIELD_ROLE_IDENTITY_EMAIL: .identityEmail
            case NW_FIELD_ROLE_IDENTITY_PHONE: .identityPhone
            case NW_FIELD_ROLE_IDENTITY_ADDRESS1: .identityAddress1
            case NW_FIELD_ROLE_IDENTITY_ADDRESS2: .identityAddress2
            case NW_FIELD_ROLE_IDENTITY_ADDRESS3: .identityAddress3
            case NW_FIELD_ROLE_IDENTITY_CITY: .identityCity
            case NW_FIELD_ROLE_IDENTITY_STATE: .identityState
            case NW_FIELD_ROLE_IDENTITY_POSTAL_CODE: .identityPostalCode
            case NW_FIELD_ROLE_IDENTITY_COUNTRY: .identityCountry
            case NW_FIELD_ROLE_SSH_PUBLIC_KEY: .sshPublicKey
            case NW_FIELD_ROLE_SSH_FINGERPRINT: .sshFingerprint
            case NW_FIELD_ROLE_SSH_PRIVATE_KEY: .sshPrivateKey
            default: .custom
            }
    }
}
