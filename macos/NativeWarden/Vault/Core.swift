import CNativeWarden
import Foundation

extension Notification.Name {
    /// Posted on the main thread, with the `Core` as its object, when its snapshot has changed.
    static let coreDidChange = Notification.Name("NativeWardenCoreDidChange")
}

/// The Rust core, as the app holds it.
///
/// Commands return at once. What comes of them shows up in `snapshot`, and whatever asked
/// to `follow` the core is told when to look. Everything happens on the main thread:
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

    /// One that is told when the snapshot has changed, for as long as it is there.
    private final class Follower {
        weak var owner: AnyObject?
        let changed: @MainActor (AnyObject) -> Void

        init(owner: AnyObject, changed: @escaping @MainActor (AnyObject) -> Void) {
            self.owner = owner
            self.changed = changed
        }
    }

    private var followers: [Follower] = []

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

    /// Which version this is: the core's, which is the app's and `nw`'s too. It is written
    /// in one place, and nothing else has a version of its own.
    static var version: String { String(cString: nw_version()) }

    /// Says where a login is to go: the server's address, as far as it has been typed. What
    /// follows from it is in the snapshot's `login`.
    func setLoginServer(_ server: String) {
        nw_app_set_login_server(handle.app, server)
        refresh()
    }

    /// Says whether logging in to the address in the form, unencrypted, is meant. The core
    /// takes it only where it has asked, and takes it back by itself: see `LoginForm`.
    func setLoginAllowsUnencrypted(_ allows: Bool) {
        nw_app_set_login_allows_unencrypted(handle.app, allows)
        refresh()
    }

    /// Starts logging in to the server in the form. To one whose address is plain HTTP, and
    /// is not this Mac, only if the form holds a yes to that; the core refuses it otherwise.
    func login(email: String, password: String) {
        nw_app_login(handle.app, email, password)
        refresh()
    }

    /// Chooses the method the code of a two-step login is to come from, by its position
    /// among the challenge's methods.
    func chooseTwoFactor(_ method: Int) {
        nw_app_choose_two_factor(handle.app, method)
        refresh()
    }

    /// Answers what the login is waiting for with a code: the two-step login by the method
    /// that is chosen, or the verification of this device.
    func answerCode(_ code: String) {
        nw_app_answer_code(handle.app, code)
        refresh()
    }

    /// Asks the server to email a two-step login code.
    func requestEmailCode() {
        nw_app_request_email_code(handle.app)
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

    /// Says that the Mac has been left: it is going to sleep, its screen was locked, or
    /// another user was switched to. Whether the vault is then locked is the core's to
    /// decide, by a setting.
    func noteAway() {
        nw_app_note_away(handle.app)
        refresh()
    }

    /// Says that the user has come to the app: it came to the front, or was in front
    /// when its window was first shown. Whether that is a reason to ask the device to open
    /// the vault is the core's to decide, and the snapshot then says so as `asksDevice`.
    func notePresent() {
        nw_app_note_present(handle.app)
        refresh()
    }

    // MARK: Unlocking with the device

    /// Sets the vault up to be unlocked with a secret that only this device can produce.
    /// The core keeps the user key under a key made from it, and keeps `handle`, which is
    /// whatever is needed to have the same secret made again. The vault has to be open, and
    /// `password` has to be the master password, which the core checks before it changes
    /// who can open the vault. That takes a moment: the outcome is in a later snapshot,
    /// as `deviceUnlock` or as a problem.
    func enableDeviceUnlock(secret: Data, handle deviceHandle: Data, password: String) {
        secret.withUnsafeBytes { secretBytes in
            deviceHandle.withUnsafeBytes { handleBytes in
                nw_app_enable_device_unlock(
                    handle.app, secretBytes.bindMemory(to: UInt8.self).baseAddress, secret.count,
                    handleBytes.bindMemory(to: UInt8.self).baseAddress, deviceHandle.count,
                    password)
            }
        }
        refresh()
    }

    /// Stops the vault from being unlocked with this device.
    func disableDeviceUnlock() {
        nw_app_disable_device_unlock(handle.app)
        refresh()
    }

    /// Starts answering whatever fills logins in, at a socket both it and this app can
    /// reach: the app's AutoFill extension, in the directory the system gives the two.
    /// With `peers`, a process that it refuses is answered nothing. Returns whether the
    /// app is now listening there.
    func serveFills(at socket: URL, allowing peers: FillPeerChecker?) -> Bool {
        // Kept for as long as the core may ask it, which is as long as the core is there.
        fillPeers = peers
        if let peers {
            return nw_app_serve_fills(
                handle.app, socket.path, FillPeerChecker.function, peers.context)
        }
        return nw_app_serve_fills(handle.app, socket.path, nil, nil)
    }

    private var fillPeers: FillPeerChecker?

    /// What the system may be told of the vault's logins, so that it can suggest them.
    /// `nil` while no vault is open.
    func fillIdentities() -> [FillIdentity]? {
        guard let list = nw_app_fill_identities(handle.app) else { return nil }
        defer { nw_fill_identities_free(list) }
        return (0..<nw_fill_identities_count(list)).map { index in
            FillIdentity(
                id: String(cString: nw_fill_identities_id(list, index)),
                service: String(cString: nw_fill_identities_service(list, index)),
                serviceIsURL: nw_fill_identities_service_is_url(list, index),
                username: String(cString: nw_fill_identities_username(list, index)),
                hasCode: nw_fill_identities_has_code(list, index))
        }
    }

    /// What was given to be kept when unlocking with this device was set up, or `nil` if
    /// it is not set up.
    var deviceUnlockHandle: Data? {
        var length = 0
        guard let bytes = nw_app_device_unlock_handle(handle.app, &length) else { return nil }
        defer { nw_bytes_free(bytes, length) }
        return Data(bytes: bytes, count: length)
    }

    /// Unlocks the vault with the secret the device has produced again. It is done when
    /// this returns: the vault is open, or the snapshot has a problem.
    func unlock(withDeviceSecret secret: Data) {
        secret.withUnsafeBytes { bytes in
            nw_app_unlock_with_device(
                handle.app, bytes.bindMemory(to: UInt8.self).baseAddress, secret.count)
        }
        refresh()
    }

    /// Says how it went when the device was asked to vouch for the user, with the secret
    /// it gave if it did, and the request to use an SSH key that the user was told the
    /// asking was for, if it was for one. What the answer comes to is the core's to say: a
    /// proof opens a locked vault, and is the yes to the request where a proof will do.
    func deviceAnswered(_ answer: DeviceAnswer, secret: Data = Data(), about request: UInt64?) {
        let kind =
            switch answer {
            case .proved: NW_DEVICE_ANSWER_PROVED
            case .declined: NW_DEVICE_ANSWER_DECLINED
            case .failed: NW_DEVICE_ANSWER_FAILED
            case .unavailable: NW_DEVICE_ANSWER_UNAVAILABLE
            }
        secret.withUnsafeBytes { bytes in
            nw_app_device_answered(
                handle.app, request ?? 0, kind.rawValue,
                bytes.bindMemory(to: UInt8.self).baseAddress, secret.count)
        }
        refresh()
    }

    /// Asks whether to log out, which removes the account's data from this Mac. The
    /// snapshot then has the question as `confirm`, and a yes to it is what logs out.
    func logOut() {
        nw_app_logout(handle.app)
        refresh()
    }

    /// Answers what the snapshot's `confirm` says the core is asking about. Yes does it; no
    /// leaves everything as it is. This is the only way any of those things is done.
    func answerConfirm(_ yes: Bool) {
        nw_app_answer_confirm(handle.app, yes)
        refresh()
    }

    /// Says that the user has been told what the snapshot's `notice` had for them.
    func dismissNotice() {
        nw_app_dismiss_notice(handle.app)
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
    /// Looks in one of the places the snapshot lists, by its position among them.
    func choosePlace(_ index: Int) {
        nw_app_choose_place(handle.app, index)
        refresh()
    }

    func setScope(_ scope: Scope) {
        switch scope {
        case .all: nw_app_set_scope(handle.app, NW_SCOPE_ALL.rawValue)
        case .favorites: nw_app_set_scope(handle.app, NW_SCOPE_FAVORITES.rawValue)
        case .trash: nw_app_set_scope(handle.app, NW_SCOPE_TRASH.rawValue)
        case .noFolder: nw_app_set_scope(handle.app, NW_SCOPE_NO_FOLDER.rawValue)
        case .sends: nw_app_set_scope(handle.app, NW_SCOPE_SENDS.rawValue)
        case .collection(let id): nw_app_set_scope_collection(handle.app, id)
        case .kind(let kind): nw_app_set_scope_kind(handle.app, kind.wireValue)
        case .folder(let name): nw_app_set_scope_folder(handle.app, name)
        }
        refresh()
    }

    // MARK: Folders

    func createFolder(named name: String) {
        nw_app_create_folder(handle.app, name)
        refresh()
    }

    func renameFolder(_ name: String, to newName: String) {
        nw_app_rename_folder(handle.app, name, newName)
        refresh()
    }

    /// Asks whether to delete a folder: the snapshot then has the question as `confirm`,
    /// and a yes to it deletes the folder. What was in it stays in the vault, in no folder.
    func deleteFolder(_ name: String) {
        nw_app_delete_folder(handle.app, name)
        refresh()
    }

    // MARK: Settings

    /// Whether the app keeps its window to itself as it starts, to be found by its icon.
    /// The core says so of an app that something other than its user started, which only
    /// the app knows: it does if it keeps an icon to be found by.
    func startsQuietly(byTheUser: Bool) -> Bool {
        nw_app_starts_quietly(handle.app, byTheUser)
    }

    /// What a setting is, and what there is to choose from for it, in the order to offer it.
    func setting(_ setting: Setting) -> (value: UInt64, choices: [UInt64]) {
        let number = setting.wireValue
        let choices = (0..<nw_app_setting_choice_count(handle.app, number)).map { index in
            nw_app_setting_choice(handle.app, number, index)
        }
        return (nw_app_setting(handle.app, number), choices)
    }

    /// Changes a setting, at once and for good.
    func set(_ setting: Setting, to value: UInt64) {
        nw_app_set_setting(handle.app, setting.wireValue, value)
        refresh()
    }

    // MARK: Typing a login into another app

    /// The shortcut that asks for a login to be typed into the window in front, which the
    /// app listens for while `Setting.autotype` is on.
    var typingShortcut: TypingShortcut {
        TypingShortcut(number: nw_app_typing_shortcut(handle.app))
    }

    /// Changes that shortcut, at once and for good, like any setting. Keys that make no
    /// shortcut are refused, which is the snapshot's problem.
    func setTypingShortcut(_ shortcut: TypingShortcut) {
        nw_app_set_typing_shortcut(handle.app, shortcut.number)
        refresh()
    }

    /// Says that the shortcut was pressed with a window of another app in front, and
    /// returns the number of the request that makes, or zero if it makes none: where
    /// logins are not typed, and where nobody is logged in. What happens to the request is
    /// in the snapshot's `typing` from then on.
    ///
    /// Pressed again in the window whose login is listed, it puts the list away: the core
    /// ends that request, and this returns zero.
    ///
    /// - Parameters:
    ///   - title: The window's title, with the app's name after it: a Mac's windows are
    ///     not titled after their app.
    ///   - program: The file of the app the window belongs to, if the system says.
    ///   - reachable: Whether what the app types would reach the window at all.
    func typeInto(title: String, program: String?, reachable: Bool) -> UInt64 {
        let request: UInt64
        if let program {
            request = nw_app_type_into(handle.app, title, program, reachable)
        } else {
            request = nw_app_type_into(handle.app, title, nil, reachable)
        }
        refresh()
        return request
    }

    /// Looks for logins to type among all there are, while the user is choosing one.
    func typingSearch(_ text: String) {
        nw_app_typing_search(handle.app, text)
        refresh()
    }

    /// Chooses the login that is meant, by its id: one of those the snapshot offers.
    ///
    /// With `remember`, the login is remembered for the window by those words, which are
    /// what `Typing.remember` offered or what the user made of it. How that went is in
    /// the snapshot once the login is there to be typed. Words the core will not have
    /// choose nothing, and `Typing.rememberProblem` says why.
    func typingChoose(itemID: String, remember: String? = nil) {
        if let remember {
            nw_app_typing_choose(handle.app, itemID, remember)
        } else {
            nw_app_typing_choose(handle.app, itemID, nil)
        }
        refresh()
    }

    /// The shortcut that types one of the things a login has, by its place in
    /// `Typing.fields`, wherever it is pressed while they are listed: it is how the list
    /// is used from the keyboard, which the list itself never has. `nil` for a place that
    /// has none, which the core says.
    func typingFieldShortcut(_ field: Int) -> TypingShortcut? {
        let number = nw_app_typing_field_shortcut(handle.app, field)
        return number == 0 ? nil : TypingShortcut(number: number)
    }

    /// Gives the master password for the login that asks for it before it is typed.
    func typingPassword(_ password: String) {
        nw_app_typing_password(handle.app, password)
        refresh()
    }

    /// Ends the request to type a login, at whatever stage it is.
    func typingCancel() {
        nw_app_typing_cancel(handle.app)
        refresh()
    }

    /// What to type for one of the things the login has, by its place in `Typing.fields`,
    /// as the keys of a keyboard take text: in UTF-16. `nil` for any request but the one
    /// that is there to be typed, and for a place there is nothing at.
    ///
    /// It is a secret. It is copied once, out of what the core wrote over as it was freed,
    /// and whoever takes it writes over this copy when it has been typed.
    func takeTyping(request: UInt64, field: Int) -> [UInt16]? {
        guard let text = nw_app_take_typing(handle.app, request, field) else { return nil }
        defer { nw_string_free(text) }
        return Self.keys(for: text)
    }

    /// A text of the core's as the keys of a keyboard take text: in UTF-16.
    private static func keys(for text: UnsafeMutablePointer<CChar>) -> [UInt16] {
        let length = strlen(text)
        var units: [UInt16] = []
        // Room for all of it from the start, so that no shorter copy is left behind.
        units.reserveCapacity(length)
        let bytes = UnsafeRawBufferPointer(start: text, count: length)
        _ = transcode(bytes.makeIterator(), from: UTF8.self, to: UTF16.self, stoppingOnError: false) {
            units.append($0)
        }
        return units
    }

    // MARK: A login's code, offered once the login was filled in

    /// The code that is offered, for now, how many seconds it stays valid, and how many a
    /// code lasts in all, for the offer with this number. What shows it asks again when
    /// the time is up, for as long as the offer stands. Like `authenticatorCode`, asking
    /// does not count as use of the vault. `nil` for any other offer.
    func offeredCode(offer: UInt64) -> (code: String, secondsLeft: Int, period: Int)? {
        var secondsLeft: UInt32 = 0
        var period: UInt32 = 0
        guard let code = nw_app_offered_code(handle.app, offer, &secondsLeft, &period) else {
            return nil
        }
        defer { nw_string_free(code) }
        return (String(cString: code), Int(secondsLeft), Int(period))
    }

    /// The shortcut for what is done with a code while it is offered, wherever it is
    /// pressed while the code is shown: it is how what shows the code is used from the
    /// keyboard, which it never has. `nil` for one that has none, which the core says.
    func codeShortcut(_ use: OfferedCode.Use) -> TypingShortcut? {
        let number = nw_app_code_shortcut(handle.app, use.raw)
        return number == 0 ? nil : TypingShortcut(number: number)
    }

    /// Takes the offered code to type it, as the keys of a keyboard take text, which ends
    /// the offer. `nil` for any other offer, and where logins are not typed. Whoever
    /// takes it writes over this copy when it has been typed.
    func takeCodeToType(offer: UInt64) -> [UInt16]? {
        guard let text = nw_app_take_code(handle.app, offer, NW_CODE_USE_TYPE) else { return nil }
        defer {
            nw_string_free(text)
            refresh()
        }
        return Self.keys(for: text)
    }

    /// Takes the offered code to put it on the clipboard, which ends the offer. `nil` for
    /// any other offer.
    func takeCodeToCopy(offer: UInt64) -> String? {
        guard let text = nw_app_take_code(handle.app, offer, NW_CODE_USE_COPY) else { return nil }
        defer {
            nw_string_free(text)
            refresh()
        }
        return String(cString: text)
    }

    /// Puts the offered code away, when the user is done with it.
    func dismissCode() {
        nw_app_dismiss_code(handle.app)
        refresh()
    }

    // MARK: The password generator

    /// A password made as the settings say one is made, to show and to copy. Another each
    /// time.
    func generatePassword() -> String? {
        guard let password = nw_app_generate_password(handle.app) else { return nil }
        defer { nw_string_free(password) }
        return String(cString: password)
    }

    // MARK: The SSH agent

    /// Answers the request to use an SSH key that the snapshot is showing. Yes is taken
    /// only while the vault is open.
    func answer(sshRequest id: UInt64, allow: Bool) {
        nw_app_answer_ssh_request(handle.app, id, allow)
        refresh()
    }

    /// How to point `ssh` at the SSH agent, for showing and copying.
    var sshSetup: SshSetup {
        func part(_ part: NwSshSetup) -> String {
            guard let text = nw_app_ssh_setup(handle.app, part.rawValue) else { return "" }
            defer { nw_string_free(text) }
            return String(cString: text)
        }
        return SshSetup(
            address: part(NW_SSH_SETUP_ADDRESS), shell: part(NW_SSH_SETUP_SHELL),
            config: part(NW_SSH_SETUP_CONFIG))
    }

    /// How to make `ssh` use the key of this SSH key item, and no other, for one server.
    /// `nil` if the item has no key to set up, or the vault is locked.
    func sshHostSetup(itemID: String) -> SshHostSetup? {
        func part(_ part: NwSshHostSetup) -> String? {
            guard let text = nw_app_ssh_host_setup(handle.app, itemID, part.rawValue) else {
                return nil
            }
            defer { nw_string_free(text) }
            return String(cString: text)
        }
        guard let fileName = part(NW_SSH_HOST_SETUP_FILE_NAME),
            let publicKey = part(NW_SSH_HOST_SETUP_PUBLIC_KEY),
            let config = part(NW_SSH_HOST_SETUP_CONFIG)
        else { return nil }
        let folder = part(NW_SSH_HOST_SETUP_FOLDER).map {
            URL(fileURLWithPath: $0, isDirectory: true)
        }
        return SshHostSetup(
            fileName: fileName, folder: folder, publicKey: publicKey, config: config)
    }

    // MARK: Asking for the master password again

    /// Says that something is wanted of the selected item, and returns whether it can be had
    /// now. This is said before anything of an item is shown, copied or saved, whatever it
    /// is, and before the item is edited or thrown away: which of those an item keeps for
    /// after the master password is the core's to say. Where the answer is no, the core
    /// asks for the password, which the snapshot shows as `passwordAsk`, and remembers what
    /// was wanted: `takeGranted()` hands it back once the password has been given.
    func isReady(for wanted: Wanted) -> Bool {
        let (kind, index): (NwWanted, Int) =
            switch wanted {
            case .showField(let index): (NW_WANTED_SHOW_FIELD, index)
            case .copyField(let index): (NW_WANTED_COPY_FIELD, index)
            case .showPastPassword(let index): (NW_WANTED_SHOW_PAST_PASSWORD, index)
            case .copyPastPassword(let index): (NW_WANTED_COPY_PAST_PASSWORD, index)
            case .saveAttachment(let index): (NW_WANTED_SAVE_ATTACHMENT, index)
            case .removeAttachment(let index): (NW_WANTED_REMOVE_ATTACHMENT, index)
            case .editor: (NW_WANTED_EDITOR, 0)
            case .trash: (NW_WANTED_TRASH, 0)
            case .delete: (NW_WANTED_DELETE, 0)
            }
        let isReady = nw_app_ready_for(handle.app, kind.rawValue, index)
        refresh()
        return isReady
    }

    /// What was wanted of the selected item when the master password was asked for, now
    /// that it has been given: handed back once, to be done. Nothing when there is nothing
    /// to do, which is nearly always.
    func takeGranted() -> Wanted? {
        var kind = NW_WANTED_DELETE
        var index = 0
        guard nw_app_take_granted(handle.app, &kind, &index) else { return nil }
        switch kind {
        case NW_WANTED_SHOW_FIELD: return .showField(index)
        case NW_WANTED_COPY_FIELD: return .copyField(index)
        case NW_WANTED_SHOW_PAST_PASSWORD: return .showPastPassword(index)
        case NW_WANTED_COPY_PAST_PASSWORD: return .copyPastPassword(index)
        case NW_WANTED_SAVE_ATTACHMENT: return .saveAttachment(index)
        case NW_WANTED_REMOVE_ATTACHMENT: return .removeAttachment(index)
        case NW_WANTED_EDITOR: return .editor
        case NW_WANTED_TRASH: return .trash
        case NW_WANTED_DELETE: return .delete
        default: return nil
        }
    }

    /// Checks the master password that was given when the snapshot's `passwordAsk` said to
    /// ask for it. Right, the ask is over and the item's `needsPassword` goes; wrong, the
    /// ask says so.
    func confirmPassword(_ password: String) {
        nw_app_confirm_password(handle.app, password)
        refresh()
    }

    /// Ends the asking for the master password without one.
    func declinePassword() {
        nw_app_decline_password(handle.app)
        refresh()
    }

    /// One of the passwords an item had before, by its position in
    /// `ItemDetail.pastPasswords`.
    func pastPassword(itemID: String, index: Int) -> String? {
        guard let value = nw_app_past_password(handle.app, itemID, index) else { return nil }
        defer { nw_string_free(value) }
        return String(cString: value)
    }

    /// Which of an item's own fields a custom field stands for, by the number that is the
    /// field's value. `nil` for a number the core has no field for.
    nonisolated static func linkedRole(_ number: String) -> FieldRole? {
        guard let id = UInt32(number) else { return nil }
        let role = FieldRole(nw_linked_field_role(id))
        return role == .custom ? nil : role
    }

    // MARK: Icons and files

    /// The icon of a website, by the host an item names, as the bytes of an image file.
    ///
    /// This never waits. `nil` means there is no icon, or none yet: if one turns up,
    /// `Snapshot.iconsRevision` goes up, and whoever shows icons asks again.
    func icon(host: String) -> Data? {
        var length = 0
        guard let bytes = nw_app_icon(handle.app, host, &length) else { return nil }
        defer { nw_bytes_free(bytes, length) }
        return Data(bytes: bytes, count: length)
    }

    /// Fetches one of the selected item's attached files, by its position among them, and
    /// writes it to `destination`, replacing what is there.
    func saveAttachment(_ attachment: Int, to destination: URL) {
        nw_app_save_attachment(handle.app, attachment, destination.path)
        refresh()
    }

    /// Attaches a file to the selected item, under the file's own name. It is encrypted
    /// before any of it leaves.
    func attachFile(at file: URL) {
        nw_app_attach_file(handle.app, file.path)
        refresh()
    }

    /// Asks whether to take one of the selected item's attached files off it, for good, by
    /// its position in `ItemDetail.attachments`: the snapshot then has the question as
    /// `confirm`, and a yes to it takes the file off.
    func removeAttachment(_ attachment: Int) {
        nw_app_remove_attachment(handle.app, attachment)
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

    /// Asks whether to delete the selected item for good, which has to be in the trash, or
    /// the selected Send: the snapshot then has the question as `confirm`, and a yes to it
    /// deletes.
    func deleteSelected() {
        nw_app_delete_selected(handle.app)
        refresh()
    }

    /// Opens the editor on an item of this kind that does not exist yet.
    func newItem(_ kind: ItemKind) {
        nw_app_new_item(handle.app, kind.wireValue)
        refresh()
    }

    /// Opens the editor on a Send that does not exist yet: `.textSend` or `.fileSend`.
    func newSend(_ kind: ItemKind) {
        nw_app_new_send(handle.app, kind.wireValue)
        refresh()
    }

    /// Takes the password off the selected Send.
    func removeSendPassword() {
        nw_app_remove_send_password(handle.app)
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

    /// Closes the editor. If something was changed in it and not saved, the core asks
    /// first, with the snapshot's `confirm`, and a yes to that closes it.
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

    /// Adds a custom field that is a checkbox.
    func addDraftCheckbox() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_CUSTOM_BOOLEAN.rawValue)
        refresh()
    }

    /// Adds a custom field that stands for one of the item's own.
    func addDraftLinkedField() {
        nw_app_draft_add_field(handle.app, NW_FIELD_ROLE_CUSTOM_LINKED.rawValue)
        refresh()
    }

    /// Says whether the item is to ask for the master password again before its secrets
    /// are shown.
    func setDraftAsksForPassword(_ asks: Bool) {
        nw_app_draft_set_reprompt(handle.app, asks)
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

    /// Replaces the key of the SSH key item being edited with a newly made one.
    func generateDraftSSHKey() {
        nw_app_draft_generate_ssh_key(handle.app)
        refresh()
    }

    /// Says how an address of the login being edited is matched.
    func setDraftMatching(_ matching: UriMatch, ofField field: Int) {
        nw_app_draft_set_matching(handle.app, field, matching.wireValue)
        refresh()
    }

    // MARK: Secrets, on request

    /// How long a copied secret may stay on the clipboard, or `nil` if it is to be left there.
    /// It is the user's setting, and is asked for each time something is copied.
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

    /// The current authenticator code of a login, how many seconds it stays valid, and how
    /// many a code lasts in all. Unlike `reveal`, asking does not count as use of the vault,
    /// so it can be done on a timer.
    func authenticatorCode(itemID: String) -> (code: String, secondsLeft: Int, period: Int)? {
        var secondsLeft: UInt32 = 0
        var period: UInt32 = 0
        guard let code = nw_app_totp(handle.app, itemID, &secondsLeft, &period) else {
            return nil
        }
        defer { nw_string_free(code) }
        return (String(cString: code), Int(secondsLeft), Int(period))
    }

    /// Which kind of character this is, as the core has it: the same in every shell.
    nonisolated static func kind(of character: Character) -> CharacterKind {
        guard let scalar = character.unicodeScalars.first else { return .other }
        return switch nw_character_kind(scalar.value) {
        case NW_CHARACTER_KIND_LETTER: .letter
        case NW_CHARACTER_KIND_DIGIT: .digit
        default: .other
        }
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
        // In the order they asked to be told. One that tells the core something in answer
        // brings about a change of its own, which goes round before this one has: so the
        // list is gone through as it stood.
        for follower in followers {
            if let owner = follower.owner {
                follower.changed(owner)
            }
        }
        NotificationCenter.default.post(name: .coreDidChange, object: self)
    }

    /// Has `owner` told whenever the snapshot has changed, on the main thread, for as long
    /// as it lives: `changed` is handed the owner, so that it need not hold on to it, and
    /// there is nothing to undo when the owner goes. This is the one way a part of the app
    /// follows the core. The `coreDidChange` notification is still posted after all of
    /// them, for whatever only wants to know that something changed.
    func follow<Owner: AnyObject>(_ owner: Owner, _ changed: @escaping @MainActor (Owner) -> Void) {
        followers.removeAll { $0.owner == nil }
        followers.append(
            Follower(owner: owner) { owner in
                if let owner = owner as? Owner {
                    changed(owner)
                }
            })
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
            case NW_ACTIVITY_DOWNLOADING: .downloading
            case NW_ACTIVITY_VERIFYING: .verifying
            default: .idle
            }
        problem = Problem.Kind(nw_snapshot_problem(raw)).map { kind in
            Problem(kind: kind, detail: string(nw_snapshot_problem_detail(raw)))
        }
        status =
            switch nw_snapshot_status(raw) {
            case NW_STATUS_LINE_BUSY: .busy
            case NW_STATUS_LINE_PROBLEM: .problem
            case NW_STATUS_LINE_SYNCED: .synced
            default: .nothing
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
        login = LoginForm(
            server: string(nw_snapshot_login_server(raw)) ?? "",
            warnsUnencrypted: nw_snapshot_login_warns_unencrypted(raw),
            allowsUnencrypted: nw_snapshot_login_allows_unencrypted(raw),
            chosenMethod: Int(nw_snapshot_two_factor_chosen(raw)),
            offersMethods: nw_snapshot_login_offers_methods(raw),
            offersEmailCode: nw_snapshot_login_offers_email_code(raw),
            takesCode: nw_snapshot_login_takes_code(raw))
        if let email = string(nw_snapshot_email(raw)), let server = string(nw_snapshot_server(raw)) {
            account = Account(email: email, server: server)
        } else {
            account = nil
        }
        let syncedAt = nw_snapshot_last_sync(raw)
        lastSync = syncedAt < 0 ? nil : Date(timeIntervalSince1970: TimeInterval(syncedAt))
        search = string(nw_snapshot_search(raw)) ?? ""
        scope = Scope(
            nw_snapshot_scope(raw), kind: nw_snapshot_scope_kind(raw),
            folder: string(nw_snapshot_scope_folder(raw)),
            collection: string(nw_snapshot_scope_collection(raw)))
        settingsRevision = nw_snapshot_settings_revision(raw)
        deviceUnlock = nw_snapshot_device_unlock(raw)
        asksDevice = nw_snapshot_asks_device(raw)
        deviceUnlockAsked = nw_snapshot_device_unlock_asked(raw)
        let waiting = nw_snapshot_ssh_request(raw)
        if waiting != 0, let itemID = string(nw_snapshot_ssh_request_item_id(raw)) {
            let detail = string(nw_snapshot_ssh_request_use_detail(raw)) ?? ""
            let use: SshUse =
                switch nw_snapshot_ssh_request_use(raw) {
                case NW_SSH_USE_LOGIN: .login(user: detail)
                case NW_SSH_USE_GIT: .git
                case NW_SSH_USE_SIGNATURE: .signature(namespace: detail)
                default: .unknown
                }
            sshRequest = SshRequest(
                id: waiting, itemID: itemID,
                keyName: string(nw_snapshot_ssh_request_key_name(raw)) ?? "",
                fingerprint: string(nw_snapshot_ssh_request_fingerprint(raw)) ?? "",
                use: use, process: string(nw_snapshot_ssh_request_process(raw)),
                parent: string(nw_snapshot_ssh_request_parent(raw)),
                isForwarded: nw_snapshot_ssh_request_forwarded(raw),
                needsApproval: nw_snapshot_ssh_request_needs_approval(raw),
                inWords: nw_snapshot_ssh_request_in_words(raw),
                asksAfterUnlock: nw_snapshot_ssh_request_asks_after_unlock(raw))
        } else {
            sshRequest = nil
        }
        sshQuestion =
            switch nw_snapshot_ssh_question(raw) {
            case NW_SSH_QUESTION_DEVICE: .device
            case NW_SSH_QUESTION_WORDS: .words
            default: .none
            }
        let what: Confirmation.What? =
            switch nw_snapshot_confirm(raw) {
            case NW_CONFIRM_LOG_OUT: .logOut
            case NW_CONFIRM_DELETE_ITEM: .deleteItem
            case NW_CONFIRM_DELETE_SEND: .deleteSend
            case NW_CONFIRM_REMOVE_ATTACHMENT: .removeAttachment
            case NW_CONFIRM_DELETE_FOLDER: .deleteFolder
            case NW_CONFIRM_DISCARD_EDITS: .discardEdits
            default: nil
            }
        confirm = what.map {
            Confirmation(what: $0, subject: string(nw_snapshot_confirm_subject(raw)) ?? "")
        }
        notice = nw_snapshot_notice(raw) == NW_NOTICE_SETTINGS_RESET ? .settingsReset : nil
        typing = Typing(readingFrom: raw)
        let offer = nw_snapshot_code_offer(raw)
        code =
            offer == 0
            ? nil
            : OfferedCode(
                offer: offer, login: string(nw_snapshot_code_login(raw)) ?? "",
                types: nw_snapshot_code_types(raw), near: Self.codeNear(raw))
        let ask = nw_snapshot_password_ask(raw)
        passwordAsk =
            ask == NW_PASSWORD_ASK_NONE
            ? nil
            : PasswordAsk(
                itemName: string(nw_snapshot_password_ask_item(raw)) ?? "",
                wasWrong: ask == NW_PASSWORD_ASK_WRONG,
                isBeingChecked: ask == NW_PASSWORD_ASK_CHECKING)
        placesRevision = nw_snapshot_places_revision(raw)
        if let previous, previous.placesRevision == placesRevision {
            places = previous.places
        } else {
            places = (0..<nw_snapshot_place_count(raw)).map { index in
                Place(
                    index: index,
                    scope: Scope(
                        nw_snapshot_place_scope(raw, index),
                        kind: nw_snapshot_place_kind(raw, index),
                        folder: string(nw_snapshot_place_folder(raw, index)),
                        collection: string(nw_snapshot_place_collection(raw, index))),
                    count: nw_snapshot_place_items(raw, index),
                    name: string(nw_snapshot_place_name(raw, index)),
                    section: PlaceSection(nw_snapshot_place_section(raw, index)))
            }
        }
        let current = nw_snapshot_place_current(raw)
        currentPlace = current < places.count ? current : nil
        iconsRevision = nw_snapshot_icons_revision(raw)
        canChange = nw_snapshot_can_change(raw)
        can = Set(Command.allCases.filter { nw_snapshot_can(raw, $0.wireValue) })
        offers = Set(Command.allCases.filter { nw_snapshot_offers(raw, $0.wireValue) })
        editing =
            switch nw_snapshot_editing(raw) {
            case NW_EDITING_ITEM: .item
            case NW_EDITING_NEW_ITEM: .newItem
            default: nil
            }
        draftRevision = nw_snapshot_draft_revision(raw)
        draftChanged = nw_snapshot_draft_changed(raw)
        draftCanSave = nw_snapshot_draft_can_save(raw)

        itemsRevision = nw_snapshot_items_revision(raw)
        listEmpty =
            switch nw_snapshot_items_empty(raw) {
            case NW_EMPTINESS_NOTHING_THERE: .nothingThere
            case NW_EMPTINESS_NOTHING_FOUND: .nothingFound
            default: nil
            }
        if let previous, previous.itemsRevision == itemsRevision {
            items = previous.items
        } else {
            items = (0..<nw_snapshot_item_count(raw)).map { index in
                ItemRow(
                    id: string(nw_snapshot_item_id(raw, index)) ?? "",
                    name: string(nw_snapshot_item_name(raw, index)) ?? "",
                    subtitle: string(nw_snapshot_item_subtitle(raw, index)) ?? "",
                    kind: ItemKind(nw_snapshot_item_kind(raw, index)),
                    isFavorite: nw_snapshot_item_favorite(raw, index),
                    icon: string(nw_snapshot_item_icon(raw, index)))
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
                    let kind: ValueKind =
                        switch nw_snapshot_detail_field_kind(raw, index) {
                        case NW_VALUE_KIND_YES_OR_NO: .yesOrNo
                        case NW_VALUE_KIND_MOMENT: .moment
                        case NW_VALUE_KIND_COUNT: .count
                        case NW_VALUE_KIND_MONTH: .month
                        case NW_VALUE_KIND_STANDS_FOR: .standsFor
                        default: .text
                        }
                    return ItemField(
                        role: FieldRole(nw_snapshot_detail_field_role(raw, index)),
                        label: string(nw_snapshot_detail_field_label(raw, index)) ?? "",
                        value: string(nw_snapshot_detail_field_value(raw, index)),
                        kind: kind,
                        isConcealed: nw_snapshot_detail_field_concealed(raw, index),
                        copies: nw_snapshot_detail_field_copies(raw, index),
                        opens: string(nw_snapshot_detail_field_opens(raw, index))
                            .flatMap(URL.init(string:)),
                        matching: UriMatch(nw_snapshot_detail_field_matching(raw, index)),
                        group: FieldGroup(nw_snapshot_detail_field_group(raw, index)),
                        isFixedWidth: nw_snapshot_detail_field_fixed_width(raw, index))
                },
                icon: string(nw_snapshot_detail_icon(raw)),
                attachments: (0..<nw_snapshot_detail_attachment_count(raw)).map { index in
                    let size = nw_snapshot_detail_attachment_size(raw, index)
                    return Attachment(
                        name: string(nw_snapshot_detail_attachment_name(raw, index)) ?? "",
                        saveName: string(nw_snapshot_detail_attachment_save_name(raw, index)),
                        size: size < 0 ? nil : Int(size))
                },
                created: date(nw_snapshot_detail_created(raw)),
                revised: date(nw_snapshot_detail_revised(raw)),
                collections: (0..<nw_snapshot_detail_collection_count(raw)).compactMap { index in
                    string(nw_snapshot_detail_collection_name(raw, index))
                },
                needsPassword: nw_snapshot_detail_needs_password(raw),
                pastPasswords: (0..<nw_snapshot_detail_past_password_count(raw)).map { index in
                    date(nw_snapshot_detail_past_password_date(raw, index))
                },
                copied: Dictionary(
                    uniqueKeysWithValues: Command.allCases.compactMap { command in
                        // No such field is a number past the last of them.
                        let field = nw_snapshot_detail_command_field(raw, command.wireValue)
                        let fields = 0..<nw_snapshot_detail_field_count(raw)
                        return fields.contains(field) ? (command, field) : nil
                    }))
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
                canRemove: nw_draft_field_can_remove(raw, index),
                matching: UriMatch(nw_draft_field_matching(raw, index)),
                choices: (0..<nw_draft_field_choice_count(raw, index)).compactMap { choice in
                    string(nw_draft_field_choice(raw, index, choice))
                },
                isFixed: nw_draft_field_fixed(raw, index),
                control: Control(nw_draft_field_control(raw, index)),
                group: FieldGroup(nw_draft_field_group(raw, index)),
                isRequired: nw_draft_field_required(raw, index),
                isNamed: nw_draft_field_named(raw, index),
                conceals: nw_draft_field_conceals(raw, index),
                isFixedWidth: nw_draft_field_fixed_width(raw, index),
                makes: {
                    switch nw_draft_field_makes(raw, index) {
                    case NW_MAKES_PASSWORD: .password
                    case NW_MAKES_SSH_KEY: .sshKey
                    default: nil
                    }
                }(),
                choosesMatching: nw_draft_field_chooses_matching(raw, index))
        }
        folders = (0..<nw_draft_folder_count(raw)).compactMap { index in
            string(nw_draft_folder_name(raw, index))
        }
        groups = (0..<nw_draft_group_count(raw)).map { group in
            DraftGroup(
                group: FieldGroup(nw_draft_group(raw, group)),
                fields: (0..<nw_draft_group_field_count(raw, group)).map {
                    nw_draft_group_field(raw, group, $0)
                },
                adds: (0..<nw_draft_group_add_count(raw, group)).map {
                    FieldRole(nw_draft_group_add(raw, group, $0))
                })
        }
        asksForPassword = nw_draft_reprompt(raw)
        isFiled = nw_draft_has(raw, NW_DRAFT_PART_FOLDER.rawValue)
        canBeFavorite = nw_draft_has(raw, NW_DRAFT_PART_FAVORITE.rawValue)
        canAskAgain = nw_draft_has(raw, NW_DRAFT_PART_REPROMPT.rawValue)
    }
}

extension FieldGroup {
    fileprivate init(_ group: NwFieldGroup) {
        self =
            switch group {
            case NW_FIELD_GROUP_WEBSITES: .websites
            case NW_FIELD_GROUP_IDENTIFICATION: .identification
            case NW_FIELD_GROUP_CONTACT: .contact
            case NW_FIELD_GROUP_ADDRESS: .address
            case NW_FIELD_GROUP_CUSTOM: .custom
            case NW_FIELD_GROUP_NOTES: .notes
            case NW_FIELD_GROUP_SHARING: .sharing
            default: .main
            }
    }
}

extension Control {
    fileprivate init(_ control: NwControl) {
        self =
            switch control {
            case NW_CONTROL_SECRET: .secret
            case NW_CONTROL_LINES: .lines
            case NW_CONTROL_SECRET_LINES: .secretLines
            case NW_CONTROL_CHOICE: .choice
            case NW_CONTROL_YES_OR_NO: .yesOrNo
            case NW_CONTROL_FILE: .file
            case NW_CONTROL_SHOWN: .shown
            default: .text
            }
    }
}

extension Scope {
    /// The scope the core named: by its number, and by the kind or the folder that goes
    /// with it.
    fileprivate init(_ scope: NwScope, kind: NwItemKind, folder: String?, collection: String?) {
        self =
            switch scope {
            case NW_SCOPE_FAVORITES: .favorites
            case NW_SCOPE_TRASH: .trash
            case NW_SCOPE_KIND: .kind(ItemKind(kind))
            case NW_SCOPE_FOLDER: .folder(folder ?? "")
            case NW_SCOPE_NO_FOLDER: .noFolder
            case NW_SCOPE_SENDS: .sends
            case NW_SCOPE_COLLECTION: .collection(collection ?? "")
            default: .all
            }
    }
}

extension Command {
    /// The number the core knows the command by.
    fileprivate var wireValue: UInt32 {
        let command =
            switch self {
            case .sync: NW_COMMAND_SYNC
            case .lock: NW_COMMAND_LOCK
            case .logOut: NW_COMMAND_LOG_OUT
            case .find: NW_COMMAND_FIND
            case .choosePlace: NW_COMMAND_CHOOSE_PLACE
            case .newItem: NW_COMMAND_NEW_ITEM
            case .newFolder: NW_COMMAND_NEW_FOLDER
            case .newSend: NW_COMMAND_NEW_SEND
            case .renameFolder: NW_COMMAND_RENAME_FOLDER
            case .deleteFolder: NW_COMMAND_DELETE_FOLDER
            case .edit: NW_COMMAND_EDIT
            case .save: NW_COMMAND_SAVE
            case .toggleFavorite: NW_COMMAND_TOGGLE_FAVORITE
            case .attachFile: NW_COMMAND_ATTACH_FILE
            case .moveToTrash: NW_COMMAND_MOVE_TO_TRASH
            case .restore: NW_COMMAND_RESTORE
            case .delete: NW_COMMAND_DELETE
            case .copySendLink: NW_COMMAND_COPY_SEND_LINK
            case .removeSendPassword: NW_COMMAND_REMOVE_SEND_PASSWORD
            case .copyUsername: NW_COMMAND_COPY_USERNAME
            case .copyPassword: NW_COMMAND_COPY_PASSWORD
            case .copyCode: NW_COMMAND_COPY_CODE
            case .saveAttachment: NW_COMMAND_SAVE_ATTACHMENT
            case .removeAttachment: NW_COMMAND_REMOVE_ATTACHMENT
            case .setUpSsh: NW_COMMAND_SET_UP_SSH
            case .changeSettings: NW_COMMAND_CHANGE_SETTINGS
            }
        return command.rawValue
    }
}

extension Setting {
    /// The number the core knows the setting by.
    fileprivate var wireValue: UInt32 {
        let setting =
            switch self {
            case .lockTimeout: NW_SETTING_LOCK_TIMEOUT
            case .lockWhenAway: NW_SETTING_LOCK_WHEN_AWAY
            case .syncInterval: NW_SETTING_SYNC_INTERVAL
            case .clearClipboard: NW_SETTING_CLEAR_CLIPBOARD
            case .websiteIcons: NW_SETTING_WEBSITE_ICONS
            case .sshAgent: NW_SETTING_SSH_AGENT
            case .sshAgentAsk: NW_SETTING_SSH_AGENT_ASK
            case .generatorLength: NW_SETTING_GENERATOR_LENGTH
            case .generatorLowercase: NW_SETTING_GENERATOR_LOWERCASE
            case .generatorUppercase: NW_SETTING_GENERATOR_UPPERCASE
            case .generatorDigits: NW_SETTING_GENERATOR_DIGITS
            case .generatorSymbols: NW_SETTING_GENERATOR_SYMBOLS
            case .generatorAvoidAmbiguous: NW_SETTING_GENERATOR_AVOID_AMBIGUOUS
            case .statusIcon: NW_SETTING_STATUS_ICON
            case .autotype: NW_SETTING_AUTOTYPE
            case .browser: NW_SETTING_BROWSER
            case .browserFillsAtOnce: NW_SETTING_BROWSER_FILLS_AT_ONCE
            }
        return setting.rawValue
    }
}

extension UriMatch {
    fileprivate init(_ matching: NwUriMatch) {
        self =
            switch matching {
            case NW_URI_MATCH_DOMAIN: .domain
            case NW_URI_MATCH_HOST: .host
            case NW_URI_MATCH_STARTS_WITH: .startsWith
            case NW_URI_MATCH_EXACT: .exact
            case NW_URI_MATCH_REGULAR_EXPRESSION: .regularExpression
            case NW_URI_MATCH_NEVER: .never
            default: .default
            }
    }

    /// The number the core knows this way of matching by.
    fileprivate var wireValue: UInt32 {
        let matching =
            switch self {
            case .default: NW_URI_MATCH_DEFAULT
            case .domain: NW_URI_MATCH_DOMAIN
            case .host: NW_URI_MATCH_HOST
            case .startsWith: NW_URI_MATCH_STARTS_WITH
            case .exact: NW_URI_MATCH_EXACT
            case .regularExpression: NW_URI_MATCH_REGULAR_EXPRESSION
            case .never: NW_URI_MATCH_NEVER
            }
        return matching.rawValue
    }
}

/// A moment the core gave as seconds since 1970, or `nil` for its "not known".
private func date(_ seconds: Int64) -> Date? {
    seconds < 0 ? nil : Date(timeIntervalSince1970: TimeInterval(seconds))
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

extension Snapshot {
    /// Where on the screen the login whose code is offered was filled in, if the core
    /// was told.
    fileprivate static func codeNear(_ raw: OpaquePointer?) -> CGRect? {
        var x: Int32 = 0
        var y: Int32 = 0
        var width: UInt32 = 0
        var height: UInt32 = 0
        guard nw_snapshot_code_near(raw, &x, &y, &width, &height), width > 0, height > 0 else {
            return nil
        }
        return CGRect(x: Int(x), y: Int(y), width: Int(width), height: Int(height))
    }
}

extension OfferedCode.Use {
    /// What the core knows it as.
    fileprivate var raw: NwCodeUse {
        switch self {
        case .type: NW_CODE_USE_TYPE
        case .copy: NW_CODE_USE_COPY
        }
    }
}

extension Typing {
    /// Copies what the core says of the request out of a snapshot, if there is one.
    fileprivate init?(readingFrom raw: OpaquePointer?) {
        let stage: Stage
        switch nw_snapshot_typing_stage(raw) {
        case NW_TYPING_STAGE_UNLOCK: stage = .unlock
        case NW_TYPING_STAGE_CHOOSE: stage = .choose
        case NW_TYPING_STAGE_PASSWORD: stage = .password
        case NW_TYPING_STAGE_FIELDS: stage = .fields
        case NW_TYPING_STAGE_UNREACHABLE: stage = .unreachable
        default: return nil
        }
        self.stage = stage
        request = nw_snapshot_typing_request(raw)
        window = string(nw_snapshot_typing_window(raw)) ?? ""
        isBrowser = nw_snapshot_typing_caution(raw) == NW_TYPING_CAUTION_BROWSER
        search = string(nw_snapshot_typing_search(raw)) ?? ""
        logins = (0..<nw_snapshot_typing_login_count(raw)).map { index in
            Login(
                id: string(nw_snapshot_typing_login_id(raw, index)) ?? "",
                name: string(nw_snapshot_typing_login_name(raw, index)) ?? "",
                username: string(nw_snapshot_typing_login_username(raw, index)) ?? "")
        }
        login = string(nw_snapshot_typing_login(raw))
        wasWrong = nw_snapshot_typing_wrong(raw)
        fields = (0..<nw_snapshot_typing_field_count(raw)).map { index in
            let kind: Field.Kind =
                switch nw_snapshot_typing_field_kind(raw, index) {
                case NW_TYPED_FIELD_USERNAME: .username
                case NW_TYPED_FIELD_PASSWORD: .password
                case NW_TYPED_FIELD_CODE: .code
                default: .custom
                }
            return Field(
                kind: kind, label: string(nw_snapshot_typing_field_label(raw, index)) ?? "",
                shown: string(nw_snapshot_typing_field_shown(raw, index)))
        }
        remember = string(nw_snapshot_typing_remember(raw))
        remembered = string(nw_snapshot_typing_remembered(raw))
        rememberProblem = Problem.Kind(nw_snapshot_typing_remember_problem(raw)).map { kind in
            Problem(
                kind: kind, detail: string(nw_snapshot_typing_remember_problem_message(raw)))
        }
    }
}

extension TypingShortcut {
    /// The shortcut a number of the core's stands for: the key in its lowest eight bits,
    /// and a bit for each key that is held with it.
    init(number: UInt32) {
        control = number & UInt32(NW_SHORTCUT_CONTROL) != 0
        option = number & UInt32(NW_SHORTCUT_ALT) != 0
        shift = number & UInt32(NW_SHORTCUT_SHIFT) != 0
        command = number & UInt32(NW_SHORTCUT_META) != 0
        key = Character(Unicode.Scalar(UInt8(number & 0xFF)))
    }

    /// The shortcut as the core's number for it. A key that is no single ASCII character
    /// is none, which the core refuses.
    var number: UInt32 {
        var number = UInt32(key.asciiValue ?? 0)
        if control { number |= UInt32(NW_SHORTCUT_CONTROL) }
        if option { number |= UInt32(NW_SHORTCUT_ALT) }
        if shift { number |= UInt32(NW_SHORTCUT_SHIFT) }
        if command { number |= UInt32(NW_SHORTCUT_META) }
        return number
    }
}

extension Setting {
    /// What the setting's number stands for, which the core says.
    var kind: SettingKind {
        switch nw_setting_kind(wireValue) {
        case NW_SETTING_KIND_DURATION: .duration
        case NW_SETTING_KIND_COUNT: .count
        case NW_SETTING_KIND_SSH_ASK: .sshAsk
        default: .yesOrNo
        }
    }
}

extension SshAsk {
    /// The one that a number of the setting stands for, by the numbers the core has.
    init(number: UInt64) {
        self =
            switch number {
            case UInt64(NW_SSH_ASK_UNTIL_LOCKED.rawValue): .untilLocked
            case UInt64(NW_SSH_ASK_NEVER.rawValue): .never
            default: .always
            }
    }
}

extension PlaceSection {
    fileprivate init(_ section: NwPlaceSection) {
        self =
            switch section {
            case NW_PLACE_SECTION_KINDS: .kinds
            case NW_PLACE_SECTION_FOLDERS: .folders
            case NW_PLACE_SECTION_COLLECTIONS: .collections
            case NW_PLACE_SECTION_APART: .apart
            default: .everything
            }
    }
}

extension Core {
    /// A verification code as it is shown, which the core says: in two halves, where it
    /// has halves to speak of.
    static func grouped(_ code: String) -> String {
        guard let shown = nw_code_grouped(code) else { return code }
        defer { nw_string_free(shown) }
        return String(cString: shown)
    }

    /// The symbols a generated password is made with, as the core has them.
    static var generatorSymbols: String {
        String(cString: nw_generator_symbols())
    }
}

extension ItemKind {
    /// The kinds of item there are to look among and to make, in the order the core says
    /// to offer them.
    static let creatable: [ItemKind] = (0..<nw_item_kind_count()).map { ItemKind(nw_item_kind($0)) }

    fileprivate init(_ kind: NwItemKind) {
        self =
            switch kind {
            case NW_ITEM_KIND_LOGIN: .login
            case NW_ITEM_KIND_SECURE_NOTE: .secureNote
            case NW_ITEM_KIND_CARD: .card
            case NW_ITEM_KIND_IDENTITY: .identity
            case NW_ITEM_KIND_SSH_KEY: .sshKey
            case NW_ITEM_KIND_TEXT_SEND: .textSend
            case NW_ITEM_KIND_FILE_SEND: .fileSend
            case NW_ITEM_KIND_OTHER_SEND: .otherSend
            default: .other
            }
    }

    /// The number the core knows the kind by.
    fileprivate var wireValue: UInt32 {
        let kind =
            switch self {
            case .login: NW_ITEM_KIND_LOGIN
            case .secureNote: NW_ITEM_KIND_SECURE_NOTE
            case .card: NW_ITEM_KIND_CARD
            case .identity: NW_ITEM_KIND_IDENTITY
            case .sshKey: NW_ITEM_KIND_SSH_KEY
            case .other: NW_ITEM_KIND_OTHER
            case .textSend: NW_ITEM_KIND_TEXT_SEND
            case .fileSend: NW_ITEM_KIND_FILE_SEND
            case .otherSend: NW_ITEM_KIND_OTHER_SEND
            }
        return kind.rawValue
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
            case NW_FIELD_ROLE_CUSTOM_BOOLEAN: .customBoolean
            case NW_FIELD_ROLE_SEND_TEXT: .sendText
            case NW_FIELD_ROLE_SEND_FILE: .sendFile
            case NW_FIELD_ROLE_SEND_LINK: .sendLink
            case NW_FIELD_ROLE_SEND_DELETION: .sendDeletion
            case NW_FIELD_ROLE_SEND_EXPIRATION: .sendExpiration
            case NW_FIELD_ROLE_SEND_ACCESS_COUNT: .sendAccessCount
            case NW_FIELD_ROLE_SEND_MAX_ACCESS_COUNT: .sendMaxAccessCount
            case NW_FIELD_ROLE_SEND_PASSWORD: .sendPassword
            case NW_FIELD_ROLE_SEND_HIDE_EMAIL: .sendHideEmail
            case NW_FIELD_ROLE_SEND_DISABLED: .sendDisabled
            case NW_FIELD_ROLE_CUSTOM_LINKED: .customLinked
            default: .custom
            }
    }
}
