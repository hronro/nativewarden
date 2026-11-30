import AppKit

// The words and pictures the app puts on what the core tells it. The core says what a field
// is; which label that gets, in which language, is the shell's to say.

extension FieldRole {
    /// What a field of this kind is called. A custom field goes by its own name instead.
    var label: String {
        switch self {
        case .username: String(localized: "Username")
        case .password: String(localized: "Password")
        case .totp: String(localized: "Verification Code")
        case .uri: String(localized: "Website")
        case .notes: String(localized: "Notes")
        case .cardholderName: String(localized: "Cardholder Name")
        case .cardBrand: String(localized: "Brand")
        case .cardNumber: String(localized: "Number")
        case .cardExpiryMonth: String(localized: "Expiry Month")
        case .cardExpiryYear: String(localized: "Expiry Year")
        case .cardSecurityCode: String(localized: "Security Code")
        case .identityTitle: String(localized: "Title")
        case .identityFirstName: String(localized: "First Name")
        case .identityMiddleName: String(localized: "Middle Name")
        case .identityLastName: String(localized: "Last Name")
        case .identityUsername: String(localized: "Username")
        case .identityCompany: String(localized: "Company")
        case .identitySSN: String(localized: "Social Security Number")
        case .identityPassportNumber: String(localized: "Passport Number")
        case .identityLicenseNumber: String(localized: "License Number")
        case .identityEmail: String(localized: "Email")
        case .identityPhone: String(localized: "Phone")
        case .identityAddress1: String(localized: "Address 1")
        case .identityAddress2: String(localized: "Address 2")
        case .identityAddress3: String(localized: "Address 3")
        case .identityCity: String(localized: "City")
        case .identityState: String(localized: "State or Province")
        case .identityPostalCode: String(localized: "Postal Code")
        case .identityCountry: String(localized: "Country")
        case .sshPublicKey: String(localized: "Public Key")
        case .sshFingerprint: String(localized: "Fingerprint")
        case .sshPrivateKey: String(localized: "Private Key")
        case .custom, .customBoolean, .customLinked: String(localized: "Custom Field")
        case .sendText: String(localized: "Text")
        case .sendFile: String(localized: "File")
        case .sendLink: String(localized: "Link")
        case .sendDeletion: String(localized: "Deleted")
        case .sendExpiration: String(localized: "Stops Working")
        case .sendAccessCount: String(localized: "Times Opened")
        case .sendMaxAccessCount: String(localized: "Can Be Opened")
        case .sendPassword: String(localized: "Password")
        case .sendHideEmail: String(localized: "Your Email Address")
        case .sendDisabled: String(localized: "Switched Off")
        }
    }

    /// What a field of this kind is called where it is edited. An authenticator shows codes
    /// and is edited as the key they are made from.
    var editingLabel: String {
        switch self {
        case .totp: String(localized: "Authenticator Key")
        case .custom: String(localized: "Value")
        case .sendDeletion: String(localized: "Delete After")
        case .sendExpiration: String(localized: "Stop Working After")
        case .sendMaxAccessCount: String(localized: "Opens Allowed")
        case .sendPassword: String(localized: "Password to Open It")
        case .sendHideEmail: String(localized: "Hide my email address from whoever opens it")
        case .sendDisabled: String(localized: "Switch it off, so that nobody can open it")
        default: label
        }
    }

    /// Whether values of this kind read better in a fixed-width font: things that are typed
    /// or compared character by character.
    var prefersFixedWidth: Bool {
        switch self {
        case .password, .totp, .cardNumber, .cardSecurityCode, .sshPublicKey, .sshFingerprint,
            .sshPrivateKey:
            true
        default:
            false
        }
    }
}

extension FieldRole {
    /// The heading that fields of this kind are shown under, where an item is looked at.
    /// Fields that follow one another under the same heading make one group. `nil` for
    /// what an item is first of all, which needs no heading.
    var groupTitle: String? {
        switch self {
        case .uri: String(localized: "Websites")
        case .identitySSN, .identityPassportNumber, .identityLicenseNumber:
            String(localized: "Identification")
        case .identityEmail, .identityPhone: String(localized: "Contact")
        case .identityAddress1, .identityAddress2, .identityAddress3, .identityCity,
            .identityState, .identityPostalCode, .identityCountry:
            String(localized: "Address")
        case .custom, .customBoolean, .customLinked: String(localized: "Custom Fields")
        case .notes: String(localized: "Notes")
        case .sendLink, .sendDeletion, .sendExpiration, .sendAccessCount, .sendMaxAccessCount,
            .sendPassword, .sendHideEmail, .sendDisabled:
            String(localized: "Sharing")
        default: nil
        }
    }

    /// Whether a field of this kind is something to copy. What a Send says about itself,
    /// when it goes and how often it was opened, is only read.
    var isCopyable: Bool {
        switch self {
        case .sendDeletion, .sendExpiration, .sendAccessCount, .sendMaxAccessCount,
            .sendPassword, .sendHideEmail, .sendDisabled:
            false
        default: true
        }
    }

    /// Whether a field of this kind is a yes or a no, which is edited as a checkbox.
    var isYesOrNo: Bool {
        self == .sendHideEmail || self == .sendDisabled
    }

    /// What choosing nothing is called for a field of this kind, where it is one of a few
    /// things: for when a Send goes, it means to leave that as it is.
    var noChoiceLabel: String {
        switch self {
        case .sendDeletion, .sendExpiration: String(localized: "Leave as It Is")
        default: String(localized: "None")
        }
    }

    /// What one of the things a field of this kind can be is called, where it is chosen:
    /// a month by its number and its name, anything else as it is.
    func choiceLabel(_ choice: String) -> String {
        if self == .sendDeletion || self == .sendExpiration {
            return Self.lifetimeLabel(choice)
        }
        if self == .customLinked {
            // One of the item's own fields, by the number the core knows it by.
            return Core.linkedRole(choice)?.label ?? String(localized: "Field \(choice)")
        }
        guard self == .cardExpiryMonth, let month = Int(choice), (1...12).contains(month) else {
            return choice
        }
        let name = DateFormatter().standaloneMonthSymbols[month - 1]
        return String(format: "%02d – %@", month, name)
    }
}

extension FieldRole {
    /// A length of time a Send can last, which the core gives in seconds, in words: an
    /// hour, a day, a week. `never` is the one that is no length of time.
    static func lifetimeLabel(_ choice: String) -> String {
        guard let seconds = TimeInterval(choice) else {
            return choice == "never" ? String(localized: "Never") : choice
        }
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        formatter.allowedUnits = seconds < 86_400 ? [.hour] : [.day]
        return formatter.string(from: seconds) ?? choice
    }

    /// A moment the core gave as seconds since 1970, as a date and a time of day.
    static func momentLabel(_ seconds: String) -> String {
        guard let seconds = TimeInterval(seconds) else { return seconds }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        return formatter.string(from: Date(timeIntervalSince1970: seconds))
    }
}

extension UriMatch {
    /// What this way of matching an address is called.
    var label: String {
        switch self {
        case .default: String(localized: "Default Match")
        case .domain: String(localized: "Base Domain")
        case .host: String(localized: "Host")
        case .startsWith: String(localized: "Starts With")
        case .exact: String(localized: "Exact")
        case .regularExpression: String(localized: "Regular Expression")
        case .never: String(localized: "Never")
        }
    }
}

extension ItemKind {
    /// The kinds of item that can be made, in the order they are offered.
    static let creatable: [ItemKind] = [.login, .card, .identity, .secureNote, .sshKey]

    /// The symbol that stands for this kind of item.
    var mark: Symbol {
        switch self {
        case .login: .login
        case .secureNote: .secureNote
        case .card: .card
        case .identity: .identity
        case .sshKey: .sshKey
        case .other: .otherItem
        case .textSend, .fileSend, .otherSend: .send
        }
    }

    var label: String {
        switch self {
        case .login: String(localized: "Login")
        case .secureNote: String(localized: "Secure Note")
        case .card: String(localized: "Card")
        case .identity: String(localized: "Identity")
        case .sshKey: String(localized: "SSH Key")
        case .other: String(localized: "Item")
        case .textSend: String(localized: "Text Send")
        case .fileSend: String(localized: "File Send")
        case .otherSend: String(localized: "Send")
        }
    }

    /// What all the items of this kind are called together.
    var pluralLabel: String {
        switch self {
        case .login: String(localized: "Logins")
        case .secureNote: String(localized: "Secure Notes")
        case .card: String(localized: "Cards")
        case .identity: String(localized: "Identities")
        case .sshKey: String(localized: "SSH Keys")
        case .other: String(localized: "Other Items")
        case .textSend, .fileSend, .otherSend: String(localized: "Sends")
        }
    }

    /// The colour this kind of item is drawn in, where it has no picture of its own.
    var tint: NSColor {
        switch self {
        case .login: .systemBlue
        case .secureNote: .systemYellow
        case .card: .systemGreen
        case .identity: .systemOrange
        case .sshKey: .systemPurple
        case .other: .systemGray
        case .textSend, .fileSend, .otherSend: .systemTeal
        }
    }

    /// The symbol for this kind of item, described for VoiceOver by the kind's name.
    var symbol: NSImage? {
        mark.image(label)
    }
}

extension Scope {
    /// What this part of the vault is called.
    var label: String {
        switch self {
        case .all: String(localized: "All Items")
        case .favorites: String(localized: "Favorites")
        case .trash: String(localized: "Trash")
        case .kind(let kind): kind.pluralLabel
        case .folder(let name): name
        case .noFolder: String(localized: "No Folder")
        case .sends: String(localized: "Sends")
        // A collection's name is the organisation's, and comes with its place.
        case .collection: String(localized: "Collection")
        }
    }

    /// What to say when there is nothing in it.
    var emptyLabel: String {
        switch self {
        case .all: String(localized: "No Items")
        case .favorites: String(localized: "No Favorites")
        case .trash: String(localized: "The Trash Is Empty")
        case .kind(let kind): String(localized: "No \(kind.pluralLabel)")
        case .folder, .noFolder, .collection: String(localized: "No Items Here")
        case .sends: String(localized: "Nothing Shared")
        }
    }

    /// The symbol that stands for it in the sidebar.
    var mark: Symbol {
        switch self {
        case .all: .allItems
        case .favorites: .favorites
        case .trash: .trash
        case .kind(.login): .logins
        case .kind(.card): .cards
        case .kind(.identity): .identities
        case .kind(.secureNote): .secureNote
        case .kind(.sshKey): .sshKeys
        case .kind(.other), .kind(.textSend), .kind(.fileSend), .kind(.otherSend): .otherItem
        case .sends: .sends
        case .collection: .collection
        case .folder: .folder
        case .noFolder: .noFolder
        }
    }
}

extension Activity {
    /// What to say the app is doing, while it is doing something that takes a moment.
    var label: String? {
        switch self {
        case .idle: nil
        case .loggingIn: String(localized: "Logging In…")
        case .unlocking: String(localized: "Unlocking…")
        case .syncing: String(localized: "Syncing…")
        case .saving: String(localized: "Saving…")
        case .downloading: String(localized: "Downloading…")
        case .verifying: String(localized: "Checking…")
        }
    }
}

extension Snapshot {
    /// What the place being looked at is called: for a collection the name the
    /// organisation gave it, and for anything else the app's own word.
    var scopeLabel: String {
        places.first { $0.scope == scope }?.label ?? scope.label
    }
}

extension Setting {
    /// What the setting is called, where it is chosen.
    var label: String {
        switch self {
        case .lockTimeout: String(localized: "Lock the vault after")
        case .lockWhenAway:
            String(localized: "Lock the vault when this Mac sleeps or its screen is locked")
        case .syncInterval: String(localized: "Fetch the vault again every")
        case .clearClipboard: String(localized: "Clear a copied secret after")
        case .websiteIcons: String(localized: "Show the icons of websites")
        case .sshAgent: String(localized: "Let ssh and git use the SSH keys in the vault")
        case .sshAgentAsk: String(localized: "Ask before a key is used")
        case .generatorLength: String(localized: "Length")
        case .generatorLowercase: String(localized: "Lower-case letters")
        case .generatorUppercase: String(localized: "Upper-case letters")
        case .generatorDigits: String(localized: "Digits")
        case .generatorSymbols: String(localized: "Symbols")
        case .generatorAvoidAmbiguous:
            String(localized: "Leave out characters that look alike: l, I, O, 1 and 0")
        case .statusIcon: String(localized: "Show NativeWarden in the menu bar")
        }
    }

    /// What one of its values is called: a length of time in words, and for never, what
    /// never means for this setting.
    func valueLabel(_ value: UInt64) -> String {
        if self == .sshAgentAsk {
            return switch value {
            case 1: String(localized: "The First Time After Unlocking")
            case 2: String(localized: "Never")
            default: String(localized: "Every Time")
            }
        }
        guard value > 0 else {
            return switch self {
            case .lockTimeout: String(localized: "Never")
            case .syncInterval: String(localized: "Only When Asked")
            case .clearClipboard: String(localized: "Never")
            case .lockWhenAway, .websiteIcons, .sshAgent, .sshAgentAsk, .generatorLength,
                .generatorLowercase, .generatorUppercase, .generatorDigits, .generatorSymbols,
                .generatorAvoidAmbiguous, .statusIcon:
                String(localized: "No")
            }
        }
        switch self {
        case .lockWhenAway, .websiteIcons, .sshAgent, .generatorLowercase, .generatorUppercase,
            .generatorDigits, .generatorSymbols, .generatorAvoidAmbiguous, .statusIcon:
            return String(localized: "Yes")
        case .generatorLength:
            return String(localized: "\(value) characters")
        default:
            break
        }
        let formatter = DateComponentsFormatter()
        formatter.unitsStyle = .full
        // In the largest unit it is a whole number of, so that a minute and a half is ninety
        // seconds and not two minutes.
        formatter.allowedUnits =
            value.isMultiple(of: 86_400)
            ? [.day] : value.isMultiple(of: 3_600) ? [.hour] : value.isMultiple(of: 60) ? [.minute] : [.second]
        return formatter.string(from: TimeInterval(value)) ?? "\(value)"
    }
}

extension SshRequest {
    /// Who is asking, in a few words: the program, and the one that started it if that says
    /// more.
    var asker: String {
        switch (process, parent) {
        case (let process?, let parent?) where parent != process:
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
    /// One that will be asked about in words once the vault is open says so, with the
    /// warning that goes with it: unlocking is then not yet a yes.
    var waitingNote: String {
        if inWords {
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
            case (let process?, let parent?) where parent != process:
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

extension NSAlert {
    /// Asks whether an SSH key may be used.
    static func sshRequestPrompt(_ request: SshRequest) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Allow the SSH key “\(request.keyName)” to be used?")
        alert.informativeText = [request.purpose, request.forwardedWarning, request.fingerprint]
            .compactMap { $0 }
            .filter { !$0.isEmpty }
            .joined(separator: "\n\n")
        // The question comes up over whatever was being done, and Return may have been on
        // its way to something else. So Return says no, and yes is a click on the button
        // that says so.
        let deny = alert.addButton(withTitle: String(localized: "Deny"))
        deny.keyEquivalent = "\r"
        let allow = alert.addButton(withTitle: String(localized: "Allow"))
        allow.keyEquivalent = ""
        if request.isForwarded {
            alert.alertStyle = .critical
        }
        return alert
    }

    /// Asks for the master password, for an item that wants it given again before its
    /// secrets are shown. The field it is typed into is the alert's accessory view.
    static func masterPasswordPrompt(itemName: String, wasWrong: Bool) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Enter your master password for “\(itemName)”")
        alert.informativeText =
            wasWrong
            ? String(localized: "That is not the master password. Try again.")
            : String(localized: "This item asks for it again before its secrets are shown.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Master Password")
        field.named("item.password")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Continue"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Asks for the master password before the vault is set up to be unlocked with the
    /// device. The field it is typed into is the alert's accessory view.
    static func masterPasswordPromptForDeviceUnlock() -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Enter your master password")
        alert.informativeText = String(
            localized:
                "This changes how your vault can be unlocked on this Mac, which takes more than the vault being open.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Master Password")
        field.named("settings.unlock.password")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Continue"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before an item is deleted for good.
    static func deleteConfirmation(itemName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete “\(itemName)” permanently?")
        alert.informativeText = String(
            localized: "It will be gone from the server and from every device. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before a Send is deleted, which is at once and for good.
    static func deleteSendConfirmation(sendName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete the Send “\(sendName)”?")
        alert.informativeText = String(
            localized: "Its link stops working at once. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before a folder is deleted.
    static func deleteFolderConfirmation(folderName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete the folder “\(folderName)”?")
        alert.informativeText = String(
            localized: "The items in it stay in your vault, in no folder.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Asks for the name of a folder, to make one or to rename one. The field the name is
    /// typed into is the alert's accessory view.
    static func folderNamePrompt(renaming current: String?) -> NSAlert {
        let alert = NSAlert()
        alert.messageText =
            current.map { String(localized: "Rename “\($0)”") } ?? String(localized: "New Folder")
        alert.informativeText = String(localized: "Folders are yours alone, and are for sorting items.")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.stringValue = current ?? ""
        field.placeholderString = String(localized: "Folder Name")
        field.named("folder.name")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(
            withTitle: current == nil ? String(localized: "Create") : String(localized: "Rename"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before an editor is closed with changes in it.
    static func discardConfirmation() -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Discard your changes?")
        alert.informativeText = String(localized: "What you changed has not been saved.")
        alert.addButton(withTitle: String(localized: "Discard")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Keep Editing"))
        return alert
    }
}

extension TwoFactorProvider {
    /// What this way of proving a second factor is called.
    var label: String {
        switch self {
        case .authenticator: String(localized: "Authenticator App")
        case .email: String(localized: "Email")
        case .duo, .organizationDuo: String(localized: "Duo")
        case .yubiKey: String(localized: "YubiKey")
        case .webAuthn: String(localized: "Passkey or Security Key")
        case .other: String(localized: "Another Method")
        }
    }

    /// What to tell the user to do for a code from this provider.
    var instructions: String {
        switch self {
        case .authenticator:
            String(localized: "Enter the six-digit code from your authenticator app.")
        case .email:
            String(localized: "Enter the code the server sent to your email address.")
        case .yubiKey:
            String(localized: "Click in the field, then touch your YubiKey.")
        case .duo, .organizationDuo, .webAuthn, .other:
            String(localized: "This method is not supported yet.")
        }
    }
}
