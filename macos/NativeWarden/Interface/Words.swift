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
        case .custom: String(localized: "Custom Field")
        }
    }

    /// What a field of this kind is called where it is edited. An authenticator shows codes
    /// and is edited as the key they are made from.
    var editingLabel: String {
        switch self {
        case .totp: String(localized: "Authenticator Key")
        case .custom: String(localized: "Value")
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

extension ItemKind {
    /// The symbol that stands for this kind of item.
    private var mark: Symbol {
        switch self {
        case .login: .login
        case .secureNote: .secureNote
        case .card: .card
        case .identity: .identity
        case .sshKey: .sshKey
        case .other: .otherItem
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
        }
    }

    /// What to say when there is nothing in it.
    var emptyLabel: String {
        switch self {
        case .all: String(localized: "No Items")
        case .favorites: String(localized: "No Favorites")
        case .trash: String(localized: "The Trash Is Empty")
        }
    }
}

extension NSAlert {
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
