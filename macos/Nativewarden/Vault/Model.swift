import Foundation

// What the core tells the app, as Swift values. Nothing here decides anything: the core works
// out which screen is showing, what the list holds and which fields are secret, and these
// types only carry its answers.

/// Which of the three screens to show.
enum Screen: Equatable, Sendable {
    /// Nobody is logged in.
    case loggedOut
    /// An account is logged in, and its vault is locked.
    case locked
    /// The vault is open.
    case unlocked
}

/// What the core is busy with.
enum Activity: Equatable, Sendable {
    case idle
    case loggingIn
    case unlocking
    case syncing
}

/// Why the last command failed.
struct Problem: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case notLoggedIn
        case locked
        case invalidCredentials
        case wrongPassword
        case twoFactorRequired
        case deviceVerificationRequired
        /// The server did not accept a two-step login code or a device verification code.
        case invalidCode
        case sessionExpired
        case notFound
        case ambiguous
        case noSuchField
        case network
        case server
        case unsupported
        case invalidInput
        case `internal`
    }

    let kind: Kind
    /// A sentence for the user, written by the core.
    let message: String
}

/// A way of proving a second factor when logging in.
enum TwoFactorProvider: Equatable, Sendable {
    case authenticator
    case email
    case duo
    case yubiKey
    case organizationDuo
    case webAuthn
    case other

    /// Whether the core can complete a login with this provider.
    var isSupported: Bool {
        switch self {
        case .authenticator, .email, .yubiKey: true
        case .duo, .organizationDuo, .webAuthn, .other: false
        }
    }
}

/// What the server wants before it completes a login.
enum Challenge: Equatable, Sendable {
    /// A two-step login code, from one of these providers.
    case twoFactor([TwoFactorProvider])
    /// The code the server emailed because it has not seen this device before.
    case deviceVerification
}

/// What kind of item something in the vault is.
enum ItemKind: Equatable, Sendable {
    case login
    case secureNote
    case card
    case identity
    case sshKey
    case other
}

/// One line of the item list.
struct ItemRow: Equatable, Sendable {
    let id: String
    let name: String
    /// A second line: the username, for a login that has one. May be empty.
    let subtitle: String
    let kind: ItemKind
    let isFavorite: Bool
}

/// What a field of an item is.
enum FieldRole: Equatable, Sendable {
    case username
    case password
    /// An authenticator code.
    case totp
    case uri
    case notes
    case cardholderName
    case cardBrand
    case cardNumber
    case cardExpiryMonth
    case cardExpiryYear
    case cardSecurityCode
    case identityTitle
    case identityFirstName
    case identityMiddleName
    case identityLastName
    case identityUsername
    case identityCompany
    case identitySSN
    case identityPassportNumber
    case identityLicenseNumber
    case identityEmail
    case identityPhone
    case identityAddress1
    case identityAddress2
    case identityAddress3
    case identityCity
    case identityState
    case identityPostalCode
    case identityCountry
    case sshPublicKey
    case sshFingerprint
    case sshPrivateKey
    /// A field the user defined, which has a name of its own.
    case custom
}

/// One field of the item being looked at.
struct ItemField: Equatable, Sendable {
    let role: FieldRole
    /// A custom field's own name. Empty for the others.
    let label: String
    /// The value, unless it is concealed: a snapshot never holds a secret.
    let value: String?
    /// Whether the value stays hidden until the user asks to see it.
    let isConcealed: Bool
}

/// The item being looked at.
struct ItemDetail: Equatable, Sendable {
    let id: String
    let name: String
    let kind: ItemKind
    let isFavorite: Bool
    let folder: String?
    let organization: String?
    /// The fields that have a value, in the order to show them. A field's position here is
    /// what `Core.reveal` takes.
    let fields: [ItemField]
}

/// The account that is logged in.
struct Account: Equatable, Sendable {
    let email: String
    let server: String
}

/// Everything the app draws, as it was at one moment.
struct Snapshot: Equatable, Sendable {
    /// Goes up whenever anything changes.
    var revision: UInt64
    var screen: Screen
    var activity: Activity
    /// Why the last command failed, until the next one.
    var problem: Problem?
    var challenge: Challenge?
    var account: Account?
    var lastSync: Date?
    /// The text the list is filtered by.
    var search: String
    /// Goes up whenever `items` changes.
    var itemsRevision: UInt64
    var items: [ItemRow]
    /// Goes up whenever `detail` changes.
    var detailRevision: UInt64
    var detail: ItemDetail?
}
