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
    /// A change is being sent to the server.
    case saving
    /// A file is being fetched from the server and written to disk.
    case downloading
    /// The master password is being checked, for an item that asks for it again.
    case verifying
}

/// Something about how the app behaves that the user decides. Each is a number: of seconds,
/// where zero means never, or for a yes or a no, one or zero.
enum Setting: CaseIterable, Sendable {
    /// How long the vault stays open without being used.
    case lockTimeout
    /// Whether the vault is locked when the Mac goes to sleep, its screen is locked, or
    /// another user is switched to.
    case lockWhenAway
    /// How old the copy of the vault may be before it is fetched again.
    case syncInterval
    /// How long a copied secret stays on the clipboard.
    case clearClipboard
    /// Whether the icons of websites are fetched and shown.
    case websiteIcons
    /// Whether the app is an SSH agent, which lets `ssh` and `git` use the vault's SSH keys.
    case sshAgent
    /// When the SSH agent asks before it uses a key: an `SshAsk`, as the number the core
    /// has for it.
    case sshAgentAsk
    /// How many characters a generated password has.
    case generatorLength
    /// Whether a generated password has each kind of character in it. One of the four has
    /// to be on, and the core refuses a change that would turn the last one off.
    case generatorLowercase
    case generatorUppercase
    case generatorDigits
    case generatorSymbols
    /// Whether a generated password leaves out the characters that are taken for one
    /// another: l, I, O, 1 and 0.
    case generatorAvoidAmbiguous
    /// Whether the app keeps an icon in the menu bar, by which it is found while it has no
    /// window open.
    case statusIcon
    /// Whether the app types a login into another app's window when its shortcut is
    /// pressed there. Which shortcut that is, is `Core.typingShortcut`.
    case autotype
    /// Whether browsers are told where the app's command line is, and their extension is
    /// given the logins for the page it is called at. The telling is the core's to do.
    case browser
    /// Whether that extension fills in at once where there is exactly one login for the
    /// page, and lists it only when it is called there again.
    case browserFillsAtOnce
}

/// When the SSH agent asks before it uses a key.
enum SshAsk: Equatable, Sendable {
    case always
    /// The first time for each key after the vault is unlocked.
    case untilLocked
    case never
}

/// What the number that a setting is stands for. The core says which, for each setting.
enum SettingKind: Equatable, Sendable {
    case yesOrNo
    /// A length of time in seconds, where zero is never.
    case duration
    /// A count of characters.
    case count
    /// When the SSH agent asks: an `SshAsk`, as the number the core has for it.
    case sshAsk
}

/// What a signature the SSH agent was asked for is wanted for, as far as the request says.
/// It is what a well-behaved `ssh` or `git` is doing, read from what it sent, and no proof.
enum SshUse: Equatable, Sendable {
    /// Logging in to a server, as this user there.
    case login(user: String)
    /// Signing a commit or a tag, for git.
    case git
    /// Signing something else, of the kind whoever asked gave this name.
    case signature(namespace: String)
    /// Nothing the agent recognises.
    case unknown
}

/// What is wanted of the selected item: something it has and what is to be done with that,
/// or something to be done to the item itself. The core is told when the user asks for it,
/// and says when it can be had: see `Core.isReady(for:)` and `Core.takeGranted()`.
enum Wanted: Equatable, Sendable {
    /// The value of one of its fields shown, by the field's position.
    case showField(Int)
    /// The value of one of its fields copied.
    case copyField(Int)
    /// One of the passwords it had before shown, by its position among them.
    case showPastPassword(Int)
    /// One of the passwords it had before copied.
    case copyPastPassword(Int)
    /// One of the files attached to it saved somewhere, by its position among them.
    case saveAttachment(Int)
    /// One of the files attached to it taken off it.
    case removeAttachment(Int)
    /// The editor, which shows every secret the item has.
    case editor
    /// The item moved to the trash.
    case trash
    /// The item deleted for good.
    case delete
}

/// The master password being asked for again, by an item that wants it before what it keeps
/// is had.
struct PasswordAsk: Equatable, Sendable {
    /// The name of the item it is asked for.
    let itemName: String
    /// Whether what was given last was not the master password.
    let wasWrong: Bool
    /// Whether what was given is being checked: there is nothing to ask until it has been.
    let isBeingChecked: Bool
}

/// How the waiting request to use an SSH key is to be put to the user just now. The core
/// says which, and nothing here works it out.
enum SshQuestion: Equatable, Sendable {
    /// Not at all.
    case none
    /// By having the device vouch for the user, and telling the core how that went.
    case device
    /// In words.
    case words
}

/// How it went when the device was asked to vouch for the user: what the core is told, and
/// what it makes of it is the core's to say.
enum DeviceAnswer: Equatable, Sendable {
    /// The device vouched for them, and gave its secret.
    case proved
    /// The user called it off.
    case declined
    /// It was tried, and did not work.
    case failed
    /// It was not tried: no proof can be given just now.
    case unavailable
}

/// A request to use one of the vault's SSH keys that is waiting for the user.
struct SshRequest: Equatable, Sendable {
    /// What it is answered by.
    let id: UInt64
    /// The item whose key is wanted, and its name.
    let itemID: String
    let keyName: String
    /// The key's fingerprint, as `ssh-keygen -l` prints it.
    let fingerprint: String
    let use: SshUse
    /// The program that asked, and the one that started it, where the system said. A hint:
    /// a program can call itself what it likes.
    let process: String?
    let parent: String?
    /// Whether it comes from another machine, over a connection that forwards the agent.
    let isForwarded: Bool
    /// Whether the user is to say yes or no. If not, it waits only for the vault to be
    /// unlocked, and goes ahead when it is.
    let needsApproval: Bool
    /// Whether the yes has to be a yes to the question in words, as the core decides: a
    /// fingerprint is then no answer, and neither is unlocking the vault with one.
    let inWords: Bool
    /// Whether unlocking the vault only leads to being asked about the request, and is not
    /// the yes to it: what the lock screen says while the request waits. The core says it,
    /// from whether the user is to be asked at all, whether the device's word will do, and
    /// whether the vault can be unlocked with the device.
    let asksAfterUnlock: Bool
}

/// How to point `ssh` at the SSH agent.
struct SshSetup: Equatable, Sendable {
    /// Where the agent listens.
    let address: String
    /// A line for a shell that makes every program started from it use the agent.
    let shell: String
    /// Lines for `~/.ssh/config` that make `ssh` use the agent for every server.
    let config: String
}

/// How to make `ssh` use one key of the vault for one server, and that key only.
struct SshHostSetup: Equatable, Sendable {
    /// A name for the file the public key goes in, in `~/.ssh`.
    let fileName: String
    /// The folder the lines look for that file in, which is where the panel that asks
    /// where to save it starts if the folder is there. `nil` where the core names none.
    let folder: URL?
    /// What goes in that file.
    let publicKey: String
    /// Lines for `~/.ssh/config`, in which `example.com` stands for the server.
    let config: String
}

/// Which of the vault's items the list shows.
enum Scope: Hashable, Sendable {
    /// Everything that is not in the trash.
    case all
    case favorites
    case trash
    /// The items of one kind.
    case kind(ItemKind)
    /// The items in the folder with this name.
    case folder(String)
    /// The items that are in no folder.
    case noFolder
    /// The account's Sends: what has been shared by a link.
    case sends
    /// The items in one of an organisation's collections, by the collection's id.
    case collection(String)
}

/// One of the places there are to look in, which the sidebar lists.
struct Place: Equatable, Sendable {
    /// Where it is among the core's places, which is what the core takes to choose it.
    let index: Int
    /// What choosing the place shows, for the word and the picture it gets here.
    let scope: Scope
    /// How many items are there, whatever is being searched for.
    let count: Int
    /// For a collection, its name. The other places are named by the app.
    let name: String?
    /// The part of the list of places it is in, which the core says.
    let section: PlaceSection

    /// What the place is called.
    var label: String { name ?? scope.label }
}

/// Why the list has nothing in it, which the core says.
enum Emptiness: Equatable, Sendable {
    /// The place that is being looked in has nothing.
    case nothingThere
    /// It has, and none of it matches what is searched for.
    case nothingFound
}

/// The part of the list of places that a place is in. Places of one part follow one another.
enum PlaceSection: Equatable, Sendable {
    /// What holds everything, and the favourites.
    case everything
    case kinds, folders, collections
    /// What stands apart from what is kept: what is shared, and the trash.
    case apart
}

/// What the editor is open on.
enum Editing: Equatable, Sendable {
    /// The selected item.
    case item
    /// An item that does not exist yet.
    case newItem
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
    /// What the core has to add to the kind of problem, where it says more than the kind
    /// does: what the server answered, which address made no sense. Whether it does is the
    /// core's to say.
    let detail: String?
}

/// What the one line is for that says how things stand with the vault. There is room for
/// one thing, and the core says which.
enum StatusLine: Equatable, Sendable {
    case nothing
    /// What the app is busy with.
    case busy
    /// Why the last command failed.
    case problem
    /// When the vault was last fetched.
    case synced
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
}

/// What the server wants before it completes a login.
enum Challenge: Equatable, Sendable {
    /// A two-step login code, from one of these providers.
    case twoFactor([TwoFactorProvider])
    /// The code the server emailed because it has not seen this device before.
    case deviceVerification
}

/// The form a login is entered in, as far as the core holds it: where the login goes,
/// whether going there unencrypted was said to be meant, and how the step for a code is to
/// be put. The screen draws this and passes on what is typed and chosen. It keeps none of
/// it, and has no rule of its own about any of it.
struct LoginForm: Equatable, Sendable {
    /// The server's address as it has been typed.
    var server: String
    /// Whether to warn that a login to that address would cross the network unencrypted,
    /// and to offer to have it done all the same.
    var warnsUnencrypted: Bool
    /// Whether the user has said that the unencrypted login is meant.
    var allowsUnencrypted: Bool
    /// The method the code is to come from, by its position among the challenge's methods.
    var chosenMethod: Int
    /// Whether there is more than one method, and so something to choose.
    var offersMethods: Bool
    /// Whether to offer to have a code sent by email.
    var offersEmailCode: Bool
    /// Whether a code can be entered: a login is waiting for one, by a method the core can
    /// finish a login with.
    var takesCode: Bool
}

/// What kind of item something in the vault is.
enum ItemKind: Hashable, Sendable {
    case login
    case secureNote
    case card
    case identity
    case sshKey
    case other
    /// Not an item of the vault but a Send, of some text.
    case textSend
    /// A Send of a file.
    case fileSend
    /// A Send of a kind this app does not know.
    case otherSend

    /// Whether this is a Send. A Send is listed, shown and edited the way an item is, and
    /// differs in what can be done with it: it is not a favourite and has no trash.
    var isSend: Bool {
        switch self {
        case .textSend, .fileSend, .otherSend: true
        default: false
        }
    }
}

/// One line of the item list.
struct ItemRow: Equatable, Sendable {
    let id: String
    let name: String
    /// A second line: the username, for a login that has one. May be empty.
    let subtitle: String
    let kind: ItemKind
    let isFavorite: Bool
    /// The host whose icon stands for the item, which `Core.icon` takes: the website a login
    /// is for. `nil` for an item that is shown with a picture of its kind.
    let icon: String?
}

/// How one of a login's addresses is compared with the address of a page. The comparing is
/// the core's, where logins are offered to fill in. Here it is only shown and set.
enum UriMatch: Equatable, Sendable, CaseIterable {
    /// However the user has said addresses are matched when nothing else is said.
    case `default`
    case domain
    case host
    case startsWith
    case exact
    case regularExpression
    case never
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
    /// A field the user defined that is a checkbox. Its value is `true` or `false`.
    case customBoolean
    /// The text a Send shares. Where it is edited, "concealed" says whether whoever opens
    /// the Send sees the text at once or has to ask.
    case sendText
    /// The file a Send shares: its name, and for a new Send the path of the file chosen.
    case sendFile
    /// The link a Send is opened with. Always concealed: revealing it gives the link.
    case sendLink
    /// When a Send is deleted: shown as seconds since 1970, edited as a time from now.
    case sendDeletion
    /// When a Send stops working, the same way.
    case sendExpiration
    case sendAccessCount
    case sendMaxAccessCount
    /// Shown for a Send that needs a password; edited as the password to give it.
    case sendPassword
    case sendHideEmail
    case sendDisabled
    /// A field the user defined that stands for one of the item's own, such as its
    /// username. Its value is the number the core knows that field by.
    case customLinked
}

/// Something the user is offered to do, which cannot always be done. Whether one can be done
/// now, and whether what is selected has it to do at all, the core says in each snapshot:
/// nothing here works it out.
enum Command: CaseIterable, Sendable {
    case sync, lock, logOut, find, choosePlace
    case newItem, newFolder, newSend, renameFolder, deleteFolder
    case edit, save, toggleFavorite, attachFile, moveToTrash, restore, delete
    case copySendLink, removeSendPassword, copyUsername, copyPassword, copyCode
    case saveAttachment, removeAttachment, setUpSsh
    /// Change a setting. Not while the vault is locked: the settings are then shown, and
    /// none of them can be changed.
    case changeSettings
}

/// What a field's value is, as the core says it, so that it can be put in words here. The
/// value itself always arrives as text.
enum ValueKind: Sendable {
    case text
    /// `true` or `false`.
    case yesOrNo
    /// Seconds since 1970.
    case moment
    /// A number of times.
    case count
    /// A month, by its number.
    case month
    /// The number of another of the item's fields, which this one stands for.
    case standsFor
}

/// The heading that a field is shown and edited under, which the core says. Fields that
/// follow one another under the same heading make one group.
enum FieldGroup: Equatable, Sendable {
    /// None: what an item is first of all.
    case main
    case websites, identification, contact, address, custom, notes, sharing
}

/// What a field of an item being edited is edited with, which the core says.
enum Control: Equatable, Sendable {
    /// A line of text.
    case text
    /// A line of text that is concealed while it is typed.
    case secret
    /// Text of as many lines as it takes.
    case lines
    /// The same, out of sight until it is asked for.
    case secretLines
    /// One of the field's choices.
    case choice
    /// A yes or a no.
    case yesOrNo
    /// A file to choose.
    case file
    /// Nothing: the value is only shown.
    case shown
}

/// One field of the item being looked at.
struct ItemField: Equatable, Sendable {
    let role: FieldRole
    /// A custom field's own name, whatever kind of custom field it is. Empty for the others.
    let label: String
    /// The value, unless it is concealed: a snapshot never holds a secret.
    let value: String?
    /// What the value is.
    let kind: ValueKind
    /// Whether the value stays hidden until the user asks to see it.
    let isConcealed: Bool
    /// Whether a click copies the field. The core says which fields are something to copy.
    let copies: Bool
    /// What a browser is to open for the field, if the core says it is an address a
    /// browser can open. Nothing else is ever opened.
    let opens: URL?
    /// For an address, how it is matched.
    let matching: UriMatch
    /// The heading it goes under.
    let group: FieldGroup
    /// Whether values like this one read better with every character as wide as the next.
    let isFixedWidth: Bool
}

/// What a character of a password is, for showing the kinds apart.
enum CharacterKind: Sendable {
    case letter, digit, other
}

/// A file attached to an item.
struct Attachment: Equatable, Sendable {
    /// The file's name, as whoever attached it chose it.
    let name: String
    /// The name to suggest for saving it: the part of `name` that is a file's name and
    /// nothing more, as the core says. `nil` if there is no such part.
    let saveName: String?
    /// The size of the file as it is stored, in bytes, if the server said.
    let size: Int?
}

/// The item being looked at.
struct ItemDetail: Equatable, Sendable {
    let id: String
    let name: String
    let kind: ItemKind
    let isFavorite: Bool
    let folder: String?
    let organization: String?
    /// Whether the item is in the trash, where it can be restored or deleted and nothing else.
    let isTrashed: Bool
    /// The fields that have a value, in the order to show them. A field's position here is
    /// what `Core.reveal` takes.
    let fields: [ItemField]
    /// The host whose icon stands for the item. See `ItemRow.icon`.
    let icon: String?
    /// The files attached to the item. A file's position here is what `Core.saveAttachment`
    /// takes.
    let attachments: [Attachment]
    /// When the item was made and when it was last changed, if the server said.
    let created: Date?
    let revised: Date?
    /// The names of the collections the item is in, for one an organisation owns.
    let collections: [String]
    /// Whether the item asks for the master password before anything concealed in it is
    /// shown, copied or edited, and has not been given it yet.
    let needsPassword: Bool
    /// When each of the passwords the item had before was replaced, newest first. A
    /// password's position here is what `Core.pastPassword` takes.
    let pastPasswords: [Date?]
    /// For each command that copies one of the item's fields, where that field is among
    /// them: which field a command is about is the core's to say.
    let copied: [Command: Int]
}

/// One field of an item that is being edited.
struct DraftField: Equatable {
    /// What the field is. For `.totp` the value is the key that codes are made from.
    let role: FieldRole
    /// A custom field's own name. Empty for the others.
    let label: String
    /// The value as it stands, secret or not.
    let value: String
    /// Whether the value is one to conceal while it is typed.
    let isConcealed: Bool
    /// Whether the field can be taken away again, as an address and a custom field can.
    let canRemove: Bool
    /// For an address, how it is matched.
    let matching: UriMatch
    /// What the value can be, for a field that is one of a few things: a card's brand, the
    /// month it expires in, a title. Empty for a field that takes any text.
    let choices: [String]
    /// Whether the value follows from another field and is only shown, as the public key of
    /// an SSH key follows from the private key.
    let isFixed: Bool
    /// What it is edited with.
    let control: Control
    /// The heading it goes under.
    let group: FieldGroup
    /// For a field that is one of a few things, whether one of them has to be chosen.
    let isRequired: Bool
    /// Whether it has a name of its own, which is edited along with its value.
    let isNamed: Bool
    /// Whether it is for the user to say if the value is concealed.
    let conceals: Bool
    /// Whether values like this one read better with every character as wide as the next.
    let isFixedWidth: Bool
    /// What the core can make in place of the value, if anything. The editor offers that
    /// beside the field, and goes by this and not by what the field is.
    let makes: Makes?
    /// Whether how the value is matched is chosen along with it, as for an address.
    let choosesMatching: Bool

    /// Something the core can make in place of a field's value.
    enum Makes: Equatable, Sendable {
        /// A password, as the settings say one is made.
        case password
        /// An SSH key, with what follows from it.
        case sshKey
    }
}

/// Fields of an item being edited that go together under one heading. Which they are, and
/// in what order the groups come, the core says.
struct DraftGroup: Equatable {
    let group: FieldGroup
    /// Where its fields are among the draft's. None, for a group that is there for its
    /// first field to be added to.
    let fields: [Int]
    /// The kinds of field that can be added to it, in the order to offer them. Empty for a
    /// group that nothing is added to. Fields of a group that can be added to can be taken
    /// away again.
    let adds: [FieldRole]
}

/// An item as it is being edited, copied out of the core.
///
/// It holds the item's secrets, so it is not part of a `Snapshot`. The editor fetches one to
/// build its controls from, and lets go of it once it has.
struct Draft: Equatable {
    let kind: ItemKind
    let name: String
    /// The folder the item is in, by name.
    let folder: String?
    let isFavorite: Bool
    /// Every field that can be edited, in the order to show them. A field with no value is
    /// among them all the same. A field's position here is how the core knows it.
    let fields: [DraftField]
    /// The groups the fields are edited in, in the order to show them.
    let groups: [DraftGroup]
    /// The folders there are to choose from.
    let folders: [String]
    /// Whether the item asks for the master password again before its secrets are shown.
    let asksForPassword: Bool
    /// Whether what is being edited is filed in a folder, can be a favourite, and can ask
    /// for the master password again. An item of the vault is and can; a Send not.
    let isFiled: Bool
    let canBeFavorite: Bool
    let canAskAgain: Bool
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
    /// Which of those goes in the one line there is for how the vault stands.
    var status: StatusLine
    var challenge: Challenge?
    /// The form a login is entered in.
    var login: LoginForm
    var account: Account?
    var lastSync: Date?
    /// The text the list is filtered by.
    var search: String
    /// Which of the vault's items the list shows.
    var scope: Scope
    /// Goes up whenever `places` changes.
    var placesRevision: UInt64
    /// Which of the places the list is showing, by its position, if it is one of them.
    var currentPlace: Int?
    /// The places there are to look in, in the order to list them.
    var places: [Place]
    /// Goes up whenever an icon has arrived that `Core.icon` did not have when it was asked.
    var iconsRevision: UInt64
    /// Goes up whenever a setting has been changed.
    var settingsRevision: UInt64
    /// Whether the account's vault can be unlocked with this device, by Touch ID, instead
    /// of the master password.
    var deviceUnlock: Bool
    /// Whether the device is to be asked to open the vault now, without the user having
    /// said so: they have come to the app and found it locked. When that is, and that it
    /// is once, the core says. See `Core.notePresent`.
    var asksDevice: Bool
    /// How often the AutoFill extension has asked for the vault to be unlocked with the
    /// device, which it cannot do itself. See `FillUnlocker`.
    var deviceUnlockAsked: UInt64
    /// Goes up whenever `items` changes.
    var itemsRevision: UInt64
    /// Why the list is empty, where it is.
    var listEmpty: Emptiness?
    var items: [ItemRow]
    /// Goes up whenever `detail` changes.
    var detailRevision: UInt64
    var detail: ItemDetail?
    /// Whether the vault that is open is one that can be added to and edited. An account on
    /// Bitwarden's newer encryption is only read.
    var canChange: Bool
    /// What can be done just now, as the core says: what a menu item or a button is
    /// enabled by.
    var can: Set<Command>
    /// What there is to do with what is selected, whether or not it can be done just now:
    /// what the buttons beside an item are made from.
    var offers: Set<Command>
    /// What the editor is open on, if it is open.
    var editing: Editing?
    /// Goes up whenever the draft has to be fetched again: when the editor opens, when a row
    /// is added or removed, and when the core sets a value itself.
    var draftRevision: UInt64
    /// Whether closing the editor would lose something.
    var draftChanged: Bool
    /// Whether there is something to save, and nothing missing from it.
    var draftCanSave: Bool
    /// The request to use an SSH key that is waiting for the user, the oldest if there are
    /// several. While the vault is locked it waits for that to change.
    var sshRequest: SshRequest?
    /// How that request is to be put to the user just now, if at all.
    var sshQuestion: SshQuestion
    /// The master password being asked for again, for the selected item. When to ask, and
    /// whether the last answer was wrong, the core says here.
    var passwordAsk: PasswordAsk?
    /// What the core asks before it does something that cannot be taken back. A command
    /// that would lose something puts its question here and does nothing more;
    /// `Core.answerConfirm` is what does it.
    var confirm: Confirmation?
    /// Something the user is to be told. The app tells them, and then says that it has
    /// with `Core.dismissNotice`, which is when this goes away.
    var notice: Notice?
    /// A request to type a login into another app's window that is being seen through,
    /// from the shortcut being pressed until the user is done. See `Typing`.
    var typing: Typing?
    /// The code of a login that was just filled in somewhere that had no place for the
    /// code, offered to the user until it has been used. See `OfferedCode`.
    var code: OfferedCode?
}

/// A login's code, offered once the login has been filled in somewhere that had no place
/// for the code: by the browser extension, at a page with no field for one, and by
/// AutoFill, which the system asks for the name and the password alone.
///
/// The app has the mechanism: something that floats over the other apps and shows the
/// code, the typing, and the clipboard. When a code is offered, for how long, and what
/// may be done with it are the core's to say, and are here. The code itself is asked for
/// with `Core.offeredCode`.
struct OfferedCode: Equatable, Sendable {
    /// What the code is taken for.
    enum Use: Hashable, Sendable {
        /// To be typed where the cursor is, in the app that is in front.
        case type
        /// To be put on the clipboard.
        case copy
    }

    /// Which offer this is, handed back with what is asked of it.
    var offer: UInt64
    /// The name of the login whose code it is.
    var login: String
    /// Whether the code can be typed: logins are typed into other apps, which is a
    /// setting. It is offered only where this is so.
    var types: Bool
    /// Where on the screen the login was filled in, where what filled it in said: the
    /// fields it went into, measured from the top left corner of the main screen,
    /// downwards. The code is shown beside them. The browser extension says it. AutoFill
    /// does not, and then the app looks for where the keyboard is.
    var near: CGRect?
}

/// A request to type a login into another app's window, as the core has it.
///
/// The app has the mechanism: the shortcut, which window was in front, and the typing.
/// Which logins are for a window, when the user is asked which they mean, and what a
/// login has to type are the core's to say, and are here.
struct Typing: Equatable, Sendable {
    /// Where the request has got to, which says what the app shows.
    enum Stage: Equatable, Sendable {
        /// The vault is locked, and the request waits for it to be opened.
        case unlock
        /// The user says which login they mean.
        case choose
        /// The master password is asked for, for the login that was chosen.
        case password
        /// The login is there to be typed, one thing at a time.
        case fields
        /// Nothing typed would reach the window.
        case unreachable
    }

    /// A login to choose from. Nothing in it is secret.
    struct Login: Equatable, Sendable {
        let id: String
        let name: String
        /// Empty for a login that has none.
        let username: String
    }

    /// One of the things a login has to type. Nothing in it is secret.
    struct Field: Equatable, Sendable {
        enum Kind: Equatable, Sendable {
            case username, password
            /// The authenticator's code for the moment it is typed at.
            case code
            /// A field of the item's own, which goes by the name its owner gave it.
            case custom
        }

        let kind: Kind
        /// The name of a field of the item's own. Empty for the others.
        let label: String
        /// What it holds, where that is shown in the open. `nil` for what is concealed.
        let shown: String?
    }

    /// Which request this is: what `Core.typeInto` returned for it.
    let request: UInt64
    /// The title of the window the login is typed into, as the core was told it.
    let window: String
    let stage: Stage
    /// Whether the user is asked which login they mean because the window is a web
    /// browser's, whose title says nothing sure of the page it shows.
    let isBrowser: Bool
    /// What is being looked for among the logins.
    let search: String
    /// The logins to choose from: the ones for the window while nothing is looked for,
    /// and otherwise the ones that were found.
    let logins: [Login]
    /// The name of the login the master password is asked for, or that is there to be
    /// typed.
    let login: String?
    /// Whether the master password that was given was not the one.
    let wasWrong: Bool
    /// What the login has to type, in the order to list it.
    let fields: [Field]
    /// Where the login is chosen, the words the window can be remembered by, for the
    /// login that is chosen to be the one for it from now on: the app offers to, and the
    /// words are the user's to change. `nil` where nothing is remembered, which the core
    /// says: at any other stage, for a browser's window, and in a vault that is not
    /// changed here.
    let remember: String?
    /// The words the login has been remembered for the window by, once it has been.
    let remembered: String?
    /// Why the login is not remembered for the window, if it is not. Where a login is
    /// still being chosen, the words it was to be remembered by were refused, and nothing
    /// was chosen. Where the login is there to be typed, the address could not be added
    /// to it: it is typed all the same.
    let rememberProblem: Problem?
}

/// The keys that ask for a login to be typed, wherever they are pressed: one key that is
/// a letter or a digit, with the keys that are held with it. What makes a shortcut, and
/// which one there is until another is chosen, the core says.
struct TypingShortcut: Equatable, Sendable {
    var control = false
    /// The Option key.
    var option = false
    var shift = false
    /// The Command key.
    var command = false
    /// A capital letter of the Latin alphabet, or a digit.
    var key: Character

    /// The keys that are held, as the menus of a Mac write them: their signs, in the
    /// order the system has them.
    var held: String {
        (control ? "⌃" : "") + (option ? "⌥" : "") + (shift ? "⇧" : "") + (command ? "⌘" : "")
    }

    /// The shortcut as the menus of a Mac write one: the signs of the keys that are held,
    /// and the key.
    var written: String {
        held + String(key)
    }
}

/// Something the core has for the user to be told.
enum Notice: Equatable, Sendable {
    /// The settings file had been changed by something other than this app, which was
    /// found out when the vault was unlocked. Nothing of it was kept: every setting is back
    /// to how it starts out.
    case settingsReset
}

/// A question the core asks before it does something that cannot be taken back.
struct Confirmation: Equatable, Sendable {
    enum What: Equatable, Sendable {
        /// Logging out, which removes the account's data from this Mac.
        case logOut
        /// Deleting the selected item for good.
        case deleteItem
        /// Deleting the selected Send.
        case deleteSend
        /// Taking a file off the selected item.
        case removeAttachment
        /// Deleting a folder. What is in it stays in the vault.
        case deleteFolder
        /// Closing the editor, which loses what was changed in it and not saved.
        case discardEdits
    }

    let what: What
    /// What it would be done to, by name: the item, the Send, the file, the folder, or the
    /// account's email address. Empty where there is nothing to name.
    let subject: String
}
