//! The types C sees into: the options the app is made with, and the enums. The types it
//! only holds a pointer to are in the crate's root.

use std::ffi::{c_char, c_void};

/// How to create the app. Zero it and fill in what is needed.
#[repr(C)]
pub struct NwAppOptions {
    /// The directory the core keeps its files in, or null for the platform's usual place.
    pub data_dir: *const c_char,
    /// Whether this process should answer the `nw` command line, so that the command line and
    /// the app share one unlocked vault. If a background agent is already running, it is asked
    /// to make way.
    pub host_agent: bool,
    /// Called after the state has changed, with `context`. May be null.
    pub on_change: Option<extern "C" fn(context: *mut c_void)>,
    /// Runs `function(argument)` on the thread the shell wants to be called on, and returns
    /// without waiting for it. Changes are announced through this. If null, `on_change` is
    /// called directly on one of the core's threads.
    pub dispatch: Option<
        extern "C" fn(
            context: *mut c_void,
            function: extern "C" fn(*mut c_void),
            argument: *mut c_void,
        ),
    >,
    /// Passed back to `on_change` and `dispatch`. The shell keeps whatever it points to alive
    /// until `nw_app_free` has returned; the core calls neither function after that. What the
    /// shell's own `dispatch` had already queued by then is the shell's to run or to drop.
    pub context: *mut c_void,
}

/// Which screen a shell should be showing.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwScreen {
    /// Nobody is logged in: ask for a server, an email address and a master password.
    LoggedOut = 0,
    /// An account is logged in but locked: ask for the master password.
    Locked = 1,
    /// The vault is open: show the items.
    Unlocked = 2,
}

/// What the app is busy with.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwActivity {
    /// Nothing.
    Idle = 0,
    /// A login is under way.
    LoggingIn = 1,
    /// The vault is being unlocked.
    Unlocking = 2,
    /// The vault is being downloaded.
    Syncing = 3,
    /// A change is being sent to the server.
    Saving = 4,
    /// A file is being fetched from the server and written to disk.
    Downloading = 5,
    /// The master password is being checked, for an item that asks for it again.
    Verifying = 6,
}

/// The heading that a field is shown and edited under. Fields that follow one another under
/// the same heading make one group, and a shell has the words for each.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwFieldGroup {
    /// None: what an item is first of all.
    Main = 0,
    /// The addresses a login is for.
    Websites = 1,
    /// The numbers of an identity's papers.
    Identification = 2,
    /// How to reach an identity.
    Contact = 3,
    /// Where an identity lives.
    Address = 4,
    /// The fields the user added.
    Custom = 5,
    /// The notes.
    Notes = 6,
    /// How a Send is shared.
    Sharing = 7,
}

/// What a field of the item being edited is edited with: see `nw_draft_field_control`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwControl {
    /// A line of text.
    Text = 0,
    /// A line of text that is concealed while it is typed.
    Secret = 1,
    /// Text of as many lines as it takes.
    Lines = 2,
    /// The same, out of sight until it is asked for.
    SecretLines = 3,
    /// One of the field's choices, or nothing unless `nw_draft_field_required`.
    Choice = 4,
    /// A yes or a no, which the value has as `true` or `false`.
    YesOrNo = 5,
    /// A file, chosen from those on the machine: the value is its path.
    File = 6,
    /// Nothing: the value follows from something else, and is only shown.
    Shown = 7,
}

/// Something an item has besides its fields, which not everything that is edited has: see
/// `nw_draft_has`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwDraftPart {
    /// A folder it is filed in.
    Folder = 0,
    /// Being a favourite.
    Favorite = 1,
    /// Asking for the master password again.
    Reprompt = 2,
}

/// The part of the list of places that a place is in: see `nw_snapshot_place_section`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwPlaceSection {
    /// What holds everything, and the favourites: first, under no heading.
    Everything = 0,
    /// One place for each kind of item.
    Kinds = 1,
    /// The folders, and what is in none.
    Folders = 2,
    /// The collections of the organisations the account is in.
    Collections = 3,
    /// What stands apart from what is kept: what is shared, and the trash.
    Apart = 4,
}

/// Whether the list has nothing in it, and why: see `nw_snapshot_items_empty`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwEmptiness {
    /// It has something, or there is no vault to list.
    No = 0,
    /// The place that is being looked in has nothing.
    NothingThere = 1,
    /// It has, and none of it matches what is searched for.
    NothingFound = 2,
}

/// What the one line is for that says how things stand with the vault: see
/// `nw_snapshot_status`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwStatusLine {
    /// Nothing.
    Nothing = 0,
    /// What the app is busy with: `nw_snapshot_activity`.
    Busy = 1,
    /// Why the last command failed: `nw_snapshot_problem`.
    Problem = 2,
    /// When the vault was last fetched: `nw_snapshot_last_sync`.
    Synced = 3,
}

/// What the number that a setting is stands for: see `nw_setting_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSettingKind {
    /// A yes or a no: one or zero.
    YesOrNo = 0,
    /// A length of time in seconds, where zero is never.
    Duration = 1,
    /// A count of characters.
    Count = 2,
    /// When the SSH agent asks before it uses a key: one of `NwSshAsk`.
    SshAsk = 3,
}

/// When the SSH agent asks before it uses a key: what the number of
/// `NW_SETTING_SSH_AGENT_ASK` stands for.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshAsk {
    /// Every time.
    Always = 0,
    /// The first time for each key after the vault is unlocked.
    UntilLocked = 1,
    /// Never.
    Never = 2,
}

/// Something about how the app behaves that the user decides. Each is a number: of seconds,
/// where zero means never, or for a yes or a no, one or zero. `nw_setting_kind` says which.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSetting {
    /// How long the vault stays open without being used, in seconds. Zero: until locked.
    LockTimeout = 0,
    /// How old the copy of the vault may be before it is fetched again, in seconds. Zero:
    /// only when asked.
    SyncInterval = 1,
    /// How long a copied secret stays on the clipboard, in seconds. Zero: until something
    /// else is copied.
    ClearClipboard = 2,
    /// Whether the icons of websites are fetched and shown: one or zero.
    WebsiteIcons = 3,
    /// Whether this is an SSH agent, which lets `ssh` and `git` use the vault's SSH keys:
    /// one or zero. An app that hosts the agent starts and stops listening as this changes.
    SshAgent = 4,
    /// When the SSH agent asks before it uses a key: zero for every time, one for the first
    /// time for each key after the vault is unlocked, two for never.
    SshAgentAsk = 5,
    /// How many characters a generated password has.
    GeneratorLength = 6,
    /// Whether a generated password has lower-case letters in it: one or zero. One of this
    /// and the next three has to be on, and a change that would turn the last one off is
    /// refused, which is a problem.
    GeneratorLowercase = 7,
    /// Whether a generated password has upper-case letters in it: one or zero.
    GeneratorUppercase = 8,
    /// Whether a generated password has digits in it: one or zero.
    GeneratorDigits = 9,
    /// Whether a generated password has symbols in it: one or zero.
    GeneratorSymbols = 10,
    /// Whether a generated password leaves out the characters that are taken for one
    /// another, l, I, O, 1 and 0: one or zero.
    GeneratorAvoidAmbiguous = 11,
    /// Whether the app keeps an icon where the system has such things, the menu bar or the
    /// tray, by which it is found while it has no window open: one or zero. Showing it is
    /// the shell's to do.
    StatusIcon = 12,
    /// Whether the vault is locked when the machine goes to sleep, its screen is locked, or
    /// the person's session is switched away from: one or zero. The shell reports those
    /// with `nw_app_note_away`.
    LockWhenAway = 13,
    /// Whether the app types a login into the window of another program when its shortcut
    /// is pressed there: one or zero. Listening for the shortcut and the typing are the
    /// shell's: see `nw_app_type_into`. Which shortcut it is, is `nw_app_typing_shortcut`.
    Autotype = 14,
    /// Whether browsers are told where to find the command line that came with the app,
    /// and their extension is given the logins for the page it asks about: one or zero.
    /// The telling is the library's, for as long as the app holds the vault: a shell only
    /// shows the setting. See "The browser extension" in the README.
    Browser = 15,
    /// Whether the browsers' extension, called at a page there is exactly one login for,
    /// fills that one in at once, and lists it only when it is called there again: one or
    /// zero. It says nothing while `NW_SETTING_BROWSER` is off.
    BrowserFillsAtOnce = 16,
}

/// What an offered code is taken for: see `nw_app_take_code`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwCodeUse {
    /// To be typed where the cursor is, in whichever program is in front.
    Type = 0,
    /// To be put on the clipboard.
    Copy = 1,
}

/// What a login is filled in for, as what fills it in says when it asks for the login:
/// see `nw_filler_credential`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwFillWanted {
    /// Its username and its password.
    Password = 0,
    /// Its code.
    Code = 1,
}

/// Where a request to type a login into another program's window has got to: see
/// `nw_snapshot_typing_stage`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTypingStage {
    /// There is no request.
    None = 0,
    /// The vault is locked, and the request waits for it to be opened.
    Unlock = 1,
    /// The user says which login they mean.
    Choose = 2,
    /// The master password is asked for, for the login that was chosen.
    Password = 3,
    /// The login is there to be typed, one thing at a time: see
    /// `nw_snapshot_typing_field_count` and `nw_app_take_typing`.
    Fields = 4,
    /// Nothing typed would reach the window.
    Unreachable = 5,
}

/// Why the user is asked which login they mean, if for a reason of the window's own: see
/// `nw_snapshot_typing_caution`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTypingCaution {
    /// For no reason of the window's.
    None = 0,
    /// The window is a web browser's, and what it shows is not known.
    Browser = 1,
}

/// What one of the things a login has to type is: see `nw_snapshot_typing_field_kind`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTypedField {
    /// The username.
    Username = 0,
    /// The password.
    Password = 1,
    /// The authenticator's code for the moment it is typed at.
    Code = 2,
    /// A field of the item's own, which goes by the name its owner gave it:
    /// `nw_snapshot_typing_field_label`.
    Custom = 3,
}

/// What a signature the SSH agent was asked for is wanted for, as far as the request says.
/// It is what a well-behaved `ssh` or `git` is doing, read from what it sent, and no proof.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshUse {
    /// Nothing the agent recognises.
    Unknown = 0,
    /// Logging in to a server. `nw_snapshot_ssh_request_use_detail` is the account's name
    /// there.
    Login = 1,
    /// Signing a commit or a tag, for git.
    Git = 2,
    /// Signing something else. `nw_snapshot_ssh_request_use_detail` is what kind of thing,
    /// as whoever asked named it.
    Signature = 3,
}

/// A part of what points `ssh` at the SSH agent: see `nw_app_ssh_setup`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshSetup {
    /// Where the agent listens: the path of a socket, or on Windows the name of a pipe.
    Address = 0,
    /// A line for a shell that makes every program started from it use the agent.
    Shell = 1,
    /// Lines for `~/.ssh/config` that make `ssh` use the agent for every server.
    Config = 2,
}

/// A part of what makes `ssh` use one key of the vault for one server: see
/// `nw_app_ssh_host_setup`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshHostSetup {
    /// A name for the file the public key goes in, in `~/.ssh`.
    FileName = 0,
    /// What goes in that file: the public key, on a line of its own.
    PublicKey = 1,
    /// Lines for `~/.ssh/config`, in which `example.com` stands for the server.
    Config = 2,
    /// The folder those lines look for the file in: what `~/.ssh` comes to for the person
    /// who runs this. A shell that asks where to save the file starts there, if the folder
    /// is there. Null where the system does not say where their own folder is.
    Folder = 3,
}

/// How a shell is to put the waiting request to use an SSH key to the user just now: see
/// `nw_snapshot_ssh_question`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwSshQuestion {
    /// Not at all: nothing is waiting, or what waits wants only an open vault.
    None = 0,
    /// By having the device vouch for the user, with a fingerprint for one, and saying how
    /// that went with `nw_app_device_answered`, whichever way it went.
    Device = 1,
    /// In words, with the answer given to `nw_app_answer_ssh_request`.
    Words = 2,
}

/// How it went when a shell asked the device to vouch for the user: see
/// `nw_app_device_answered`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwDeviceAnswer {
    /// The device vouched for them, and gave the secret it keeps for that.
    Proved = 0,
    /// The user called it off.
    Declined = 1,
    /// It was tried, and did not work.
    Failed = 2,
    /// It was not tried: the device can give no proof just now.
    Unavailable = 3,
}

/// What is wanted of the selected item: something it has and what is to be done with that,
/// or something to be done to the item itself. A shell says it with `nw_app_ready_for` and
/// does it when the core says it can be had. Those that are of one thing among several go
/// with the position of that thing among the item's.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwWanted {
    /// The value of one of its fields shown.
    ShowField = 0,
    /// The value of one of its fields copied.
    CopyField = 1,
    /// One of the passwords it had before shown.
    ShowPastPassword = 2,
    /// One of the passwords it had before copied.
    CopyPastPassword = 3,
    /// One of the files attached to it saved somewhere.
    SaveAttachment = 4,
    /// One of the files attached to it taken off it.
    RemoveAttachment = 5,
    /// The editor, which shows every secret the item has.
    Editor = 6,
    /// The item moved to the trash.
    Trash = 7,
    /// The item deleted for good.
    Delete = 8,
}

/// What the core can make in place of the value of a field that is being edited: see
/// `nw_draft_field_makes`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwMakes {
    /// Nothing.
    Nothing = 0,
    /// A password, as the settings say one is made: `nw_app_draft_generate_password`.
    Password = 1,
    /// An SSH key, with what follows from it: `nw_app_draft_generate_ssh_key`.
    SshKey = 2,
}

/// What the core is asking the user about before it does it, because it cannot be taken
/// back: see `nw_snapshot_confirm`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwConfirm {
    /// Nothing is being asked about.
    None = 0,
    /// Logging out, which removes the account's data from this machine.
    LogOut = 1,
    /// Deleting the selected item for good.
    DeleteItem = 2,
    /// Deleting the selected Send.
    DeleteSend = 3,
    /// Taking a file off the selected item.
    RemoveAttachment = 4,
    /// Deleting a folder. What is in it stays in the vault, in no folder.
    DeleteFolder = 5,
    /// Closing the editor, which loses what was changed in it and not saved.
    DiscardEdits = 6,
}

/// Something the user is to be told: see `nw_snapshot_notice`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwNotice {
    /// There is nothing to tell.
    None = 0,
    /// The settings file had been changed by something other than this program, which was
    /// found out when the vault was unlocked. Nothing of it was kept: every setting is back
    /// to how it starts out.
    SettingsReset = 1,
}

/// Whether the master password is being asked for again, for the selected item: see
/// `nw_snapshot_password_ask`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwPasswordAsk {
    /// It is not being asked for.
    None = 0,
    /// It is: the shell asks the user for it.
    Wanted = 1,
    /// It is, again: what was given last was not the master password, and the shell says
    /// so where it asks.
    Wrong = 2,
    /// What was given is being checked, and there is nothing to ask until it has been.
    Checking = 3,
}

/// Which of the vault's items the list shows.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwScope {
    /// Everything that is not in the trash.
    All = 0,
    /// The favourites.
    Favorites = 1,
    /// What is in the trash.
    Trash = 2,
    /// The items of one kind. Which kind is said next to it.
    Kind = 3,
    /// The items in one folder. Which folder is said next to it.
    Folder = 4,
    /// The items that are in no folder.
    NoFolder = 5,
    /// The account's Sends: what has been shared by a link. They are listed, shown and
    /// edited through the same functions as items, and say what they are by their kind.
    Sends = 6,
    /// The items in one of an organisation's collections. Which collection is said next to
    /// it, by its id.
    Collection = 7,
}

/// What the editor is open on.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwEditing {
    /// The editor is not open.
    None = 0,
    /// The selected item.
    Item = 1,
    /// An item that does not exist yet.
    NewItem = 2,
}

/// Why the last command failed.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwProblem {
    /// It did not fail.
    None = 0,
    /// No account is logged in.
    NotLoggedIn = 1,
    /// The vault is locked.
    Locked = 2,
    /// The server rejected the email address and master password.
    InvalidCredentials = 3,
    /// The master password did not unlock the vault.
    WrongPassword = 4,
    /// A two-step login code is needed.
    TwoFactorRequired = 5,
    /// The code the server emailed to verify this device is needed.
    DeviceVerificationRequired = 6,
    /// The server ended the session; the user has to log in again.
    SessionExpired = 7,
    /// No such item.
    NotFound = 8,
    /// More than one item matched.
    Ambiguous = 9,
    /// The item has no such field.
    NoSuchField = 10,
    /// The server could not be reached.
    Network = 11,
    /// The server answered with an error.
    Server = 12,
    /// The account or the data uses something this client does not support.
    Unsupported = 13,
    /// What was entered makes no sense, such as an empty email address.
    InvalidInput = 14,
    /// Something went wrong in this program or on this machine.
    Internal = 15,
    /// The server did not accept the two-step login code or the device verification code.
    InvalidCode = 16,
    /// The item asks for the master password again before it gives anything, and none
    /// was given.
    PasswordRequired = 17,
}

/// What the server wants before it completes a login.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwChallenge {
    /// Nothing.
    None = 0,
    /// A two-step login code. See `nw_snapshot_two_factor_count`.
    TwoFactor = 1,
    /// The code the server emailed because it has not seen this device before.
    DeviceVerification = 2,
}

/// A way of proving a second factor at login. The numbers are the Bitwarden protocol's, and
/// are what `nw_app_answer_two_factor` takes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwTwoFactorProvider {
    /// A code from an authenticator app.
    Authenticator = 0,
    /// A code sent by email. Ask for it with `nw_app_request_email_code`.
    Email = 1,
    /// Duo. Not supported.
    Duo = 2,
    /// A one-time password from a YubiKey.
    Yubikey = 3,
    /// Duo, set up by an organisation. Not supported.
    OrganizationDuo = 6,
    /// A passkey or security key. Not supported.
    WebAuthn = 7,
    /// A provider this client does not know.
    Other = 255,
}

/// What kind of item this is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwItemKind {
    /// A username and password.
    Login = 0,
    /// Free text.
    SecureNote = 1,
    /// A payment card.
    Card = 2,
    /// Personal details.
    Identity = 3,
    /// An SSH key pair.
    SshKey = 4,
    /// A kind this client does not know.
    Other = 5,
    /// Not an item of the vault but a Send, of some text.
    TextSend = 6,
    /// A Send of a file.
    FileSend = 7,
    /// A Send of a kind this client does not know.
    OtherSend = 8,
}

/// What a field of an item is. A shell picks its own label for each of these; only a custom
/// field has a label of its own, from `nw_snapshot_detail_field_label`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum NwFieldRole {
    Username = 0,
    Password = 1,
    /// An authenticator code. Revealing it gives the current code.
    Totp = 2,
    Uri = 3,
    Notes = 4,
    CardholderName = 5,
    CardBrand = 6,
    CardNumber = 7,
    CardExpiryMonth = 8,
    CardExpiryYear = 9,
    CardSecurityCode = 10,
    IdentityTitle = 11,
    IdentityFirstName = 12,
    IdentityMiddleName = 13,
    IdentityLastName = 14,
    IdentityUsername = 15,
    IdentityCompany = 16,
    IdentitySsn = 17,
    IdentityPassportNumber = 18,
    IdentityLicenseNumber = 19,
    IdentityEmail = 20,
    IdentityPhone = 21,
    IdentityAddress1 = 22,
    IdentityAddress2 = 23,
    IdentityAddress3 = 24,
    IdentityCity = 25,
    IdentityState = 26,
    IdentityPostalCode = 27,
    IdentityCountry = 28,
    SshPublicKey = 29,
    SshFingerprint = 30,
    SshPrivateKey = 31,
    /// A field the user defined.
    Custom = 32,
    /// A field the user defined that is a checkbox. Its value is `true` or `false`.
    CustomBoolean = 33,
    /// The text a Send shares. Concealed if it was shared to be shown only on request;
    /// `nw_app_draft_set_concealed` says which, where it is edited.
    SendText = 34,
    /// The file a Send shares: its name. While a new Send is edited, the value to set is the
    /// path of the file the user chose.
    SendFile = 35,
    /// The link a Send is opened with. Always concealed: `nw_app_reveal` gives the link.
    SendLink = 36,
    /// When a Send is deleted: where it is shown, in seconds since 1970. Where it is edited
    /// it is one of a few lengths of time from now, in seconds, and no value means to
    /// leave it as it is.
    SendDeletion = 37,
    /// When a Send stops working, the same way. Where it is edited, `never` is a choice.
    SendExpiration = 38,
    /// How many times a Send has been opened.
    SendAccessCount = 39,
    /// How many times a Send can be opened at most.
    SendMaxAccessCount = 40,
    /// Shown, as `true`, for a Send that needs a password. Edited as the password to give
    /// a Send that has none.
    SendPassword = 41,
    /// Whether a Send keeps its owner's email address to itself: `true` or `false`.
    SendHideEmail = 42,
    /// Whether a Send has been switched off: `true` or `false`.
    SendDisabled = 43,
    /// A field the user defined that stands for one of the item's own, such as its
    /// username. Its value is the number the protocol knows that field by, which
    /// `nw_linked_field_role` turns into the field.
    CustomLinked = 44,
}

/// Something a shell offers the user to do, which cannot always be done: a menu item that is
/// greyed out at times, a button that an item has or has not. `nw_snapshot_can` says whether
/// one can be done now, and `nw_snapshot_offers` whether what is selected has it to do at
/// all. A shell asks, and works none of it out for itself.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwCommand {
    /// Fetch the vault again.
    Sync = 0,
    /// Lock the vault.
    Lock = 1,
    /// Log out.
    LogOut = 2,
    /// Search the list.
    Find = 3,
    /// Look in another place: `nw_app_set_scope` and its like.
    ChoosePlace = 4,
    /// Make an item.
    NewItem = 5,
    /// Make a folder.
    NewFolder = 6,
    /// Make a Send.
    NewSend = 7,
    /// Rename the folder that is being looked in.
    RenameFolder = 8,
    /// Delete the folder that is being looked in.
    DeleteFolder = 9,
    /// Edit what is selected.
    Edit = 10,
    /// Save what is in the editor.
    Save = 11,
    /// Mark the selected item as a favourite, or no longer.
    ToggleFavorite = 12,
    /// Attach a file to the selected item.
    AttachFile = 13,
    /// Move the selected item to the trash.
    MoveToTrash = 14,
    /// Take the selected item out of the trash.
    Restore = 15,
    /// Delete what is selected for good: an item in the trash, or a Send.
    Delete = 16,
    /// Copy the link of the selected Send.
    CopySendLink = 17,
    /// Take the password off the selected Send.
    RemoveSendPassword = 18,
    /// Copy the selected item's username.
    CopyUsername = 19,
    /// Copy the selected item's password.
    CopyPassword = 20,
    /// Copy the selected item's verification code.
    CopyCode = 21,
    /// Save one of the selected item's attached files.
    SaveAttachment = 22,
    /// Take one of the selected item's attached files off it.
    RemoveAttachment = 23,
    /// Get what sets `ssh` up to use the selected item's key: `nw_app_ssh_host_setup`.
    SetUpSsh = 24,
    /// Change a setting with `nw_app_set_setting`, or stop the vault from being unlocked
    /// with the device. Only while the vault is open: a shell has its settings there to
    /// be chosen while this can be done, and at no other time. The library refuses the
    /// change either way.
    ChangeSettings = 25,
}

/// What the value of a field of the selected item is, so that a shell knows how to put it.
/// A value is always handed over as text; this says what the text is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwValueKind {
    /// Text, shown as it is.
    Text = 0,
    /// A yes or a no: the text is `true` or `false`.
    YesOrNo = 1,
    /// A moment: the text is seconds since the epoch.
    Moment = 2,
    /// A number of times.
    Count = 3,
    /// A month of the year, by its number from 1 to 12.
    Month = 4,
    /// Another of the item's own fields, which this one stands for, by that one's number:
    /// `nw_linked_role` says which it is.
    StandsFor = 5,
}

/// What a character of a password is, for a shell that shows the kinds apart.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwCharacterKind {
    /// A letter, of any alphabet, or a space.
    Letter = 0,
    /// A digit.
    Digit = 1,
    /// Anything else: punctuation and symbols.
    Other = 2,
}

/// How one of a login's addresses is compared with the address of a page, when a login is
/// looked for to fill in: see `nw_filler_candidates`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwUriMatch {
    /// However the user has said addresses are matched when nothing else is said.
    Default = 0,
    /// The registrable domain is the same.
    Domain = 1,
    /// The host and the port are the same.
    Host = 2,
    /// The page's address begins with this one.
    StartsWith = 3,
    /// The addresses are the same.
    Exact = 4,
    /// This is a regular expression that the page's address matches.
    RegularExpression = 5,
    /// Never.
    Never = 6,
}
