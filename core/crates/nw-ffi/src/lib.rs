//! The C ABI of the nativewarden core.
//!
//! This is the only crate that contains `extern "C"` items. It builds the static library that
//! every GUI shell links. Its public surface is mirrored in the committed header
//! `core/include/nativewarden.h`, which `tests/header.rs` keeps current.
//!
//! It adds no behaviour of its own: every function here is a translation of the presentation
//! layer in `nw_core::App` into types C can express.
//!
//! # The contract
//!
//! - **One app per process.** `nw_app_new` opens the core and starts its background threads;
//!   `nw_app_free` stops them, and after it returns the shell is not called again.
//! - **Commands never block.** A function such as `nw_app_login` returns at once. What it
//!   leads to arrives later, as a change to the state.
//! - **State is read from snapshots.** `nw_app_snapshot` returns an immutable picture of
//!   everything a shell draws. Its accessors are cheap and can be called from any thread. Every
//!   string an accessor returns belongs to the snapshot and is valid until
//!   `nw_snapshot_free`.
//! - **Changes are announced, not delivered.** When the state changes, `on_change` is called,
//!   through `dispatch` if one was given, so that it runs on the shell's own thread. The shell
//!   then takes a new snapshot. Several changes may be announced by one call.
//! - **Snapshots hold no secrets.** A concealed field has no value in a snapshot.
//!   `nw_app_reveal` returns one when the user asks, as a string the shell frees with
//!   `nw_string_free`.
//! - **An item is edited in the core.** `nw_app_edit_selected` and `nw_app_new_item` open an
//!   editor, and the snapshot says that it is open. What is in it, the draft, holds the item's
//!   secrets and so is not in the snapshot: `nw_app_draft` returns a copy, to build the
//!   editor's controls from, and to build them again whenever `nw_snapshot_draft_revision`
//!   has gone up. What the user types is passed on with the `nw_app_draft_set_*` functions,
//!   and the snapshot says whether there is anything to save.
//! - **Nothing here unwinds into C.** A null pointer, an index out of range or text that is not
//!   UTF-8 gets a null or zero answer, never a crash.
//! - **Strings are UTF-8 and NUL-terminated**, in both directions.

use std::{
    ffi::{CStr, CString, c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError},
    thread::{self, ThreadId},
    time::Duration,
};

use nw_agent::ServeError;
use nw_core::{
    Activity, App, Challenge, CharacterKind, Command, Control, Core, DeviceAnswer, Draft,
    DraftField, DraftGroup, DraftPart, Editing, ErrorCode, FieldGroup, FieldRole, ItemKind, Paths,
    PlaceSection, Scope, Screen, SendKind, ServerUrls, Setting, SettingKind, SshQuestion, SshUse,
    StatusLine, TwoFactorProvider, UriMatch, ValueKind, View, Wanted, keep_house, linked_role,
};
use zeroize::Zeroize;

mod fill;
#[cfg(test)]
mod tests;

pub use fill::*;

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// The app: the core, its background threads, and the state a shell draws.
pub struct NwApp {
    app: Arc<App>,
    /// The core under the app, for what is asked of it directly.
    core: Arc<Core>,
    /// What listens for whatever fills logins in, once the shell has said where.
    fills: Mutex<Option<tokio::task::JoinHandle<()>>>,
    hooks: Arc<Hooks>,
    /// Dropped last, which is what stops the background work.
    runtime: Option<tokio::runtime::Runtime>,
}

/// An immutable picture of the state. See the accessors named `nw_snapshot_*`.
pub struct NwSnapshot {
    view: Arc<View>,
    email: Option<CString>,
    server: Option<CString>,
    problem: Option<CString>,
    search: CString,
    /// The folder the list shows, when it shows one.
    scope_folder: Option<CString>,
    /// The collection the list shows, when it shows one, by its id.
    scope_collection: Option<CString>,
    places: Vec<PlaceText>,
    items: Vec<RowText>,
    detail: Option<DetailText>,
    ssh_request: Option<SshRequestText>,
    /// The name of the item the master password is being asked for again.
    password_ask_item: Option<CString>,
}

/// The texts of a request to use an SSH key.
struct SshRequestText {
    item_id: CString,
    key_name: CString,
    fingerprint: CString,
    /// The name of the account to log in to, or of what kind of thing is signed.
    use_detail: Option<CString>,
    process: Option<CString>,
    parent: Option<CString>,
}

struct PlaceText {
    /// The folder the place is, if it is one.
    folder: Option<CString>,
    /// The id of the collection the place is, if it is one, and the collection's name.
    collection: Option<CString>,
    name: Option<CString>,
}

struct RowText {
    id: CString,
    name: CString,
    subtitle: CString,
    icon: Option<CString>,
}

struct DetailText {
    id: CString,
    name: CString,
    folder: Option<CString>,
    organization: Option<CString>,
    icon: Option<CString>,
    /// For each field, its label and its value.
    fields: Vec<(CString, Option<CString>)>,
    /// For each field, what a browser is to open for it, if anything.
    opens: Vec<Option<CString>>,
    /// The names of the attached files.
    attachments: Vec<CString>,
    /// For each attached file, the name to save it under, if its name gives one.
    save_names: Vec<Option<CString>>,
    /// The names of the collections the item is in.
    collections: Vec<CString>,
}

/// A copy of the item being edited, secrets included. See the accessors named `nw_draft_*`.
pub struct NwDraft {
    draft: Draft,
    name: CString,
    folder: Option<CString>,
    /// For each field, its label and its value. A value may be a secret.
    fields: Vec<(CString, SecretText)>,
    /// For each field, what it can be, if it is one of a few things.
    choices: Vec<Vec<CString>>,
    folders: Vec<CString>,
    /// The groups the fields are edited in.
    groups: Vec<DraftGroup>,
}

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

/// Something of the selected item that a shell is about to show, copy or change: see
/// `nw_app_ready_for`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwWanted {
    /// The value of one of its fields.
    Field = 0,
    /// One of the passwords it had before.
    PastPassword = 1,
    /// One of the files attached to it.
    Attachment = 2,
    /// The editor, which shows every secret the item has.
    Editor = 3,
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
}

/// The command a shell named by its number, if there is one with that number.
fn command_of(command: u32) -> Option<Command> {
    [
        (NwCommand::Sync, Command::Sync),
        (NwCommand::Lock, Command::Lock),
        (NwCommand::LogOut, Command::LogOut),
        (NwCommand::Find, Command::Find),
        (NwCommand::ChoosePlace, Command::ChoosePlace),
        (NwCommand::NewItem, Command::NewItem),
        (NwCommand::NewFolder, Command::NewFolder),
        (NwCommand::NewSend, Command::NewSend),
        (NwCommand::RenameFolder, Command::RenameFolder),
        (NwCommand::DeleteFolder, Command::DeleteFolder),
        (NwCommand::Edit, Command::Edit),
        (NwCommand::Save, Command::Save),
        (NwCommand::ToggleFavorite, Command::ToggleFavorite),
        (NwCommand::AttachFile, Command::AttachFile),
        (NwCommand::MoveToTrash, Command::MoveToTrash),
        (NwCommand::Restore, Command::Restore),
        (NwCommand::Delete, Command::Delete),
        (NwCommand::CopySendLink, Command::CopySendLink),
        (NwCommand::RemoveSendPassword, Command::RemoveSendPassword),
        (NwCommand::CopyUsername, Command::CopyUsername),
        (NwCommand::CopyPassword, Command::CopyPassword),
        (NwCommand::CopyCode, Command::CopyCode),
        (NwCommand::SaveAttachment, Command::SaveAttachment),
        (NwCommand::RemoveAttachment, Command::RemoveAttachment),
        (NwCommand::SetUpSsh, Command::SetUpSsh),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == command).then_some(named))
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

// ---------------------------------------------------------------------------------------------
// Lifetime
// ---------------------------------------------------------------------------------------------

/// Returns the version of the core as a NUL-terminated UTF-8 string.
///
/// The string is owned by the library and stays valid for the lifetime of the process. The caller
/// must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_version() -> *const c_char {
    static VERSION: LazyLock<CString> = LazyLock::new(|| text(nw_core::VERSION));
    VERSION.as_ptr()
}

/// Returns the address of Bitwarden's own hosted service, which is where a login goes unless
/// the user names another server. A shell offers it as the default.
///
/// The string is owned by the library and stays valid for the lifetime of the process. The caller
/// must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_default_server() -> *const c_char {
    static SERVER: LazyLock<CString> = LazyLock::new(|| text(ServerUrls::DEFAULT));
    SERVER.as_ptr()
}

/// Whether logging in to `server` would send the login across a network unencrypted: the
/// address is plain HTTP and names another machine. A shell warns before it lets that happen.
///
/// Null, and an address that makes no sense, give false; logging in to one fails by itself.
///
/// # Safety
///
/// `server` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_server_is_unencrypted(server: *const c_char) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `server` is null or a NUL-terminated string.
        unsafe { str_from(server) }
            .and_then(|server| ServerUrls::from_base(server).ok())
            .is_some_and(|urls| urls.is_unencrypted())
    })
}

/// Creates the app.
///
/// Returns null on failure, and then, if `error` is not null, stores a message there that the
/// caller frees with `nw_string_free`. `options` may be null for the defaults: the usual data
/// directory, no agent, and no notifications.
///
/// # Safety
///
/// `options`, if not null, must point to a valid `NwAppOptions` whose `data_dir` is null or a
/// NUL-terminated string. `error`, if not null, must point to writable storage for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new(
    options: *const NwAppOptions,
    error: *mut *mut c_char,
) -> *mut NwApp {
    let created = guard(Err("the core panicked while starting".to_owned()), || {
        // SAFETY: the caller promises `options` is null or valid.
        let options = unsafe { options.as_ref() };
        // SAFETY: the caller promises `data_dir` is null or a NUL-terminated string.
        let data_dir = options.and_then(|options| unsafe { str_from(options.data_dir) });
        let paths = match data_dir {
            Some(dir) => Paths::in_dir(dir),
            None => Paths::from_env().map_err(|error| error.to_string())?,
        };
        // The app holds the vault's keys while it is open. A crash is not to write them
        // to a core file.
        nw_agent::keep_memory_out_of_core_files();
        let core = Arc::new(Core::open(paths).map_err(|error| error.to_string())?);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nativewarden")
            .enable_all()
            .build()
            .map_err(|error| format!("cannot start the core's threads: {error}"))?;

        let hooks = Arc::new(Hooks {
            on_change: options.and_then(|options| options.on_change),
            dispatch: options.and_then(|options| options.dispatch),
            context: options.map_or(ptr::null_mut(), |options| options.context),
            calls: Mutex::default(),
            returned: Condvar::new(),
        });
        let app = App::new(core.clone(), runtime.handle().clone(), {
            let hooks = hooks.clone();
            move || hooks.changed()
        });
        if options.is_some_and(|options| options.host_agent) {
            runtime.spawn(host_agent(core.clone()));
        } else {
            runtime.spawn(keep_house(core.clone()));
        }
        Ok(NwApp {
            app,
            core,
            fills: Mutex::default(),
            hooks,
            runtime: Some(runtime),
        })
    });
    match created {
        Ok(app) => Box::into_raw(Box::new(app)),
        Err(message) => {
            if !error.is_null() {
                // SAFETY: the caller promises `error` points to writable storage.
                unsafe { *error = text(&message).into_raw() };
            }
            ptr::null_mut()
        }
    }
}

/// Stops the app and frees it. Null is ignored.
///
/// Once this returns, neither `on_change` nor `dispatch` is called again, so the shell may then
/// let go of what `context` points to. It does not wait for work in progress, only for a call
/// to one of those two that another thread is in the middle of. It may be called from any
/// thread, and from inside `on_change`. Snapshots taken earlier stay valid.
///
/// # Safety
///
/// `app` must be null or a pointer from `nw_app_new` that has not been freed, and must not be
/// used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_free(app: *mut NwApp) {
    guard((), || {
        if app.is_null() {
            return;
        }
        // SAFETY: the caller promises `app` came from `nw_app_new` and is not used again.
        let mut app = unsafe { Box::from_raw(app) };
        app.hooks.close();
        if let Some(runtime) = app.runtime.take() {
            // Dropping a runtime waits for its threads, and this may be the shell's own thread.
            runtime.shutdown_background();
        }
    });
}

/// Frees a string that one of this library's functions returned for the caller to free:
/// each such function says so. Null is ignored.
///
/// Some of those strings are secrets: a field that was revealed, a password that was
/// generated, a code. So the string is written over before it is freed. A shell frees it as
/// soon as it has what it needs from it, and looks after its own copy.
///
/// # Safety
///
/// `string` must be null or a pointer returned by such a function, not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_string_free(string: *mut c_char) {
    guard((), || {
        if !string.is_null() {
            // SAFETY: the caller promises the pointer came from `CString::into_raw` here.
            let mut bytes = unsafe { CString::from_raw(string) }.into_bytes();
            bytes.zeroize();
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Commands. None of these block; each leads to a change of state.
// ---------------------------------------------------------------------------------------------

/// Whether a login can be completed with a two-step method: one of `NwTwoFactorProvider`.
/// It can with the ones where a code is typed. The others need a browser or a hardware
/// protocol, and are among what `nw_snapshot_two_factor_provider` lists only for an account
/// that has no method this client can use, so that a shell can say why the login goes no
/// further.
#[unsafe(no_mangle)]
pub extern "C" fn nw_two_factor_can_complete(provider: u32) -> bool {
    TwoFactorProvider::from_wire_id(provider).is_supported()
}

/// Starts logging in. The outcome is `NW_SCREEN_UNLOCKED`, a challenge, or a problem.
///
/// A server whose address is plain HTTP and is not this machine, which is what
/// `nw_server_is_unencrypted` says of an address, is logged in to only if
/// `allow_unencrypted` is true: the user has been told that the login would cross the
/// network unencrypted and has said that this is meant. Otherwise the outcome is a problem.
///
/// # Safety
///
/// `app` must be null or valid; the strings must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_login(
    app: *const NwApp,
    server: *const c_char,
    email: *const c_char,
    password: *const c_char,
    allow_unencrypted: bool,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), server, email, password) = (
            unsafe { app_of(app) },
            unsafe { str_from(server) },
            unsafe { str_from(email) },
            unsafe { str_from(password) },
        ) else {
            return;
        };
        app.login(
            server.unwrap_or_default(),
            email.unwrap_or_default(),
            password.unwrap_or_default(),
            allow_unencrypted,
        );
    });
}

/// Answers a two-step login challenge. `provider` is an `NwTwoFactorProvider` value.
///
/// # Safety
///
/// `app` must be null or valid; `code` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_two_factor(
    app: *const NwApp,
    provider: u32,
    code: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(code)) = (unsafe { app_of(app) }, unsafe { str_from(code) }) {
            app.answer_two_factor(TwoFactorProvider::from_wire_id(provider), code);
        }
    });
}

/// Asks the server to email a two-step login code, once the user has chosen email as the method.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_request_email_code(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.request_email_code());
}

/// Answers a new-device challenge with the code the server emailed.
///
/// # Safety
///
/// `app` must be null or valid; `code` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_device_verification(app: *const NwApp, code: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(code)) = (unsafe { app_of(app) }, unsafe { str_from(code) }) {
            app.answer_device_verification(code);
        }
    });
}

/// Abandons a login that is waiting for a code.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_cancel_login(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.cancel_login());
}

/// Starts unlocking the vault with the master password.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_unlock(app: *const NwApp, password: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(password)) = (unsafe { app_of(app) }, unsafe { str_from(password) })
        {
            app.unlock(password);
        }
    });
}

/// Sets the vault up to be unlocked with this device instead of the master password, as
/// with Touch ID on a Mac.
///
/// `secret` is `secret_length` bytes, at least thirty-two, that only the device can
/// produce and only once its owner has proved to be there. The user key is kept on disk,
/// wrapped under a key made from them; the secret itself is kept nowhere, and the shell
/// forgets it once this returns. `handle` is `handle_length` bytes of whatever the shell
/// needs in order to have the same secret made again, kept as they are and handed back by
/// `nw_app_device_unlock_handle`. The vault has to be open, and `password` has to be the
/// master password, which the shell asks for there and then: this decides who can open the
/// vault from now on, and its being open is not proof of who is sitting at it. Checking the
/// password takes as long as unlocking does and is done in the background. Afterwards
/// `nw_snapshot_device_unlock` says that it is set up, or there is a problem:
/// `NW_PROBLEM_WRONG_PASSWORD` if that is what it was.
///
/// # Safety
///
/// `app` must be null or valid; `secret` and `handle` must each be null or point to as many
/// readable bytes as the length next to it says; `password` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_enable_device_unlock(
    app: *const NwApp,
    secret: *const u8,
    secret_length: usize,
    handle: *const u8,
    handle_length: usize,
    password: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), secret, handle, password) = (
            unsafe { app_of(app) },
            unsafe { bytes_from(secret, secret_length) },
            unsafe { bytes_from(handle, handle_length) },
            unsafe { str_from(password) },
        ) else {
            return;
        };
        if let (Some(secret), Some(handle), Some(password)) = (secret, handle, password) {
            app.enable_device_unlock(secret, handle, password);
        }
    });
}

/// Stops the vault from being unlocked with this device, and removes what was kept for it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_disable_device_unlock(app: *const NwApp) {
    with_app(app, |app| app.disable_device_unlock());
}

/// Returns what the shell gave to be kept when unlocking with this device was set up, and
/// stores how many bytes that is in `length`. Null if it is not set up. The caller frees the
/// result with `nw_bytes_free`, passing the same length.
///
/// # Safety
///
/// `app` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_device_unlock_handle(
    app: *const NwApp,
    length: *mut usize,
) -> *mut u8 {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        if length.is_null() {
            return ptr::null_mut();
        }
        let Some(handle) = app.device_unlock_handle() else {
            return ptr::null_mut();
        };
        let bytes: Box<[u8]> = handle.into_boxed_slice();
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { *length = bytes.len() };
        Box::into_raw(bytes).cast()
    })
}

/// Unlocks the vault with the secret the device has produced again: the same bytes that
/// were given to `nw_app_enable_device_unlock`. Unlike `nw_app_unlock` there is no key to
/// derive, so this is done when it returns: the screen is the open vault, or there is a
/// problem. A secret that is not the right one opens nothing.
///
/// # Safety
///
/// `app` must be null or valid; `secret` must be null or point to `secret_length` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_unlock_with_device(
    app: *const NwApp,
    secret: *const u8,
    secret_length: usize,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises `secret` is null or points to that many bytes.
        if let Some(secret) = unsafe { bytes_from(secret, secret_length) } {
            app.unlock_with_device(secret);
        }
    });
}

/// Says how it went when the device was asked to vouch for the user, because
/// `nw_snapshot_ssh_question` said to or because the user asked for it on the lock screen.
/// `answer` is one of `NwDeviceAnswer`. `request` is the request to use an SSH key that the
/// asking was for, the one the user was told the proof is for, or 0 if it was for none.
/// `secret` is what the device gave with a proof, and is not looked at for the other answers.
///
/// What the answer comes to is the core's to say, and a shell does nothing more about it. A
/// proof opens the vault if it is locked, as `nw_app_unlock_with_device` does, and is the
/// yes to the request where a proof will do for one. Calling it off is the no to a request
/// it was asked for alone, with the vault open. Where no proof came of it, the question is
/// put in words once the vault is open, which `nw_snapshot_ssh_question` then says.
///
/// # Safety
///
/// `app` must be null or valid; `secret` must be null or point to `secret_length` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_device_answered(
    app: *const NwApp,
    request: u64,
    answer: u32,
    secret: *const u8,
    secret_length: usize,
) {
    with_app(app, |app| {
        let about = (request != 0).then_some(request);
        let answer = if answer == NwDeviceAnswer::Proved as u32 {
            // SAFETY: the caller promises `secret` is null or points to that many bytes.
            match unsafe { bytes_from(secret, secret_length) } {
                Some(secret) => DeviceAnswer::Proved(secret),
                // A proof with nothing to show for it is none.
                None => DeviceAnswer::Failed,
            }
        } else if answer == NwDeviceAnswer::Declined as u32 {
            DeviceAnswer::Declined
        } else if answer == NwDeviceAnswer::Failed as u32 {
            DeviceAnswer::Failed
        } else if answer == NwDeviceAnswer::Unavailable as u32 {
            DeviceAnswer::Unavailable
        } else {
            return;
        };
        app.device_answered(about, answer);
    });
}

/// Returns what was handed over for the clipboard since `nw_snapshot_clipboard_asked` last
/// went up, which the core then keeps no longer. A shell puts it on the clipboard as it puts
/// its own secrets there: marked as one, taken off again after a while, and kept to this
/// machine. Null if nothing is waiting. The caller frees the result with `nw_string_free`,
/// promptly.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_for_clipboard(app: *const NwApp) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        match unsafe { app_of(app) }.and_then(|app| app.take_for_clipboard()) {
            Some(secret) => SecretText::from(String::clone(&secret)).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Locks the vault.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_lock(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.lock());
}

/// Says that the machine has been left: it is going to sleep, its screen was locked, or the
/// person's session was switched away from. A shell calls this whenever it sees one of
/// those, and decides nothing itself: the core locks the vault if
/// `NW_SETTING_LOCK_WHEN_AWAY` says to.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_note_away(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.note_away());
}

/// Logs out and removes the account's data from this machine.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_logout(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.logout());
}

/// Starts downloading the vault again.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_sync(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.sync());
}

/// Filters the item list to what contains `text` in its name, username or address. Null or an
/// empty string shows everything.
///
/// # Safety
///
/// `app` must be null or valid; `text` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_search(app: *const NwApp, text: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_search(unsafe { str_from(text) }.unwrap_or_default());
        }
    });
}

/// Selects the item to show in detail, by id. Null selects none.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_select(app: *const NwApp, item_id: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.select(unsafe { str_from(item_id) });
        }
    });
}

/// Chooses which of the vault's items the list shows. `scope` is one of the `NwScope`
/// values that need nothing said next to them: everything, the favourites, the trash, or
/// what is in no folder. Anything else is ignored, and so is the call while the editor is
/// open. Nothing stays selected that is not in the scope.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope(app: *const NwApp, scope: u32) {
    with_app(app, |app| {
        if let Some(scope) = scope_of(scope) {
            app.set_scope(scope);
        }
    });
}

/// Makes the list show the items of one kind. `kind` is an `NwItemKind` value other than
/// `NW_ITEM_KIND_OTHER`; anything else is ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_kind(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if let Some(kind) = kind_of(kind) {
            app.set_scope(Scope::Kind(kind));
        }
    });
}

/// Makes the list show the items in the folder with this name. If there is no such folder
/// the list goes back to showing everything.
///
/// # Safety
///
/// `app` must be null or valid; `folder` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_folder(app: *const NwApp, folder: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `folder` is null or NUL-terminated.
        if let Some(folder) = unsafe { str_from(folder) } {
            app.set_scope(Scope::Folder(folder.to_owned()));
        }
    });
}

/// Makes the list show the items in the collection with this id, which is what
/// `nw_snapshot_place_collection` gives. If there is no such collection the list goes back
/// to showing everything.
///
/// # Safety
///
/// `app` must be null or valid; `collection` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_collection(app: *const NwApp, collection: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `collection` is null or NUL-terminated.
        if let Some(collection) = unsafe { str_from(collection) } {
            app.set_scope(Scope::Collection(collection.to_owned()));
        }
    });
}

/// What a setting is. `setting` is an `NwSetting` value; anything else gives zero.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting(app: *const NwApp, setting: u32) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .map_or(0, |(app, setting)| app.setting(setting).0)
    })
}

/// How many values a shell offers for a setting: the usual ones, in the order to offer
/// them, and whatever it is set to if that is none of them.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting_choice_count(app: *const NwApp, setting: u32) -> usize {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .map_or(0, |(app, setting)| app.setting(setting).1.len())
    })
}

/// One of the values a shell offers for a setting. Zero if out of range, which is also a
/// value: ask `nw_app_setting_choice_count` first.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting_choice(
    app: *const NwApp,
    setting: u32,
    index: usize,
) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .and_then(|(app, setting)| app.setting(setting).1.get(index).copied())
            .unwrap_or(0)
    })
}

/// Changes a setting, at once and for good: it is written to `settings.json`, and
/// `nw_snapshot_settings_revision` goes up. `setting` is an `NwSetting` value; anything else
/// is ignored. If it cannot be written, that is a problem.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_setting(app: *const NwApp, setting: u32, value: u64) {
    with_app(app, |app| {
        if let Some(setting) = setting_of(setting) {
            app.set_setting(setting, value);
        }
    });
}

/// Says that something of the selected item is wanted, one of `NwWanted`, and returns whether
/// it can be had now. `field` is the position of the field among the item's, where a field
/// is what is wanted, and is not looked at otherwise.
///
/// A shell asks this before it shows, copies or opens anything of an item, whatever it is:
/// which of those an item keeps back, the core says. False means that the item asks for the
/// master password first. The core then asks for it, which the snapshot shows with
/// `nw_snapshot_password_ask`, and the shell does what was wanted once that is
/// `NW_PASSWORD_ASK_NONE` again and `nw_snapshot_detail_needs_password` is false for the same
/// item. If the ask ends any other way, what was wanted is dropped.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ready_for(app: *const NwApp, wanted: u32, field: usize) -> bool {
    guard(false, || {
        let wanted = if wanted == NwWanted::Field as u32 {
            Wanted::Field(field)
        } else if wanted == NwWanted::PastPassword as u32 {
            Wanted::PastPassword
        } else if wanted == NwWanted::Attachment as u32 {
            Wanted::Attachment
        } else if wanted == NwWanted::Editor as u32 {
            Wanted::Editor
        } else {
            return false;
        };
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.ready_for(wanted))
    })
}

/// Checks the master password that the user gave when `nw_snapshot_password_ask` said to ask
/// for it. The activity is `NW_ACTIVITY_VERIFYING` while it is checked, which takes as long
/// as unlocking, and the ask is `NW_PASSWORD_ASK_CHECKING`. Right, the ask is over and the
/// item no longer needs the password, until another is selected or the vault is locked.
/// Wrong, the ask is `NW_PASSWORD_ASK_WRONG`, and that is not a problem.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_confirm_password(app: *const NwApp, password: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `password` is null or NUL-terminated.
        if let Some(password) = unsafe { str_from(password) } {
            app.confirm_password(password);
        }
    });
}

/// Ends the asking for the master password without one: the user would not give it. What
/// was wanted of the item is not had.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_decline_password(app: *const NwApp) {
    with_app(app, |app| app.decline_password());
}

/// Returns one of the passwords an item had before, by its position among them. Null if
/// there is no such item or password, the vault is locked, or the item still needs the
/// master password. The caller frees the result with `nw_string_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_past_password(
    app: *const NwApp,
    item_id: *const c_char,
    index: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.past_password(item_id, index) {
            Ok(password) => SecretText::from(password).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Which of an item's own fields a custom field stands for, when its role is
/// `NW_FIELD_ROLE_CUSTOM_LINKED`: its value, and each of its choices where it is edited, is
/// a number, and this is the field with that number. `NW_FIELD_ROLE_CUSTOM` for a number
/// this library has no field for.
#[unsafe(no_mangle)]
pub extern "C" fn nw_linked_field_role(linked_id: u32) -> NwFieldRole {
    guard(NwFieldRole::Custom, || {
        linked_role(linked_id).map_or(NwFieldRole::Custom, field_role)
    })
}

/// Makes a folder with this name. A name that another folder has is refused, with a problem.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_create_folder(app: *const NwApp, name: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `name` is null or NUL-terminated.
        if let Some(name) = unsafe { str_from(name) } {
            app.create_folder(name);
        }
    });
}

/// Gives the folder called `name` another name. A list that was showing the folder goes on
/// showing it.
///
/// # Safety
///
/// `app` must be null or valid; `name` and `new_name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_rename_folder(
    app: *const NwApp,
    name: *const c_char,
    new_name: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises both are null or NUL-terminated.
        if let (Some(name), Some(new_name)) =
            (unsafe { str_from(name) }, unsafe { str_from(new_name) })
        {
            app.rename_folder(name, new_name);
        }
    });
}

/// Deletes the folder called `name`. What was in it stays in the vault, in no folder.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_delete_folder(app: *const NwApp, name: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `name` is null or NUL-terminated.
        if let Some(name) = unsafe { str_from(name) } {
            app.delete_folder(name);
        }
    });
}

/// Fetches one of the selected item's attached files, by its position among them, decrypts
/// it and writes it to the file at `path`, replacing what is there: the shell has asked the
/// user where to put it. While it is being fetched the activity is
/// `NW_ACTIVITY_DOWNLOADING`; a failure is a problem.
///
/// # Safety
///
/// `app` must be null or valid; `path` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save_attachment(
    app: *const NwApp,
    attachment: usize,
    path: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises `path` is null or NUL-terminated.
        if let Some(path) = unsafe { str_from(path) } {
            app.save_attachment(attachment, std::path::Path::new(path));
        }
    });
}

/// Attaches the file at `path`, which has to be its full path, to the selected item, under
/// the file's own name. The file is encrypted before any of it leaves. While it is on its
/// way the activity is `NW_ACTIVITY_SAVING`; afterwards the item's detail lists it, or there
/// is a problem.
///
/// # Safety
///
/// `app` must be null or valid; `path` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_attach_file(app: *const NwApp, path: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `path` is null or NUL-terminated.
        if let Some(path) = unsafe { str_from(path) } {
            app.attach_file(std::path::Path::new(path));
        }
    });
}

/// Takes one of the selected item's attached files off it, for good, by its position among
/// them. The shell has asked the user first. The activity is `NW_ACTIVITY_SAVING` meanwhile;
/// a failure is a problem.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_remove_attachment(app: *const NwApp, attachment: usize) {
    with_app(app, |app| app.remove_attachment(attachment));
}

/// Returns the icon of a website, by the host that `nw_snapshot_item_icon` or
/// `nw_snapshot_detail_icon` named, as the bytes of an image file: a PNG, an ICO, or another
/// format a toolkit reads. Stores how many bytes there are in `length`.
///
/// This never waits. Null means there is no icon, or none yet: what is not known is found
/// out in the background, and if an icon turns up, `nw_snapshot_icons_revision` goes up and
/// the shell asks again for the ones it is showing. The caller frees the result with
/// `nw_bytes_free`, passing the same length.
///
/// # Safety
///
/// `app` must be null or valid; `host` must be null or NUL-terminated; `length` must be null
/// or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_icon(
    app: *const NwApp,
    host: *const c_char,
    length: *mut usize,
) -> *mut u8 {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(host)) = (unsafe { app_of(app) }, unsafe { str_from(host) }) else {
            return ptr::null_mut();
        };
        if length.is_null() {
            return ptr::null_mut();
        }
        let Some(icon) = app.icon(host).filter(|icon| !icon.is_empty()) else {
            return ptr::null_mut();
        };
        let bytes: Box<[u8]> = icon.as_slice().into();
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { *length = bytes.len() };
        Box::into_raw(bytes).cast()
    })
}

/// Frees bytes that this library returned, such as an icon. `length` is the length that was
/// returned with them. Null is ignored.
///
/// # Safety
///
/// `bytes` must be null or a pointer from this library that has not been freed, and `length`
/// the length it came with.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_bytes_free(bytes: *mut u8, length: usize) {
    guard((), || {
        if !bytes.is_null() {
            // SAFETY: the caller promises the pointer and the length came from here.
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(bytes, length)) });
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Changing the vault
// ---------------------------------------------------------------------------------------------

/// Marks the selected item as a favourite, or as no longer one.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_favorite(app: *const NwApp, favorite: bool) {
    with_app(app, |app| app.set_favorite(favorite));
}

/// Moves the selected item to the trash.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_trash_selected(app: *const NwApp) {
    with_app(app, |app| app.trash_selected());
}

/// Takes the selected item, which has to be in the trash, back out of it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_restore_selected(app: *const NwApp) {
    with_app(app, |app| app.restore_selected());
}

/// Deletes the selected item for good. Only an item in the trash can be deleted. A shell asks
/// the user before it calls this: there is no way back.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_delete_selected(app: *const NwApp) {
    with_app(app, |app| app.delete_selected());
}

/// Opens the editor on an item that does not exist yet. `kind` is an `NwItemKind` value
/// other than `NW_ITEM_KIND_OTHER`; anything else is ignored.
///
/// The item starts out where the list is looking: in the folder it shows, or as a favourite
/// among the favourites. From the trash, or from among the items of another kind, the list
/// goes back to showing everything. An SSH key item starts with a newly made key.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new_item(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if let Some(kind) = kind_of(kind) {
            app.new_item(kind);
        }
    });
}

/// Opens the editor on the selected item.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_edit_selected(app: *const NwApp) {
    with_app(app, |app| app.edit_selected());
}

/// Starts saving the item being edited. When it has been saved, the editor closes and the
/// item is the selected one. If it cannot be saved, the editor stays open and the snapshot
/// has the problem.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save(app: *const NwApp) {
    with_app(app, |app| app.save());
}

/// Closes the editor and forgets what was in it. A shell asks the user first if
/// `nw_snapshot_draft_changed` says something would be lost.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_cancel_edit(app: *const NwApp) {
    with_app(app, |app| app.cancel_edit());
}

/// Sets the name of the item being edited.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_name(app: *const NwApp, name: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_name(unsafe { str_from(name) }.unwrap_or_default());
        }
    });
}

/// Sets the value of a field of the item being edited, by the field's position in the draft.
///
/// # Safety
///
/// `app` must be null or valid; `value` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_value(
    app: *const NwApp,
    field: usize,
    value: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_value(field, unsafe { str_from(value) }.unwrap_or_default());
        }
    });
}

/// Sets the name of a custom field of the item being edited. Other fields have no name of
/// their own, and are left alone.
///
/// # Safety
///
/// `app` must be null or valid; `label` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_label(
    app: *const NwApp,
    field: usize,
    label: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_label(field, unsafe { str_from(label) }.unwrap_or_default());
        }
    });
}

/// Says whether the value of a custom field of the item being edited is to be concealed.
/// This changes how the field is to be drawn, so the draft's revision goes up.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_concealed(
    app: *const NwApp,
    field: usize,
    concealed: bool,
) {
    with_app(app, |app| app.set_draft_concealed(field, concealed));
}

/// Opens the editor on a Send that does not exist yet. `kind` is `NW_ITEM_KIND_TEXT_SEND`
/// or `NW_ITEM_KIND_FILE_SEND`; anything else is ignored. The list goes to the Sends.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new_send(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if kind == NwItemKind::TextSend as u32 {
            app.new_send(SendKind::Text);
        } else if kind == NwItemKind::FileSend as u32 {
            app.new_send(SendKind::File);
        }
    });
}

/// Takes the password off the selected Send, so that its link alone opens it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_remove_send_password(app: *const NwApp) {
    with_app(app, |app| app.remove_send_password());
}

/// Says whether the item being edited is to ask for the master password again before its
/// secrets are shown.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_reprompt(app: *const NwApp, reprompt: bool) {
    with_app(app, |app| app.set_draft_reprompt(reprompt));
}

/// Says how an address of the login being edited is matched. `matching` is an `NwUriMatch`
/// value; anything else is ignored, and so is a field that is not an address.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_matching(app: *const NwApp, field: usize, matching: u32) {
    with_app(app, |app| {
        if let Some(matching) = matching_of(matching) {
            app.set_draft_matching(field, matching);
        }
    });
}

/// Replaces the key of the SSH key item being edited with a newly made one. The draft has to
/// be fetched again afterwards, which `nw_snapshot_draft_revision` says.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_generate_ssh_key(app: *const NwApp) {
    with_app(app, |app| app.generate_draft_ssh_key());
}

/// Adds an empty field to the item being edited, after the last one of its kind. `role` is an
/// `NwFieldRole` value for which `nw_draft_can_add` says yes; anything else is ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_add_field(app: *const NwApp, role: u32) {
    with_app(app, |app| {
        if let Some(role) = addable_role(role) {
            app.add_draft_field(role);
        }
    });
}

/// Takes a field of the item being edited away, if `nw_draft_field_can_remove` says it can
/// go. The fields after it move up by one.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_remove_field(app: *const NwApp, field: usize) {
    with_app(app, |app| app.remove_draft_field(field));
}

/// Puts the item being edited into the folder with this name, which has to be one the draft
/// lists, or into none if `folder` is null.
///
/// # Safety
///
/// `app` must be null or valid; `folder` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_folder(app: *const NwApp, folder: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_folder(unsafe { str_from(folder) });
        }
    });
}

/// Says whether the item being edited is a favourite.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_favorite(app: *const NwApp, favorite: bool) {
    with_app(app, |app| app.set_draft_favorite(favorite));
}

/// Replaces the password of the login being edited with a newly generated one. The draft's
/// revision goes up, since the shell did not type it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_generate_password(app: *const NwApp) {
    with_app(app, |app| app.generate_draft_password());
}

/// How many seconds a secret may stay on the clipboard after a shell copied it there, or
/// zero if it is to be left. A shell that copies a secret takes it off again after this long,
/// if it is still what is on the clipboard. The number is the user's setting and does not
/// change while the app runs.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_clear_clipboard_seconds(app: *const NwApp) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.map_or(0, |app| {
            u32::try_from(app.clear_clipboard_secs()).unwrap_or(u32::MAX)
        })
    })
}

// ---------------------------------------------------------------------------------------------
// The item being edited
// ---------------------------------------------------------------------------------------------

/// Returns a copy of the item being edited, as it stands, or null if the editor is not open.
/// It holds the item's secrets: the caller reads what it needs and frees it with
/// `nw_draft_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft(app: *const NwApp) -> *mut NwDraft {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(draft) = unsafe { app_of(app) }.and_then(|app| app.draft()) else {
            return ptr::null_mut();
        };
        Box::into_raw(Box::new(NwDraft {
            name: text(&draft.name),
            folder: draft.folder.as_deref().map(text),
            fields: draft
                .fields
                .iter()
                .map(|field| (text(&field.label), SecretText::from(field.value.clone())))
                .collect(),
            choices: draft
                .fields
                .iter()
                .map(|field| field.choices.iter().map(|choice| text(choice)).collect())
                .collect(),
            folders: draft.folders.iter().map(|folder| text(folder)).collect(),
            groups: draft.groups(),
            draft,
        }))
    })
}

/// Frees a draft, and with it every string its accessors returned. Null is ignored. The
/// values in it, which include the item's secrets, are written over first.
///
/// # Safety
///
/// `draft` must be null or a pointer from `nw_app_draft` that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_free(draft: *mut NwDraft) {
    guard((), || {
        if !draft.is_null() {
            // SAFETY: the caller promises the pointer came from `nw_app_draft`.
            let mut draft = unsafe { Box::from_raw(draft) };
            for field in &mut draft.draft.fields {
                field.value.zeroize();
            }
        }
    });
}

/// What kind of item is being edited.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_kind(draft: *const NwDraft) -> NwItemKind {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwItemKind::Other, |draft| {
            kind_number(draft.draft.kind, draft.draft.send)
        })
    }
}

/// The name of the item being edited. Null only if `draft` is null.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_name(draft: *const NwDraft) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, ptr::null(), |draft| draft.name.as_ptr()) }
}

/// The name of the folder the item being edited is in, or null if it is in none.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder(draft: *const NwDraft) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, ptr::null(), |draft| optional(&draft.folder)) }
}

/// Whether the item being edited is a favourite.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_favorite(draft: *const NwDraft) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.favorite) }
}

/// Whether the item being edited asks for the master password again before its secrets are
/// shown.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_reprompt(draft: *const NwDraft) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.reprompt) }
}

/// How many folders there are to choose from.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.folders.len()) }
}

/// The name of one of the folders there are to choose from, or null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder_name(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .folders
                .get(index)
                .map_or(ptr::null(), |folder| folder.as_ptr())
        })
    }
}

/// Whether a field of this kind can be added to the item being edited: an address to a
/// login, a custom field to anything. `role` is an `NwFieldRole` value.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_can_add(draft: *const NwDraft, role: u32) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            addable_role(role).is_some_and(|role| draft.draft.can_add(role))
        })
    }
}

/// How many fields the item being edited has. They are in the order to show them, and a
/// field with no value is among them all the same, to be given one.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.fields.len()) }
}

/// What a field of the item being edited is. For `NW_FIELD_ROLE_TOTP` the value is the key
/// that codes are made from, not a code.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_role(draft: *const NwDraft, index: usize) -> NwFieldRole {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldRole::Custom, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwFieldRole::Custom, |field| field_role(field.role))
        })
    }
}

/// A custom field's own name. An empty string for the other fields; null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_label(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .fields
                .get(index)
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// A field's value as it stands, secret or not. Null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_value(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .fields
                .get(index)
                .map_or(ptr::null(), |(_, value)| value.as_ptr())
        })
    }
}

/// Whether a field's value is one to conceal while it is typed.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_concealed(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.concealed)
        })
    }
}

/// Whether a field can be taken away again with `nw_app_draft_remove_field`: an address or a
/// custom field. The others can only be emptied.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_can_remove(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.can_remove(index)) }
}

/// How an address of the item being edited is matched: for a field whose role is
/// `NW_FIELD_ROLE_URI`.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_matching(
    draft: *const NwDraft,
    index: usize,
) -> NwUriMatch {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwUriMatch::Default, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwUriMatch::Default, |field| matching_number(field.matching))
        })
    }
}

/// How many things a field of the item being edited can be, for a field that is one of a
/// few: a card's brand, the month it expires in, a person's title. Zero for a field that
/// takes any text. A shell offers these and nothing, and passes the one chosen to
/// `nw_app_draft_set_value`, which ignores anything else.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_choice_count(draft: *const NwDraft, index: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft.choices.get(index).map_or(0, Vec::len)
        })
    }
}

/// One of the things a field of the item being edited can be. Null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_choice(
    draft: *const NwDraft,
    index: usize,
    choice: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .choices
                .get(index)
                .and_then(|choices| choices.get(choice))
                .map_or(ptr::null(), |choice| choice.as_ptr())
        })
    }
}

/// Whether a field of the item being edited follows from another and is only shown: the
/// public key and the fingerprint of an SSH key, which follow from the private key.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_fixed(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.fixed)
        })
    }
}

/// How many groups the fields of the item being edited are edited in. A shell shows them in
/// order, each under its heading, and does not work out for itself what goes with what: a
/// group may be there with no field in it yet, for the first one to be added to.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.groups.len()) }
}

/// The heading of one of those groups.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group(draft: *const NwDraft, group: usize) -> NwFieldGroup {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldGroup::Main, |draft| {
            draft
                .groups
                .get(group)
                .map_or(NwFieldGroup::Main, |found| field_group(found.group))
        })
    }
}

/// How many fields one of those groups has.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_field_count(draft: *const NwDraft, group: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft
                .groups
                .get(group)
                .map_or(0, |found| found.fields.len())
        })
    }
}

/// Where one of the fields of a group is among the fields of the item being edited: the
/// position that the `nw_draft_field_*` functions take. `SIZE_MAX` if there is no such
/// field.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_field(
    draft: *const NwDraft,
    group: usize,
    index: usize,
) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, usize::MAX, |draft| {
            draft
                .groups
                .get(group)
                .and_then(|found| found.fields.get(index))
                .copied()
                .unwrap_or(usize::MAX)
        })
    }
}

/// Whether another field can be added to one of those groups, and its fields taken away
/// again: an address to the websites, a field of the user's own to the custom fields.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_adds(draft: *const NwDraft, group: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft.groups.get(group).is_some_and(|found| found.adds)
        })
    }
}

/// What a field of the item being edited is edited with. A shell makes the control this
/// says, and does not work one out from what the field is.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_control(draft: *const NwDraft, index: usize) -> NwControl {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwControl::Text, |draft| {
            match draft.draft.fields.get(index).map(DraftField::control) {
                Some(Control::Secret) => NwControl::Secret,
                Some(Control::Lines) => NwControl::Lines,
                Some(Control::SecretLines) => NwControl::SecretLines,
                Some(Control::Choice) => NwControl::Choice,
                Some(Control::YesOrNo) => NwControl::YesOrNo,
                Some(Control::File) => NwControl::File,
                Some(Control::Shown) => NwControl::Shown,
                Some(Control::Text) | None => NwControl::Text,
            }
        })
    }
}

/// The heading a field of the item being edited goes under.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_group(draft: *const NwDraft, index: usize) -> NwFieldGroup {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldGroup::Main, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwFieldGroup::Main, |field| field_group(field.role.group()))
        })
    }
}

/// Whether a field of the item being edited that is one of a few things has to be one of
/// them. Where it does not, a shell offers nothing as a choice too.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_required(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.required)
        })
    }
}

/// Whether a field of the item being edited has a name of its own, which is edited along
/// with its value: the fields the user added.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_named(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft.draft.fields.get(index).is_some_and(DraftField::named)
        })
    }
}

/// Whether it is for the user to say if a field's value is concealed, with
/// `nw_app_draft_set_concealed`: a custom field that is text, and the text a Send shares.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_conceals(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(DraftField::conceals)
        })
    }
}

/// Whether values like a field's are typed or compared character by character, and so read
/// better with every character as wide as the next.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_fixed_width(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.role.fixed_width())
        })
    }
}

/// Whether what is being edited has something besides its fields: `part` is one of
/// `NwDraftPart`. An item of the vault has all of them, and a Send none. A shell shows a
/// control for each one there is.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_has(draft: *const NwDraft, part: u32) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            let part = if part == NwDraftPart::Folder as u32 {
                DraftPart::Folder
            } else if part == NwDraftPart::Favorite as u32 {
                DraftPart::Favorite
            } else if part == NwDraftPart::Reprompt as u32 {
                DraftPart::Reprompt
            } else {
                return false;
            };
            draft.draft.has(part)
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Secrets, on request
// ---------------------------------------------------------------------------------------------

/// Returns the value of one field of an item, by the field's position in the item's detail.
/// This is how a concealed value is shown or copied. For an authenticator field the result is
/// the current code.
///
/// Returns null if there is no such item or field, or the vault is locked. The caller frees the
/// result with `nw_string_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_reveal(
    app: *const NwApp,
    item_id: *const c_char,
    field: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.reveal(item_id, field) {
            Ok(value) => SecretText::from(value).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Returns the current authenticator code of a login, and stores in `seconds_left`, if it is not
/// null, how many seconds the code stays valid, and in `period`, if it is not null, how many
/// seconds a code lasts in all. A shell calls this again when the time is up.
/// Unlike `nw_app_reveal`, it does not count as use of the vault, so showing a code does not
/// keep an unattended vault from locking itself.
///
/// Returns null if the item has no authenticator key or the vault is locked. The caller frees
/// the result with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated; `seconds_left` and
/// `period` must each be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_totp(
    app: *const NwApp,
    item_id: *const c_char,
    seconds_left: *mut u32,
    period: *mut u32,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.totp(item_id) {
            Ok(code) => {
                if !seconds_left.is_null() {
                    // SAFETY: the caller promises `seconds_left` is writable.
                    unsafe { *seconds_left = u32::try_from(code.seconds_left).unwrap_or(u32::MAX) };
                }
                if !period.is_null() {
                    // SAFETY: the caller promises `period` is writable.
                    unsafe { *period = u32::try_from(code.period).unwrap_or(u32::MAX) };
                }
                SecretText::from(code.code).into_raw()
            }
            Err(_) => ptr::null_mut(),
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------------------------

/// Takes a snapshot of the current state. The caller frees it with `nw_snapshot_free`.
/// Returns null only if `app` is null.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_snapshot(app: *const NwApp) -> *mut NwSnapshot {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        let view = app.view();
        let snapshot = NwSnapshot {
            email: view.account.as_ref().map(|account| text(&account.email)),
            server: view.account.as_ref().map(|account| text(&account.server)),
            problem: view.problem.as_ref().map(|problem| text(&problem.message)),
            search: text(&view.search),
            scope_folder: folder_of(&view.scope),
            scope_collection: collection_of(&view.scope),
            places: view
                .places
                .iter()
                .map(|place| PlaceText {
                    folder: folder_of(&place.scope),
                    collection: collection_of(&place.scope),
                    name: collection_of(&place.scope).map(|_| text(&place.name)),
                })
                .collect(),
            items: view
                .items
                .iter()
                .map(|row| RowText {
                    id: text(&row.id),
                    name: text(&row.name),
                    subtitle: text(&row.subtitle),
                    icon: row.icon.as_deref().map(text),
                })
                .collect(),
            detail: view.detail.as_ref().map(|detail| DetailText {
                id: text(&detail.id),
                name: text(&detail.name),
                folder: detail.folder.as_deref().map(text),
                organization: detail.organization.as_deref().map(text),
                icon: detail.icon.as_deref().map(text),
                fields: detail
                    .fields
                    .iter()
                    .map(|field| (text(&field.label), field.value.as_deref().map(text)))
                    .collect(),
                opens: detail
                    .fields
                    .iter()
                    .map(|field| field.opens.as_deref().map(text))
                    .collect(),
                attachments: detail
                    .attachments
                    .iter()
                    .map(|attachment| text(&attachment.file_name))
                    .collect(),
                save_names: detail
                    .attachments
                    .iter()
                    .map(|attachment| nw_core::save_name(&attachment.file_name).map(text))
                    .collect(),
                collections: detail.collections.iter().map(|name| text(name)).collect(),
            }),
            ssh_request: view.ssh_request.as_ref().map(|request| SshRequestText {
                item_id: text(&request.item_id),
                key_name: text(&request.key_name),
                fingerprint: text(&request.fingerprint),
                use_detail: match &request.purpose {
                    SshUse::Login { user } => Some(text(user)),
                    SshUse::Signature { namespace } => Some(text(namespace)),
                    SshUse::Git | SshUse::Unknown => None,
                },
                process: request.peer.process.as_deref().map(text),
                parent: request.peer.parent.as_deref().map(text),
            }),
            password_ask_item: view.password_ask.as_ref().map(|ask| text(&ask.item_name)),
            view,
        };
        Box::into_raw(Box::new(snapshot))
    })
}

/// Frees a snapshot, and with it every string its accessors returned. Null is ignored.
///
/// # Safety
///
/// `snapshot` must be null or a pointer from `nw_app_snapshot` that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_free(snapshot: *mut NwSnapshot) {
    guard((), || {
        if !snapshot.is_null() {
            // SAFETY: the caller promises the pointer came from `nw_app_snapshot`.
            drop(unsafe { Box::from_raw(snapshot) });
        }
    });
}

/// A number that goes up whenever anything in the state changes.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.revision) }
}

/// Which screen to show.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_screen(snapshot: *const NwSnapshot) -> NwScreen {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScreen::LoggedOut, |snapshot| {
            match snapshot.view.screen {
                Screen::LoggedOut => NwScreen::LoggedOut,
                Screen::Locked => NwScreen::Locked,
                Screen::Unlocked => NwScreen::Unlocked,
            }
        })
    }
}

/// What the app is busy with.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_activity(snapshot: *const NwSnapshot) -> NwActivity {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwActivity::Idle, |snapshot| {
            match snapshot.view.activity {
                Activity::Idle => NwActivity::Idle,
                Activity::LoggingIn => NwActivity::LoggingIn,
                Activity::Unlocking => NwActivity::Unlocking,
                Activity::Syncing => NwActivity::Syncing,
                Activity::Saving => NwActivity::Saving,
                Activity::Downloading => NwActivity::Downloading,
                Activity::Verifying => NwActivity::Verifying,
            }
        })
    }
}

/// Why the last command failed, or `NW_PROBLEM_NONE`. It lasts until the next command.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem(snapshot: *const NwSnapshot) -> NwProblem {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwProblem::None, |snapshot| {
            snapshot
                .view
                .problem
                .as_ref()
                .map_or(NwProblem::None, |problem| problem_code(problem.code))
        })
    }
}

/// A sentence describing the problem, or null if there is none.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem_message(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.problem)
        })
    }
}

/// What the core has to add to the kind of problem, where it says more than the kind does:
/// what the server answered, which address made no sense. A shell has its own sentence for
/// each kind and shows this under it. Null if there is no problem, or it is of a kind that
/// is its own explanation.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem_detail(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            let says_more = snapshot
                .view
                .problem
                .as_ref()
                .is_some_and(|problem| problem.detail().is_some());
            if says_more {
                optional(&snapshot.problem)
            } else {
                ptr::null()
            }
        })
    }
}

/// Which of the things there are to say about the vault as a whole goes in the one line a
/// shell has for that. The shell has the words; which it is to say, it reads here.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_status(snapshot: *const NwSnapshot) -> NwStatusLine {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwStatusLine::Nothing, |snapshot| {
            match snapshot.view.status {
                StatusLine::Nothing => NwStatusLine::Nothing,
                StatusLine::Busy => NwStatusLine::Busy,
                StatusLine::Problem => NwStatusLine::Problem,
                StatusLine::Synced => NwStatusLine::Synced,
            }
        })
    }
}

/// What the server wants before it completes the login under way.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_challenge(snapshot: *const NwSnapshot) -> NwChallenge {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwChallenge::None, |snapshot| {
            match &snapshot.view.challenge {
                None => NwChallenge::None,
                Some(Challenge::TwoFactor(_)) => NwChallenge::TwoFactor,
                Some(Challenge::DeviceVerification) => NwChallenge::DeviceVerification,
            }
        })
    }
}

/// How many two-step login methods the account offers, when that is the challenge.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| providers(snapshot).len()) }
}

/// One of the two-step login methods the account offers.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_provider(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwTwoFactorProvider {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTwoFactorProvider::Other, |snapshot| {
            providers(snapshot)
                .get(index)
                .map_or(NwTwoFactorProvider::Other, |provider| match provider {
                    TwoFactorProvider::Authenticator => NwTwoFactorProvider::Authenticator,
                    TwoFactorProvider::Email => NwTwoFactorProvider::Email,
                    TwoFactorProvider::Duo => NwTwoFactorProvider::Duo,
                    TwoFactorProvider::Yubikey => NwTwoFactorProvider::Yubikey,
                    TwoFactorProvider::OrganizationDuo => NwTwoFactorProvider::OrganizationDuo,
                    TwoFactorProvider::WebAuthn => NwTwoFactorProvider::WebAuthn,
                    TwoFactorProvider::Other(_) => NwTwoFactorProvider::Other,
                })
        })
    }
}

/// The email address of the account that is logged in, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_email(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| optional(&snapshot.email)) }
}

/// The server of the account that is logged in, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_server(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| optional(&snapshot.server)) }
}

/// When the vault was last downloaded, in seconds since 1970, or -1 if never.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_last_sync(snapshot: *const NwSnapshot) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            snapshot
                .view
                .last_sync
                .and_then(|when| i64::try_from(when).ok())
                .unwrap_or(-1)
        })
    }
}

/// The text the item list is filtered by. Never null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_search(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| snapshot.search.as_ptr()) }
}

/// Which of the vault's items the list shows. For `NW_SCOPE_KIND` the kind is
/// `nw_snapshot_scope_kind`, and for `NW_SCOPE_FOLDER` the folder is
/// `nw_snapshot_scope_folder`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope(snapshot: *const NwSnapshot) -> NwScope {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScope::All, |snapshot| {
            scope_number(&snapshot.view.scope)
        })
    }
}

/// The kind of item the list shows, when the scope is `NW_SCOPE_KIND`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_kind(snapshot: *const NwSnapshot) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            scope_kind(&snapshot.view.scope)
        })
    }
}

/// The name of the folder the list shows, when the scope is `NW_SCOPE_FOLDER`. Null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_folder(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.scope_folder)
        })
    }
}

/// A number that goes up whenever the places change: which there are, or how many items one
/// has. A shell can leave its sidebar alone while this stays the same.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_places_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.places_revision) }
}

/// How many places there are to look in, for a sidebar: everything and the favourites, each
/// kind of item, each folder and what is in none, and the trash, in that order. None while
/// the vault is not open.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.places.len()) }
}

/// What choosing a place shows. A place is the one being shown if this, and the kind or the
/// folder that goes with it, are what the snapshot says the scope is.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_scope(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwScope {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScope::All, |snapshot| {
            snapshot
                .view
                .places
                .get(index)
                .map_or(NwScope::All, |place| scope_number(&place.scope))
        })
    }
}

/// The part of the list of places that a place is in. Places of one part follow one
/// another, and a shell puts a heading of its own over each part that wants one.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_section(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwPlaceSection {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(
            snapshot,
            NwPlaceSection::Everything,
            |snapshot| match snapshot
                .view
                .places
                .get(index)
                .map(|place| place.scope.section())
            {
                Some(PlaceSection::Kinds) => NwPlaceSection::Kinds,
                Some(PlaceSection::Folders) => NwPlaceSection::Folders,
                Some(PlaceSection::Collections) => NwPlaceSection::Collections,
                Some(PlaceSection::Apart) => NwPlaceSection::Apart,
                Some(PlaceSection::Everything) | None => NwPlaceSection::Everything,
            },
        )
    }
}

/// The kind of item a place shows, if its scope is `NW_SCOPE_KIND`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            snapshot
                .view
                .places
                .get(index)
                .map_or(NwItemKind::Other, |place| scope_kind(&place.scope))
        })
    }
}

/// The name of the folder a place is, if its scope is `NW_SCOPE_FOLDER`. Null otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_folder(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .places
                .get(index)
                .map_or(ptr::null(), |place| optional(&place.folder))
        })
    }
}

/// The id of the collection a place is, if its scope is `NW_SCOPE_COLLECTION`: what
/// `nw_app_set_scope_collection` takes. Null otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_collection(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .places
                .get(index)
                .map_or(ptr::null(), |place| optional(&place.collection))
        })
    }
}

/// The name of the collection a place is. Null for any other place, which a shell names
/// itself. Two organisations can each have a collection of the same name, which is why one
/// is chosen by its id. A `/` in a name nests the collection under another, by convention.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .places
                .get(index)
                .map_or(ptr::null(), |place| optional(&place.name))
        })
    }
}

/// The id of the collection the list shows, when the scope is `NW_SCOPE_COLLECTION`. Null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_collection(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.scope_collection)
        })
    }
}

/// Whether the account's vault can be unlocked with this device instead of the master
/// password. A shell that finds this set offers it where it asks for the master password,
/// if the device is able to just now: the shell knows that, and this library does not.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_device_unlock(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.device_unlock) }
}

/// How often something that cannot do it itself has asked for the vault to be unlocked with
/// the device: what fills logins in, which is a client of this app and holds no keys. A
/// shell that sees this go up while the vault is locked, and that can have the device prove
/// its owner is there, does so as it does on its own lock screen, and unlocks the vault
/// with `nw_app_unlock_with_device`. It need not show a window for it.
///
/// # Safety
///
/// `snapshot` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_device_unlock_asked(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.device_unlock_asked) }
}

/// How often something has handed over a secret for the clipboard: what fills logins in,
/// with the code that goes with a password it filled. A shell that sees this go up takes
/// what there is with `nw_app_take_for_clipboard`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_clipboard_asked(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.clipboard_asked) }
}

/// Makes a password as the settings say one is made: the `NW_SETTING_GENERATOR_` ones. For a
/// shell to show and to copy. It is kept nowhere, and the next call makes another.
///
/// Returns null only if something is badly wrong. The caller frees the result with
/// `nw_string_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_generate_password(app: *const NwApp) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        match app.generate_password() {
            Ok(password) => SecretText::from(password).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

// ---------------------------------------------------------------------------------------------
// The SSH agent
// ---------------------------------------------------------------------------------------------

/// The request to use one of the vault's SSH keys that is waiting for the user, by the
/// number it is answered with, or zero if none is waiting. If several are, this is the
/// oldest, and the next takes its place when it is answered.
///
/// While the vault is locked the request waits for that to change, and a shell says so where
/// it asks for the master password. Once the vault is open, and if
/// `nw_snapshot_ssh_request_needs_approval` says so, the shell asks whether the key may be
/// used and answers with `nw_app_answer_ssh_request`. A request also goes away by itself:
/// when the program that made it gives up, or when nobody has answered for two minutes.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .map_or(0, |request| request.id)
        })
    }
}

/// How the waiting request is to be put to the user just now, if at all. A shell asks the
/// way this says and no other: whether the device will do, how often it is asked and what
/// follows when no proof comes of it are all settled in the core.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_question(snapshot: *const NwSnapshot) -> NwSshQuestion {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwSshQuestion::None, |snapshot| {
            match snapshot.view.ssh_question {
                SshQuestion::None => NwSshQuestion::None,
                SshQuestion::Device => NwSshQuestion::Device,
                SshQuestion::Words => NwSshQuestion::Words,
            }
        })
    }
}

/// Whether the user is to say yes or no to the waiting request. If not, it waits only for
/// the vault to be unlocked and goes ahead when it is, and there is nothing to ask.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_needs_approval(
    snapshot: *const NwSnapshot,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.needs_approval)
        })
    }
}

/// Whether the yes to the waiting request has to be a yes to the question as the shell puts
/// it in words: who asks, what for, and the warning that goes with a request from another
/// machine. Where this is false, a shell that can have the device vouch for the person,
/// with a fingerprint for one, may take that for the yes, and so may unlocking the vault
/// that way while the request waits. Where it is true, neither is a yes: the shell asks,
/// and answers with what was said.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_in_words(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.in_words)
        })
    }
}

/// The id of the item whose key the waiting request is for. Null if none is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_item_id(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| Some(&request.item_id))
        })
    }
}

/// The name of the item whose key the waiting request is for. Null if none is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_key_name(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| Some(&request.key_name))
        })
    }
}

/// The fingerprint of the key the waiting request is for, as `ssh-keygen -l` prints it. Null
/// if none is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_fingerprint(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| Some(&request.fingerprint))
        })
    }
}

/// What the signature the waiting request asks for is wanted for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_use(snapshot: *const NwSnapshot) -> NwSshUse {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwSshUse::Unknown, |snapshot| {
            match snapshot
                .view
                .ssh_request
                .as_ref()
                .map(|request| &request.purpose)
            {
                Some(SshUse::Login { .. }) => NwSshUse::Login,
                Some(SshUse::Git) => NwSshUse::Git,
                Some(SshUse::Signature { .. }) => NwSshUse::Signature,
                Some(SshUse::Unknown) | None => NwSshUse::Unknown,
            }
        })
    }
}

/// What goes with `nw_snapshot_ssh_request_use`: for a login, the name of the account on
/// the server; for a signature, what kind of thing is signed. Null otherwise. It is text
/// out of the request, with nothing in it that is not for showing.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_use_detail(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| request.use_detail.as_ref())
        })
    }
}

/// The name of the program that made the waiting request: `ssh`, as a rule. Null if the
/// system did not say. It is a hint: a program can call itself what it likes.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_process(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| request.process.as_ref())
        })
    }
}

/// The name of the program that started the one that made the waiting request: `git`, a
/// shell, an editor. Null if the system did not say.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_parent(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| request.parent.as_ref())
        })
    }
}

/// Whether the waiting request comes from another machine, over a connection on which this
/// machine's `ssh` forwards the agent. Whoever is at the far end of such a connection can
/// ask for signatures, which is worth saying to the user before they allow one.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_forwarded(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.peer.forwarded)
        })
    }
}

/// Answers the waiting request that `nw_snapshot_ssh_request` gave this number for: the
/// key may be used, or may not. Yes is taken only while the vault is open, since before
/// that there is nothing to sign with. An answer to a request that is gone changes nothing.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_ssh_request(app: *const NwApp, request: u64, allow: bool) {
    with_app(app, |app| app.answer_ssh_request(request, allow));
}

/// One part of what points `ssh` at the SSH agent, for a shell to show and to copy from.
/// `part` is an `NwSshSetup` value. The lines are written for the platform the library was
/// built for, with a path that has a space in it quoted as each reader wants it.
///
/// Returns null for anything that is not a part. The caller frees the result with
/// `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ssh_setup(app: *const NwApp, part: u32) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        let setup = app.ssh_setup();
        let part = if part == NwSshSetup::Address as u32 {
            setup.address
        } else if part == NwSshSetup::Shell as u32 {
            setup.shell
        } else if part == NwSshSetup::Config as u32 {
            setup.config
        } else {
            return ptr::null_mut();
        };
        text(&part).into_raw()
    })
}

/// One part of what makes `ssh` use the key of one SSH key item, and no other, for one
/// server. `part` is an `NwSshHostSetup` value. `ssh` is told which key by a file that holds
/// the public half, which is no secret; the agent holds the private half.
///
/// Returns null if there is no such item, it has no public key, the vault is locked, or
/// `part` is not a part. The caller frees the result with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ssh_host_setup(
    app: *const NwApp,
    item_id: *const c_char,
    part: u32,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        let Ok(setup) = app.ssh_host_setup(item_id) else {
            return ptr::null_mut();
        };
        let part = if part == NwSshHostSetup::FileName as u32 {
            setup.file_name
        } else if part == NwSshHostSetup::PublicKey as u32 {
            setup.public_key
        } else if part == NwSshHostSetup::Config as u32 {
            setup.config
        } else {
            return ptr::null_mut();
        };
        text(&part).into_raw()
    })
}

/// A number that goes up whenever a setting has been changed with `nw_app_set_setting`. A
/// shell that keeps a setting to act on, such as how long a secret stays on the clipboard,
/// reads it again.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_settings_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.settings_revision) }
}

/// Whether the master password is being asked for again, for the selected item: after
/// `nw_app_ready_for` said that something of the item cannot be had before. While it is
/// `NW_PASSWORD_ASK_WANTED` or `NW_PASSWORD_ASK_WRONG`, a shell asks the user for the master
/// password and passes it to `nw_app_confirm_password`, or calls `nw_app_decline_password`
/// if none is given.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_password_ask(snapshot: *const NwSnapshot) -> NwPasswordAsk {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwPasswordAsk::None, |snapshot| {
            match &snapshot.view.password_ask {
                None => NwPasswordAsk::None,
                Some(ask) if ask.checking => NwPasswordAsk::Checking,
                Some(ask) if ask.wrong => NwPasswordAsk::Wrong,
                Some(_) => NwPasswordAsk::Wanted,
            }
        })
    }
}

/// The name of the item the master password is being asked for again. Null if it is not
/// being asked for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_password_ask_item(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.password_ask_item)
        })
    }
}

/// Whether the selected item asks for the master password before anything concealed in it
/// is shown, copied or edited, and has not been given it yet. Until it has,
/// `nw_app_reveal`, `nw_app_totp` and `nw_app_past_password` return null for it and
/// `nw_app_edit_selected` is refused. A shell does not work out from this when to ask for
/// the password: it asks `nw_app_ready_for` before it does any of those.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_needs_password(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .is_some_and(|detail| detail.needs_password)
        })
    }
}

/// How many collections the selected item is in.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_collection_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(0, |detail| detail.collections.len())
        })
    }
}

/// The name of one of the collections the selected item is in. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_collection_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.collections.get(index))
                .map_or(ptr::null(), |name| name.as_ptr())
        })
    }
}

/// How many passwords the selected item had before the one it has now. Each is fetched
/// with `nw_app_past_password`, newest first.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_past_password_count(
    snapshot: *const NwSnapshot,
) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .map_or(0, |detail| detail.password_history.len())
        })
    }
}

/// When one of the selected item's earlier passwords was replaced, in seconds since 1970,
/// or -1 if that was not recorded, or out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_past_password_date(
    snapshot: *const NwSnapshot,
    index: usize,
) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.password_history.get(index).copied())
                    .flatten(),
            )
        })
    }
}

/// How many items a place has, whatever is being searched for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_items(
    snapshot: *const NwSnapshot,
    index: usize,
) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .places
                .get(index)
                .map_or(0, |place| place.count)
        })
    }
}

/// A number that goes up whenever an icon has arrived that `nw_app_icon` did not have when
/// it was asked. A shell then asks again for the icons it is showing.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_icons_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.icons_revision) }
}

/// Whether the vault that is open is one this client changes. It is not for an account on
/// Bitwarden's newer encryption, which is read and not written: there a shell offers nothing
/// that would add an item or edit one. Moving an item to the trash and back, and deleting
/// one, are possible all the same.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_can_change(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.can_change) }
}

/// What the editor is open on, or `NW_EDITING_NONE`. While it is open the selection and the
/// scope stay as they are, and a shell shows the editor in place of the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_editing(snapshot: *const NwSnapshot) -> NwEditing {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwEditing::None, |snapshot| {
            match snapshot.view.editing {
                None => NwEditing::None,
                Some(Editing::Item) => NwEditing::Item,
                Some(Editing::NewItem) => NwEditing::NewItem,
            }
        })
    }
}

/// A number that goes up whenever the draft has to be fetched again with `nw_app_draft`:
/// when the editor opens, when a field is added or removed, and when the core itself sets a
/// value, as it does with a generated password. What a shell passes on of the user's typing
/// does not count, so that typing never rebuilds the editor under the user's hands.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.draft_revision) }
}

/// Whether the item being edited differs from what it was when the editor opened, which is
/// to say whether closing the editor would lose something.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_changed(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.draft_changed) }
}

/// Whether the item being edited can be saved: it has changed, and nothing in it is missing.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_can_save(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.draft_can_save) }
}

/// A number that goes up whenever the item list changes, so that a shell can leave its list
/// alone when it has not.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_items_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.items_revision) }
}

/// How many items match the search.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.items.len()) }
}

/// The id of an item in the list, which is what `nw_app_select` takes. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_id(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| row.id.as_ptr())
        })
    }
}

/// The name of an item in the list. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| row.name.as_ptr())
        })
    }
}

/// A second line for an item in the list: its username, or an empty string. Null if out of
/// range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_subtitle(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| row.subtitle.as_ptr())
        })
    }
}

/// The host whose icon stands for an item in the list, which is what `nw_app_icon` takes:
/// the website a login is for. Null for an item that has none, which a shell shows with a
/// picture of its kind, and for every item when the user has switched icons off.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_icon(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| optional(&row.icon))
        })
    }
}

/// What kind of item this is, for an icon.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            snapshot
                .view
                .items
                .get(index)
                .map_or(NwItemKind::Other, |row| kind_number(row.kind, row.send))
        })
    }
}

/// Whether an item in the list is marked as a favourite.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_favorite(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .items
                .get(index)
                .is_some_and(|row| row.favorite)
        })
    }
}

/// A number that goes up whenever the selected item or its contents change.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.detail_revision) }
}

/// Whether an item is selected. The accessors below describe it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_has_detail(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.detail.is_some()) }
}

/// The selected item's id, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_id(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| detail.id.as_ptr())
        })
    }
}

/// The selected item's name, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_name(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| detail.name.as_ptr())
        })
    }
}

/// What kind of item is selected.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_kind(snapshot: *const NwSnapshot) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .map_or(NwItemKind::Other, |detail| {
                    kind_number(detail.kind, detail.send)
                })
        })
    }
}

/// Whether the selected item is marked as a favourite.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_favorite(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .is_some_and(|detail| detail.favorite)
        })
    }
}

/// Whether the selected item is in the trash, where it can be restored or deleted and nothing
/// else.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_trashed(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .is_some_and(|detail| detail.trashed)
        })
    }
}

/// The name of the folder the selected item is in, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_folder(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| optional(&detail.folder))
        })
    }
}

/// The name of the organisation that owns the selected item, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_organization(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| optional(&detail.organization))
        })
    }
}

/// How many fields the selected item has. Only fields with a value are counted.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(0, |detail| detail.fields.len())
        })
    }
}

/// What a field of the selected item is.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_role(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwFieldRole {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwFieldRole::Custom, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwFieldRole::Custom, |field| field_role(field.role))
        })
    }
}

/// A custom field's own name. An empty string for the other fields; null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_label(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// A field's value, or null if it is concealed or out of range. A concealed value is
/// fetched with `nw_app_reveal` when the user asks for it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_value(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(ptr::null(), |(_, value)| optional(value))
        })
    }
}

/// Whether a command can be done now, which is what a menu item or a button for it is
/// enabled by. `command` is one of `NwCommand`; for anything else the answer is no.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_can(snapshot: *const NwSnapshot, command: u32) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            command_of(command).is_some_and(|command| snapshot.view.can.has(command))
        })
    }
}

/// Whether what is selected has a command to do at all, whether or not it can be done just
/// now: an item in the trash offers to be restored and not to be edited. A shell makes the
/// buttons beside an item from this. `command` is one of `NwCommand`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_offers(snapshot: *const NwSnapshot, command: u32) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            command_of(command).is_some_and(|command| snapshot.view.offers.has(command))
        })
    }
}

/// What a field's value is: text, a yes or a no, a moment, and so on. A shell goes by this
/// to say the value in its own words, and not by which field it is.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwValueKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwValueKind::Text, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwValueKind::Text, |field| match field.kind {
                    ValueKind::Text => NwValueKind::Text,
                    ValueKind::YesOrNo => NwValueKind::YesOrNo,
                    ValueKind::Moment => NwValueKind::Moment,
                    ValueKind::Count => NwValueKind::Count,
                    ValueKind::Month => NwValueKind::Month,
                    ValueKind::StandsFor => NwValueKind::StandsFor,
                })
        })
    }
}

/// Whether a field is something to copy: a click on it copies its value, which for a
/// concealed one is fetched with `nw_app_reveal` and for a code with `nw_app_totp`. A
/// checkbox is not, nor a field that only stands for another, nor what a Send says about
/// itself.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_copies(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .is_some_and(|field| field.copies)
        })
    }
}

/// What a browser is to open for a field: for an address that is a website's, that address,
/// with `https://` in front if it names no scheme. Null for every other field, and for an
/// address that is not a website's. What an item says its address is, is data, and a
/// system opens whatever some program has registered for: a shell opens what is given
/// here and nothing else.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_opens(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.opens.get(index))
                .map_or(ptr::null(), optional)
        })
    }
}

/// A verification code as it is shown, which is not as it is typed or copied: in two halves
/// with a space between, where it has halves to speak of. Null for null. The caller frees
/// the result with `nw_string_free`.
///
/// # Safety
///
/// `code` must be null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_code_grouped(code: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `code` is null or NUL-terminated.
        match unsafe { str_from(code) } {
            Some(code) => SecretText::from(nw_core::grouped_code(code)).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// What the number of a setting, one of `NwSetting`, stands for, which says how a shell
/// words it and what it is chosen with. A number that is no setting is a yes or a no.
#[unsafe(no_mangle)]
pub extern "C" fn nw_setting_kind(setting: u32) -> NwSettingKind {
    match setting_of(setting).map(Setting::kind) {
        Some(SettingKind::Duration) => NwSettingKind::Duration,
        Some(SettingKind::Count) => NwSettingKind::Count,
        Some(SettingKind::SshAsk) => NwSettingKind::SshAsk,
        Some(SettingKind::YesOrNo) | None => NwSettingKind::YesOrNo,
    }
}

/// How many kinds of item there are to look among and to make: see `nw_item_kind`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_item_kind_count() -> usize {
    nw_core::item_kinds().len()
}

/// One of the kinds of item there are to look among and to make, in the order a shell
/// offers them: in a menu of new items, and in one of places to go to. A position past the
/// last is `NW_ITEM_KIND_OTHER`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_item_kind(index: usize) -> NwItemKind {
    nw_core::item_kinds()
        .get(index)
        .map_or(NwItemKind::Other, |kind| item_kind(*kind))
}

/// The symbols a generated password is made with, for a shell to show where that is chosen.
/// The text belongs to the library and is not freed.
#[unsafe(no_mangle)]
pub extern "C" fn nw_generator_symbols() -> *const c_char {
    static SYMBOLS: std::sync::OnceLock<CString> = std::sync::OnceLock::new();
    SYMBOLS
        .get_or_init(|| text(nw_core::generator_symbols()))
        .as_ptr()
}

/// Which kind of character a Unicode scalar value is, for showing a password with its
/// digits and its punctuation set apart. Every shell asks here, so that what is a digit in
/// one is a digit in the next. A number that is no scalar value is `NW_CHARACTER_KIND_OTHER`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_character_kind(character: u32) -> NwCharacterKind {
    match char::from_u32(character).map(nw_core::character_kind) {
        Some(CharacterKind::Letter) => NwCharacterKind::Letter,
        Some(CharacterKind::Digit) => NwCharacterKind::Digit,
        Some(CharacterKind::Other) | None => NwCharacterKind::Other,
    }
}

/// The heading a field of the selected item goes under.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_group(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwFieldGroup {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwFieldGroup::Main, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwFieldGroup::Main, |field| field_group(field.role.group()))
        })
    }
}

/// Whether values like a field's are typed or compared character by character, and so read
/// better with every character as wide as the next.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_fixed_width(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .is_some_and(|field| field.role.fixed_width())
        })
    }
}

/// Whether a field's value is a secret that stays hidden until the user asks to see it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_concealed(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .is_some_and(|field| field.concealed)
        })
    }
}

/// How an address is matched: for a field whose role is `NW_FIELD_ROLE_URI`. The default
/// for every other field.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_matching(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwUriMatch {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwUriMatch::Default, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwUriMatch::Default, |field| matching_number(field.matching))
        })
    }
}

/// The host whose icon stands for the selected item, as `nw_snapshot_item_icon` gives for
/// an item in the list. Null if it has none.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_icon(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| optional(&detail.icon))
        })
    }
}

/// When the selected item was made, in seconds since 1970, or -1 if that is not known.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_created(snapshot: *const NwSnapshot) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.created),
            )
        })
    }
}

/// When the selected item was last changed, in seconds since 1970, or -1 if that is not
/// known.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_revised(snapshot: *const NwSnapshot) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.revised),
            )
        })
    }
}

/// How many files are attached to the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(0, |detail| detail.attachments.len())
        })
    }
}

/// The name to suggest for saving a file attached to the selected item. The name it was
/// attached under was chosen by whoever attached it, and could be a path: this is the part
/// of it that is a file's name and nothing more. Null if out of range or if no such part
/// is left, and a shell then suggests a name of its own.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_save_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.save_names.get(index))
                .map_or(ptr::null(), optional)
        })
    }
}

/// The name of a file attached to the selected item, as it is shown. Null if out of range.
/// The name was chosen by whoever attached the file: to save the file under, a shell
/// suggests `nw_snapshot_detail_attachment_save_name`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.attachments.get(index))
                .map_or(ptr::null(), |name| name.as_ptr())
        })
    }
}

/// The size in bytes of a file attached to the selected item, as it is stored, which is a
/// little more than the file itself. -1 if the server did not say, or out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_size(
    snapshot: *const NwSnapshot,
    index: usize,
) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.attachments.get(index))
                    .and_then(|attachment| attachment.size),
            )
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------------------------

/// How changes are announced to the shell.
struct Hooks {
    on_change: Option<extern "C" fn(*mut c_void)>,
    dispatch: Option<extern "C" fn(*mut c_void, extern "C" fn(*mut c_void), *mut c_void)>,
    context: *mut c_void,
    calls: Mutex<Calls>,
    /// Signalled whenever a thread comes back from the shell's functions.
    returned: Condvar,
}

/// The calls into the shell that are under way.
#[derive(Default)]
struct Calls {
    /// Set when the app is freed: nothing is announced any more.
    closed: bool,
    /// The threads that are inside the shell's functions right now.
    inside: Vec<ThreadId>,
}

// SAFETY: the context pointer is never dereferenced here, only handed back to the shell's own
// functions, and the shell agreed in `NwAppOptions` to be called from the core's threads.
unsafe impl Send for Hooks {}
// SAFETY: as above; the pointers are never changed, and the rest is behind a lock.
unsafe impl Sync for Hooks {}

impl Hooks {
    fn changed(&self) {
        let Some(on_change) = self.on_change else {
            return;
        };
        let me = thread::current().id();
        {
            let mut calls = self.calls();
            if calls.closed {
                return;
            }
            calls.inside.push(me);
        }
        // The lock is not held here: the shell may well call back into the library, and that
        // may announce another change on this very thread.
        match self.dispatch {
            Some(dispatch) => dispatch(self.context, on_change, self.context),
            None => on_change(self.context),
        }
        let mut calls = self.calls();
        if let Some(at) = calls.inside.iter().position(|thread| *thread == me) {
            calls.inside.swap_remove(at);
        }
        drop(calls);
        self.returned.notify_all();
    }

    /// Stops announcing changes, and returns once no other thread is inside the shell's
    /// functions. The calling thread may be: a shell is free to close from its own callback.
    fn close(&self) {
        let me = thread::current().id();
        let mut calls = self.calls();
        calls.closed = true;
        while calls.inside.iter().any(|thread| *thread != me) {
            calls = self
                .returned
                .wait(calls)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn calls(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Answers the command line from this process, and keeps the core's house.
///
/// If a background agent is already serving the profile, it is made to stop: two processes
/// each holding their own unlocked copy of one vault would only disagree with each other.
/// How that is done is `nw_agent::stop_serving`'s to say, the same as for the command
/// line's `agent stop`. One thing is not made to stop: another app, of another version.
/// Then this one goes without answering the command line, and says why where an app's
/// complaints go.
async fn host_agent(core: Arc<Core>) {
    // The agent that was asked to stop may take a moment to let go of the profile.
    for _ in 0..50 {
        match nw_agent::serve(core.clone()).await {
            Err(ServeError::AlreadyRunning) => {
                let paths = core.paths().clone();
                let stopped = tokio::task::spawn_blocking(move || {
                    nw_agent::stop_serving(&paths, |agent| !agent.in_app)
                })
                .await;
                if let Ok(Err(error)) = stopped {
                    eprintln!("cannot answer the command line from this app: {error}");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => {
                eprintln!("cannot answer the command line from this app: {error}");
                break;
            }
            // Someone ran `nw agent stop`. The app carries on without serving.
            Ok(()) => break,
        }
    }
    keep_house(core).await;
}

/// Runs `body`, turning a panic into `fallback`: nothing may unwind into C.
fn guard<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

/// Reads one thing from a snapshot. A null snapshot, or a panic, gives `fallback`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
unsafe fn read<T: Copy>(
    snapshot: *const NwSnapshot,
    fallback: T,
    get: impl FnOnce(&NwSnapshot) -> T,
) -> T {
    guard(fallback, || {
        // SAFETY: the caller promises `snapshot` is null or valid.
        unsafe { snapshot.as_ref() }.map_or(fallback, get)
    })
}

/// Reads one thing from a draft. A null draft, or a panic, gives `fallback`.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
unsafe fn read_draft<T: Copy>(
    draft: *const NwDraft,
    fallback: T,
    get: impl FnOnce(&NwDraft) -> T,
) -> T {
    guard(fallback, || {
        // SAFETY: the caller promises `draft` is null or valid.
        unsafe { draft.as_ref() }.map_or(fallback, get)
    })
}

/// The scope a shell named by its number, if it is one that needs nothing said next to it.
fn scope_of(scope: u32) -> Option<Scope> {
    [
        (NwScope::All, Scope::All),
        (NwScope::Favorites, Scope::Favorites),
        (NwScope::Trash, Scope::Trash),
        (NwScope::NoFolder, Scope::NoFolder),
        (NwScope::Sends, Scope::Sends),
    ]
    .into_iter()
    .find_map(|(number, scope_named)| (number as u32 == scope).then_some(scope_named))
}

fn scope_number(scope: &Scope) -> NwScope {
    match scope {
        Scope::All => NwScope::All,
        Scope::Favorites => NwScope::Favorites,
        Scope::Trash => NwScope::Trash,
        Scope::Kind(_) => NwScope::Kind,
        Scope::Folder(_) => NwScope::Folder,
        Scope::NoFolder => NwScope::NoFolder,
        Scope::Sends => NwScope::Sends,
        Scope::Collection(_) => NwScope::Collection,
    }
}

/// The kind of item a scope shows, if it shows one kind.
fn scope_kind(scope: &Scope) -> NwItemKind {
    match scope {
        Scope::Kind(kind) => item_kind(*kind),
        _ => NwItemKind::Other,
    }
}

/// The folder a scope shows, if it shows one.
fn folder_of(scope: &Scope) -> Option<CString> {
    match scope {
        Scope::Folder(name) => Some(text(name)),
        _ => None,
    }
}

/// The collection a scope shows, if it shows one, by its id.
fn collection_of(scope: &Scope) -> Option<CString> {
    match scope {
        Scope::Collection(id) => Some(text(id)),
        _ => None,
    }
}

/// The setting a shell named by its number, if there is one with that number.
fn setting_of(setting: u32) -> Option<Setting> {
    [
        (NwSetting::LockTimeout, Setting::LockTimeout),
        (NwSetting::SyncInterval, Setting::SyncInterval),
        (NwSetting::ClearClipboard, Setting::ClearClipboard),
        (NwSetting::WebsiteIcons, Setting::WebsiteIcons),
        (NwSetting::SshAgent, Setting::SshAgent),
        (NwSetting::SshAgentAsk, Setting::SshAgentAsk),
        (NwSetting::GeneratorLength, Setting::GeneratorLength),
        (NwSetting::GeneratorLowercase, Setting::GeneratorLowercase),
        (NwSetting::GeneratorUppercase, Setting::GeneratorUppercase),
        (NwSetting::GeneratorDigits, Setting::GeneratorDigits),
        (NwSetting::GeneratorSymbols, Setting::GeneratorSymbols),
        (
            NwSetting::GeneratorAvoidAmbiguous,
            Setting::GeneratorAvoidAmbiguous,
        ),
        (NwSetting::StatusIcon, Setting::StatusIcon),
        (NwSetting::LockWhenAway, Setting::LockWhenAway),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == setting).then_some(named))
}

/// The kind of item a shell named by its number, if it is one this client makes.
fn kind_of(kind: u32) -> Option<ItemKind> {
    [
        ItemKind::Login,
        ItemKind::SecureNote,
        ItemKind::Card,
        ItemKind::Identity,
        ItemKind::SshKey,
    ]
    .into_iter()
    .find(|named| item_kind(*named) as u32 == kind)
}

const MATCHINGS: [(NwUriMatch, UriMatch); 7] = [
    (NwUriMatch::Default, UriMatch::Default),
    (NwUriMatch::Domain, UriMatch::Domain),
    (NwUriMatch::Host, UriMatch::Host),
    (NwUriMatch::StartsWith, UriMatch::StartsWith),
    (NwUriMatch::Exact, UriMatch::Exact),
    (NwUriMatch::RegularExpression, UriMatch::RegularExpression),
    (NwUriMatch::Never, UriMatch::Never),
];

/// The way of matching a shell named by its number, if there is one with that number.
fn matching_of(matching: u32) -> Option<UriMatch> {
    MATCHINGS
        .into_iter()
        .find_map(|(number, named)| (number as u32 == matching).then_some(named))
}

fn matching_number(matching: UriMatch) -> NwUriMatch {
    MATCHINGS
        .into_iter()
        .find_map(|(number, named)| (named == matching).then_some(number))
        .unwrap_or(NwUriMatch::Default)
}

/// A count or a moment as C is given one: the number, or -1 for none.
fn moment(value: Option<u64>) -> i64 {
    value
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or(-1)
}

/// The kind of field a shell named by its number, if it is a kind there can be more of.
fn addable_role(role: u32) -> Option<FieldRole> {
    [
        (NwFieldRole::Uri, FieldRole::Uri),
        (NwFieldRole::Custom, FieldRole::Custom),
        (NwFieldRole::CustomBoolean, FieldRole::CustomBoolean),
        (NwFieldRole::CustomLinked, FieldRole::CustomLinked),
    ]
    .into_iter()
    .find_map(|(number, role_named)| (number as u32 == role).then_some(role_named))
}

/// Bytes a shell handed over, as a slice. Null is no bytes at all, which is not the same as
/// none: a length of zero with a pointer is an empty slice.
///
/// # Safety
///
/// `bytes` must be null or point to `length` readable bytes that stay valid for `'a`.
unsafe fn bytes_from<'a>(bytes: *const u8, length: usize) -> Option<&'a [u8]> {
    if bytes.is_null() {
        return None;
    }
    // SAFETY: the caller promises `bytes` points to `length` readable bytes.
    Some(unsafe { std::slice::from_raw_parts(bytes, length) })
}

/// Runs a command that takes only the app.
fn with_app(app: *const NwApp, command: impl FnOnce(&Arc<App>)) {
    guard((), || {
        // SAFETY: every caller's contract is that `app` is null or valid.
        if let Some(app) = unsafe { app_of(app) } {
            command(&app);
        }
    });
}

/// The app behind a pointer from a shell, held by a reference of its own. A command may
/// announce a change before it returns, and a shell is allowed to free the app right there.
///
/// # Safety
///
/// `app` must be null or valid.
unsafe fn app_of(app: *const NwApp) -> Option<Arc<App>> {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { app.as_ref() }.map(|app| app.app.clone())
}

/// Borrows a C string as text. Null, and text that is not UTF-8, give `None`.
///
/// # Safety
///
/// `pointer` must be null or point to a NUL-terminated string that outlives the result.
unsafe fn str_from<'a>(pointer: *const c_char) -> Option<&'a str> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller promises a NUL-terminated string.
    unsafe { CStr::from_ptr(pointer) }.to_str().ok()
}

/// Text as a C string. A NUL inside it cannot be represented and is dropped.
fn text(text: &str) -> CString {
    CString::new(text.replace('\0', "")).unwrap_or_default()
}

/// The text of a secret as a C string, which is wiped when it is let go of: here, if it
/// never leaves, or by `nw_string_free` once it has been handed to a shell.
///
/// Wiping is for what happens to memory after it was freed: it may be handed out again
/// without being cleared, written to a swap file, or read out of a process that crashed.
/// What is wiped is this copy. A shell that turns it into a string of its own has made
/// another, which is the shell's to look after.
pub(crate) struct SecretText(CString);

impl SecretText {
    /// Takes `secret` over: it is copied once, into a buffer that will not have to grow,
    /// and what it was copied from is wiped.
    pub(crate) fn from(mut secret: String) -> Self {
        let mut bytes = Vec::with_capacity(secret.len() + 1);
        // A NUL inside it cannot be represented and is dropped.
        bytes.extend(secret.bytes().filter(|byte| *byte != 0));
        secret.zeroize();
        Self(CString::new(bytes).unwrap_or_default())
    }

    pub(crate) fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr()
    }

    /// Hands the text to the caller, who frees it with `nw_string_free`.
    pub(crate) fn into_raw(mut self) -> *mut c_char {
        std::mem::take(&mut self.0).into_raw()
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.zeroize();
    }
}

/// A text of the waiting request to use an SSH key, or null if there is no request or it
/// has no such text.
fn ssh_text(
    snapshot: &NwSnapshot,
    of: impl FnOnce(&SshRequestText) -> Option<&CString>,
) -> *const c_char {
    snapshot
        .ssh_request
        .as_ref()
        .and_then(of)
        .map_or(ptr::null(), |text| text.as_ptr())
}

fn optional(text: &Option<CString>) -> *const c_char {
    text.as_ref().map_or(ptr::null(), |text| text.as_ptr())
}

fn providers(snapshot: &NwSnapshot) -> &[TwoFactorProvider] {
    match &snapshot.view.challenge {
        Some(Challenge::TwoFactor(providers)) => providers,
        _ => &[],
    }
}

fn problem_code(code: ErrorCode) -> NwProblem {
    match code {
        ErrorCode::NotLoggedIn => NwProblem::NotLoggedIn,
        ErrorCode::Locked => NwProblem::Locked,
        ErrorCode::InvalidCredentials => NwProblem::InvalidCredentials,
        ErrorCode::WrongPassword => NwProblem::WrongPassword,
        ErrorCode::TwoFactorRequired => NwProblem::TwoFactorRequired,
        ErrorCode::DeviceVerificationRequired => NwProblem::DeviceVerificationRequired,
        ErrorCode::InvalidCode => NwProblem::InvalidCode,
        ErrorCode::SessionExpired => NwProblem::SessionExpired,
        ErrorCode::PasswordRequired => NwProblem::PasswordRequired,
        ErrorCode::NotFound => NwProblem::NotFound,
        ErrorCode::Ambiguous => NwProblem::Ambiguous,
        ErrorCode::NoSuchField => NwProblem::NoSuchField,
        ErrorCode::Network => NwProblem::Network,
        ErrorCode::Server => NwProblem::Server,
        ErrorCode::Unsupported => NwProblem::Unsupported,
        ErrorCode::InvalidInput => NwProblem::InvalidInput,
        ErrorCode::Internal => NwProblem::Internal,
    }
}

/// What something in the list, on show or being edited is: a kind of item, or a kind of
/// Send.
fn kind_number(kind: ItemKind, send: Option<SendKind>) -> NwItemKind {
    match send {
        None => item_kind(kind),
        Some(SendKind::Text) => NwItemKind::TextSend,
        Some(SendKind::File) => NwItemKind::FileSend,
        Some(SendKind::Other) => NwItemKind::OtherSend,
    }
}

fn item_kind(kind: ItemKind) -> NwItemKind {
    match kind {
        ItemKind::Login => NwItemKind::Login,
        ItemKind::SecureNote => NwItemKind::SecureNote,
        ItemKind::Card => NwItemKind::Card,
        ItemKind::Identity => NwItemKind::Identity,
        ItemKind::SshKey => NwItemKind::SshKey,
        ItemKind::Other => NwItemKind::Other,
    }
}

fn field_group(group: FieldGroup) -> NwFieldGroup {
    match group {
        FieldGroup::Main => NwFieldGroup::Main,
        FieldGroup::Websites => NwFieldGroup::Websites,
        FieldGroup::Identification => NwFieldGroup::Identification,
        FieldGroup::Contact => NwFieldGroup::Contact,
        FieldGroup::Address => NwFieldGroup::Address,
        FieldGroup::Custom => NwFieldGroup::Custom,
        FieldGroup::Notes => NwFieldGroup::Notes,
        FieldGroup::Sharing => NwFieldGroup::Sharing,
    }
}

fn field_role(role: FieldRole) -> NwFieldRole {
    match role {
        FieldRole::Username => NwFieldRole::Username,
        FieldRole::Password => NwFieldRole::Password,
        FieldRole::Totp => NwFieldRole::Totp,
        FieldRole::Uri => NwFieldRole::Uri,
        FieldRole::Notes => NwFieldRole::Notes,
        FieldRole::CardholderName => NwFieldRole::CardholderName,
        FieldRole::CardBrand => NwFieldRole::CardBrand,
        FieldRole::CardNumber => NwFieldRole::CardNumber,
        FieldRole::CardExpiryMonth => NwFieldRole::CardExpiryMonth,
        FieldRole::CardExpiryYear => NwFieldRole::CardExpiryYear,
        FieldRole::CardSecurityCode => NwFieldRole::CardSecurityCode,
        FieldRole::IdentityTitle => NwFieldRole::IdentityTitle,
        FieldRole::IdentityFirstName => NwFieldRole::IdentityFirstName,
        FieldRole::IdentityMiddleName => NwFieldRole::IdentityMiddleName,
        FieldRole::IdentityLastName => NwFieldRole::IdentityLastName,
        FieldRole::IdentityUsername => NwFieldRole::IdentityUsername,
        FieldRole::IdentityCompany => NwFieldRole::IdentityCompany,
        FieldRole::IdentitySsn => NwFieldRole::IdentitySsn,
        FieldRole::IdentityPassportNumber => NwFieldRole::IdentityPassportNumber,
        FieldRole::IdentityLicenseNumber => NwFieldRole::IdentityLicenseNumber,
        FieldRole::IdentityEmail => NwFieldRole::IdentityEmail,
        FieldRole::IdentityPhone => NwFieldRole::IdentityPhone,
        FieldRole::IdentityAddress1 => NwFieldRole::IdentityAddress1,
        FieldRole::IdentityAddress2 => NwFieldRole::IdentityAddress2,
        FieldRole::IdentityAddress3 => NwFieldRole::IdentityAddress3,
        FieldRole::IdentityCity => NwFieldRole::IdentityCity,
        FieldRole::IdentityState => NwFieldRole::IdentityState,
        FieldRole::IdentityPostalCode => NwFieldRole::IdentityPostalCode,
        FieldRole::IdentityCountry => NwFieldRole::IdentityCountry,
        FieldRole::SshPublicKey => NwFieldRole::SshPublicKey,
        FieldRole::SshFingerprint => NwFieldRole::SshFingerprint,
        FieldRole::SshPrivateKey => NwFieldRole::SshPrivateKey,
        FieldRole::Custom => NwFieldRole::Custom,
        FieldRole::CustomBoolean => NwFieldRole::CustomBoolean,
        FieldRole::SendText => NwFieldRole::SendText,
        FieldRole::SendFile => NwFieldRole::SendFile,
        FieldRole::SendLink => NwFieldRole::SendLink,
        FieldRole::SendDeletion => NwFieldRole::SendDeletion,
        FieldRole::SendExpiration => NwFieldRole::SendExpiration,
        FieldRole::SendAccessCount => NwFieldRole::SendAccessCount,
        FieldRole::SendMaxAccessCount => NwFieldRole::SendMaxAccessCount,
        FieldRole::SendPassword => NwFieldRole::SendPassword,
        FieldRole::SendHideEmail => NwFieldRole::SendHideEmail,
        FieldRole::SendDisabled => NwFieldRole::SendDisabled,
        FieldRole::CustomLinked => NwFieldRole::CustomLinked,
    }
}
