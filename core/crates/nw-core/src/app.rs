//! The presentation layer: what a graphical shell shows, and the commands behind its controls.
//!
//! A shell built on this holds no logic of its own. It draws the [`View`] it is given, calls an
//! [`App`] method when the user does something, and draws again when told the view has changed.
//! Which screen is showing, what the list contains for the current search, which fields an item
//! has and which of them are concealed are all decided here.
//!
//! Two rules shape the interface:
//!
//! - **Commands do not block and do not return results.** Logging in or unlocking takes time,
//!   so the command returns at once and its outcome arrives as a change to the view: a new
//!   screen, or a [`Problem`] to show.
//! - **A view carries no secrets.** Concealed fields have no value in it. A shell asks for one
//!   with [`App::reveal`] at the moment the user wants to see or copy it.
//!
//! Changing an item works the same way. The item being edited is a [`Draft`] that is kept
//! here: which fields it has, which of them can be added and removed, whether anything has
//! changed and whether it can be saved are all worked out on this side. A shell puts a
//! control on each field and passes on what is typed. The draft holds the item's secrets, so
//! it is not part of the view: the view says that there is one and when its rows change, and
//! the shell fetches it with [`App::draft`].

use std::{
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};

use tokio::runtime::Handle;

use std::path::Path;

use crate::{
    crypto::{generate_ssh_key, read_ssh_key},
    error::{Error, ErrorCode, Result},
    generator::generate_password,
    icons::{Claim, Icon, Icons, icon_host},
    model::{
        AttachmentView, CollectionView, FieldKind, Item, ItemKind, ItemQuery, ItemSummary,
        TwoFactorAnswer, TwoFactorProvider, UriMatch,
    },
    send::SendKind,
    session::{Core, LoginRequest, SshRequest, VaultState},
    store::{Settings, SshAsk, unix_now},
    totp,
    write::{Change, FieldInput, NewItem, Property, SshKeyInput, UriInput},
};

mod sends;
mod ssh;

pub use ssh::{DeviceAnswer, SshHostSetup, SshQuestion, SshSetup};

/// Which of the three screens a shell should be showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    /// Nobody is logged in: ask for a server, an email address and a master password.
    LoggedOut,
    /// An account is logged in but locked: ask for the master password.
    Locked,
    /// The vault is open: show the items.
    Unlocked,
}

/// What the app is busy with, for a shell to show progress and disable controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// Nothing.
    Idle,
    /// A login is under way.
    LoggingIn,
    /// The master key is being derived to unlock the vault.
    Unlocking,
    /// The vault is being downloaded.
    Syncing,
    /// A change is being sent to the server.
    Saving,
    /// A file is being fetched from the server and written to disk.
    Downloading,
    /// The master password is being checked, for an item that asks for it again.
    Verifying,
}

/// Which of the vault's items the list shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Everything that is not in the trash.
    #[default]
    All,
    /// The favourites.
    Favorites,
    /// What is in the trash.
    Trash,
    /// The items of one kind.
    Kind(ItemKind),
    /// The items in the folder with this name.
    Folder(String),
    /// The items that are in no folder.
    NoFolder,
    /// The account's Sends: what has been shared by a link. They are not items of the
    /// vault, but they are listed, shown and edited the way items are.
    Sends,
    /// The items in one of an organisation's collections, by the collection's id.
    Collection(String),
}

/// Something a shell offers the user to do, which cannot always be done: a menu item that
/// is greyed out at times, a button that an item has or has not.
///
/// A shell asks the view two things about each. [`View::can`] says whether it can be done
/// now, which is what a menu item or a button is enabled by. [`View::offers`] says whether
/// what is selected has such a thing to do at all, which is what the buttons beside an item
/// are made from. The rules are in [`commands_of`] and nowhere else: a shell that worked them
/// out for itself would have to know what every command needs, and would know it
/// differently in two places sooner or later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Fetch the vault again.
    Sync = 0,
    /// Lock the vault.
    Lock = 1,
    /// Log out.
    LogOut = 2,
    /// Search the list.
    Find = 3,
    /// Look in another place: another scope.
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
    /// Get what sets `ssh` up to use the selected item's key: [`App::ssh_host_setup`].
    SetUpSsh = 24,
}

/// Some of the [`Command`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Commands(u32);

impl Commands {
    /// Whether `command` is one of them.
    pub fn has(self, command: Command) -> bool {
        self.0 & (1 << command as u32) != 0
    }

    /// These, and `command` as well if `when`.
    fn with(self, command: Command, when: bool) -> Self {
        Self(self.0 | (u32::from(when) << command as u32))
    }
}

/// What can be done now, and what the selected item has to do at all, for a view that is
/// otherwise complete.
fn commands_of(view: &View) -> (Commands, Commands) {
    use Command::*;
    let unlocked = view.screen == Screen::Unlocked;
    let idle = view.activity == Activity::Idle;
    let editing = view.editing.is_some();
    // One thing at a time: nothing else starts while something is being sent, and while
    // the editor is open what is selected stays as it is.
    let free = unlocked && idle && !editing;
    let can_change = view.can_change;
    let detail = view.detail.as_deref().filter(|_| unlocked);
    let is_send = detail.is_some_and(|detail| detail.send.is_some());
    let trashed = detail.is_some_and(|detail| detail.trashed);
    // An item of the vault that is not in the trash: what most can be done with.
    let kept = detail.is_some() && !is_send && !trashed;
    let has = |role: FieldRole| {
        detail.is_some_and(|detail| detail.fields.iter().any(|field| field.role == role))
    };

    let offers = Commands::default()
        .with(Edit, detail.is_some() && !trashed)
        .with(ToggleFavorite, kept)
        .with(AttachFile, kept)
        .with(MoveToTrash, kept)
        // In the trash an item is taken out again or deleted. A Send has no trash, and is
        // deleted where it is.
        .with(Restore, trashed)
        .with(Delete, trashed || is_send)
        .with(CopySendLink, has(FieldRole::SendLink))
        .with(RemoveSendPassword, has(FieldRole::SendPassword))
        .with(CopyUsername, has(FieldRole::Username))
        .with(CopyPassword, has(FieldRole::Password))
        .with(CopyCode, has(FieldRole::Totp))
        .with(
            SaveAttachment,
            detail.is_some_and(|detail| !detail.attachments.is_empty()),
        )
        .with(
            RemoveAttachment,
            kept && detail.is_some_and(|detail| !detail.attachments.is_empty()),
        )
        .with(
            SetUpSsh,
            kept && detail.is_some_and(|detail| detail.kind == ItemKind::SshKey),
        );

    // Copying takes nothing but the item: it is read, here, and nothing is sent.
    let reads = unlocked && !editing;
    let in_folder = matches!(view.scope, Scope::Folder(_));
    let can = Commands::default()
        .with(Sync, unlocked && idle)
        .with(Lock, unlocked)
        .with(LogOut, view.screen != Screen::LoggedOut)
        .with(Find, unlocked)
        .with(ChoosePlace, unlocked && !editing)
        .with(NewItem, free && can_change)
        .with(NewFolder, free && can_change)
        .with(NewSend, free && can_change)
        .with(RenameFolder, free && can_change && in_folder)
        .with(DeleteFolder, free && can_change && in_folder)
        .with(Edit, free && can_change && offers.has(Edit))
        .with(Save, editing && idle && view.draft_can_save)
        .with(
            ToggleFavorite,
            free && can_change && offers.has(ToggleFavorite),
        )
        .with(AttachFile, free && can_change && offers.has(AttachFile))
        // Moving to the trash and back, and deleting, encrypt nothing, and are not held
        // back in a vault that is otherwise only read.
        .with(MoveToTrash, free && offers.has(MoveToTrash))
        .with(Restore, free && offers.has(Restore))
        .with(Delete, free && offers.has(Delete))
        .with(RemoveSendPassword, free && offers.has(RemoveSendPassword))
        .with(CopySendLink, reads && offers.has(CopySendLink))
        .with(CopyUsername, reads && offers.has(CopyUsername))
        .with(CopyPassword, reads && offers.has(CopyPassword))
        .with(CopyCode, reads && offers.has(CopyCode))
        .with(SaveAttachment, free && offers.has(SaveAttachment))
        .with(
            RemoveAttachment,
            free && can_change && offers.has(RemoveAttachment),
        )
        .with(SetUpSsh, reads && offers.has(SetUpSsh));
    (can, offers)
}

/// The part of the list of places that a place is in. Places of one part follow one
/// another, and a shell puts a heading of its own over each part that wants one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceSection {
    /// What holds everything, and the favourites: first, under no heading.
    Everything,
    /// One place for each kind of item.
    Kinds,
    /// The folders, and what is in none.
    Folders,
    /// The collections of the organisations the account is in.
    Collections,
    /// What stands apart from what is kept: what is shared, and the trash.
    Apart,
}

impl Scope {
    /// The part of the list of places that this one is in.
    pub fn section(&self) -> PlaceSection {
        match self {
            Scope::All | Scope::Favorites => PlaceSection::Everything,
            Scope::Kind(_) => PlaceSection::Kinds,
            Scope::Folder(_) | Scope::NoFolder => PlaceSection::Folders,
            Scope::Collection(_) => PlaceSection::Collections,
            Scope::Sends | Scope::Trash => PlaceSection::Apart,
        }
    }
}

/// One of the places there are to look in, for a shell to list in a sidebar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// What choosing the place shows: what [`App::set_scope`] takes.
    pub scope: Scope,
    /// How many items are there, whatever is being searched for.
    pub count: usize,
    /// For a collection, its name. Two organisations can each have one of the same name,
    /// which is why a collection is chosen by its id.
    pub name: String,
}

/// Something about how the app behaves that the user decides. Each is a number: of seconds,
/// where zero means never, or for a yes or a no, one or zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// How long the vault stays open without being used. Zero: until it is locked.
    LockTimeout,
    /// Whether the vault is locked when the machine goes to sleep, its screen is locked, or
    /// the person's session is switched away from: one or zero.
    LockWhenAway,
    /// How old the copy of the vault may be before it is fetched again. Zero: only when
    /// asked.
    SyncInterval,
    /// How long a copied secret stays on the clipboard. Zero: until something else is
    /// copied.
    ClearClipboard,
    /// Whether the icons of websites are fetched and shown: one or zero.
    WebsiteIcons,
    /// Whether this is an SSH agent, which lets `ssh` and `git` use the vault's SSH keys:
    /// one or zero.
    SshAgent,
    /// When the SSH agent asks before it uses a key: zero for every time, one for the first
    /// time for each key after the vault is unlocked, two for never.
    SshAgentAsk,
    /// How many characters a generated password has.
    GeneratorLength,
    /// Whether a generated password has lower-case letters in it: one or zero. So with the
    /// next three, for upper-case letters, digits and symbols. One of the four has to be
    /// on, and turning the last one off is refused.
    GeneratorLowercase,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorUppercase,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorDigits,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorSymbols,
    /// Whether a generated password leaves out the characters that are taken for one
    /// another, l, I, O, 1 and 0: one or zero.
    GeneratorAvoidAmbiguous,
    /// Whether the app keeps an icon where the system has such things, the menu bar or the
    /// tray, by which it is found while it has no window open: one or zero.
    StatusIcon,
}

/// What the number that a [`Setting`] is stands for, which says how a shell words it and
/// what it is chosen with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingKind {
    /// A yes or a no: one or zero.
    YesOrNo,
    /// A length of time in seconds, where zero is never.
    Duration,
    /// A count of characters.
    Count,
    /// When the SSH agent asks before it uses a key: [`SshAsk`] as a number, which
    /// [`SshAsk::as_number`] and [`SshAsk::from_number`] go between.
    SshAsk,
}

impl Setting {
    /// What its number stands for.
    pub fn kind(self) -> SettingKind {
        match self {
            Setting::LockTimeout | Setting::SyncInterval | Setting::ClearClipboard => {
                SettingKind::Duration
            }
            Setting::LockWhenAway
            | Setting::WebsiteIcons
            | Setting::SshAgent
            | Setting::GeneratorLowercase
            | Setting::GeneratorUppercase
            | Setting::GeneratorDigits
            | Setting::GeneratorSymbols
            | Setting::GeneratorAvoidAmbiguous
            | Setting::StatusIcon => SettingKind::YesOrNo,
            Setting::SshAgentAsk => SettingKind::SshAsk,
            Setting::GeneratorLength => SettingKind::Count,
        }
    }

    /// What a shell offers to choose from, in the order to offer it.
    fn offered(self) -> &'static [u64] {
        match self {
            Setting::LockTimeout => &[60, 300, 900, 1_800, 3_600, 14_400, 0],
            Setting::SyncInterval => &[900, 1_800, 3_600, 21_600, 86_400, 0],
            Setting::ClearClipboard => &[10, 30, 60, 90, 120, 300, 0],
            Setting::LockWhenAway
            | Setting::WebsiteIcons
            | Setting::SshAgent
            | Setting::GeneratorLowercase
            | Setting::GeneratorUppercase
            | Setting::GeneratorDigits
            | Setting::GeneratorSymbols
            | Setting::GeneratorAvoidAmbiguous
            | Setting::StatusIcon => &[0, 1],
            Setting::SshAgentAsk => &[0, 1, 2],
            Setting::GeneratorLength => &[8, 12, 14, 16, 18, 20, 24, 28, 32, 40, 48, 64, 96, 128],
        }
    }

    fn read(self, settings: &Settings) -> u64 {
        match self {
            Setting::LockTimeout => settings.lock_timeout_secs,
            Setting::LockWhenAway => u64::from(settings.lock_when_away),
            Setting::SyncInterval => settings.sync_interval_secs,
            Setting::ClearClipboard => settings.clear_clipboard_secs,
            Setting::WebsiteIcons => u64::from(settings.website_icons),
            Setting::SshAgent => u64::from(settings.ssh_agent),
            Setting::SshAgentAsk => settings.ssh_agent_ask.as_number(),
            Setting::GeneratorLength => settings.generator.length as u64,
            Setting::GeneratorLowercase => u64::from(settings.generator.lowercase),
            Setting::GeneratorUppercase => u64::from(settings.generator.uppercase),
            Setting::GeneratorDigits => u64::from(settings.generator.digits),
            Setting::GeneratorSymbols => u64::from(settings.generator.symbols),
            Setting::GeneratorAvoidAmbiguous => u64::from(settings.generator.avoid_ambiguous),
            Setting::StatusIcon => u64::from(settings.status_icon),
        }
    }

    fn write(self, settings: &mut Settings, value: u64) {
        match self {
            Setting::LockTimeout => settings.lock_timeout_secs = value,
            Setting::LockWhenAway => settings.lock_when_away = value != 0,
            Setting::SyncInterval => settings.sync_interval_secs = value,
            Setting::ClearClipboard => settings.clear_clipboard_secs = value,
            Setting::WebsiteIcons => settings.website_icons = value != 0,
            Setting::SshAgent => settings.ssh_agent = value != 0,
            Setting::SshAgentAsk => {
                // Anything that is not one of the three is the careful one.
                settings.ssh_agent_ask = SshAsk::from_number(value).unwrap_or(SshAsk::Always);
            }
            Setting::GeneratorLength => {
                settings.generator.length = usize::try_from(value).unwrap_or(usize::MAX)
            }
            Setting::GeneratorLowercase => settings.generator.lowercase = value != 0,
            Setting::GeneratorUppercase => settings.generator.uppercase = value != 0,
            Setting::GeneratorDigits => settings.generator.digits = value != 0,
            Setting::GeneratorSymbols => settings.generator.symbols = value != 0,
            Setting::GeneratorAvoidAmbiguous => settings.generator.avoid_ambiguous = value != 0,
            Setting::StatusIcon => settings.status_icon = value != 0,
        }
    }
}

/// What the editor is open on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Editing {
    /// The selected item.
    Item,
    /// An item that does not exist yet.
    NewItem,
}

/// Why the last command failed, for a shell to show next to whatever the user was doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The kind of failure, to branch on.
    pub code: ErrorCode,
    /// A sentence for the user.
    pub message: String,
}

impl From<&Error> for Problem {
    fn from(error: &Error) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
        }
    }
}

impl Problem {
    /// The message, where it says more than the kind of failure does: what the server
    /// answered, which address made no sense. A shell has its own sentence for each kind,
    /// and shows this under it. For the kinds that are their own explanation there is
    /// nothing to add: a wrong password is a wrong password.
    pub fn detail(&self) -> Option<&str> {
        match self.code {
            // For a refused code, what the server said may explain it: some give their own
            // time, which shows up a clock that is wrong.
            ErrorCode::InvalidCode
            | ErrorCode::Network
            | ErrorCode::Server
            | ErrorCode::Unsupported
            | ErrorCode::InvalidInput
            | ErrorCode::Internal => Some(&self.message),
            _ => None,
        }
    }
}

/// What the one line is for that says how things stand with the vault: under a list of
/// places, in a status bar. There is room for one thing, and which it is, is said here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StatusLine {
    /// Nothing.
    #[default]
    Nothing,
    /// What the app is busy with: [`View::activity`].
    Busy,
    /// Why the last command failed: [`View::problem`]. Not while an editor is open, where
    /// a problem is about what is being edited and is the editor's to show.
    Problem,
    /// When the vault was last fetched: [`View::last_sync`].
    Synced,
}

/// Something the server wants before it completes a login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// A two-step login code, from one of these providers.
    TwoFactor(Vec<TwoFactorProvider>),
    /// The code the server emailed because it has not seen this device before.
    DeviceVerification,
}

/// One line of the item list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The item's id, which is what [`App::select`] takes.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// A second line: the username, for logins that have one.
    pub subtitle: String,
    /// What kind of item it is, for an icon.
    pub kind: ItemKind,
    /// Whether the item is marked as a favourite.
    pub favorite: bool,
    /// The host whose icon stands for the item, which [`App::icon`] takes: the website a
    /// login is for. `None` for an item that has to make do with a picture of its kind.
    pub icon: Option<String>,
    /// For a Send, which kind of Send it is. `None` for an item of the vault.
    pub send: Option<SendKind>,
}

/// What a field of an item is. A shell uses this to pick a label in the user's language and to
/// decide how to present the value; only custom fields carry a label of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FieldRole {
    Username,
    Password,
    /// An authenticator code. Revealing it gives the current code, not the key behind it.
    Totp,
    Uri,
    Notes,
    CardholderName,
    CardBrand,
    CardNumber,
    CardExpiryMonth,
    CardExpiryYear,
    CardSecurityCode,
    IdentityTitle,
    IdentityFirstName,
    IdentityMiddleName,
    IdentityLastName,
    IdentityUsername,
    IdentityCompany,
    IdentitySsn,
    IdentityPassportNumber,
    IdentityLicenseNumber,
    IdentityEmail,
    IdentityPhone,
    IdentityAddress1,
    IdentityAddress2,
    IdentityAddress3,
    IdentityCity,
    IdentityState,
    IdentityPostalCode,
    IdentityCountry,
    SshPublicKey,
    SshFingerprint,
    SshPrivateKey,
    /// A field the user defined, whose label is its own name.
    Custom,
    /// A field the user defined that is a checkbox. Its value is `true` or `false`.
    CustomBoolean,
    /// The text a Send shares. Concealed if it was shared to be shown only on request.
    SendText,
    /// The file a Send shares: its name, and while a new Send is edited, its path.
    SendFile,
    /// The link a Send is opened with. Always concealed: revealing it gives the link.
    SendLink,
    /// When a Send is deleted. Shown as seconds since the epoch; edited as one of a few
    /// lengths of time from now, in seconds, where none means to leave it as it is.
    SendDeletion,
    /// When a Send stops working, the same way. Where it is edited, `never` is a choice.
    SendExpiration,
    /// How many times a Send has been opened.
    SendAccessCount,
    /// How many times a Send can be opened at most.
    SendMaxAccessCount,
    /// Shown, as `true`, for a Send that needs a password. Edited as the password to give
    /// a Send that has none.
    SendPassword,
    /// Whether a Send keeps its owner's email address from whoever opens it: `true` or
    /// `false`.
    SendHideEmail,
    /// Whether a Send has been switched off: `true` or `false`.
    SendDisabled,
    /// A field the user defined that stands for one of the item's own, such as its
    /// username. Its value is the number the protocol knows that field by: see
    /// [`linked_role`].
    CustomLinked,
}

/// The fields of an item that a custom field can stand for, by the numbers the protocol
/// knows them by, for each kind of item that has any.
const LINKABLE: [(u32, FieldRole); 20] = [
    (100, FieldRole::Username),
    (101, FieldRole::Password),
    (300, FieldRole::CardholderName),
    (301, FieldRole::CardExpiryMonth),
    (302, FieldRole::CardExpiryYear),
    (303, FieldRole::CardSecurityCode),
    (304, FieldRole::CardBrand),
    (305, FieldRole::CardNumber),
    (400, FieldRole::IdentityTitle),
    (401, FieldRole::IdentityMiddleName),
    (402, FieldRole::IdentityAddress1),
    (405, FieldRole::IdentityCity),
    (406, FieldRole::IdentityState),
    (407, FieldRole::IdentityPostalCode),
    (408, FieldRole::IdentityCountry),
    (409, FieldRole::IdentityCompany),
    (410, FieldRole::IdentityEmail),
    (411, FieldRole::IdentityPhone),
    (416, FieldRole::IdentityFirstName),
    (417, FieldRole::IdentityLastName),
];

/// Which of an item's own fields a custom field stands for, by the number the protocol
/// knows it by. `None` for a number this client has no field for.
pub fn linked_role(linked_id: u32) -> Option<FieldRole> {
    LINKABLE
        .iter()
        .find(|(id, _)| *id == linked_id)
        .map(|(_, role)| *role)
}

/// The numbers of the fields a custom field of an item of this kind can stand for.
fn linkable(kind: ItemKind) -> Vec<String> {
    let range = match kind {
        ItemKind::Login => 100..200,
        ItemKind::Card => 300..400,
        ItemKind::Identity => 400..500,
        _ => return Vec::new(),
    };
    LINKABLE
        .iter()
        .filter(|(id, _)| range.contains(id))
        .map(|(id, _)| id.to_string())
        .collect()
}

/// What a field's value is, so that a shell knows how to put it. A value is always carried as
/// text; this says what the text is, so that no shell has to know it field by field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ValueKind {
    /// Text, shown as it is.
    #[default]
    Text,
    /// A yes or a no: the text is `true` or `false`.
    YesOrNo,
    /// A moment: the text is seconds since the epoch.
    Moment,
    /// A number of times.
    Count,
    /// A month of the year, by its number from 1 to 12.
    Month,
    /// Another of the item's own fields, which this one stands for, by that one's number:
    /// [`linked_role`] says which it is.
    StandsFor,
}

impl FieldRole {
    /// What the value of a field of this kind is, where an item is looked at.
    fn value_kind(self) -> ValueKind {
        match self {
            FieldRole::CustomBoolean
            | FieldRole::SendPassword
            | FieldRole::SendHideEmail
            | FieldRole::SendDisabled => ValueKind::YesOrNo,
            FieldRole::SendDeletion | FieldRole::SendExpiration => ValueKind::Moment,
            FieldRole::SendAccessCount | FieldRole::SendMaxAccessCount => ValueKind::Count,
            FieldRole::CardExpiryMonth => ValueKind::Month,
            FieldRole::CustomLinked => ValueKind::StandsFor,
            _ => ValueKind::Text,
        }
    }
}

/// One field of the item being looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailField {
    /// What the field is.
    pub role: FieldRole,
    /// The field's own name, for custom fields of every kind. Empty for the others.
    pub label: String,
    /// The value, unless it is concealed. A concealed value is fetched with [`App::reveal`].
    pub value: Option<String>,
    /// What the value is: text, a yes or a no, a moment, and so on.
    pub kind: ValueKind,
    /// Whether the value is a secret that should stay hidden until the user asks to see it.
    pub concealed: bool,
    /// Whether the field is something to copy. A password is, and so is a username. A
    /// checkbox is not, nor a field that only stands for another, nor what a Send says
    /// about itself: copying those would put `true`, a number or a count of seconds on the
    /// clipboard.
    pub copies: bool,
    /// For an address that a browser can open, what to open: the address itself, with
    /// `https://` in front if it names no scheme. `None` for everything else, an address
    /// that is not a website's included: what an item says its address is, is data, and a
    /// shell opens nothing but what is given here.
    pub opens: Option<String>,
    /// For an address, how it is matched. The default for everything else.
    pub matching: UriMatch,
}

/// The item being looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// What kind of item it is.
    pub kind: ItemKind,
    /// Whether the item is marked as a favourite.
    pub favorite: bool,
    /// The name of the folder the item is in.
    pub folder: Option<String>,
    /// The name of the organisation that owns the item.
    pub organization: Option<String>,
    /// Whether the item is in the trash, where it can be restored or deleted and nothing else.
    pub trashed: bool,
    /// The item's fields that have a value, in the order to show them.
    pub fields: Vec<DetailField>,
    /// The host whose icon stands for the item. See [`Row::icon`].
    pub icon: Option<String>,
    /// The files attached to the item, which [`App::save_attachment`] saves by position.
    pub attachments: Vec<AttachmentView>,
    /// When the item was made, in seconds since the epoch, if that is known.
    pub created: Option<u64>,
    /// When the item was last changed.
    pub revised: Option<u64>,
    /// For a Send, which kind of Send it is. `None` for an item of the vault. A Send has
    /// no trash: it is deleted outright, with [`App::delete_selected`].
    pub send: Option<SendKind>,
    /// The names of the collections the item is in, for one an organisation owns.
    pub collections: Vec<String>,
    /// Whether the item asks for the master password before anything concealed in it is
    /// shown, copied or edited, and has not been given it yet. A shell asks the user, and
    /// passes the answer to [`App::confirm_password`]; until then the item's secrets are
    /// refused.
    pub needs_password: bool,
    /// When each of the passwords the item had before was replaced, newest first, as far
    /// as that was recorded. A password itself is fetched with [`App::past_password`].
    pub password_history: Vec<Option<u64>>,
}

/// The heading that a field is shown and edited under. Fields that follow one another
/// under the same heading make one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldGroup {
    /// None: what an item is first of all.
    Main,
    /// The addresses a login is for.
    Websites,
    /// The numbers of an identity's papers.
    Identification,
    /// How to reach an identity.
    Contact,
    /// Where an identity lives.
    Address,
    /// The fields the user added.
    Custom,
    /// The notes.
    Notes,
    /// How a Send is shared: its link, how long it lasts, who may open it.
    Sharing,
}

impl FieldRole {
    /// The heading that fields of this kind go under.
    pub fn group(self) -> FieldGroup {
        use FieldRole::*;
        match self {
            Uri => FieldGroup::Websites,
            IdentitySsn | IdentityPassportNumber | IdentityLicenseNumber => {
                FieldGroup::Identification
            }
            IdentityEmail | IdentityPhone => FieldGroup::Contact,
            IdentityAddress1 | IdentityAddress2 | IdentityAddress3 | IdentityCity
            | IdentityState | IdentityPostalCode | IdentityCountry => FieldGroup::Address,
            Custom | CustomBoolean | CustomLinked => FieldGroup::Custom,
            Notes => FieldGroup::Notes,
            SendLink | SendDeletion | SendExpiration | SendAccessCount | SendMaxAccessCount
            | SendPassword | SendHideEmail | SendDisabled => FieldGroup::Sharing,
            Username | Password | Totp | CardholderName | CardBrand | CardNumber
            | CardExpiryMonth | CardExpiryYear | CardSecurityCode | IdentityTitle
            | IdentityFirstName | IdentityMiddleName | IdentityLastName | IdentityUsername
            | IdentityCompany | SshPublicKey | SshFingerprint | SshPrivateKey | SendText
            | SendFile => FieldGroup::Main,
        }
    }

    /// Whether values of this kind are typed or compared character by character, and so
    /// read better with every character as wide as the next.
    pub fn fixed_width(self) -> bool {
        matches!(
            self,
            FieldRole::Password
                | FieldRole::Totp
                | FieldRole::CardNumber
                | FieldRole::CardSecurityCode
                | FieldRole::SshPublicKey
                | FieldRole::SshFingerprint
                | FieldRole::SshPrivateKey
        )
    }
}

/// What a field of an item being edited is edited with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// A line of text.
    Text,
    /// A line of text that is concealed while it is typed.
    Secret,
    /// Text of as many lines as it takes.
    Lines,
    /// The same, out of sight until it is asked for.
    SecretLines,
    /// One of [`DraftField::choices`], or nothing unless [`DraftField::required`].
    Choice,
    /// A yes or a no, which the value has as `true` or `false`.
    YesOrNo,
    /// A file, chosen from those on the machine: the value is its path.
    File,
    /// Nothing: the value follows from something else, and is only shown.
    Shown,
}

/// Fields of an item being edited that go together under one heading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftGroup {
    /// The heading.
    pub group: FieldGroup,
    /// Where its fields are in [`Draft::fields`], in order. None for a group that is there
    /// for its first field to be added to.
    pub fields: Vec<usize>,
    /// Whether another field can be added to it: an address to the websites, a field of
    /// the user's own to the custom fields. Fields of such a group can be taken away too.
    pub adds: bool,
}

/// Something an item has besides its fields, which not everything that is edited has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftPart {
    /// A folder it is filed in.
    Folder,
    /// Being a favourite.
    Favorite,
    /// Asking for the master password again.
    Reprompt,
}

/// One field of an item that is being edited.
#[derive(Clone, PartialEq, Eq)]
pub struct DraftField {
    /// What the field is. For an authenticator this is the key, not a code made from it.
    pub role: FieldRole,
    /// A custom field's own name. Empty for the others.
    pub label: String,
    /// The value as it stands, secret or not.
    pub value: String,
    /// Whether the value is one to conceal while it is typed.
    pub concealed: bool,
    /// For an address, how it is matched.
    pub matching: UriMatch,
    /// What the value can be, for a field that is one of a few things: a card's brand, the
    /// month it expires in, a person's title. Empty for a field that takes any text. The
    /// value is one of these or empty.
    pub choices: Vec<String>,
    /// Whether the value follows from another field and is only shown: the public key and
    /// the fingerprint of an SSH key, which follow from the private key.
    pub fixed: bool,
    /// For a field that is one of a few things, whether one of them has to be chosen: when
    /// a Send that does not exist yet is to go. Elsewhere nothing can be chosen too.
    pub required: bool,
}

impl DraftField {
    fn new(role: FieldRole, value: Option<&str>, concealed: bool) -> Self {
        let value = value.unwrap_or_default().to_owned();
        Self {
            role,
            label: String::new(),
            choices: choices(role, &value),
            value,
            concealed,
            matching: UriMatch::Default,
            fixed: matches!(role, FieldRole::SshPublicKey | FieldRole::SshFingerprint),
            required: false,
        }
    }

    /// What the field is edited with.
    pub fn control(&self) -> Control {
        match self.role {
            FieldRole::Notes | FieldRole::SendText => Control::Lines,
            FieldRole::SshPrivateKey => Control::SecretLines,
            FieldRole::SendFile if !self.fixed => Control::File,
            FieldRole::SendHideEmail | FieldRole::SendDisabled | FieldRole::CustomBoolean => {
                Control::YesOrNo
            }
            _ if self.fixed => Control::Shown,
            _ if !self.choices.is_empty() => Control::Choice,
            _ if self.concealed => Control::Secret,
            _ => Control::Text,
        }
    }

    /// Whether the field has a name of its own, which is edited along with its value: the
    /// fields the user added.
    pub fn named(&self) -> bool {
        self.role.group() == FieldGroup::Custom
    }

    /// Whether it is for the user to say if the value is concealed: of a custom field that
    /// is text, and of the text a Send shares.
    pub fn conceals(&self) -> bool {
        matches!(self.role, FieldRole::Custom | FieldRole::SendText)
    }
}

/// The brands of card Bitwarden's clients know by name.
const CARD_BRANDS: [&str; 10] = [
    "Visa",
    "Mastercard",
    "Amex",
    "Discover",
    "Diners Club",
    "JCB",
    "Maestro",
    "UnionPay",
    "RuPay",
    "Other",
];

/// The titles Bitwarden's clients offer.
const TITLES: [&str; 5] = ["Mr", "Mrs", "Ms", "Mx", "Dr"];

/// What a field can be, if it is one of a few things. Whatever an item already has stays
/// one of them, so that opening the editor on an item never changes it.
fn choices(role: FieldRole, current: &str) -> Vec<String> {
    let mut choices: Vec<String> = match role {
        FieldRole::CardBrand => CARD_BRANDS
            .iter()
            .map(|brand| (*brand).to_owned())
            .collect(),
        FieldRole::CardExpiryMonth => (1..=12).map(|month| month.to_string()).collect(),
        FieldRole::IdentityTitle => TITLES.iter().map(|title| (*title).to_owned()).collect(),
        _ => return Vec::new(),
    };
    if !current.is_empty() && !choices.iter().any(|choice| choice == current) {
        choices.push(current.to_owned());
    }
    choices
}

/// The texts a card and an identity are made of, in the order to show them: what each is as
/// a field, what it is in the item, and whether it is concealed.
const PROPERTIES: [(FieldRole, Property, bool); 24] = [
    (FieldRole::CardholderName, Property::CardholderName, false),
    (FieldRole::CardBrand, Property::CardBrand, false),
    (FieldRole::CardNumber, Property::CardNumber, true),
    (FieldRole::CardExpiryMonth, Property::CardExpiryMonth, false),
    (FieldRole::CardExpiryYear, Property::CardExpiryYear, false),
    (
        FieldRole::CardSecurityCode,
        Property::CardSecurityCode,
        true,
    ),
    (FieldRole::IdentityTitle, Property::IdentityTitle, false),
    (
        FieldRole::IdentityFirstName,
        Property::IdentityFirstName,
        false,
    ),
    (
        FieldRole::IdentityMiddleName,
        Property::IdentityMiddleName,
        false,
    ),
    (
        FieldRole::IdentityLastName,
        Property::IdentityLastName,
        false,
    ),
    (
        FieldRole::IdentityUsername,
        Property::IdentityUsername,
        false,
    ),
    (FieldRole::IdentityCompany, Property::IdentityCompany, false),
    (FieldRole::IdentitySsn, Property::IdentitySsn, true),
    (
        FieldRole::IdentityPassportNumber,
        Property::IdentityPassportNumber,
        true,
    ),
    (
        FieldRole::IdentityLicenseNumber,
        Property::IdentityLicenseNumber,
        true,
    ),
    (FieldRole::IdentityEmail, Property::IdentityEmail, false),
    (FieldRole::IdentityPhone, Property::IdentityPhone, false),
    (
        FieldRole::IdentityAddress1,
        Property::IdentityAddress1,
        false,
    ),
    (
        FieldRole::IdentityAddress2,
        Property::IdentityAddress2,
        false,
    ),
    (
        FieldRole::IdentityAddress3,
        Property::IdentityAddress3,
        false,
    ),
    (FieldRole::IdentityCity, Property::IdentityCity, false),
    (FieldRole::IdentityState, Property::IdentityState, false),
    (
        FieldRole::IdentityPostalCode,
        Property::IdentityPostalCode,
        false,
    ),
    (FieldRole::IdentityCountry, Property::IdentityCountry, false),
];

/// An item as it is being edited.
///
/// It holds the item's secrets, which is why it has no `Debug` and is not part of the
/// [`View`]. A shell fetches it with [`App::draft`], when an editor opens and whenever
/// [`View::draft_revision`] says its rows have changed, and lets go of it again at once.
#[derive(Clone, PartialEq, Eq)]
pub struct Draft {
    /// What kind of item it is.
    pub kind: ItemKind,
    /// The item's name.
    pub name: String,
    /// The folder the item is in, by name.
    pub folder: Option<String>,
    /// Whether the item is a favourite.
    pub favorite: bool,
    /// The fields that can be edited, in the order to show them: first what the item's kind
    /// has, then for any item its custom fields and its notes. A field with no value is
    /// there all the same, to be given one.
    pub fields: Vec<DraftField>,
    /// The folders there are to choose from.
    pub folders: Vec<String>,
    /// Why the private key that was typed or pasted into an SSH key item cannot be used.
    ssh_problem: Option<String>,
    /// For a Send, which kind of Send it is. `None` for an item of the vault.
    pub send: Option<SendKind>,
    /// Whether the item asks for the master password again before its secrets are shown.
    pub reprompt: bool,
}

impl Draft {
    /// Whether what is being edited has this besides its fields. An item of the vault has
    /// all of them. A Send has none: it is not filed, is nobody's favourite, and whoever has
    /// its link has it, master password or no.
    pub fn has(&self, _part: DraftPart) -> bool {
        self.send.is_none()
    }

    /// The fields as the groups they are edited in, in the order to show them: fields that
    /// follow one another under the same heading, and a group for the addresses and one
    /// for the custom fields even while there are none, where one could be added.
    pub fn groups(&self) -> Vec<DraftGroup> {
        let mut groups: Vec<DraftGroup> = Vec::new();
        for (index, field) in self.fields.iter().enumerate() {
            let group = field.role.group();
            match groups.last_mut() {
                Some(last) if last.group == group => last.fields.push(index),
                _ => groups.push(DraftGroup {
                    group,
                    fields: vec![index],
                    adds: false,
                }),
            }
        }
        let mut addable =
            |group: FieldGroup, role: FieldRole, place: fn(&[DraftGroup]) -> usize| {
                if !self.can_add(role) {
                    return;
                }
                match groups.iter_mut().find(|found| found.group == group) {
                    Some(found) => found.adds = true,
                    None => {
                        let position = place(&groups).min(groups.len());
                        groups.insert(
                            position,
                            DraftGroup {
                                group,
                                fields: Vec::new(),
                                adds: true,
                            },
                        );
                    }
                }
            };
        // The addresses go after what else a login has, which comes first.
        addable(FieldGroup::Websites, FieldRole::Uri, |groups| {
            usize::from(
                groups
                    .first()
                    .is_some_and(|first| first.group == FieldGroup::Main),
            )
        });
        // The custom fields go where the first of them would: before the notes.
        addable(FieldGroup::Custom, FieldRole::Custom, |groups| {
            groups
                .iter()
                .position(|found| found.group == FieldGroup::Notes)
                .unwrap_or(groups.len())
        });
        groups
    }

    /// Whether another field of this kind can be added: an address to a login, and a
    /// custom field to anything.
    pub fn can_add(&self, role: FieldRole) -> bool {
        match role {
            FieldRole::Uri => self.kind == ItemKind::Login,
            FieldRole::Custom | FieldRole::CustomBoolean => self.send.is_none(),
            // Only where there is something to stand for.
            FieldRole::CustomLinked => self.send.is_none() && !linkable(self.kind).is_empty(),
            _ => false,
        }
    }

    /// Whether the field at this position can be taken away again: an address or a custom
    /// field. The others can only be emptied.
    pub fn can_remove(&self, index: usize) -> bool {
        self.fields
            .get(index)
            .is_some_and(|field| field.role == FieldRole::Uri || is_custom(field.role))
    }

    /// The draft of an existing item. For an item of a kind this client does not know, that
    /// is its name, its custom fields and its notes.
    fn of(item: &Item, folders: Vec<String>) -> Self {
        let mut fields = Vec::new();
        match item.kind {
            ItemKind::Login => {
                let login = item.login.as_ref();
                let part = |part: fn(&crate::model::LoginView) -> &Option<String>| {
                    login.and_then(|login| part(login).as_deref())
                };
                fields.extend([
                    DraftField::new(FieldRole::Username, part(|login| &login.username), false),
                    DraftField::new(FieldRole::Password, part(|login| &login.password), true),
                    DraftField::new(FieldRole::Totp, part(|login| &login.totp), true),
                ]);
                let uris = login.map(|login| login.uris.as_slice()).unwrap_or_default();
                for (index, uri) in uris.iter().enumerate() {
                    let matching = login.and_then(|login| login.uri_matches.get(index));
                    fields.push(DraftField {
                        matching: matching.copied().unwrap_or_default(),
                        ..DraftField::new(FieldRole::Uri, Some(uri), false)
                    });
                }
                if uris.is_empty() {
                    // A place to type the first one.
                    fields.push(DraftField::new(FieldRole::Uri, None, false));
                }
            }
            ItemKind::Card | ItemKind::Identity => {
                for (role, property, concealed) in PROPERTIES {
                    if property.kind() == item.kind {
                        fields.push(DraftField::new(role, item.part(property), concealed));
                    }
                }
            }
            ItemKind::SshKey => {
                let key = item.ssh_key.as_ref();
                fields.extend([
                    DraftField::new(
                        FieldRole::SshPrivateKey,
                        key.and_then(|key| key.private_key.as_deref()),
                        true,
                    ),
                    DraftField::new(
                        FieldRole::SshPublicKey,
                        key.and_then(|key| key.public_key.as_deref()),
                        false,
                    ),
                    DraftField::new(
                        FieldRole::SshFingerprint,
                        key.and_then(|key| key.fingerprint.as_deref()),
                        false,
                    ),
                ]);
            }
            ItemKind::SecureNote | ItemKind::Other => {}
        }
        for field in &item.fields {
            let made = match field.kind {
                FieldKind::Text | FieldKind::Hidden => DraftField::new(
                    FieldRole::Custom,
                    field.value.as_deref(),
                    field.kind == FieldKind::Hidden,
                ),
                FieldKind::Boolean => {
                    custom_field(FieldRole::CustomBoolean, item.kind, field.value.as_deref())
                }
                FieldKind::Linked => {
                    let stands_for = field.linked_id.map(|id| id.to_string());
                    custom_field(FieldRole::CustomLinked, item.kind, stands_for.as_deref())
                }
            };
            fields.push(DraftField {
                label: field.name.clone(),
                ..made
            });
        }
        fields.push(DraftField::new(
            FieldRole::Notes,
            item.notes.as_deref(),
            false,
        ));
        Self {
            kind: item.kind,
            name: item.name.clone(),
            folder: item.folder.clone(),
            favorite: item.favorite,
            fields,
            folders,
            ssh_problem: None,
            send: None,
            reprompt: item.reprompt,
        }
    }

    /// The draft of an item that does not exist yet: every field its kind has, and nothing
    /// in any of them, except that an SSH key item starts with the key it is given.
    fn new(kind: ItemKind, folders: Vec<String>, ssh_key: Option<SshKeyInput>) -> Self {
        let blank = Item {
            id: String::new(),
            name: String::new(),
            kind,
            folder: None,
            organization: None,
            favorite: false,
            trashed: false,
            notes: None,
            login: None,
            card: None,
            identity: None,
            ssh_key: ssh_key.map(|key| crate::model::SshKeyView {
                private_key: Some(key.private_key),
                public_key: Some(key.public_key),
                fingerprint: Some(key.fingerprint),
            }),
            fields: Vec::new(),
            attachments: Vec::new(),
            created: None,
            revised: None,
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        };
        Self::of(&blank, folders)
    }

    /// Adds an empty field after the last one of its kind. Returns whether it did.
    fn add(&mut self, role: FieldRole) -> bool {
        if !self.can_add(role) {
            return false;
        }
        let position = match role {
            // Addresses follow the login's own fields.
            FieldRole::Uri => self
                .fields
                .iter()
                .rposition(|field| {
                    matches!(
                        field.role,
                        FieldRole::Username
                            | FieldRole::Password
                            | FieldRole::Totp
                            | FieldRole::Uri
                    )
                })
                .map_or(0, |last| last + 1),
            // Custom fields come last but for the notes.
            _ => self
                .fields
                .iter()
                .position(|field| field.role == FieldRole::Notes)
                .unwrap_or(self.fields.len()),
        };
        let added = match role {
            FieldRole::CustomBoolean | FieldRole::CustomLinked => {
                custom_field(role, self.kind, None)
            }
            _ => DraftField::new(role, None, false),
        };
        self.fields.insert(position, added);
        true
    }

    /// The value of the one field there is of a kind, if it has one.
    fn value(&self, role: FieldRole) -> Option<String> {
        self.fields
            .iter()
            .find(|field| field.role == role)
            .map(|field| field.value.clone())
            .filter(|value| !value.is_empty())
    }

    /// The addresses that have been filled in, each once, with how each is matched.
    fn uris(&self) -> Vec<UriInput> {
        let mut uris: Vec<UriInput> = Vec::new();
        for field in &self.fields {
            let uri = field.value.trim();
            if field.role == FieldRole::Uri && !uri.is_empty() && !uris.iter().any(|u| u.uri == uri)
            {
                uris.push(UriInput {
                    uri: uri.to_owned(),
                    matching: field.matching,
                });
            }
        }
        uris
    }

    /// The custom fields that have been filled in, as they are to be stored. A row of text
    /// with nothing in it is one the user added and left; a checkbox or a link always says
    /// something, so those count once they have a name.
    fn custom_fields(&self) -> Vec<FieldInput> {
        self.fields
            .iter()
            .filter(|field| is_custom(field.role))
            .filter(|field| {
                let is_text = field.role == FieldRole::Custom;
                !(field.label.trim().is_empty() && (field.value.is_empty() || !is_text))
            })
            .map(|field| match field.role {
                FieldRole::CustomBoolean => FieldInput {
                    name: field.label.clone(),
                    value: field.value.clone(),
                    kind: Some(FieldKind::Boolean),
                    ..FieldInput::default()
                },
                FieldRole::CustomLinked => FieldInput {
                    name: field.label.clone(),
                    kind: Some(FieldKind::Linked),
                    linked_id: field.value.parse().ok(),
                    ..FieldInput::default()
                },
                _ => FieldInput {
                    name: field.label.clone(),
                    value: field.value.clone(),
                    hidden: Some(field.concealed),
                    ..FieldInput::default()
                },
            })
            .collect()
    }

    /// What a card or an identity is made of, as far as it has been filled in.
    fn properties(&self) -> Vec<(Property, String)> {
        PROPERTIES
            .iter()
            .filter(|(_, property, _)| property.kind() == self.kind)
            .filter_map(|(role, property, _)| Some((*property, self.value(*role)?)))
            .collect()
    }

    /// The key of an SSH key item, if the private key is one that can be used.
    fn ssh_key(&self) -> Option<SshKeyInput> {
        let private_key = self.value(FieldRole::SshPrivateKey)?;
        Some(SshKeyInput {
            // As a file holding a key ends, which is how OpenSSH wants to read it back.
            private_key: format!("{}\n", private_key.trim()),
            public_key: self.value(FieldRole::SshPublicKey)?,
            fingerprint: self.value(FieldRole::SshFingerprint)?,
        })
    }

    /// Replaces the key of an SSH key item, all three parts of it.
    fn set_ssh_key(&mut self, key: SshKeyInput) {
        for (role, value) in [
            (FieldRole::SshPrivateKey, key.private_key),
            (FieldRole::SshPublicKey, key.public_key),
            (FieldRole::SshFingerprint, key.fingerprint),
        ] {
            if let Some(field) = self.fields.iter_mut().find(|field| field.role == role) {
                field.value = value;
            }
        }
        self.ssh_problem = None;
    }

    /// Works out the public key and the fingerprint again from the private key as it now
    /// stands, or why there are none. Returns whether what a shell shows of them changed.
    fn follow_private_key(&mut self) -> bool {
        let private_key = self.value(FieldRole::SshPrivateKey).unwrap_or_default();
        let (public_key, fingerprint, problem) = if private_key.trim().is_empty() {
            let problem = "an SSH key item needs a private key".to_owned();
            (String::new(), String::new(), Some(problem))
        } else {
            match read_ssh_key(&private_key) {
                Ok(key) => (key.public_key, key.fingerprint, None),
                Err(error) => (String::new(), String::new(), Some(error.to_string())),
            }
        };
        let mut changed = false;
        for (role, value) in [
            (FieldRole::SshPublicKey, public_key),
            (FieldRole::SshFingerprint, fingerprint),
        ] {
            if let Some(field) = self.fields.iter_mut().find(|field| field.role == role)
                && field.value != value
            {
                field.value = value;
                changed = true;
            }
        }
        self.ssh_problem = problem;
        changed
    }

    /// What keeps the draft from being saved, if anything does.
    fn problem(&self) -> Option<String> {
        if self.name.trim().is_empty() {
            Some("an item needs a name".into())
        } else if self
            .custom_fields()
            .iter()
            .any(|field| field.name.trim().is_empty())
        {
            Some("a field needs a name".into())
        } else if self
            .custom_fields()
            .iter()
            .any(|field| field.kind == Some(FieldKind::Linked) && field.linked_id.is_none())
        {
            Some("a linked field has to say which field it stands for".into())
        } else {
            self.ssh_problem.clone()
        }
    }
}

/// The account that is logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    /// The account's email address.
    pub email: String,
    /// The server the account lives on.
    pub server: String,
}

/// Everything a shell needs in order to draw. Immutable: a change produces a new one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// Goes up whenever anything in the view changes.
    pub revision: u64,
    /// Which screen to show.
    pub screen: Screen,
    /// What the app is busy with.
    pub activity: Activity,
    /// Why the last command failed, until the next command.
    pub problem: Option<Problem>,
    /// Which of the things there are to say about the vault as a whole is said in the one
    /// line a shell has for that.
    pub status: StatusLine,
    /// What the server wants before it completes the login under way.
    pub challenge: Option<Challenge>,
    /// The account that is logged in.
    pub account: Option<AccountView>,
    /// When the vault was last downloaded, in seconds since the epoch.
    pub last_sync: Option<u64>,
    /// The text the list is filtered by.
    pub search: String,
    /// Which of the vault's items the list shows.
    pub scope: Scope,
    /// The places there are to look in, in the order to list them: everything and the
    /// favourites, each kind of item, each folder and what is in none, and the trash.
    pub places: Arc<Vec<Place>>,
    /// Goes up whenever `places` changes.
    pub places_revision: u64,
    /// Goes up whenever an icon has arrived that [`App::icon`] did not have when it was
    /// asked: a shell then asks again for the ones it is showing.
    pub icons_revision: u64,
    /// Goes up whenever a setting has been changed with [`App::set_setting`].
    pub settings_revision: u64,
    /// Whether the account's vault can be unlocked with this device instead of the master
    /// password: with Touch ID, for one. A shell that finds this set offers it where it
    /// asks for the master password, if the device is able to just now.
    pub device_unlock: bool,
    /// How often something that cannot do it itself has asked for the vault to be unlocked
    /// with the device: what fills logins in, which is a client of this app. A shell that
    /// sees this go up while the vault is locked does what it does on its own lock screen,
    /// and need not show a window for it. See [`Core::ask_device_unlock`].
    pub device_unlock_asked: u64,
    /// How often something has handed over a secret for the clipboard: what fills logins
    /// in, with the code that goes with a password. A shell that sees this go up takes
    /// what there is with [`App::take_for_clipboard`] and puts it on the clipboard as it
    /// puts its own secrets there. See [`Core::hand_to_clipboard`].
    pub clipboard_asked: u64,
    /// The items in the scope that match the search, sorted by name.
    pub items: Arc<Vec<Row>>,
    /// Goes up whenever `items` changes, so a shell can leave its list alone otherwise.
    pub items_revision: u64,
    /// The selected item.
    pub detail: Option<Arc<Detail>>,
    /// Goes up whenever `detail` changes.
    pub detail_revision: u64,
    /// Whether the vault that is open is one this client changes. It is not for an account
    /// on Bitwarden's newer encryption, where there is nothing to offer but reading, moving
    /// to the trash and back, and deleting.
    pub can_change: bool,
    /// What can be done just now: see [`Command`].
    pub can: Commands,
    /// What there is to do with what is selected, whether or not it can be done just now:
    /// a shell makes its buttons for an item from these.
    pub offers: Commands,
    /// What the editor is open on, if it is open. While it is, the selection and the scope
    /// stay as they are.
    pub editing: Option<Editing>,
    /// Goes up whenever the draft has to be fetched again with [`App::draft`]: when an editor
    /// opens, when a field is added or removed, and when a value is set from this side, as a
    /// generated password is. What the shell itself types into the draft does not count.
    pub draft_revision: u64,
    /// Whether the draft differs from what it started as. A shell that is asked to close an
    /// editor looks here to know whether something would be lost.
    pub draft_changed: bool,
    /// Whether the draft can be saved: it has changed, and nothing in it is missing.
    pub draft_can_save: bool,
    /// A request to use one of the vault's SSH keys that is waiting for the user: the oldest,
    /// if there are several. While the vault is locked it waits for that to change, and a
    /// shell says so where it asks for the master password. Once the vault is open, and if
    /// the request says that it needs approval, the shell asks whether the key may be used
    /// and passes the answer on with [`App::answer_ssh_request`]. A request can also go
    /// away by itself: when the program that made it gives up, or nobody answers in time.
    pub ssh_request: Option<Arc<SshRequest>>,
    /// How a shell is to put that request to the person just now, if at all.
    pub ssh_question: SshQuestion,
    /// The master password being asked for again, for the selected item: see
    /// [`App::ready_for`]. While this is set and nothing given is being checked, a shell
    /// asks for the password and passes the answer to [`App::confirm_password`], or says
    /// with [`App::decline_password`] that there is none.
    pub password_ask: Option<PasswordAsk>,
}

/// Something of the selected item that a shell is about to show, copy or change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    /// The value of one of its fields, by the field's position in [`Detail::fields`].
    Field(usize),
    /// One of the passwords it had before.
    PastPassword,
    /// One of the files attached to it.
    Attachment,
    /// The editor, which shows every secret the item has.
    Editor,
}

/// The master password being asked for again, by an item that wants it before what it
/// keeps is had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordAsk {
    /// The name of the item it is asked for.
    pub item_name: String,
    /// Whether the password that was last given was not the master password.
    pub wrong: bool,
    /// Whether one that was given is being checked, which takes as long as unlocking:
    /// there is nothing to ask until it has been.
    pub checking: bool,
}

/// An authenticator code and how long it is good for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    /// The code.
    pub code: String,
    /// How many seconds remain before a new code replaces it.
    pub seconds_left: u64,
    /// How many seconds a code lasts in all, which is what `seconds_left` is a part of:
    /// thirty for nearly every key, and whatever the key says for the rest.
    pub period: u64,
}

/// The presentation layer over one [`Core`].
///
/// Other things may drive the same core at the same time: the agent answering the command
/// line, the timer that locks an unused vault. The app watches the core and its view follows,
/// whoever made the change.
pub struct App {
    core: Arc<Core>,
    runtime: Handle,
    ui: Mutex<Ui>,
    icons: Icons,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl Drop for App {
    fn drop(&mut self) {
        // With the shell gone, nothing is left to ask the user with.
        self.core.set_ssh_can_ask(false);
    }
}

/// The part of the state that belongs to the shell rather than to the vault.
struct Ui {
    activity: Activity,
    problem: Option<Problem>,
    /// A login that is waiting for a code. It keeps the password so that the user is not asked
    /// for it again, and is dropped as soon as the login succeeds or is cancelled.
    pending: Option<PendingLogin>,
    /// How many logins have come to wait for a code, to tell one from the next.
    attempts: u64,
    search: String,
    scope: Scope,
    selected: Option<String>,
    editor: Option<Editor>,
    /// See [`View::draft_revision`]. It never goes back, whichever editor it was for.
    draft_revision: u64,
    /// See [`View::icons_revision`].
    icons_revision: u64,
    /// The folder the list is showing that is being given another name, and that name, so
    /// that the list goes on showing it whichever name it is found under.
    renaming: Option<(String, String)>,
    /// The item the master password has been given for, among those that ask for it again.
    verified: Option<String>,
    /// The master password being asked for again, for the selected item.
    asking: Option<Asking>,
    /// The request to use an SSH key that the device has been asked about.
    ssh_device_asked: Option<u64>,
    /// See [`View::settings_revision`].
    settings_revision: u64,
    view: Arc<View>,
}

/// The master password being asked for again: see [`PasswordAsk`].
struct Asking {
    /// The item it is asked for, which is the selected one.
    item: String,
    wrong: bool,
    checking: bool,
}

/// An item being edited: what it was, and what it is to become.
#[derive(Clone)]
struct Editor {
    /// The item being changed, or `None` for one that does not exist yet.
    item_id: Option<String>,
    original: Draft,
    draft: Draft,
}

impl Editor {
    /// What has to be done to the item to make it what the draft says. For a new item,
    /// what has been filled in.
    fn changes(&self) -> Vec<Change> {
        let (old, new) = (&self.original, &self.draft);
        let mut changes = Vec::new();
        if new.name != old.name {
            changes.push(Change::Name(new.name.clone()));
        }
        // What only a login has, each set to a value or cleared.
        type Single = fn(Option<String>) -> Change;
        let singles: [(FieldRole, Single); 3] = [
            (FieldRole::Username, Change::Username),
            (FieldRole::Password, Change::Password),
            (FieldRole::Totp, Change::Totp),
        ];
        for (role, change) in singles {
            if new.value(role) != old.value(role) {
                changes.push(change(new.value(role)));
            }
        }
        if new.uris() != old.uris() {
            changes.push(Change::Uris(new.uris()));
        }
        // What a card or an identity is made of. A draft of another kind has none of these.
        for (role, property, _) in PROPERTIES {
            if new.value(role) != old.value(role) {
                changes.push(Change::Set(property, new.value(role)));
            }
        }
        // A private key that cannot be used is no change to make, and keeps the draft from
        // being saved: see `Draft::problem`.
        if new.value(FieldRole::SshPrivateKey) != old.value(FieldRole::SshPrivateKey)
            && let Some(key) = new.ssh_key()
        {
            changes.push(Change::SshKey(key));
        }
        if new.custom_fields() != old.custom_fields() {
            changes.push(Change::Fields(new.custom_fields()));
        }
        if new.reprompt != old.reprompt {
            changes.push(Change::Reprompt(new.reprompt));
        }
        if new.value(FieldRole::Notes) != old.value(FieldRole::Notes) {
            changes.push(Change::Notes(new.value(FieldRole::Notes)));
        }
        if new.folder != old.folder {
            changes.push(Change::Folder(new.folder.clone()));
        }
        if new.favorite != old.favorite {
            changes.push(Change::Favorite(new.favorite));
        }
        changes
    }

    fn is_changed(&self) -> bool {
        match (self.draft.send, &self.item_id) {
            // Anything typed into a Send that is not there yet would be lost with it.
            (Some(_), None) => self.draft != self.original,
            (Some(_), Some(_)) => !sends::changes(&self.original, &self.draft, 0).is_empty(),
            (None, _) => !self.changes().is_empty(),
        }
    }

    /// What keeps the draft from being saved, if anything does.
    fn problem(&self) -> Option<String> {
        match self.draft.send {
            Some(_) => sends::problem(&self.draft, self.item_id.is_none()),
            None => self.draft.problem(),
        }
    }

    fn can_save(&self) -> bool {
        self.problem().is_none() && self.is_changed()
    }

    /// The draft as an item to create.
    fn new_item(&self) -> NewItem {
        let draft = &self.draft;
        NewItem {
            notes: draft.value(FieldRole::Notes),
            folder: draft.folder.clone(),
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            fields: draft.custom_fields(),
            username: draft.value(FieldRole::Username),
            password: draft.value(FieldRole::Password),
            totp: draft.value(FieldRole::Totp),
            uris: draft.uris(),
            properties: draft.properties(),
            ssh_key: draft.ssh_key(),
            ..NewItem::named(draft.kind, &draft.name)
        }
    }
}

/// Whether a field is one the user defined, of whichever kind.
fn is_custom(role: FieldRole) -> bool {
    matches!(
        role,
        FieldRole::Custom | FieldRole::CustomBoolean | FieldRole::CustomLinked
    )
}

/// A custom field that is one of a few things: a checkbox, which is `true` or `false`, or a
/// stand-in for one of the item's own fields, by that field's number. Whatever an item
/// already has stays one of the choices.
fn custom_field(role: FieldRole, kind: ItemKind, value: Option<&str>) -> DraftField {
    let (mut choices, fallback) = match role {
        FieldRole::CustomBoolean => (vec!["false".to_owned(), "true".to_owned()], "false"),
        _ => (linkable(kind), ""),
    };
    let value = value.filter(|value| !value.is_empty()).unwrap_or(fallback);
    if !value.is_empty() && !choices.iter().any(|choice| choice == value) {
        choices.push(value.to_owned());
    }
    DraftField {
        choices,
        ..DraftField::new(role, Some(value), false)
    }
}

/// The query that finds exactly one item, by its id.
fn by_id(id: &str, in_trash: bool) -> ItemQuery {
    ItemQuery {
        text: id.to_owned(),
        in_trash,
        ..ItemQuery::default()
    }
}

struct PendingLogin {
    request: LoginRequest,
    challenge: Challenge,
    /// Which attempt this is, so that what forgets it after a while forgets this one and
    /// not one that was started since.
    attempt: u64,
}

/// How long a login waits for its code. The master password is kept for that long, to be
/// sent again with the code, and is not kept for as long as a window happens to stay open.
const CODE_AWAITED_FOR: Duration = Duration::from_secs(10 * 60);

impl App {
    /// Creates the app over `core`. `on_change` is called, from any thread, each time the view
    /// has changed; the shell then fetches the new one with [`App::view`].
    pub fn new(
        core: Arc<Core>,
        runtime: Handle,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        let app = Arc::new(Self {
            core,
            runtime,
            ui: Mutex::new(Ui {
                activity: Activity::Idle,
                problem: None,
                pending: None,
                attempts: 0,
                search: String::new(),
                scope: Scope::All,
                selected: None,
                editor: None,
                draft_revision: 0,
                icons_revision: 0,
                renaming: None,
                verified: None,
                asking: None,
                ssh_device_asked: None,
                settings_revision: 0,
                view: Arc::new(View {
                    revision: 0,
                    screen: Screen::LoggedOut,
                    activity: Activity::Idle,
                    problem: None,
                    status: StatusLine::Nothing,
                    challenge: None,
                    account: None,
                    last_sync: None,
                    search: String::new(),
                    scope: Scope::All,
                    places: Arc::new(Vec::new()),
                    places_revision: 0,
                    icons_revision: 0,
                    settings_revision: 0,
                    device_unlock: false,
                    device_unlock_asked: 0,
                    clipboard_asked: 0,
                    items: Arc::new(Vec::new()),
                    items_revision: 0,
                    detail: None,
                    detail_revision: 0,
                    can_change: false,
                    can: Commands::default(),
                    offers: Commands::default(),
                    editing: None,
                    draft_revision: 0,
                    draft_changed: false,
                    draft_can_save: false,
                    ssh_request: None,
                    ssh_question: SshQuestion::None,
                    password_ask: None,
                }),
            }),
            icons: Icons::new(),
            on_change: Box::new(on_change),
        });
        // A shell is there to ask the user with, which is what lets the SSH agent ask.
        app.core.set_ssh_can_ask(true);
        // And one that can have the device prove its owner is there, where it is able to.
        app.core.set_asks_device(true);
        // And one with a clipboard.
        app.core.set_copies(true);
        app.refresh();

        // Follow the core, whoever changes it. The task holds the app weakly so that it ends
        // when the shell lets go of the app.
        let mut changes = app.core.subscribe();
        let weak: Weak<App> = Arc::downgrade(&app);
        app.runtime.spawn(async move {
            while changes.changed().await.is_ok() {
                match weak.upgrade() {
                    Some(app) => app.refresh(),
                    None => break,
                }
            }
        });
        app
    }

    /// The current view.
    pub fn view(&self) -> Arc<View> {
        self.ui().view.clone()
    }

    /// How many seconds a secret that a shell copied may stay on the clipboard before the
    /// shell takes it off again, or zero if it is to be left there. How long is the user's
    /// setting; doing it is the shell's job, since the clipboard is the platform's.
    pub fn clear_clipboard_secs(&self) -> u64 {
        self.core.settings().clear_clipboard_secs
    }

    /// Starts logging in. The outcome is a change of screen, a [`Challenge`], or a [`Problem`].
    ///
    /// A server whose address is plain HTTP, and is not this machine, is logged in to only
    /// with `allow_unencrypted`, which is the user having said that this is meant; without
    /// it the outcome is a problem that says so. [`ServerUrls::is_unencrypted`] tells a
    /// shell beforehand whether an address is such a one.
    pub fn login(
        self: &Arc<Self>,
        server: &str,
        email: &str,
        password: &str,
        allow_unencrypted: bool,
    ) {
        let request = LoginRequest {
            server: server.to_owned(),
            email: email.to_owned(),
            password: password.to_owned().into(),
            allow_unencrypted,
            two_factor: None,
            device_verification_code: None,
        };
        self.ui().pending = None;
        self.attempt_login(request);
    }

    /// Answers a two-step login challenge with a code from `provider`.
    pub fn answer_two_factor(self: &Arc<Self>, provider: TwoFactorProvider, code: &str) {
        let Some(mut request) = self.pending_request() else {
            return self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            ));
        };
        request.two_factor = Some(TwoFactorAnswer {
            provider,
            code: code.to_owned(),
        });
        self.attempt_login(request);
    }

    /// Answers a new-device challenge with the code the server emailed.
    pub fn answer_device_verification(self: &Arc<Self>, code: &str) {
        let Some(mut request) = self.pending_request() else {
            return self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            ));
        };
        request.device_verification_code = Some(code.to_owned());
        self.attempt_login(request);
    }

    /// Asks the server to email a two-step login code, once the user has chosen email as the
    /// method for the login that is waiting.
    pub fn request_email_code(self: &Arc<Self>) {
        let Some(request) = self.pending_request() else {
            return self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            ));
        };
        self.run(Activity::LoggingIn, move |app: Arc<App>| async move {
            app.core
                .request_email_code(&request.server, &request.email, &request.password)
                .await
        });
    }

    /// Abandons a login that is waiting for a code.
    pub fn cancel_login(&self) {
        {
            let mut ui = self.ui();
            ui.pending = None;
            ui.problem = None;
        }
        self.refresh();
    }

    /// Starts unlocking the vault with the master password.
    pub fn unlock(self: &Arc<Self>, password: &str) {
        let password = password.to_owned();
        self.run(Activity::Unlocking, move |app: Arc<App>| async move {
            app.core.unlock(&password).await.map(|_| ())
        });
    }

    /// Sets the vault up to be unlocked with this device. `secret` is what only the device
    /// can produce, once its owner has proved to be there, and `handle` what the shell needs
    /// in order to have the same secret made again: see [`Core::enable_device_unlock`]. The
    /// vault has to be open, and `password` has to be the master password: who can open
    /// the vault is not changed on the strength of its being open. The password is checked
    /// in the background, which takes as long as unlocking does, and the outcome is that
    /// [`View::device_unlock`] is set, or a [`Problem`].
    pub fn enable_device_unlock(self: &Arc<Self>, secret: &[u8], handle: &[u8], password: &str) {
        self.core.note_use();
        let secret = zeroize::Zeroizing::new(secret.to_vec());
        let handle = handle.to_vec();
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            app.core
                .enable_device_unlock(&secret, &handle, &password)
                .await
        });
    }

    /// Stops the vault from being unlocked with this device.
    pub fn disable_device_unlock(&self) {
        let result = self.core.disable_device_unlock();
        self.ui().problem = result.as_ref().err().map(Problem::from);
        self.refresh();
    }

    /// What the shell gave to be kept when unlocking with this device was set up.
    pub fn device_unlock_handle(&self) -> Option<Vec<u8>> {
        self.core.device_unlock_handle()
    }

    /// Unlocks the vault with the secret the device has produced again. There is no key to
    /// derive, so this is done before it returns: the vault is open, or there is a
    /// [`Problem`]. A shell that had the device asked while a request to use an SSH key was
    /// waiting says so with [`App::device_answered`] instead, which does this and more.
    pub fn unlock_with_device(&self, secret: &[u8]) {
        let result = self.core.unlock_with_device(secret);
        self.ui().problem = result.as_ref().err().map(Problem::from);
        self.refresh();
    }

    /// What was handed over for the clipboard since [`View::clipboard_asked`] last went
    /// up, which is then no longer kept here. A shell puts it on the clipboard as it puts
    /// its own secrets there, and wipes its copy.
    pub fn take_for_clipboard(&self) -> Option<zeroize::Zeroizing<String>> {
        self.core.take_for_clipboard()
    }

    /// Locks the vault.
    pub fn lock(&self) {
        self.ui().problem = None;
        self.core.lock();
        // The core announces a lock only if there was something to lock; the problem that
        // was showing is gone either way.
        self.refresh();
    }

    /// Says that the machine has been left: it is going to sleep, its screen was locked, or
    /// the person's session was switched away from. A shell says so whenever it sees one of
    /// those; whether the vault is then locked is decided here, by
    /// [`Setting::LockWhenAway`].
    pub fn note_away(&self) {
        if self.core.note_away() {
            self.ui().problem = None;
            self.refresh();
        }
    }

    /// Logs out and removes the account's data from this machine.
    pub fn logout(&self) {
        let result = self.core.logout();
        {
            let mut ui = self.ui();
            ui.pending = None;
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Starts downloading the vault again.
    pub fn sync(self: &Arc<Self>) {
        self.run(Activity::Syncing, move |app: Arc<App>| async move {
            app.core.sync().await.map(|_| ())
        });
    }

    /// Filters the list to the items whose name, username or address contains `text`.
    pub fn set_search(&self, text: &str) {
        self.core.note_use();
        self.ui().search = text.to_owned();
        self.refresh();
    }

    /// The icon of a website, by the host a [`Row`] or a [`Detail`] names, as the image the
    /// server's icon service sent: a PNG, an ICO or another format a toolkit reads.
    ///
    /// This never waits. `None` means there is none, or none yet: what is not known is found
    /// out in the background, and if an icon turns up, [`View::icons_revision`] goes up and
    /// the shell asks again. It is `None` for everything when the user has switched icons
    /// off, and nothing is fetched then.
    pub fn icon(self: &Arc<Self>, host: &str) -> Option<Icon> {
        if !self.core.settings().website_icons || !crate::icons::is_public_name(host) {
            return None;
        }
        match self.icons.claim(host) {
            Claim::Known(icon) => icon,
            Claim::Loading => None,
            Claim::Mine => {
                let (app, host) = (self.clone(), host.to_owned());
                self.runtime.spawn(async move {
                    if app.icons.load(&app.core, &host).await {
                        app.ui().icons_revision += 1;
                        app.refresh();
                    }
                });
                None
            }
        }
    }

    /// Makes a folder with this name.
    pub fn create_folder(self: &Arc<Self>, name: &str) {
        let name = name.to_owned();
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core.create_folder(&name).await
        });
    }

    /// Gives the folder called `name` another name. A list that was showing the folder
    /// goes on showing it.
    pub fn rename_folder(self: &Arc<Self>, name: &str, new_name: &str) {
        let (name, new_name) = (name.to_owned(), new_name.trim().to_owned());
        {
            // The view follows the vault from a task of its own, which may see the folder
            // under its new name before this command has come back to say so.
            let mut ui = self.ui();
            if ui.scope == Scope::Folder(name.clone()) {
                ui.renaming = Some((name.clone(), new_name.clone()));
            }
        }
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            let result = app.core.rename_folder(&name, &new_name).await;
            let mut ui = app.ui();
            let was_showing = ui.renaming.take().is_some();
            if result.is_ok() && was_showing && ui.scope == Scope::Folder(name) {
                ui.scope = Scope::Folder(new_name);
            }
            result
        });
    }

    /// Deletes the folder called `name`. Its items stay in the vault, in no folder.
    pub fn delete_folder(self: &Arc<Self>, name: &str) {
        let name = name.to_owned();
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core.delete_folder(&name).await
        });
    }

    /// Fetches one of the selected item's attached files, by its position in
    /// [`Detail::attachments`], decrypts it and writes it to `destination`, replacing a file
    /// that is there: a shell has asked where to put it, and about replacing.
    pub fn save_attachment(self: &Arc<Self>, attachment: usize, destination: &Path) {
        let detail = self.ui().view.detail.clone();
        if detail.as_ref().is_some_and(|detail| detail.needs_password) {
            return self.fail(&Error::InvalidInput(
                "this item asks for the master password first".into(),
            ));
        }
        let chosen = detail.as_ref().and_then(|detail| {
            let attachment = detail.attachments.get(attachment)?;
            Some((detail.id.clone(), detail.trashed, attachment.id.clone()))
        });
        let Some((item, trashed, attachment)) = chosen else {
            return self.fail(&Error::NoSuchField("that attachment".into()));
        };
        let destination = destination.to_owned();
        self.run(Activity::Downloading, move |app: Arc<App>| async move {
            app.core
                .save_attachment(&by_id(&item, trashed), &attachment, &destination, true)
                .await
                .map(|_| ())
        });
    }

    /// Attaches the file at `path`, which has to be its full path, to the selected item,
    /// under the file's own name. It is encrypted here before any of it leaves. The
    /// activity is [`Activity::Saving`] until it is done, and the item's detail then lists
    /// the new attachment.
    pub fn attach_file(self: &Arc<Self>, path: &Path) {
        let selected = self.ui().view.detail.clone();
        let Some(detail) = selected.filter(|detail| detail.send.is_none()) else {
            return self.fail(&Error::NotFound("the item to attach the file to".into()));
        };
        let path = path.to_owned();
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core
                .attach(&by_id(&detail.id, detail.trashed), &path)
                .await
                .map(|_| ())
        });
    }

    /// Takes an attachment off the selected item, for good, by its position in
    /// [`Detail::attachments`].
    pub fn remove_attachment(self: &Arc<Self>, attachment: usize) {
        let detail = self.ui().view.detail.clone();
        let chosen = detail.as_ref().and_then(|detail| {
            let attachment = detail.attachments.get(attachment)?;
            Some((detail.id.clone(), detail.trashed, attachment.id.clone()))
        });
        let Some((item, trashed, attachment)) = chosen else {
            return self.fail(&Error::NoSuchField("that attachment".into()));
        };
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            app.core
                .remove_attachment(&by_id(&item, trashed), &attachment)
                .await
                .map(|_| ())
        });
    }

    /// Chooses which of the vault's items the list shows. Nothing stays selected that is
    /// not among them. Ignored while the editor is open.
    pub fn set_scope(&self, scope: Scope) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            if ui.editor.is_some() {
                return;
            }
            ui.scope = scope;
        }
        self.refresh();
    }

    /// Selects the item to show in detail, or none. Ignored while the editor is open: what
    /// is being edited is finished or abandoned first.
    pub fn select(&self, item_id: Option<&str>) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            if ui.editor.is_some() {
                return;
            }
            ui.selected = item_id.map(str::to_owned);
            // The master password was given for the item that was being looked at, and is
            // asked for the one that is.
            if ui.verified != ui.selected {
                ui.verified = None;
            }
            if ui.asking.as_ref().map(|asking| &asking.item) != ui.selected.as_ref() {
                ui.asking = None;
            }
        }
        self.refresh();
    }

    /// Whether an item asks for the master password and has not been given it.
    fn needs_password(&self, item: &Item) -> bool {
        item.reprompt && self.ui().verified.as_deref() != Some(item.id.as_str())
    }

    /// Refuses, for an item that asks for the master password and has not been given it.
    fn check_password_given(&self, item: &Item) -> Result<()> {
        if self.needs_password(item) {
            return Err(Error::InvalidInput(
                "this item asks for the master password first".into(),
            ));
        }
        Ok(())
    }

    /// Says that something of the selected item is wanted, and returns whether it can be
    /// had now. A shell asks this before it shows, copies or opens anything of an item,
    /// whatever it is: which of those an item keeps back is said here and nowhere else.
    ///
    /// It cannot be had when the item asks for the master password again, the thing is one
    /// it keeps for after that, and the password has not been given. The core then asks for
    /// it, which the view shows as [`View::password_ask`], and the shell goes on with what
    /// was wanted once that is gone and [`Detail::needs_password`] with it. If the ask ends
    /// any other way, declined or by the item being left, what was wanted is dropped.
    pub fn ready_for(&self, wanted: Wanted) -> bool {
        self.core.note_use();
        {
            let mut ui = self.ui();
            let view = ui.view.clone();
            let Some(detail) = view.detail.as_ref().filter(|detail| detail.needs_password) else {
                return true;
            };
            let kept = match wanted {
                // What is concealed, and a code, which is as good as the key it is made
                // from for as long as it lasts. The rest is on screen as it is.
                Wanted::Field(index) => detail
                    .fields
                    .get(index)
                    .is_some_and(|field| field.concealed || field.role == FieldRole::Totp),
                Wanted::PastPassword | Wanted::Attachment => true,
                // Not asked for when the item cannot be edited anyway: the core says why
                // when it is tried.
                Wanted::Editor => view.can.has(Command::Edit),
            };
            if !kept {
                return true;
            }
            // Asked once: what else is wanted meanwhile waits for the same answer.
            if ui.asking.is_none() {
                ui.asking = Some(Asking {
                    item: detail.id.clone(),
                    wrong: false,
                    checking: false,
                });
            }
        }
        self.refresh();
        false
    }

    /// Checks the master password that was given in answer to [`View::password_ask`]. While
    /// it is checked the activity is [`Activity::Verifying`]. If it is right, the ask is
    /// over and [`Detail::needs_password`] is no longer set, until another item is selected
    /// or the vault is locked. If it is wrong, it is asked for again, and the ask says so:
    /// that is not a [`Problem`].
    pub fn confirm_password(self: &Arc<Self>, password: &str) {
        let item = {
            let mut ui = self.ui();
            match ui.asking.as_mut().filter(|asking| !asking.checking) {
                Some(asking) => {
                    asking.checking = true;
                    Some(asking.item.clone())
                }
                None => None,
            }
        };
        let Some(item) = item else {
            return self.fail(&Error::InvalidInput(
                "the master password is not being asked for".into(),
            ));
        };
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            let checked = app.core.verify_password(&password).await;
            let mut ui = app.ui();
            // Only if it is still asked for the item it was given for: the ask may have
            // been declined meanwhile, or the item left.
            let asked = ui.asking.as_ref().is_some_and(|asking| asking.item == item);
            if !asked {
                return Ok(());
            }
            match checked {
                Ok(()) => {
                    ui.asking = None;
                    ui.verified = Some(item);
                    Ok(())
                }
                Err(Error::WrongPassword) => {
                    ui.asking = Some(Asking {
                        item,
                        wrong: true,
                        checking: false,
                    });
                    Ok(())
                }
                Err(error) => {
                    ui.asking = None;
                    Err(error)
                }
            }
        });
    }

    /// Ends the asking for the master password without one: whoever was asked would not
    /// say. What was wanted of the item is not had.
    pub fn decline_password(&self) {
        self.ui().asking = None;
        self.refresh();
    }

    /// One of the passwords an item had before, by its position in
    /// [`Detail::password_history`].
    pub fn past_password(&self, item_id: &str, index: usize) -> Result<String> {
        self.core.note_use();
        let item = self.core.peek_item(item_id)?;
        self.check_password_given(&item)?;
        item.password_history
            .into_iter()
            .nth(index)
            .map(|past| past.password)
            .ok_or_else(|| Error::NoSuchField(format!("past password number {index}")))
    }

    /// What a setting is, and what a shell offers to choose from: the usual values, and
    /// whatever it is set to if that is none of them.
    pub fn setting(&self, setting: Setting) -> (u64, Vec<u64>) {
        let value = setting.read(&self.core.settings());
        let mut offered = setting.offered().to_vec();
        if !offered.contains(&value) {
            offered.push(value);
        }
        (value, offered)
    }

    /// Changes a setting, at once and for good. If it cannot be written down, that is the
    /// [`Problem`].
    pub fn set_setting(&self, setting: Setting, value: u64) {
        let mut settings = self.core.settings();
        setting.write(&mut settings, value);
        // What a password is made of has to be something a password can be made of. A
        // change that would leave nothing to make one from is not made.
        let result = settings
            .generator
            .check()
            .and_then(|()| self.core.set_settings(settings));
        {
            let mut ui = self.ui();
            ui.settings_revision += 1;
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Makes a password as the settings say one is made, for a shell to show and to copy.
    /// It is kept nowhere: the next call makes another.
    pub fn generate_password(&self) -> Result<String> {
        generate_password(&self.core.settings().generator)
    }

    // -----------------------------------------------------------------------------------------
    // Changing the vault
    // -----------------------------------------------------------------------------------------

    /// Opens the editor on an item of this kind that does not exist yet.
    ///
    /// The item starts out where the list is looking, so that it is there when it has been
    /// saved: in the folder being shown, or as a favourite among the favourites. From the
    /// trash, or from among items of another kind, the list goes back to showing
    /// everything. An SSH key item starts with a newly made key, which can be replaced
    /// with one the user already has.
    pub fn new_item(&self, kind: ItemKind) {
        let scope = self.ui().scope.clone();
        let editor = self.core.check_writable().and_then(|()| {
            let ssh_key = match kind {
                ItemKind::SshKey => Some(generate_ssh_key()?),
                ItemKind::Other => {
                    return Err(Error::InvalidInput(
                        "an item of a kind this client does not know cannot be made".into(),
                    ));
                }
                _ => None,
            };
            let mut draft = Draft::new(kind, self.core.peek_folders()?, ssh_key);
            match scope {
                Scope::Folder(name) if draft.folders.contains(&name) => draft.folder = Some(name),
                Scope::Favorites => draft.favorite = true,
                _ => {}
            }
            Ok(Editor {
                item_id: None,
                original: draft.clone(),
                draft,
            })
        });
        self.open_editor(editor);
    }

    /// Opens the editor on a Send of this kind that does not exist yet, and the list on the
    /// Sends, which is where it will be.
    pub fn new_send(&self, kind: SendKind) {
        let editor = self.core.check_writable().and_then(|()| {
            let draft = sends::new_draft(kind)?;
            Ok(Editor {
                item_id: None,
                original: draft.clone(),
                draft,
            })
        });
        self.open_editor(editor);
    }

    /// Takes the password off the selected Send, so that the link alone opens it.
    pub fn remove_send_password(self: &Arc<Self>) {
        self.change_selected(false, |app: Arc<App>, id: String| async move {
            app.core.remove_send_password(&id).await.map(|_| ())
        });
    }

    /// Opens the editor on the selected item, or on the selected Send.
    pub fn edit_selected(&self) {
        let (selected, scope) = {
            let ui = self.ui();
            (ui.selected.clone(), ui.scope.clone())
        };
        let editor = self.core.check_writable().and_then(|()| {
            let id = selected.ok_or_else(|| Error::InvalidInput("no item is selected".into()))?;
            if scope == Scope::Sends {
                let send = self.core.get_send(&id)?;
                let draft = sends::draft_of(&send);
                return Ok(Editor {
                    item_id: Some(send.id),
                    original: draft.clone(),
                    draft,
                });
            }
            let item = self.core.peek_item(&id)?;
            if item.trashed {
                return Err(Error::InvalidInput(
                    "an item in the trash has to be restored before it can be changed".into(),
                ));
            }
            // The editor shows every secret the item has.
            self.check_password_given(&item)?;
            let draft = Draft::of(&item, self.core.peek_folders()?);
            Ok(Editor {
                item_id: Some(id),
                original: draft.clone(),
                draft,
            })
        });
        self.open_editor(editor);
    }

    fn open_editor(&self, editor: Result<Editor>) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            match editor {
                // One thing is edited at a time.
                Ok(_) if ui.editor.is_some() => {}
                Ok(editor) => {
                    if editor.item_id.is_none() {
                        let is_send = editor.draft.send.is_some();
                        let stays = match &ui.scope {
                            Scope::All | Scope::Favorites | Scope::Folder(_) | Scope::NoFolder => {
                                !is_send
                            }
                            Scope::Kind(kind) => !is_send && *kind == editor.draft.kind,
                            Scope::Sends => is_send,
                            // What is made here is the user's own, and in no collection.
                            Scope::Trash | Scope::Collection(_) => false,
                        };
                        if !stays {
                            ui.scope = if is_send { Scope::Sends } else { Scope::All };
                        }
                        ui.selected = None;
                    }
                    ui.editor = Some(editor);
                    ui.draft_revision += 1;
                    ui.problem = None;
                }
                Err(error) => ui.problem = Some(Problem::from(&error)),
            }
        }
        self.refresh();
    }

    /// The item being edited, as it stands, secrets included. `None` if the editor is not
    /// open.
    pub fn draft(&self) -> Option<Draft> {
        self.ui().editor.as_ref().map(|editor| editor.draft.clone())
    }

    /// Sets the name of the item being edited.
    pub fn set_draft_name(&self, name: &str) {
        self.edit_draft(|draft| {
            draft.name = name.to_owned();
            false
        });
    }

    /// Sets the value of a field of the item being edited, by the field's position in
    /// [`Draft::fields`].
    ///
    /// A field that is one of a few things takes one of [`DraftField::choices`] or nothing,
    /// and a field that follows from another takes nothing at all. Setting the private key
    /// of an SSH key item works out its public key and fingerprint again.
    pub fn set_draft_value(&self, field: usize, value: &str) {
        self.edit_draft(|draft| {
            let Some(field) = draft.fields.get_mut(field) else {
                return false;
            };
            let is_a_choice = field.choices.is_empty()
                || value.is_empty()
                || field.choices.iter().any(|choice| choice == value);
            if field.fixed || !is_a_choice {
                return false;
            }
            field.value = value.to_owned();
            field.role == FieldRole::SshPrivateKey && draft.follow_private_key()
        });
    }

    /// Says how an address of the login being edited is matched.
    pub fn set_draft_matching(&self, field: usize, matching: UriMatch) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && field.role == FieldRole::Uri
            {
                field.matching = matching;
            }
            false
        });
    }

    /// Replaces the key of the SSH key item being edited with a newly made one.
    pub fn generate_draft_ssh_key(&self) {
        match generate_ssh_key() {
            Ok(key) => self.edit_draft(|draft| {
                let is_ssh_key = draft.kind == ItemKind::SshKey;
                if is_ssh_key {
                    draft.set_ssh_key(key);
                }
                is_ssh_key
            }),
            Err(error) => self.fail(&error),
        }
    }

    /// Sets the name of a custom field of the item being edited.
    pub fn set_draft_label(&self, field: usize, label: &str) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && is_custom(field.role)
            {
                field.label = label.to_owned();
            }
            false
        });
    }

    /// Says whether the value of a custom field of the item being edited is to be
    /// concealed.
    pub fn set_draft_concealed(&self, field: usize, concealed: bool) {
        self.edit_draft(|draft| match draft.fields.get_mut(field) {
            Some(field) if field.role == FieldRole::Custom && field.concealed != concealed => {
                field.concealed = concealed;
                true
            }
            // Whether a Send's text is shown at once to whoever opens it. The text is typed
            // in the open either way, so nothing about its row changes.
            Some(field) if field.role == FieldRole::SendText => {
                field.concealed = concealed;
                false
            }
            _ => false,
        });
    }

    /// Adds an empty field of this kind to the item being edited, after the last one of its
    /// kind, if [`Draft::can_add`] says there can be one.
    pub fn add_draft_field(&self, role: FieldRole) {
        self.edit_draft(|draft| draft.add(role));
    }

    /// Takes a field of the item being edited away, if [`Draft::can_remove`] says it can go.
    pub fn remove_draft_field(&self, field: usize) {
        self.edit_draft(|draft| {
            let can_remove = draft.can_remove(field);
            if can_remove {
                draft.fields.remove(field);
            }
            can_remove
        });
    }

    /// Puts the item being edited into the folder with this name, which has to be one of
    /// [`Draft::folders`], or into none.
    pub fn set_draft_folder(&self, folder: Option<&str>) {
        self.edit_draft(|draft| {
            match folder {
                None => draft.folder = None,
                Some(name) if draft.folders.iter().any(|folder| folder == name) => {
                    draft.folder = Some(name.to_owned());
                }
                Some(_) => {}
            }
            false
        });
    }

    /// Says whether the item being edited is to ask for the master password again before
    /// its secrets are shown.
    pub fn set_draft_reprompt(&self, reprompt: bool) {
        self.edit_draft(|draft| {
            if draft.send.is_none() {
                draft.reprompt = reprompt;
            }
            false
        });
    }

    /// Says whether the item being edited is a favourite.
    pub fn set_draft_favorite(&self, favorite: bool) {
        self.edit_draft(|draft| {
            draft.favorite = favorite;
            false
        });
    }

    /// Replaces the password of the login being edited with a newly generated one.
    pub fn generate_draft_password(&self) {
        match generate_password(&self.core.settings().generator) {
            Ok(password) => self.edit_draft(|draft| {
                let field = draft
                    .fields
                    .iter_mut()
                    .find(|field| field.role == FieldRole::Password);
                match field {
                    Some(field) => {
                        field.value = password;
                        true
                    }
                    None => false,
                }
            }),
            Err(error) => self.fail(&error),
        }
    }

    /// Changes the draft. `change` says whether a shell has to fetch the draft again to
    /// show what was done.
    fn edit_draft(&self, change: impl FnOnce(&mut Draft) -> bool) {
        // Typing into an editor is use of the vault if anything is.
        self.core.note_use();
        {
            let mut ui = self.ui();
            // What is being saved is what was there when saving began.
            if ui.activity == Activity::Saving {
                return;
            }
            let Some(editor) = ui.editor.as_mut() else {
                return;
            };
            if change(&mut editor.draft) {
                ui.draft_revision += 1;
            }
        }
        self.refresh_editor();
    }

    /// Starts saving the item being edited. When it has been saved the editor closes and the
    /// item is the selected one; if it cannot be, the editor stays open over a [`Problem`].
    pub fn save(self: &Arc<Self>) {
        let Some(editor) = self.ui().editor.clone() else {
            return self.fail(&Error::InvalidInput("nothing is being edited".into()));
        };
        if let Some(problem) = editor.problem() {
            return self.fail(&Error::InvalidInput(problem));
        }
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            let saved = if editor.draft.send.is_some() {
                let now = unix_now();
                match &editor.item_id {
                    Some(id) => {
                        let changes = sends::changes(&editor.original, &editor.draft, now);
                        app.core.edit_send(id, changes).await?.id
                    }
                    None => {
                        let new = sends::new_send(&editor.draft, now)?;
                        app.core.create_send(new).await?.id
                    }
                }
            } else {
                match &editor.item_id {
                    Some(id) => app.core.edit(&by_id(id, false), editor.changes()).await?.id,
                    None => app.core.create_item(editor.new_item()).await?.id,
                }
            };
            let mut ui = app.ui();
            ui.editor = None;
            ui.selected = Some(saved);
            Ok(())
        });
    }

    /// Closes the editor and forgets what was in it.
    pub fn cancel_edit(&self) {
        {
            let mut ui = self.ui();
            if ui.activity == Activity::Saving {
                return;
            }
            ui.editor = None;
            ui.problem = None;
        }
        self.refresh();
    }

    /// Marks the selected item as a favourite, or no longer one.
    pub fn set_favorite(self: &Arc<Self>, favorite: bool) {
        self.change_selected(false, move |app: Arc<App>, id: String| async move {
            app.core
                .edit(&by_id(&id, false), vec![Change::Favorite(favorite)])
                .await
                .map(|_| ())
        });
    }

    /// Moves the selected item to the trash.
    pub fn trash_selected(self: &Arc<Self>) {
        self.change_selected(false, |app: Arc<App>, id: String| async move {
            app.core.trash(&by_id(&id, false)).await.map(|_| ())
        });
    }

    /// Takes the selected item back out of the trash.
    pub fn restore_selected(self: &Arc<Self>) {
        self.change_selected(true, |app: Arc<App>, id: String| async move {
            app.core.restore(&by_id(&id, true)).await.map(|_| ())
        });
    }

    /// Deletes the selected item for good. Only an item in the trash can be: whatever is
    /// deleted has been thrown away once already. A Send has no trash, and is deleted from
    /// where it is.
    pub fn delete_selected(self: &Arc<Self>) {
        let is_send = self
            .ui()
            .view
            .detail
            .as_ref()
            .is_some_and(|detail| detail.send.is_some());
        if is_send {
            return self.change_selected(false, |app: Arc<App>, id: String| async move {
                app.core.delete_send(&id).await.map(|_| ())
            });
        }
        self.change_selected(true, |app: Arc<App>, id: String| async move {
            app.core.delete(&by_id(&id, true)).await.map(|_| ())
        });
    }

    /// Runs a change to the selected item, which has to be in the trash or out of it as the
    /// change requires. Not while the editor is open.
    fn change_selected<F, Fut>(self: &Arc<Self>, in_trash: bool, change: F)
    where
        F: FnOnce(Arc<App>, String) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let (detail, is_editing) = {
            let ui = self.ui();
            (ui.view.detail.clone(), ui.editor.is_some())
        };
        if is_editing {
            return;
        }
        let Some(detail) = detail else {
            return self.fail(&Error::InvalidInput("no item is selected".into()));
        };
        if detail.trashed != in_trash {
            let reason = if in_trash {
                "the item is not in the trash"
            } else {
                "the item is in the trash"
            };
            return self.fail(&Error::InvalidInput(reason.into()));
        }
        let id = detail.id.clone();
        self.run(Activity::Saving, move |app: Arc<App>| change(app, id));
    }

    /// The value of one field of an item, concealed or not, by its position in
    /// [`Detail::fields`]. For an authenticator field this is the current code.
    pub fn reveal(&self, item_id: &str, field: usize) -> Result<String> {
        self.core.note_use();
        let no_such_field = || Error::NoSuchField(format!("field number {field}"));
        let shown = self.ui().view.detail.clone();
        if shown.is_some_and(|detail| detail.id == item_id && detail.send.is_some()) {
            let send = self.core.get_send(item_id)?;
            let found = sends::fields_of(&send).into_iter().nth(field);
            let found = found.ok_or_else(no_such_field)?;
            return match found.role {
                FieldRole::SendLink => self.core.send_link(&send.id),
                _ => Ok(found.secret),
            };
        }
        let item = self.core.peek_item(item_id)?;
        self.check_password_given(&item)?;
        let (role, value) = fields_of(&item)
            .into_iter()
            .nth(field)
            .map(|field| (field.role, field.secret))
            .ok_or_else(|| Error::NoSuchField(format!("field number {field}")))?;
        match role {
            FieldRole::Totp => totp::code(&value, unix_now()),
            _ => Ok(value),
        }
    }

    /// The current authenticator code of a login, and how long it stays valid.
    ///
    /// Unlike [`App::reveal`], this does not count as use of the vault. A shell that shows a
    /// code asks again each time one runs out, for as long as the item is on screen, and that
    /// must not keep a vault open that nobody is sitting in front of.
    pub fn totp(&self, item_id: &str) -> Result<TotpCode> {
        let item = self.core.peek_item(item_id)?;
        // A code is as good as the key it is made from, for as long as it lasts.
        self.check_password_given(&item)?;
        let key = item
            .login
            .as_ref()
            .and_then(|login| login.totp.as_deref())
            .ok_or_else(|| Error::NoSuchField("authenticator key".into()))?;
        let now = unix_now();
        Ok(TotpCode {
            code: totp::code(key, now)?,
            seconds_left: totp::seconds_left(key, now)?,
            period: totp::period(key)?,
        })
    }

    fn ui(&self) -> MutexGuard<'_, Ui> {
        // Nothing in the state can be left half-changed by a panic elsewhere.
        self.ui
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn pending_request(&self) -> Option<LoginRequest> {
        self.ui()
            .pending
            .as_ref()
            .map(|pending| pending.request.clone())
    }

    /// Records that a command could not even start.
    fn fail(&self, error: &Error) {
        self.ui().problem = Some(Problem::from(error));
        self.refresh();
    }

    fn attempt_login(self: &Arc<Self>, request: LoginRequest) {
        self.begin(Activity::LoggingIn);
        let app = self.clone();
        self.runtime.spawn(async move {
            let result = app.core.login(request.clone()).await;
            {
                let mut ui = app.ui();
                ui.activity = Activity::Idle;
                // The codes are single-use; what is kept is the request as first made.
                let first_request = LoginRequest {
                    two_factor: None,
                    device_verification_code: None,
                    ..request
                };
                let challenge = match &result {
                    Err(Error::TwoFactorRequired(providers)) => {
                        // Which of the account's methods to show is said here, once, for
                        // every shell.
                        Some(Challenge::TwoFactor(TwoFactorProvider::offered(providers)))
                    }
                    Err(Error::DeviceVerificationRequired) => Some(Challenge::DeviceVerification),
                    _ => None,
                };
                match (result, challenge) {
                    (Ok(_), _) => ui.pending = None,
                    (Err(_), Some(challenge)) => app.await_code(&mut ui, first_request, challenge),
                    // Anything else, a wrong code included, leaves a pending challenge in
                    // place so that the user can try again.
                    (Err(error), None) => ui.problem = Some(Problem::from(&error)),
                }
            }
            app.refresh();
        });
    }

    /// Keeps a login that the server wants a code for, to be made again with the code, and
    /// sees to it that it is not kept for ever: the request holds the master password.
    /// After [`CODE_AWAITED_FOR`] the attempt is forgotten, and the form is as it was before
    /// anything was typed into it, with a word about why.
    fn await_code(self: &Arc<Self>, ui: &mut Ui, request: LoginRequest, challenge: Challenge) {
        ui.attempts += 1;
        let attempt = ui.attempts;
        ui.pending = Some(PendingLogin {
            request,
            challenge,
            attempt,
        });
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(CODE_AWAITED_FOR).await;
            let Some(app) = app.upgrade() else { return };
            {
                let mut ui = app.ui();
                // Another attempt since, or none any more, is not this one's to forget.
                if ui.pending.as_ref().map(|pending| pending.attempt) != Some(attempt) {
                    return;
                }
                ui.pending = None;
                ui.problem = Some(Problem::from(&Error::InvalidInput(
                    "the login waited too long for its code; start again".into(),
                )));
            }
            app.refresh();
        });
    }

    /// Runs a command in the background and turns its failure into a [`Problem`].
    fn run<F, Fut>(self: &Arc<Self>, activity: Activity, command: F)
    where
        F: FnOnce(Arc<App>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.begin(activity);
        let app = self.clone();
        self.runtime.spawn(async move {
            let result = command(app.clone()).await;
            {
                let mut ui = app.ui();
                ui.activity = Activity::Idle;
                ui.problem = result.as_ref().err().map(Problem::from);
            }
            app.refresh();
        });
    }

    fn begin(&self, activity: Activity) {
        {
            let mut ui = self.ui();
            ui.activity = activity;
            ui.problem = None;
        }
        self.refresh();
    }

    /// Works out the view again, and tells the shell if it is different from the last one.
    fn refresh(&self) {
        let changed = {
            let mut ui = self.ui();
            let status = self.core.status();
            let screen = match status.state {
                VaultState::LoggedOut => Screen::LoggedOut,
                VaultState::Locked => Screen::Locked,
                VaultState::Unlocked => Screen::Unlocked,
            };
            if screen != Screen::Unlocked {
                // A vault that is closed takes the editor with it, and opens again on
                // everything.
                ui.editor = None;
                ui.scope = Scope::All;
                ui.verified = None;
                ui.asking = None;
                self.icons.clear();
            }

            let everything = self.core.peek_list().unwrap_or_default();
            let folders = self.core.peek_folders().unwrap_or_default();
            if let Scope::Folder(name) = &ui.scope
                && !folders.contains(name)
            {
                ui.scope = match &ui.renaming {
                    Some((old, new)) if old == name && folders.contains(new) => {
                        Scope::Folder(new.clone())
                    }
                    // The folder was deleted, here or somewhere else.
                    _ => Scope::All,
                };
            }
            let collections = self.core.peek_collections().unwrap_or_default();
            if let Scope::Collection(id) = &ui.scope
                && !collections.iter().any(|collection| collection.id == *id)
            {
                // The collection is gone, or no longer shared with this account.
                ui.scope = Scope::All;
            }
            let scope = ui.scope.clone();
            let shared = self.core.peek_sends().unwrap_or_default();
            let places = places_of(
                &everything,
                &folders,
                &collections,
                shared.len(),
                screen == Screen::Unlocked,
            );
            let shows_icons = self.core.settings().website_icons;
            let needle = ui.search.trim().to_lowercase();
            let (rows, detail): (Vec<Row>, Option<Detail>) = if scope == Scope::Sends {
                let rows = shared
                    .iter()
                    .filter(|send| sends::matches(send, &needle))
                    .map(sends::row_of)
                    .collect();
                let selected = ui.selected.as_ref();
                let detail = selected
                    .and_then(|id| shared.iter().find(|send| send.id == *id))
                    .map(sends::detail_of);
                (rows, detail)
            } else {
                let rows = everything
                    .iter()
                    .filter(|item| in_scope(&scope, item))
                    .filter(|item| matches(item, &needle))
                    .map(|item| Row {
                        id: item.id.clone(),
                        name: item.name.clone(),
                        subtitle: item.username.clone().unwrap_or_default(),
                        kind: item.kind,
                        favorite: item.favorite,
                        icon: icon_host(&item.uris).filter(|_| shows_icons),
                        send: None,
                    })
                    .collect();
                let detail = ui
                    .selected
                    .as_ref()
                    .and_then(|id| self.core.peek_item(id).ok())
                    // An item that has gone into the trash, or come out of it, is no longer
                    // among what is being looked at.
                    .filter(|item| item.trashed == (scope == Scope::Trash))
                    .map(|item| {
                        let given = ui.verified.as_deref() == Some(item.id.as_str());
                        detail_of(&item, shows_icons, item.reprompt && !given)
                    });
                (rows, detail)
            };
            if detail.is_none() {
                // The item is gone, or the vault is locked: there is nothing selected any more.
                ui.selected = None;
            }
            // The master password is asked for the item that is shown, for as long as it
            // wants it: not for one that has gone, or that was told not to ask any more.
            let password_ask = match (&ui.asking, &detail) {
                (Some(asking), Some(detail))
                    if detail.id == asking.item && detail.needs_password =>
                {
                    Some(PasswordAsk {
                        item_name: detail.name.clone(),
                        wrong: asking.wrong,
                        checking: asking.checking,
                    })
                }
                _ => None,
            };
            if password_ask.is_none() {
                ui.asking = None;
            }
            let edited = ui
                .editor
                .as_ref()
                .and_then(|editor| editor.item_id.as_ref());
            if let Some(id) = edited
                && detail.as_ref().is_none_or(|detail| detail.id != *id)
            {
                // The item was removed from somewhere else while it was being edited here.
                ui.editor = None;
                ui.problem = Some(Problem::from(&Error::NotFound(
                    "the item that was being edited".into(),
                )));
            }

            let ssh_request = self.core.ssh_requests().into_iter().next();
            let ssh_question = ssh::question(
                ssh_request.as_ref(),
                screen,
                status.device_unlock,
                ui.ssh_device_asked,
            );

            let old = &ui.view;
            let items_changed = *old.items != rows;
            let places_changed = *old.places != places;
            let detail_changed = old.detail.as_deref() != detail.as_ref();
            let mut view = View {
                revision: old.revision,
                screen,
                activity: ui.activity,
                problem: ui.problem.clone(),
                // Settled once the rest is: see `show_editor`.
                status: StatusLine::Nothing,
                challenge: ui.pending.as_ref().map(|pending| pending.challenge.clone()),
                account: status
                    .email
                    .zip(status.server)
                    .map(|(email, server)| AccountView { email, server }),
                last_sync: status.last_sync,
                search: ui.search.clone(),
                scope,
                places: if places_changed {
                    Arc::new(places)
                } else {
                    old.places.clone()
                },
                places_revision: old.places_revision + u64::from(places_changed),
                icons_revision: ui.icons_revision,
                settings_revision: ui.settings_revision,
                device_unlock: status.device_unlock,
                device_unlock_asked: self.core.device_unlock_asked(),
                clipboard_asked: self.core.clipboard_asked(),
                items: if items_changed {
                    Arc::new(rows)
                } else {
                    old.items.clone()
                },
                items_revision: old.items_revision + u64::from(items_changed),
                detail: if detail_changed {
                    detail.map(Arc::new)
                } else {
                    old.detail.clone()
                },
                detail_revision: old.detail_revision + u64::from(detail_changed),
                can_change: screen == Screen::Unlocked && self.core.check_writable().is_ok(),
                // Settled once the rest is: see `show_editor`.
                can: Commands::default(),
                offers: Commands::default(),
                editing: None,
                draft_revision: 0,
                draft_changed: false,
                draft_can_save: false,
                ssh_request: match ssh_request {
                    // The same request as before is the same value, and no change.
                    Some(request) if old.ssh_request.as_deref() == Some(&request) => {
                        old.ssh_request.clone()
                    }
                    request => request.map(Arc::new),
                },
                ssh_question,
                password_ask,
            };
            show_editor(&mut view, &ui);
            let changed = view != **old;
            if changed {
                view.revision += 1;
                ui.view = Arc::new(view);
            }
            changed
        };
        if changed {
            (self.on_change)();
        }
    }

    /// Brings the view in line with the editor, and with nothing else. Every keystroke in an
    /// editor ends up here, and none of them changes which items there are.
    fn refresh_editor(&self) {
        let changed = {
            let mut ui = self.ui();
            let mut view = View::clone(&ui.view);
            view.problem = ui.problem.clone();
            show_editor(&mut view, &ui);
            let changed = view != *ui.view;
            if changed {
                view.revision += 1;
                ui.view = Arc::new(view);
            }
            changed
        };
        if changed {
            (self.on_change)();
        }
    }
}

/// Puts what the view says about the editor into it.
fn show_editor(view: &mut View, ui: &Ui) {
    let editor = ui.editor.as_ref();
    view.editing = editor.map(|editor| match editor.item_id {
        Some(_) => Editing::Item,
        None => Editing::NewItem,
    });
    view.draft_revision = ui.draft_revision;
    view.draft_changed = editor.is_some_and(Editor::is_changed);
    view.draft_can_save = editor.is_some_and(Editor::can_save);
    // What can be done follows from all of the above, and from the editor not least.
    (view.can, view.offers) = commands_of(view);
    view.status = if view.activity != Activity::Idle {
        StatusLine::Busy
    } else if view.problem.is_some() && view.editing.is_none() {
        StatusLine::Problem
    } else if view.last_sync.is_some() {
        StatusLine::Synced
    } else {
        StatusLine::Nothing
    };
}

/// Whether an item is among what a scope shows.
fn in_scope(scope: &Scope, item: &ItemSummary) -> bool {
    match scope {
        Scope::Trash => item.trashed,
        _ if item.trashed => false,
        Scope::All => true,
        Scope::Favorites => item.favorite,
        Scope::Kind(kind) => item.kind == *kind,
        Scope::Folder(name) => item.folder.as_ref() == Some(name),
        Scope::NoFolder => item.folder.is_none(),
        // Sends are not items.
        Scope::Sends => false,
        Scope::Collection(id) => item.collection_ids.contains(id),
    }
}

/// The kinds of item that have a place of their own, in the order to list them.
const KINDS: [ItemKind; 5] = [
    ItemKind::Login,
    ItemKind::Card,
    ItemKind::Identity,
    ItemKind::SecureNote,
    ItemKind::SshKey,
];

/// The kinds of item there are to look among and to make, in the order a shell offers
/// them: in a menu of new items, for one, and in one of places to go to.
pub fn item_kinds() -> &'static [ItemKind] {
    &KINDS
}

/// The places there are to look in, with how many items, or Sends, each has. A vault that
/// is not open has none.
fn places_of(
    items: &[ItemSummary],
    folders: &[String],
    collections: &[CollectionView],
    sends: usize,
    is_open: bool,
) -> Vec<Place> {
    if !is_open {
        return Vec::new();
    }
    let mut scopes = vec![Scope::All, Scope::Favorites];
    scopes.extend(KINDS.map(Scope::Kind));
    scopes.extend(folders.iter().cloned().map(Scope::Folder));
    if !folders.is_empty() {
        // Without folders, "in no folder" is everything, and says nothing.
        scopes.push(Scope::NoFolder);
    }
    scopes.extend(
        collections
            .iter()
            .map(|collection| Scope::Collection(collection.id.clone())),
    );
    scopes.push(Scope::Sends);
    scopes.push(Scope::Trash);
    scopes
        .into_iter()
        .map(|scope| Place {
            count: match scope {
                Scope::Sends => sends,
                _ => items.iter().filter(|item| in_scope(&scope, item)).count(),
            },
            name: match &scope {
                Scope::Collection(id) => collections
                    .iter()
                    .find(|collection| collection.id == *id)
                    .map(|collection| collection.name.clone())
                    .unwrap_or_default(),
                _ => String::new(),
            },
            scope,
        })
        .collect()
}

/// Whether an item belongs in the list for this search text, already lower-cased.
fn matches(item: &ItemSummary, needle: &str) -> bool {
    item.mentions(needle)
}

/// A field with its value, secret or not. Only [`detail_of`] and [`App::reveal`] see these.
struct FullField {
    role: FieldRole,
    label: String,
    secret: String,
    concealed: bool,
    matching: UriMatch,
}

impl FullField {
    /// The field as it is shown: what it is and how it is treated, with its value left out
    /// if that is concealed.
    fn shown(self) -> DetailField {
        let kind = self.role.value_kind();
        DetailField {
            role: self.role,
            label: self.label,
            kind,
            copies: kind == ValueKind::Text || kind == ValueKind::Month,
            opens: (self.role == FieldRole::Uri)
                .then(|| crate::autofill::web_address(&self.secret))
                .flatten(),
            value: (!self.concealed).then_some(self.secret),
            concealed: self.concealed,
            matching: self.matching,
        }
    }
}

/// The fields of an item that have a value, in display order: what the item is for first, then
/// its custom fields, then its notes.
fn fields_of(item: &Item) -> Vec<FullField> {
    /// Adds a field that has a value, and none for one that has not.
    fn add(fields: &mut Vec<FullField>, role: FieldRole, value: Option<&str>, concealed: bool) {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            fields.push(FullField {
                role,
                label: String::new(),
                secret: value.to_owned(),
                concealed,
                matching: UriMatch::Default,
            });
        }
    }
    let mut fields = Vec::new();

    if let Some(login) = &item.login {
        add(
            &mut fields,
            FieldRole::Username,
            login.username.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::Password,
            login.password.as_deref(),
            true,
        );
        add(&mut fields, FieldRole::Totp, login.totp.as_deref(), true);
        for (index, uri) in login.uris.iter().enumerate() {
            let before = fields.len();
            add(&mut fields, FieldRole::Uri, Some(uri), false);
            if let Some(field) = fields.get_mut(before) {
                field.matching = login.uri_matches.get(index).copied().unwrap_or_default();
            }
        }
    }
    for (role, property, concealed) in PROPERTIES {
        add(&mut fields, role, item.part(property), concealed);
    }
    if let Some(key) = &item.ssh_key {
        add(
            &mut fields,
            FieldRole::SshPublicKey,
            key.public_key.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::SshFingerprint,
            key.fingerprint.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::SshPrivateKey,
            key.private_key.as_deref(),
            true,
        );
    }
    for field in &item.fields {
        let stands_for = field.linked_id.map(|id| id.to_string());
        fields.push(FullField {
            role: match field.kind {
                FieldKind::Boolean => FieldRole::CustomBoolean,
                FieldKind::Linked => FieldRole::CustomLinked,
                _ => FieldRole::Custom,
            },
            label: field.name.clone(),
            // A field that stands for another says which, by that one's number.
            secret: match field.kind {
                FieldKind::Linked => stands_for.unwrap_or_default(),
                _ => field.value.clone().unwrap_or_default(),
            },
            concealed: field.kind == FieldKind::Hidden,
            matching: UriMatch::Default,
        });
    }
    add(&mut fields, FieldRole::Notes, item.notes.as_deref(), false);
    fields
}

/// The view of an item: its fields, with the concealed values left out.
fn detail_of(item: &Item, shows_icons: bool, needs_password: bool) -> Detail {
    let uris = item.login.as_ref().map(|login| login.uris.as_slice());
    Detail {
        id: item.id.clone(),
        name: item.name.clone(),
        kind: item.kind,
        favorite: item.favorite,
        folder: item.folder.clone(),
        organization: item.organization.clone(),
        trashed: item.trashed,
        fields: fields_of(item).into_iter().map(FullField::shown).collect(),
        icon: icon_host(uris.unwrap_or_default()).filter(|_| shows_icons),
        attachments: item.attachments.clone(),
        created: item.created,
        revised: item.revised,
        send: None,
        collections: item.collections.clone(),
        needs_password,
        password_history: item
            .password_history
            .iter()
            .map(|past| past.last_used)
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FieldView, LoginView};

    fn summary(name: &str, username: Option<&str>, uris: &[&str]) -> ItemSummary {
        ItemSummary {
            id: name.to_lowercase(),
            name: name.into(),
            kind: ItemKind::Login,
            username: username.map(str::to_owned),
            folder: None,
            organization: None,
            uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        }
    }

    #[test]
    fn a_search_looks_in_the_name_the_username_and_the_addresses() {
        let item = summary("GitHub", Some("Octocat"), &["https://github.com/login"]);
        for needle in ["", "git", "hub", "octo", "github.com", "/login"] {
            assert!(matches(&item, needle), "{needle:?} should match");
        }
        for needle in ["gitlab", "password"] {
            assert!(!matches(&item, needle), "{needle:?} should not match");
        }
    }

    fn login_item() -> Item {
        Item {
            id: "id".into(),
            name: "GitHub".into(),
            kind: ItemKind::Login,
            folder: Some("Work".into()),
            organization: None,
            favorite: true,
            trashed: false,
            notes: Some("a note".into()),
            login: Some(LoginView {
                username: Some("octocat".into()),
                password: Some("hunter2".into()),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                uris: vec![
                    "https://github.com".into(),
                    "https://gist.github.com".into(),
                ],
                uri_matches: vec![UriMatch::Default, UriMatch::Host],
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                FieldView {
                    name: "Plan".into(),
                    value: Some("free".into()),
                    kind: FieldKind::Text,
                    linked_id: None,
                },
                FieldView {
                    name: "PIN".into(),
                    value: Some("1234".into()),
                    kind: FieldKind::Hidden,
                    linked_id: None,
                },
            ],
            attachments: Vec::new(),
            created: Some(1_700_000_000),
            revised: Some(1_700_000_600),
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        }
    }

    #[test]
    fn a_detail_lists_the_fields_in_order_and_carries_no_secret() {
        let detail = detail_of(&login_item(), true, false);
        let roles: Vec<FieldRole> = detail.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Notes,
            ]
        );
        assert_eq!(detail.fields[0].value.as_deref(), Some("octocat"));
        assert_eq!(detail.fields[5].label, "Plan");
        assert_eq!(detail.fields[5].value.as_deref(), Some("free"));
        // The password, the authenticator key and the hidden field are marked and withheld.
        for index in [1, 2, 6] {
            assert!(detail.fields[index].concealed);
            assert_eq!(detail.fields[index].value, None);
        }
        let everything = format!("{detail:?}");
        for secret in ["hunter2", "GEZDGNBV", "1234"] {
            assert!(!everything.contains(secret), "the view leaks {secret}");
        }
    }

    /// The roles and values of a draft's fields, for comparing.
    fn rows(draft: &Draft) -> Vec<(FieldRole, &str, &str, bool)> {
        draft
            .fields
            .iter()
            .map(|field| {
                (
                    field.role,
                    field.label.as_str(),
                    field.value.as_str(),
                    field.concealed,
                )
            })
            .collect()
    }

    fn editor_on(item: &Item) -> Editor {
        let draft = Draft::of(item, vec!["Personal".into(), "Work".into()]);
        Editor {
            item_id: Some(item.id.clone()),
            original: draft.clone(),
            draft,
        }
    }

    #[test]
    fn a_draft_says_which_groups_its_fields_are_edited_in() {
        let shape = |draft: &Draft| -> Vec<(FieldGroup, usize, bool)> {
            draft
                .groups()
                .into_iter()
                .map(|group| (group.group, group.fields.len(), group.adds))
                .collect()
        };
        use FieldGroup::{Custom, Main, Notes, Websites};

        // A new login: what it is, a first address to fill in, a place for custom fields
        // though there are none, and the notes.
        let login = Draft::new(ItemKind::Login, Vec::new(), None);
        assert_eq!(
            shape(&login),
            [
                (Main, 3, false),
                (Websites, 1, true),
                (Custom, 0, true),
                (Notes, 1, false)
            ]
        );
        // Every field is in one group, and in the order of the fields.
        let placed: Vec<usize> = login
            .groups()
            .into_iter()
            .flat_map(|group| group.fields)
            .collect();
        assert_eq!(placed, (0..login.fields.len()).collect::<Vec<_>>());

        // A note has nothing first of all, and no addresses.
        let note = Draft::new(ItemKind::SecureNote, Vec::new(), None);
        assert_eq!(shape(&note), [(Custom, 0, true), (Notes, 1, false)]);

        // A login that has lost its last address keeps the place for one, after what else
        // it has.
        let mut bare = login.clone();
        bare.fields.retain(|field| field.role != FieldRole::Uri);
        assert_eq!(
            shape(&bare),
            [
                (Main, 3, false),
                (Websites, 0, true),
                (Custom, 0, true),
                (Notes, 1, false)
            ]
        );
    }

    /// The field of a draft with this role, the first if there are several.
    fn field(draft: &mut Draft, role: FieldRole) -> &mut DraftField {
        draft
            .fields
            .iter_mut()
            .find(|field| field.role == role)
            .expect("the draft has such a field")
    }

    /// What a change is, without what it carries, which may be secret and is not printed.
    fn kinds(changes: &[Change]) -> Vec<&'static str> {
        changes
            .iter()
            .map(|change| match change {
                Change::Name(_) => "name",
                Change::Username(_) => "username",
                Change::Password(_) => "password",
                Change::Totp(_) => "totp",
                Change::Notes(_) => "notes",
                Change::AddUri(_) => "add uri",
                Change::RemoveUri(_) => "remove uri",
                Change::Folder(_) => "folder",
                Change::Favorite(_) => "favorite",
                Change::SetField(_) => "set field",
                Change::RemoveField(_) => "remove field",
                Change::Uris(_) => "uris",
                Change::Fields(_) => "fields",
                Change::Set(..) => "set",
                Change::SshKey(_) => "ssh key",
                Change::Reprompt(_) => "reprompt",
            })
            .collect()
    }

    #[test]
    fn a_draft_has_every_field_that_can_be_edited_whether_or_not_it_has_a_value() {
        let draft = Draft::of(&login_item(), vec!["Work".into()]);
        assert_eq!(draft.name, "GitHub");
        assert_eq!(draft.folder.as_deref(), Some("Work"));
        assert!(draft.favorite);
        assert_eq!(
            rows(&draft),
            [
                (FieldRole::Username, "", "octocat", false),
                (FieldRole::Password, "", "hunter2", true),
                // The key the codes are made from, not a code.
                (
                    FieldRole::Totp,
                    "",
                    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    true
                ),
                (FieldRole::Uri, "", "https://github.com", false),
                (FieldRole::Uri, "", "https://gist.github.com", false),
                (FieldRole::Custom, "Plan", "free", false),
                (FieldRole::Custom, "PIN", "1234", true),
                (FieldRole::Notes, "", "a note", false),
            ]
        );

        // A login with nothing in it still has a place for each thing, and one for a first
        // address.
        let mut bare = login_item();
        bare.notes = None;
        bare.fields.clear();
        bare.login = None;
        assert_eq!(
            rows(&Draft::of(&bare, Vec::new())),
            [
                (FieldRole::Username, "", "", false),
                (FieldRole::Password, "", "", true),
                (FieldRole::Totp, "", "", true),
                (FieldRole::Uri, "", "", false),
                (FieldRole::Notes, "", "", false),
            ]
        );
        assert_eq!(
            rows(&Draft::new(ItemKind::Login, Vec::new(), None)),
            rows(&Draft::of(&bare, Vec::new()))
        );

        // Anything else has its custom fields and its notes.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        let draft = Draft::of(&note, Vec::new());
        assert_eq!(
            rows(&draft),
            [
                (FieldRole::Custom, "Plan", "free", false),
                (FieldRole::Custom, "PIN", "1234", true),
                (FieldRole::Notes, "", "a note", false),
            ]
        );
        assert!(!draft.can_add(FieldRole::Uri));
        assert!(draft.can_add(FieldRole::Custom));
        assert!(draft.can_add(FieldRole::CustomBoolean));
        // A note has no field of its own for a custom field to stand for.
        assert!(!draft.can_add(FieldRole::CustomLinked));
        assert!(!draft.can_add(FieldRole::Password));
    }

    #[test]
    fn a_custom_field_can_be_text_a_checkbox_or_a_stand_in_for_one_of_the_items_own() {
        let mut item = login_item();
        item.fields.push(FieldView {
            name: "Remember".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
            linked_id: None,
        });
        item.fields.push(FieldView {
            name: "Same as".into(),
            value: None,
            kind: FieldKind::Linked,
            linked_id: Some(101),
        });
        // On show, a link says which field it stands for by that field's number.
        let detail = detail_of(&item, true, false);
        let shown: Vec<(FieldRole, &str, Option<&str>)> = detail
            .fields
            .iter()
            .filter(|field| is_custom(field.role))
            .map(|field| (field.role, field.label.as_str(), field.value.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                (FieldRole::Custom, "Plan", Some("free")),
                (FieldRole::Custom, "PIN", None),
                (FieldRole::CustomBoolean, "Remember", Some("true")),
                (FieldRole::CustomLinked, "Same as", Some("101")),
            ]
        );
        assert_eq!(linked_role(101), Some(FieldRole::Password));
        assert_eq!(linked_role(300), Some(FieldRole::CardholderName));
        assert_eq!(linked_role(999), None);

        let mut editor = editor_on(&item);
        assert!(
            editor.changes().is_empty(),
            "opening the editor changes nothing"
        );
        let checkbox = editor.draft.fields.len() - 3;
        let link = checkbox + 1;
        assert_eq!(editor.draft.fields[checkbox].role, FieldRole::CustomBoolean);
        assert_eq!(editor.draft.fields[checkbox].choices, ["false", "true"]);
        assert_eq!(editor.draft.fields[link].role, FieldRole::CustomLinked);
        // A login's own fields that can be stood for: its username and its password.
        assert_eq!(editor.draft.fields[link].choices, ["100", "101"]);
        assert!(editor.draft.can_remove(checkbox) && editor.draft.can_remove(link));
        assert!(editor.draft.can_add(FieldRole::CustomLinked));

        editor.draft.fields[checkbox].value = "false".into();
        editor.draft.fields[link].value = "100".into();
        let changes = editor.changes();
        let [Change::Fields(fields)] = changes.as_slice() else {
            panic!("one change, to the fields");
        };
        // Every custom field is named, of whatever kind, so that none is lost.
        let named: Vec<(&str, Option<FieldKind>, &str, Option<u32>)> = fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.kind,
                    field.value.as_str(),
                    field.linked_id,
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("Plan", None, "free", None),
                ("PIN", None, "1234", None),
                ("Remember", Some(FieldKind::Boolean), "false", None),
                ("Same as", Some(FieldKind::Linked), "", Some(100)),
            ]
        );

        // New ones start as a box that is not ticked and a link that stands for nothing
        // yet, which has to be said before the item can be saved.
        assert!(editor.draft.add(FieldRole::CustomBoolean));
        assert!(editor.draft.add(FieldRole::CustomLinked));
        let added = editor.draft.fields.len() - 3;
        assert_eq!(editor.draft.fields[added].value, "false");
        assert_eq!(editor.draft.fields[added + 1].value, "");
        // Neither has a name yet, so neither counts.
        assert_eq!(editor.draft.custom_fields().len(), 4);
        editor.draft.fields[added].label = "Agreed".into();
        editor.draft.fields[added + 1].label = "User".into();
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("which field it stands for")
        );
        editor.draft.fields[added + 1].value = "100".into();
        assert_eq!(editor.draft.problem(), None);
        assert_eq!(editor.draft.custom_fields().len(), 6);

        // An item that asks for the master password again says so, and that can be changed.
        let mut editor = editor_on(&login_item());
        assert!(!editor.draft.reprompt);
        editor.draft.reprompt = true;
        assert_eq!(kinds(&editor.changes()), ["reprompt"]);
        assert!(editor.new_item().reprompt);
    }

    #[test]
    fn fields_are_added_after_the_last_of_their_kind_and_only_those_can_go_again() {
        let mut draft = Draft::of(&login_item(), Vec::new());
        assert!(draft.add(FieldRole::Uri));
        assert!(draft.add(FieldRole::Custom));
        assert!(!draft.add(FieldRole::Username));
        assert!(!draft.add(FieldRole::Notes));
        let roles: Vec<FieldRole> = draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Notes,
            ]
        );
        assert_eq!(draft.fields[5].value, "", "the new address is the last one");
        assert_eq!(draft.fields[8].label, "", "the new field is the last one");
        let removable: Vec<usize> = (0..draft.fields.len() + 1)
            .filter(|&index| draft.can_remove(index))
            .collect();
        assert_eq!(removable, [3, 4, 5, 6, 7, 8]);

        // Where there are none of a kind yet, the first goes where they would be.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        note.fields.clear();
        let mut draft = Draft::of(&note, Vec::new());
        assert!(draft.add(FieldRole::Custom));
        let roles: Vec<FieldRole> = draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(roles, [FieldRole::Custom, FieldRole::Notes]);
    }

    #[test]
    fn what_is_saved_is_what_was_changed_and_nothing_else() {
        let item = login_item();
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty());
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "there is nothing to save yet");

        // Rows that were added and left empty are not changes.
        editor.draft.add(FieldRole::Uri);
        editor.draft.add(FieldRole::Custom);
        assert!(editor.changes().is_empty());

        // One thing changed is one change.
        field(&mut editor.draft, FieldRole::Password).value = "correct horse".into();
        assert_eq!(kinds(&editor.changes()), ["password"]);
        assert!(editor.can_save());
        // Changed back, it is no change.
        field(&mut editor.draft, FieldRole::Password).value = "hunter2".into();
        assert!(!editor.is_changed());

        // Everything at once, in the order the changes are made.
        let draft = &mut editor.draft;
        draft.name = "GitHub (work)".into();
        field(draft, FieldRole::Username).value.clear();
        field(draft, FieldRole::Password).value = "correct horse".into();
        field(draft, FieldRole::Totp).value.clear();
        field(draft, FieldRole::Uri).value = "  https://github.com/login ".into();
        field(draft, FieldRole::Custom).value = "pro".into();
        field(draft, FieldRole::Notes).value = "another note".into();
        draft.folder = None;
        draft.favorite = false;
        let changes = editor.changes();
        assert_eq!(
            kinds(&changes),
            [
                "name", "username", "password", "totp", "uris", "fields", "notes", "folder",
                "favorite"
            ]
        );
        for change in &changes {
            match change {
                Change::Name(name) => assert_eq!(name, "GitHub (work)"),
                // Emptied is cleared.
                Change::Username(username) => assert_eq!(*username, None),
                Change::Password(password) => {
                    assert_eq!(password.as_deref(), Some("correct horse"))
                }
                Change::Totp(totp) => assert_eq!(*totp, None),
                // The addresses as they now are, in order, tidied, without the empty row.
                Change::Uris(uris) => {
                    // How each is matched goes with it.
                    assert_eq!(
                        uris,
                        &[
                            UriInput::from("https://github.com/login"),
                            UriInput {
                                uri: "https://gist.github.com".into(),
                                matching: UriMatch::Host,
                            },
                        ]
                    );
                }
                // The fields as they now are, each said to be concealed or not.
                Change::Fields(fields) => {
                    let fields: Vec<(&str, &str, Option<bool>)> = fields
                        .iter()
                        .map(|field| (field.name.as_str(), field.value.as_str(), field.hidden))
                        .collect();
                    assert_eq!(
                        fields,
                        [("Plan", "pro", Some(false)), ("PIN", "1234", Some(true))]
                    );
                }
                Change::Notes(notes) => assert_eq!(notes.as_deref(), Some("another note")),
                Change::Folder(folder) => assert_eq!(*folder, None),
                Change::Favorite(favorite) => assert!(!favorite),
                _ => unreachable!(),
            }
        }

        // An address written twice is one address, and one removed is gone.
        let mut editor = editor_on(&item);
        editor.draft.add(FieldRole::Uri);
        editor.draft.fields[5].value = "https://github.com".into();
        assert!(editor.changes().is_empty());
        editor.draft.fields.remove(4);
        let changes = editor.changes();
        let [Change::Uris(uris)] = changes.as_slice() else {
            panic!("one change, to the addresses");
        };
        assert_eq!(uris, &[UriInput::from("https://github.com")]);

        // A custom field can be renamed, concealed and removed.
        let mut editor = editor_on(&item);
        editor.draft.fields[5].label = "Tier".into();
        editor.draft.fields[5].concealed = true;
        editor.draft.fields.remove(6);
        let changes = editor.changes();
        let [Change::Fields(fields)] = changes.as_slice() else {
            panic!("one change, to the fields");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(
            (fields[0].name.as_str(), fields[0].hidden),
            ("Tier", Some(true))
        );

        // An item that is not a login is never asked to change what only a login has.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        let mut editor = editor_on(&note);
        field(&mut editor.draft, FieldRole::Notes).value.clear();
        assert_eq!(kinds(&editor.changes()), ["notes"]);
    }

    #[test]
    fn a_draft_that_is_missing_something_cannot_be_saved() {
        let mut editor = editor_on(&login_item());
        editor.draft.name = "   ".into();
        assert!(editor.is_changed());
        assert_eq!(
            editor.draft.problem().as_deref(),
            Some("an item needs a name")
        );
        assert!(!editor.can_save());
        editor.draft.name = "GitHub".into();

        // A custom field with a value and no name. With neither, it is a row left empty.
        editor.draft.add(FieldRole::Custom);
        let added = editor.draft.fields.len() - 2;
        editor.draft.fields[added].value = "a value".into();
        assert_eq!(
            editor.draft.problem().as_deref(),
            Some("a field needs a name")
        );
        assert!(!editor.can_save());
        editor.draft.fields[added].label = "A name".into();
        assert_eq!(editor.draft.problem(), None);
        assert!(editor.can_save());
    }

    #[test]
    fn a_new_login_is_made_of_what_was_filled_in() {
        let draft = Draft::new(ItemKind::Login, vec!["Work".into()], None);
        let mut editor = Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        };
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "a login needs a name at the least");

        editor.draft.name = "Example".into();
        assert!(editor.can_save());
        let new = editor.new_item();
        assert_eq!(new.name, "Example");
        assert!(new.username.is_none() && new.password.is_none() && new.totp.is_none());
        assert!(new.uris.is_empty() && new.fields.is_empty() && new.notes.is_none());
        assert!(new.folder.is_none() && !new.favorite);

        let draft = &mut editor.draft;
        field(draft, FieldRole::Username).value = "someone".into();
        field(draft, FieldRole::Password).value = "correct horse".into();
        field(draft, FieldRole::Uri).value = "https://example.com".into();
        draft.add(FieldRole::Uri);
        draft.add(FieldRole::Custom);
        let added = draft.fields.len() - 2;
        draft.fields[added].label = "PIN".into();
        draft.fields[added].value = "1234".into();
        draft.fields[added].concealed = true;
        field(draft, FieldRole::Notes).value = "a note".into();
        draft.folder = Some("Work".into());
        draft.favorite = true;
        let new = editor.new_item();
        assert_eq!(new.username.as_deref(), Some("someone"));
        assert_eq!(new.password.as_deref(), Some("correct horse"));
        assert_eq!(new.kind, ItemKind::Login);
        assert_eq!(new.uris, [UriInput::from("https://example.com")]);
        assert!(new.properties.is_empty() && new.ssh_key.is_none());
        assert_eq!(new.fields.len(), 1);
        assert_eq!(new.fields[0].name, "PIN");
        assert_eq!(new.fields[0].hidden, Some(true));
        assert_eq!(new.notes.as_deref(), Some("a note"));
        assert_eq!(new.folder.as_deref(), Some("Work"));
        assert!(new.favorite);
    }

    /// An item outline with nothing in it but what a scope looks at.
    fn outline(kind: ItemKind, folder: Option<&str>, favorite: bool, trashed: bool) -> ItemSummary {
        ItemSummary {
            kind,
            folder: folder.map(str::to_owned),
            favorite,
            trashed,
            ..summary("Item", None, &[])
        }
    }

    #[test]
    fn a_scope_shows_what_is_in_it() {
        let items = [
            outline(ItemKind::Login, None, false, false),
            outline(ItemKind::Login, Some("Work"), true, false),
            outline(ItemKind::Card, Some("Home"), false, false),
            outline(ItemKind::Login, Some("Work"), false, true),
            outline(ItemKind::Card, None, true, true),
        ];
        let shown = |scope: Scope| items.each_ref().map(|item| in_scope(&scope, item));
        assert_eq!(shown(Scope::All), [true, true, true, false, false]);
        assert_eq!(shown(Scope::Favorites), [false, true, false, false, false]);
        assert_eq!(shown(Scope::Trash), [false, false, false, true, true]);
        assert_eq!(
            shown(Scope::Kind(ItemKind::Login)),
            [true, true, false, false, false]
        );
        assert_eq!(
            shown(Scope::Kind(ItemKind::Card)),
            [false, false, true, false, false]
        );
        assert_eq!(shown(Scope::Kind(ItemKind::SshKey)), [false; 5]);
        assert_eq!(
            shown(Scope::Folder("Work".into())),
            [false, true, false, false, false]
        );
        assert_eq!(shown(Scope::Folder("work".into())), [false; 5]);
        assert_eq!(shown(Scope::NoFolder), [true, false, false, false, false]);

        // The places are every scope there is to choose, each with how many it shows.
        let folders = ["Empty".to_owned(), "Home".to_owned(), "Work".to_owned()];
        let places: Vec<(Scope, usize)> = places_of(&items, &folders, &[], 4, true)
            .into_iter()
            .map(|place| (place.scope, place.count))
            .collect();
        assert_eq!(
            places,
            [
                (Scope::All, 3),
                (Scope::Favorites, 1),
                (Scope::Kind(ItemKind::Login), 2),
                (Scope::Kind(ItemKind::Card), 1),
                (Scope::Kind(ItemKind::Identity), 0),
                (Scope::Kind(ItemKind::SecureNote), 0),
                (Scope::Kind(ItemKind::SshKey), 0),
                (Scope::Folder("Empty".into()), 0),
                (Scope::Folder("Home".into()), 1),
                (Scope::Folder("Work".into()), 1),
                (Scope::NoFolder, 1),
                (Scope::Sends, 4),
                (Scope::Trash, 2),
            ]
        );
        assert_eq!(shown(Scope::Sends), [false; 5], "Sends are not items");
        // Without folders there is no "in no folder", and a closed vault has no places.
        let places = places_of(&items, &[], &[], 0, true);
        assert!(!places.iter().any(|place| place.scope == Scope::NoFolder));
        assert_eq!(places.len(), 9);
        assert!(places_of(&items, &folders, &[], 4, false).is_empty());
    }

    /// An item of a kind with nothing in it, as [`Draft::new`] starts from.
    fn editor_on_new(kind: ItemKind, ssh_key: Option<SshKeyInput>) -> Editor {
        let draft = Draft::new(kind, vec!["Work".into()], ssh_key);
        Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        }
    }

    #[test]
    fn a_card_and_an_identity_are_edited_field_by_field() {
        let mut editor = editor_on_new(ItemKind::Card, None);
        let roles: Vec<FieldRole> = editor.draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::CardholderName,
                FieldRole::CardBrand,
                FieldRole::CardNumber,
                FieldRole::CardExpiryMonth,
                FieldRole::CardExpiryYear,
                FieldRole::CardSecurityCode,
                FieldRole::Notes,
            ]
        );
        // The number and the security code are typed concealed, as they are shown.
        let concealed: Vec<bool> = editor
            .draft
            .fields
            .iter()
            .map(|field| field.concealed)
            .collect();
        assert_eq!(concealed, [false, false, true, false, false, true, false]);
        // A brand and a month are one of a few things.
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardBrand).choices.len(),
            10
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardExpiryMonth).choices,
            [
                "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"
            ]
        );
        assert!(
            field(&mut editor.draft, FieldRole::CardNumber)
                .choices
                .is_empty()
        );
        assert!(!editor.draft.can_add(FieldRole::Uri) && editor.draft.can_add(FieldRole::Custom));

        editor.draft.name = "Visa".into();
        field(&mut editor.draft, FieldRole::CardNumber).value = "4111111111111111".into();
        field(&mut editor.draft, FieldRole::CardBrand).value = "Visa".into();
        field(&mut editor.draft, FieldRole::CardExpiryMonth).value = "7".into();
        let new = editor.new_item();
        assert_eq!(new.kind, ItemKind::Card);
        assert_eq!(
            new.properties,
            [
                (Property::CardBrand, "Visa".to_owned()),
                (Property::CardNumber, "4111111111111111".to_owned()),
                (Property::CardExpiryMonth, "7".to_owned()),
            ]
        );
        assert!(new.username.is_none() && new.uris.is_empty() && new.ssh_key.is_none());

        // An existing card: a change to one of its parts is a change to that part alone, and
        // what it has stays choosable even if no client offers it.
        let mut item = login_item();
        item.kind = ItemKind::Card;
        item.login = None;
        item.card = Some(crate::model::CardView {
            cardholder_name: Some("A. Holder".into()),
            brand: Some("Some Bank".into()),
            number: Some("4111111111111111".into()),
            exp_month: Some("07".into()),
            exp_year: Some("2030".into()),
            code: Some("123".into()),
        });
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty());
        let brand = field(&mut editor.draft, FieldRole::CardBrand);
        assert_eq!(brand.choices.last().map(String::as_str), Some("Some Bank"));
        assert_eq!(brand.choices.len(), 11);
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardExpiryMonth)
                .choices
                .last()
                .map(String::as_str),
            Some("07")
        );
        field(&mut editor.draft, FieldRole::CardExpiryYear).value = "2031".into();
        field(&mut editor.draft, FieldRole::CardSecurityCode)
            .value
            .clear();
        let changes = editor.changes();
        assert_eq!(kinds(&changes), ["set", "set"]);
        assert!(matches!(
            &changes[0],
            Change::Set(Property::CardExpiryYear, Some(year)) if year == "2031"
        ));
        assert!(matches!(
            &changes[1],
            Change::Set(Property::CardSecurityCode, None)
        ));
        // The detail shows it in the same order as the editor.
        let shown: Vec<FieldRole> = detail_of(&item, true, false)
            .fields
            .iter()
            .map(|f| f.role)
            .collect();
        assert_eq!(&shown[..6], &roles[..6]);

        // An identity has eighteen parts, its numbers concealed, and a title to choose.
        let mut editor = editor_on_new(ItemKind::Identity, None);
        assert_eq!(editor.draft.fields.len(), 19);
        assert_eq!(
            editor
                .draft
                .fields
                .iter()
                .filter(|field| field.concealed)
                .count(),
            3
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::IdentityTitle).choices,
            TITLES
        );
        editor.draft.name = "Me".into();
        field(&mut editor.draft, FieldRole::IdentityFirstName).value = "Ada".into();
        field(&mut editor.draft, FieldRole::IdentityCountry).value = "GB".into();
        assert_eq!(
            editor.new_item().properties,
            [
                (Property::IdentityFirstName, "Ada".to_owned()),
                (Property::IdentityCountry, "GB".to_owned()),
            ]
        );

        // A note is its name and its notes.
        let editor = editor_on_new(ItemKind::SecureNote, None);
        assert_eq!(rows(&editor.draft), [(FieldRole::Notes, "", "", false)]);
    }

    #[test]
    fn the_key_of_an_ssh_key_item_is_made_or_pasted_and_the_rest_follows() {
        let made = generate_ssh_key().unwrap();
        let mut editor = editor_on_new(ItemKind::SshKey, Some(made.clone()));
        let roles: Vec<(FieldRole, bool, bool)> = editor
            .draft
            .fields
            .iter()
            .map(|field| (field.role, field.concealed, field.fixed))
            .collect();
        assert_eq!(
            roles,
            [
                (FieldRole::SshPrivateKey, true, false),
                (FieldRole::SshPublicKey, false, true),
                (FieldRole::SshFingerprint, false, true),
                (FieldRole::Notes, false, false),
            ]
        );
        // The key it starts with is not a change, and it needs a name like anything else.
        assert!(!editor.is_changed() && !editor.can_save());
        editor.draft.name = "Server".into();
        assert!(editor.can_save());
        let new = editor.new_item();
        let key = new.ssh_key.expect("the key it was given");
        assert_eq!(key.public_key, made.public_key);
        assert_eq!(key.fingerprint, made.fingerprint);
        assert_eq!(key.private_key, made.private_key);

        // Another key pasted over it: the public key and the fingerprint follow.
        let other = generate_ssh_key().unwrap();
        field(&mut editor.draft, FieldRole::SshPrivateKey).value =
            format!("  {}  ", other.private_key);
        assert!(
            editor.draft.follow_private_key(),
            "what is shown has changed"
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::SshPublicKey).value,
            other.public_key
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::SshFingerprint).value,
            other.fingerprint
        );
        assert!(
            !editor.draft.follow_private_key(),
            "and does not change again"
        );
        let key = editor.new_item().ssh_key.expect("the pasted key");
        assert_eq!(
            key.private_key, other.private_key,
            "tidied to how a key file ends"
        );

        // Something that is no key: nothing follows, and the draft says why it cannot be
        // saved.
        field(&mut editor.draft, FieldRole::SshPrivateKey).value = "hunter2".into();
        assert!(editor.draft.follow_private_key());
        assert_eq!(field(&mut editor.draft, FieldRole::SshPublicKey).value, "");
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("not a private key")
        );
        assert!(!editor.can_save());
        field(&mut editor.draft, FieldRole::SshPrivateKey)
            .value
            .clear();
        assert!(!editor.draft.follow_private_key());
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("needs a private key")
        );

        // An existing item is left alone until its key is touched, even one whose key this
        // client could not have read; replacing the key is one change.
        let mut item = login_item();
        item.kind = ItemKind::SshKey;
        item.login = None;
        item.ssh_key = Some(crate::model::SshKeyView {
            private_key: Some("in a format from elsewhere".into()),
            public_key: Some("ssh-ed25519 AAAA".into()),
            fingerprint: Some("SHA256:abc".into()),
        });
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty() && editor.draft.problem().is_none());
        editor.draft.name = "Renamed".into();
        assert_eq!(kinds(&editor.changes()), ["name"]);
        editor.draft.set_ssh_key(made.clone());
        assert_eq!(kinds(&editor.changes()), ["name", "ssh key"]);
    }

    #[test]
    fn a_shown_field_says_what_its_value_is_and_what_is_done_with_it() {
        let mut item = login_item();
        item.fields.push(FieldView {
            name: "Remember me".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
            linked_id: None,
        });
        item.fields.push(FieldView {
            name: "Login name".into(),
            value: None,
            kind: FieldKind::Linked,
            linked_id: Some(100),
        });
        let login = item.login.as_mut().unwrap();
        login.uris = vec![
            "https://github.com/login".into(),
            "github.com".into(),
            "androidapp://com.github.android".into(),
        ];
        login.uri_matches = vec![UriMatch::Default; 3];
        let detail = detail_of(&item, true, false);
        let field = |role: FieldRole| {
            detail
                .fields
                .iter()
                .find(|field| field.role == role)
                .unwrap_or_else(|| panic!("no {role:?}"))
        };

        // Text is text, and is what a click copies.
        let username = field(FieldRole::Username);
        assert_eq!(username.kind, ValueKind::Text);
        assert!(username.copies && username.opens.is_none());
        assert!(field(FieldRole::Password).copies);
        assert!(field(FieldRole::Totp).copies);

        // A checkbox is a yes or a no, and a field that stands for another says which by
        // that one's number. Each has the name it was given. Neither is something to copy:
        // what would be copied is `true`, or a number.
        let checkbox = field(FieldRole::CustomBoolean);
        assert_eq!(checkbox.kind, ValueKind::YesOrNo);
        assert_eq!(checkbox.label, "Remember me");
        assert_eq!(checkbox.value.as_deref(), Some("true"));
        assert!(!checkbox.copies);
        let stand_in = field(FieldRole::CustomLinked);
        assert_eq!(stand_in.kind, ValueKind::StandsFor);
        assert_eq!(stand_in.label, "Login name");
        assert_eq!(stand_in.value.as_deref(), Some("100"));
        assert_eq!(linked_role(100), Some(FieldRole::Username));
        assert!(!stand_in.copies);

        // An address says what a browser is to open for it, if anything is.
        let opens: Vec<Option<&str>> = detail
            .fields
            .iter()
            .filter(|field| field.role == FieldRole::Uri)
            .map(|field| field.opens.as_deref())
            .collect();
        assert_eq!(
            opens,
            [
                Some("https://github.com/login"),
                Some("https://github.com"),
                None
            ]
        );
    }

    #[test]
    fn empty_fields_are_left_out() {
        let mut item = login_item();
        item.notes = None;
        item.fields.clear();
        let login = item.login.as_mut().unwrap();
        login.password = Some(String::new());
        login.totp = None;
        login.uris.clear();
        let detail = detail_of(&item, true, false);
        assert_eq!(detail.fields.len(), 1);
        assert_eq!(detail.fields[0].role, FieldRole::Username);
    }

    #[tokio::test]
    async fn what_can_be_done_follows_from_the_view_and_is_said_in_one_place() {
        use Command::*;
        let directory = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::open(crate::Paths::in_dir(directory.path())).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let all = [
            Sync,
            Lock,
            LogOut,
            Find,
            ChoosePlace,
            NewItem,
            NewFolder,
            NewSend,
            RenameFolder,
            DeleteFolder,
            Edit,
            Save,
            ToggleFavorite,
            AttachFile,
            MoveToTrash,
            Restore,
            Delete,
            CopySendLink,
            RemoveSendPassword,
            CopyUsername,
            CopyPassword,
            CopyCode,
            SaveAttachment,
            RemoveAttachment,
            SetUpSsh,
        ];
        let listed = |commands: Commands| -> Vec<Command> {
            all.into_iter().filter(|it| commands.has(*it)).collect()
        };
        let can = |view: &View| listed(commands_of(view).0);
        let offers = |view: &View| listed(commands_of(view).1);

        // Nobody logged in: nothing at all.
        let logged_out = View::clone(&app.view());
        assert_eq!(can(&logged_out), []);
        assert_eq!(app.view().can, Commands::default());
        // Locked: logging out, and no more.
        let locked = View {
            screen: Screen::Locked,
            ..logged_out.clone()
        };
        assert_eq!(can(&locked), [LogOut]);

        // An open vault with nothing selected.
        let open = View {
            screen: Screen::Unlocked,
            can_change: true,
            ..logged_out.clone()
        };
        assert_eq!(
            can(&open),
            [
                Sync,
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                NewItem,
                NewFolder,
                NewSend
            ]
        );
        assert_eq!(offers(&open), []);
        // Looking in a folder, the folder can be renamed and deleted.
        let in_folder = View {
            scope: Scope::Folder("Work".into()),
            ..open.clone()
        };
        assert!(commands_of(&in_folder).0.has(RenameFolder));
        assert!(commands_of(&in_folder).0.has(DeleteFolder));

        // A login is selected: what it has, and all of it can be done.
        let item = login_item();
        let selected = View {
            detail: Some(Arc::new(detail_of(&item, true, false))),
            ..open.clone()
        };
        let its_own = [
            Edit,
            ToggleFavorite,
            AttachFile,
            MoveToTrash,
            CopyUsername,
            CopyPassword,
            CopyCode,
        ];
        assert_eq!(offers(&selected), its_own);
        for command in its_own {
            assert!(commands_of(&selected).0.has(command), "{command:?}");
        }
        // While something is being sent, nothing else starts. What only reads the item,
        // as copying does, goes on.
        let busy = View {
            activity: Activity::Syncing,
            ..selected.clone()
        };
        assert_eq!(
            can(&busy),
            [
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                CopyUsername,
                CopyPassword,
                CopyCode
            ]
        );
        assert_eq!(
            offers(&busy),
            its_own,
            "what an item has does not come and go"
        );
        // With the editor open, what is selected stays as it is, and what there is to do
        // is to save, once there is something to save.
        let editing = View {
            editing: Some(Editing::Item),
            ..selected.clone()
        };
        assert_eq!(can(&editing), [Sync, Lock, LogOut, Find]);
        let changed = View {
            draft_can_save: true,
            ..editing.clone()
        };
        assert!(commands_of(&changed).0.has(Save));
        // A vault that is only read: an item goes to the trash and comes back, which
        // encrypts nothing, and is otherwise left as it is.
        let read_only = View {
            can_change: false,
            ..selected.clone()
        };
        assert_eq!(
            can(&read_only),
            [
                Sync,
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                MoveToTrash,
                CopyUsername,
                CopyPassword,
                CopyCode
            ]
        );

        // In the trash an item is taken out again or deleted, and nothing else.
        let mut binned = login_item();
        binned.trashed = true;
        let in_trash = View {
            detail: Some(Arc::new(detail_of(&binned, true, false))),
            ..open.clone()
        };
        assert_eq!(
            offers(&in_trash),
            [Restore, Delete, CopyUsername, CopyPassword, CopyCode]
        );
        assert!(!commands_of(&in_trash).0.has(Edit));

        // A locked vault offers nothing of what was selected when it locked.
        let relocked = View {
            screen: Screen::Locked,
            ..selected.clone()
        };
        assert_eq!(can(&relocked), [LogOut]);
        assert_eq!(offers(&relocked), []);
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_that_waits_for_its_code_is_forgotten_after_a_while() {
        let directory = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::open(crate::Paths::in_dir(directory.path())).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let request = || LoginRequest {
            server: "https://vault.example".into(),
            email: "someone@example.com".into(),
            password: "the master password".to_owned().into(),
            allow_unencrypted: false,
            two_factor: None,
            device_verification_code: None,
        };
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };
        // The waiting counts from when it begins, which here is once what waits has had
        // its first turn.
        let waits = |app: Arc<App>| async move {
            {
                let mut ui = app.ui();
                app.await_code(&mut ui, request(), Challenge::DeviceVerification);
            }
            app.refresh();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };

        // The server wants a code: the request is kept, master password and all, to be
        // made again with the code.
        waits(app.clone()).await;
        assert_eq!(app.view().challenge, Some(Challenge::DeviceVerification));
        assert!(app.pending_request().is_some());

        // Not for ever. With nothing typed for long enough, it is as if nothing had been.
        tokio::time::advance(CODE_AWAITED_FOR - Duration::from_secs(1)).await;
        settle().await;
        assert!(app.pending_request().is_some());
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert!(app.pending_request().is_none());
        let view = app.view();
        assert_eq!(view.challenge, None);
        assert!(
            view.problem
                .as_ref()
                .is_some_and(|problem| problem.message.contains("waited too long")),
            "{:?}",
            view.problem
        );

        // An attempt that was started since is not the old one's to forget: it has its
        // own time.
        waits(app.clone()).await;
        tokio::time::advance(CODE_AWAITED_FOR - Duration::from_secs(60)).await;
        settle().await;
        waits(app.clone()).await;
        tokio::time::advance(Duration::from_secs(120)).await;
        settle().await;
        assert!(
            app.pending_request().is_some(),
            "the newer attempt is still there"
        );
        tokio::time::advance(CODE_AWAITED_FOR).await;
        settle().await;
        assert!(app.pending_request().is_none());
    }
}
