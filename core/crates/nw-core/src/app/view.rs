//! The view: everything a shell needs in order to draw, and the places there are to look in.

use std::sync::Arc;

use super::{
    Commands, Confirmation, Detail, Editing, OfferedCode, PasswordAsk, SshQuestion, Typing,
};
use crate::{
    error::{Error, ErrorCode},
    model::{CollectionView, ItemKind, ItemSummary, TwoFactorProvider},
    send::SendKind,
    session::SshRequest,
};

#[cfg(doc)]
use super::{App, Command};
#[cfg(doc)]
use crate::session::Core;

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

/// The form a login is entered in, as far as the core holds it: where the login goes,
/// whether going there unencrypted was said to be meant, and how the step for a code is to
/// be put. A shell draws this and passes on what is typed and chosen; it keeps none of it,
/// and has no rule of its own about any of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoginForm {
    /// The server's address as it has been typed: see [`App::set_login_server`]. Before
    /// anything is typed it is the address of Bitwarden's own service.
    pub server: String,
    /// Whether to warn that a login to that address would cross the network unencrypted,
    /// and to offer to have it done all the same. Not while a login waits for a code: where
    /// it goes is settled by then.
    pub warns_unencrypted: bool,
    /// Whether the user has said that the unencrypted login is meant: see
    /// [`App::set_login_allows_unencrypted`]. That is said of one address and for one
    /// login, so it is taken back when the address changes and when a login comes to wait
    /// for its code.
    pub allows_unencrypted: bool,
    /// The method the code is to come from, by its position among the methods of
    /// [`Challenge::TwoFactor`]: see [`App::choose_two_factor`]. Nothing where no such
    /// challenge is waiting.
    pub chosen_method: Option<usize>,
    /// Whether there is more than one method, and so something to choose.
    pub offers_methods: bool,
    /// Whether to offer to have a code sent by email, which is for the chosen method to be
    /// that one: see [`App::request_email_code`].
    pub offers_email_code: bool,
    /// Whether a code can be entered: a login is waiting for one, and by a method this
    /// client can finish a login with.
    pub takes_code: bool,
}

/// Why the list has nothing in it, for a shell to say in the list's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Emptiness {
    /// The place that is being looked in has nothing.
    NothingThere,
    /// It has, and none of it matches what is searched for.
    NothingFound,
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
    /// The form a login is entered in.
    pub login: LoginForm,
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
    /// Which of `places` the list is showing, by its position, if it is one of them: the
    /// one a sidebar marks.
    pub place: Option<usize>,
    /// Goes up whenever an icon has arrived that [`App::icon`] did not have when it was
    /// asked: a shell then asks again for the ones it is showing.
    pub icons_revision: u64,
    /// Goes up whenever a setting has been changed with [`App::set_setting`].
    pub settings_revision: u64,
    /// Whether the account's vault can be unlocked with this device instead of the master
    /// password: with Touch ID, for one. A shell that finds this set offers it where it
    /// asks for the master password, if the device is able to just now.
    pub device_unlock: bool,
    /// Whether a shell that can have the device vouch for the person is to ask it now,
    /// without the person having said so: they have come to the app, which the shell
    /// said with [`App::note_present`], the vault is locked and can be unlocked with the
    /// device, and the device has not been asked since the vault was locked. The shell
    /// asks, and says how it went with [`App::device_answered`] whichever way it went,
    /// which ends this: also when the device cannot be asked at all just now, and then
    /// it is asked when the person next comes to the app.
    pub asks_device: bool,
    /// How often something that cannot do it itself has asked for the vault to be unlocked
    /// with the device: what fills logins in, which is a client of this app. A shell that
    /// sees this go up while the vault is locked does what it does on its own lock screen,
    /// and need not show a window for it. See [`Core::ask_device_unlock`].
    pub device_unlock_asked: u64,
    /// The items in the scope that match the search, sorted by name.
    pub items: Arc<Vec<Row>>,
    /// Goes up whenever `items` changes, so a shell can leave its list alone otherwise.
    pub items_revision: u64,
    /// Why `items` is empty, where it is.
    pub empty: Option<Emptiness>,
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
    /// What the core asks before it does something that cannot be taken back: logging out,
    /// deleting, discarding what was edited. A command that would lose something puts its
    /// question here and does nothing more. A shell asks the user, in its own words, and
    /// answers with [`App::answer_confirm`]. The question goes away by itself when what it
    /// was about does, and a shell then takes it off the screen.
    pub confirm: Option<Confirmation>,
    /// Something the person is to be told. A shell tells them, in its own words, and then
    /// says that it has with [`App::dismiss_notice`], which is when this goes away.
    pub notice: Option<Notice>,
    /// A request to type a login into another program's window that is being seen
    /// through, from the shortcut being pressed until something is typed or nothing is:
    /// see [`App::type_into`]. A shell shows what its stage calls for.
    pub typing: Option<Arc<Typing>>,
    /// The code of a login that was just filled in somewhere that had no place for the
    /// code, offered to the person until it has been used: see [`OfferedCode`]. A shell
    /// shows it in something that floats over what they are doing, with a way to have it
    /// typed, to copy it, and to put it away.
    pub code: Option<OfferedCode>,
}

/// Something the person is to be told: see [`View::notice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The settings file had been changed by something other than this program, which was
    /// found out when the vault was unlocked: it did not carry the signature that only an
    /// open vault makes. Nothing of it was kept. Every setting is back to how it starts
    /// out, and is there to be made again.
    SettingsReset,
}

/// Whether an item is among what a scope shows.
pub(super) fn in_scope(scope: &Scope, item: &ItemSummary) -> bool {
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
pub(super) fn places_of(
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
pub(super) fn matches(item: &ItemSummary, needle: &str) -> bool {
    item.mentions(needle)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
