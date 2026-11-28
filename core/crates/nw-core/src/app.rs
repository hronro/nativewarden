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

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use tokio::runtime::Handle;

use crate::{
    error::{Error, ErrorCode, Result},
    generator::{PasswordOptions, generate_password},
    model::{
        FieldKind, Item, ItemKind, ItemQuery, ItemSummary, TwoFactorAnswer, TwoFactorProvider,
    },
    session::{Core, LoginRequest, VaultState},
    store::unix_now,
    totp,
    write::{Change, FieldInput, NewLogin},
};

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
}

/// Which of the vault's items the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Everything that is not in the trash.
    #[default]
    All,
    /// The favourites.
    Favorites,
    /// What is in the trash.
    Trash,
}

/// What the editor is open on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Editing {
    /// The selected item.
    Item,
    /// A login that does not exist yet.
    NewLogin,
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
}

/// One field of the item being looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailField {
    /// What the field is.
    pub role: FieldRole,
    /// The field's own name, for custom fields. Empty for the others.
    pub label: String,
    /// The value, unless it is concealed. A concealed value is fetched with [`App::reveal`].
    pub value: Option<String>,
    /// Whether the value is a secret that should stay hidden until the user asks to see it.
    pub concealed: bool,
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
}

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
    /// The fields that can be edited, in the order to show them: for a login its username,
    /// password, authenticator key and addresses, then for any item its custom fields and
    /// its notes. A field with no value is there all the same, to be given one.
    pub fields: Vec<DraftField>,
    /// The folders there are to choose from.
    pub folders: Vec<String>,
}

impl Draft {
    /// Whether another field of this kind can be added: an address to a login, and a
    /// custom field to anything.
    pub fn can_add(&self, role: FieldRole) -> bool {
        match role {
            FieldRole::Uri => self.kind == ItemKind::Login,
            FieldRole::Custom => true,
            _ => false,
        }
    }

    /// Whether the field at this position can be taken away again: an address or a custom
    /// field. The others can only be emptied.
    pub fn can_remove(&self, index: usize) -> bool {
        self.fields
            .get(index)
            .is_some_and(|field| matches!(field.role, FieldRole::Uri | FieldRole::Custom))
    }

    /// The draft of an existing item.
    ///
    /// What a card, an identity or an SSH key is made of is not in it: those are shown and
    /// cannot be changed here yet. Nor are custom fields that are checkboxes or links to
    /// another field. All of that is left as it is when the item is saved.
    fn of(item: &Item, folders: Vec<String>) -> Self {
        let mut fields = Vec::new();
        let mut add = |role, label: &str, value: Option<&str>, concealed| {
            fields.push(DraftField {
                role,
                label: label.to_owned(),
                value: value.unwrap_or_default().to_owned(),
                concealed,
            });
        };
        if item.kind == ItemKind::Login {
            let login = item.login.as_ref();
            let part = |part: fn(&crate::model::LoginView) -> &Option<String>| {
                login.and_then(|login| part(login).as_deref())
            };
            add(
                FieldRole::Username,
                "",
                part(|login| &login.username),
                false,
            );
            add(FieldRole::Password, "", part(|login| &login.password), true);
            add(FieldRole::Totp, "", part(|login| &login.totp), true);
            let uris = login.map(|login| login.uris.as_slice()).unwrap_or_default();
            for uri in uris {
                add(FieldRole::Uri, "", Some(uri), false);
            }
            if uris.is_empty() {
                // A place to type the first one.
                add(FieldRole::Uri, "", None, false);
            }
        }
        for field in &item.fields {
            let concealed = match field.kind {
                FieldKind::Text => false,
                FieldKind::Hidden => true,
                FieldKind::Boolean | FieldKind::Linked => continue,
            };
            add(
                FieldRole::Custom,
                &field.name,
                field.value.as_deref(),
                concealed,
            );
        }
        add(FieldRole::Notes, "", item.notes.as_deref(), false);
        Self {
            kind: item.kind,
            name: item.name.clone(),
            folder: item.folder.clone(),
            favorite: item.favorite,
            fields,
            folders,
        }
    }

    /// The draft of a login that does not exist yet: every field a login has, and nothing
    /// in any of them.
    fn new_login(folders: Vec<String>) -> Self {
        let field = |role, concealed| DraftField {
            role,
            label: String::new(),
            value: String::new(),
            concealed,
        };
        Self {
            kind: ItemKind::Login,
            name: String::new(),
            folder: None,
            favorite: false,
            fields: vec![
                field(FieldRole::Username, false),
                field(FieldRole::Password, true),
                field(FieldRole::Totp, true),
                field(FieldRole::Uri, false),
                field(FieldRole::Notes, false),
            ],
            folders,
        }
    }

    /// Adds an empty field after the last one of its kind. Returns whether it did.
    fn add(&mut self, role: FieldRole) -> bool {
        if !self.can_add(role) {
            return false;
        }
        // Addresses follow the login's own fields, and custom fields come before the notes.
        let before: &[FieldRole] = match role {
            FieldRole::Uri => &[
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
            ],
            _ => &[
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Custom,
            ],
        };
        let position = self
            .fields
            .iter()
            .rposition(|field| before.contains(&field.role))
            .map_or(0, |last| last + 1);
        self.fields.insert(
            position,
            DraftField {
                role,
                label: String::new(),
                value: String::new(),
                concealed: false,
            },
        );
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

    /// The addresses that have been filled in, each once.
    fn uris(&self) -> Vec<String> {
        let mut uris: Vec<String> = Vec::new();
        for field in &self.fields {
            let uri = field.value.trim();
            if field.role == FieldRole::Uri && !uri.is_empty() && !uris.iter().any(|u| u == uri) {
                uris.push(uri.to_owned());
            }
        }
        uris
    }

    /// The custom fields that have been filled in: the name, the value, and whether the
    /// value is concealed. A row with nothing in it is one the user added and left.
    fn custom_fields(&self) -> Vec<(String, String, bool)> {
        self.fields
            .iter()
            .filter(|field| field.role == FieldRole::Custom)
            .filter(|field| !(field.label.trim().is_empty() && field.value.is_empty()))
            .map(|field| (field.label.clone(), field.value.clone(), field.concealed))
            .collect()
    }

    /// What keeps the draft from being saved, if anything does.
    fn problem(&self) -> Option<&'static str> {
        if self.name.trim().is_empty() {
            Some("an item needs a name")
        } else if self
            .custom_fields()
            .iter()
            .any(|(label, ..)| label.trim().is_empty())
        {
            Some("a field needs a name")
        } else {
            None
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
}

/// An authenticator code and how long it is good for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    /// The code.
    pub code: String,
    /// How many seconds remain before a new code replaces it.
    pub seconds_left: u64,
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
    on_change: Box<dyn Fn() + Send + Sync>,
}

/// The part of the state that belongs to the shell rather than to the vault.
struct Ui {
    activity: Activity,
    problem: Option<Problem>,
    /// A login that is waiting for a code. It keeps the password so that the user is not asked
    /// for it again, and is dropped as soon as the login succeeds or is cancelled.
    pending: Option<PendingLogin>,
    search: String,
    scope: Scope,
    selected: Option<String>,
    editor: Option<Editor>,
    /// See [`View::draft_revision`]. It never goes back, whichever editor it was for.
    draft_revision: u64,
    view: Arc<View>,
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
        if new.custom_fields() != old.custom_fields() {
            changes.push(Change::Fields(field_inputs(new)));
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
        !self.changes().is_empty()
    }

    fn can_save(&self) -> bool {
        self.draft.problem().is_none() && self.is_changed()
    }

    /// The draft as a login to create.
    fn new_login(&self) -> NewLogin {
        let draft = &self.draft;
        NewLogin {
            name: draft.name.clone(),
            username: draft.value(FieldRole::Username),
            password: draft.value(FieldRole::Password),
            totp: draft.value(FieldRole::Totp),
            uris: draft.uris(),
            notes: draft.value(FieldRole::Notes),
            folder: draft.folder.clone(),
            favorite: draft.favorite,
            fields: field_inputs(draft),
        }
    }
}

fn field_inputs(draft: &Draft) -> Vec<FieldInput> {
    draft
        .custom_fields()
        .into_iter()
        .map(|(name, value, concealed)| FieldInput {
            name,
            value,
            hidden: Some(concealed),
        })
        .collect()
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
}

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
                search: String::new(),
                scope: Scope::All,
                selected: None,
                editor: None,
                draft_revision: 0,
                view: Arc::new(View {
                    revision: 0,
                    screen: Screen::LoggedOut,
                    activity: Activity::Idle,
                    problem: None,
                    challenge: None,
                    account: None,
                    last_sync: None,
                    search: String::new(),
                    scope: Scope::All,
                    items: Arc::new(Vec::new()),
                    items_revision: 0,
                    detail: None,
                    detail_revision: 0,
                    can_change: false,
                    editing: None,
                    draft_revision: 0,
                    draft_changed: false,
                    draft_can_save: false,
                }),
            }),
            on_change: Box::new(on_change),
        });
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
    pub fn login(self: &Arc<Self>, server: &str, email: &str, password: &str) {
        let request = LoginRequest {
            server: server.to_owned(),
            email: email.to_owned(),
            password: password.to_owned(),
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

    /// Locks the vault.
    pub fn lock(&self) {
        self.ui().problem = None;
        self.core.lock();
        // The core announces a lock only if there was something to lock; the problem that
        // was showing is gone either way.
        self.refresh();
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
        }
        self.refresh();
    }

    // -----------------------------------------------------------------------------------------
    // Changing the vault
    // -----------------------------------------------------------------------------------------

    /// Opens the editor on a login that does not exist yet. The list goes back to showing
    /// everything, which is where the login will be.
    pub fn new_login(&self) {
        let editor = self
            .core
            .check_writable()
            .and_then(|()| self.core.peek_folders())
            .map(|folders| {
                let draft = Draft::new_login(folders);
                Editor {
                    item_id: None,
                    original: draft.clone(),
                    draft,
                }
            });
        self.open_editor(editor);
    }

    /// Opens the editor on the selected item.
    pub fn edit_selected(&self) {
        let selected = self.ui().selected.clone();
        let editor = self.core.check_writable().and_then(|()| {
            let id = selected.ok_or_else(|| Error::InvalidInput("no item is selected".into()))?;
            let item = self.core.peek_item(&id)?;
            if item.trashed {
                return Err(Error::InvalidInput(
                    "an item in the trash has to be restored before it can be changed".into(),
                ));
            }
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
                        ui.scope = Scope::All;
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
    pub fn set_draft_value(&self, field: usize, value: &str) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field) {
                field.value = value.to_owned();
            }
            false
        });
    }

    /// Sets the name of a custom field of the item being edited.
    pub fn set_draft_label(&self, field: usize, label: &str) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && field.role == FieldRole::Custom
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

    /// Says whether the item being edited is a favourite.
    pub fn set_draft_favorite(&self, favorite: bool) {
        self.edit_draft(|draft| {
            draft.favorite = favorite;
            false
        });
    }

    /// Replaces the password of the login being edited with a newly generated one.
    pub fn generate_draft_password(&self) {
        match generate_password(&PasswordOptions::default()) {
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
        if let Some(problem) = editor.draft.problem() {
            return self.fail(&Error::InvalidInput(problem.into()));
        }
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            let saved = match &editor.item_id {
                Some(id) => app.core.edit(&by_id(id, false), editor.changes()).await?,
                None => app.core.create_login(editor.new_login()).await?,
            };
            let mut ui = app.ui();
            ui.editor = None;
            ui.selected = Some(saved.id);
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
    /// deleted has been thrown away once already.
    pub fn delete_selected(self: &Arc<Self>) {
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
        let item = self.core.peek_item(item_id)?;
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
        let key = item
            .login
            .as_ref()
            .and_then(|login| login.totp.as_deref())
            .ok_or_else(|| Error::NoSuchField("authenticator key".into()))?;
        let now = unix_now();
        Ok(TotpCode {
            code: totp::code(key, now)?,
            seconds_left: totp::seconds_left(key, now)?,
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
                match result {
                    Ok(_) => ui.pending = None,
                    Err(Error::TwoFactorRequired(providers)) => {
                        ui.pending = Some(PendingLogin {
                            request: first_request,
                            challenge: Challenge::TwoFactor(providers),
                        });
                    }
                    Err(Error::DeviceVerificationRequired) => {
                        ui.pending = Some(PendingLogin {
                            request: first_request,
                            challenge: Challenge::DeviceVerification,
                        });
                    }
                    // Anything else, a wrong code included, leaves a pending challenge in
                    // place so that the user can try again.
                    Err(error) => ui.problem = Some(Problem::from(&error)),
                }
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
            }

            let scope = ui.scope;
            let needle = ui.search.trim().to_lowercase();
            let rows: Vec<Row> = self
                .core
                .peek_list()
                .unwrap_or_default()
                .iter()
                .filter(|item| in_scope(scope, item.trashed, item.favorite))
                .filter(|item| matches(item, &needle))
                .map(|item| Row {
                    id: item.id.clone(),
                    name: item.name.clone(),
                    subtitle: item.username.clone().unwrap_or_default(),
                    kind: item.kind,
                    favorite: item.favorite,
                })
                .collect();
            let detail = ui
                .selected
                .as_ref()
                .and_then(|id| self.core.peek_item(id).ok())
                // An item that has gone into the trash, or come out of it, is no longer
                // among what is being looked at.
                .filter(|item| item.trashed == (scope == Scope::Trash))
                .map(|item| detail_of(&item));
            if detail.is_none() {
                // The item is gone, or the vault is locked: there is nothing selected any more.
                ui.selected = None;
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

            let old = &ui.view;
            let items_changed = *old.items != rows;
            let detail_changed = old.detail.as_deref() != detail.as_ref();
            let mut view = View {
                revision: old.revision,
                screen,
                activity: ui.activity,
                problem: ui.problem.clone(),
                challenge: ui.pending.as_ref().map(|pending| pending.challenge.clone()),
                account: status
                    .email
                    .zip(status.server)
                    .map(|(email, server)| AccountView { email, server }),
                last_sync: status.last_sync,
                search: ui.search.clone(),
                scope,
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
                editing: None,
                draft_revision: 0,
                draft_changed: false,
                draft_can_save: false,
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
        None => Editing::NewLogin,
    });
    view.draft_revision = ui.draft_revision;
    view.draft_changed = editor.is_some_and(Editor::is_changed);
    view.draft_can_save = editor.is_some_and(Editor::can_save);
}

/// Whether an item is among what a scope shows.
fn in_scope(scope: Scope, trashed: bool, favorite: bool) -> bool {
    match scope {
        Scope::All => !trashed,
        Scope::Favorites => !trashed && favorite,
        Scope::Trash => trashed,
    }
}

/// Whether an item belongs in the list for this search text, already lower-cased.
fn matches(item: &ItemSummary, needle: &str) -> bool {
    needle.is_empty()
        || item.name.to_lowercase().contains(needle)
        || item
            .username
            .as_ref()
            .is_some_and(|username| username.to_lowercase().contains(needle))
        || item
            .uris
            .iter()
            .any(|uri| uri.to_lowercase().contains(needle))
}

/// A field with its value, secret or not. Only [`detail_of`] and [`App::reveal`] see these.
struct FullField {
    role: FieldRole,
    label: String,
    secret: String,
    concealed: bool,
}

/// The fields of an item that have a value, in display order: what the item is for first, then
/// its custom fields, then its notes.
fn fields_of(item: &Item) -> Vec<FullField> {
    let mut fields = Vec::new();
    let mut add = |role: FieldRole, value: &Option<String>, concealed: bool| {
        if let Some(value) = value.as_ref().filter(|value| !value.is_empty()) {
            fields.push(FullField {
                role,
                label: String::new(),
                secret: value.clone(),
                concealed,
            });
        }
    };

    if let Some(login) = &item.login {
        add(FieldRole::Username, &login.username, false);
        add(FieldRole::Password, &login.password, true);
        add(FieldRole::Totp, &login.totp, true);
        for uri in &login.uris {
            add(FieldRole::Uri, &Some(uri.clone()), false);
        }
    }
    if let Some(card) = &item.card {
        add(FieldRole::CardholderName, &card.cardholder_name, false);
        add(FieldRole::CardBrand, &card.brand, false);
        add(FieldRole::CardNumber, &card.number, true);
        add(FieldRole::CardExpiryMonth, &card.exp_month, false);
        add(FieldRole::CardExpiryYear, &card.exp_year, false);
        add(FieldRole::CardSecurityCode, &card.code, true);
    }
    if let Some(identity) = &item.identity {
        add(FieldRole::IdentityTitle, &identity.title, false);
        add(FieldRole::IdentityFirstName, &identity.first_name, false);
        add(FieldRole::IdentityMiddleName, &identity.middle_name, false);
        add(FieldRole::IdentityLastName, &identity.last_name, false);
        add(FieldRole::IdentityUsername, &identity.username, false);
        add(FieldRole::IdentityCompany, &identity.company, false);
        add(FieldRole::IdentitySsn, &identity.ssn, true);
        add(
            FieldRole::IdentityPassportNumber,
            &identity.passport_number,
            true,
        );
        add(
            FieldRole::IdentityLicenseNumber,
            &identity.license_number,
            true,
        );
        add(FieldRole::IdentityEmail, &identity.email, false);
        add(FieldRole::IdentityPhone, &identity.phone, false);
        add(FieldRole::IdentityAddress1, &identity.address1, false);
        add(FieldRole::IdentityAddress2, &identity.address2, false);
        add(FieldRole::IdentityAddress3, &identity.address3, false);
        add(FieldRole::IdentityCity, &identity.city, false);
        add(FieldRole::IdentityState, &identity.state, false);
        add(FieldRole::IdentityPostalCode, &identity.postal_code, false);
        add(FieldRole::IdentityCountry, &identity.country, false);
    }
    if let Some(key) = &item.ssh_key {
        add(FieldRole::SshPublicKey, &key.public_key, false);
        add(FieldRole::SshFingerprint, &key.fingerprint, false);
        add(FieldRole::SshPrivateKey, &key.private_key, true);
    }
    for field in &item.fields {
        fields.push(FullField {
            role: FieldRole::Custom,
            label: field.name.clone(),
            secret: field.value.clone().unwrap_or_default(),
            concealed: field.kind == FieldKind::Hidden,
        });
    }
    let mut add = |role: FieldRole, value: &Option<String>| {
        if let Some(value) = value.as_ref().filter(|value| !value.is_empty()) {
            fields.push(FullField {
                role,
                label: String::new(),
                secret: value.clone(),
                concealed: false,
            });
        }
    };
    add(FieldRole::Notes, &item.notes);
    fields
}

/// The view of an item: its fields, with the concealed values left out.
fn detail_of(item: &Item) -> Detail {
    Detail {
        id: item.id.clone(),
        name: item.name.clone(),
        kind: item.kind,
        favorite: item.favorite,
        folder: item.folder.clone(),
        organization: item.organization.clone(),
        trashed: item.trashed,
        fields: fields_of(item)
            .into_iter()
            .map(|field| DetailField {
                role: field.role,
                label: field.label,
                value: (!field.concealed).then_some(field.secret),
                concealed: field.concealed,
            })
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
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                FieldView {
                    name: "Plan".into(),
                    value: Some("free".into()),
                    kind: FieldKind::Text,
                },
                FieldView {
                    name: "PIN".into(),
                    value: Some("1234".into()),
                    kind: FieldKind::Hidden,
                },
            ],
            attachments: Vec::new(),
        }
    }

    #[test]
    fn a_detail_lists_the_fields_in_order_and_carries_no_secret() {
        let detail = detail_of(&login_item());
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
            rows(&Draft::new_login(Vec::new())),
            rows(&Draft::of(&bare, Vec::new()))
        );

        // Anything else has its custom fields and its notes. What it is made of, and custom
        // fields that are not text, are not there to be edited.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        note.fields.push(FieldView {
            name: "Remember".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
        });
        note.fields.push(FieldView {
            name: "Same as".into(),
            value: None,
            kind: FieldKind::Linked,
        });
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
        assert!(!draft.can_add(FieldRole::Password));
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
                    assert_eq!(
                        uris,
                        &["https://github.com/login", "https://gist.github.com"]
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
        assert_eq!(uris, &["https://github.com"]);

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
        assert_eq!(editor.draft.problem(), Some("an item needs a name"));
        assert!(!editor.can_save());
        editor.draft.name = "GitHub".into();

        // A custom field with a value and no name. With neither, it is a row left empty.
        editor.draft.add(FieldRole::Custom);
        let added = editor.draft.fields.len() - 2;
        editor.draft.fields[added].value = "a value".into();
        assert_eq!(editor.draft.problem(), Some("a field needs a name"));
        assert!(!editor.can_save());
        editor.draft.fields[added].label = "A name".into();
        assert_eq!(editor.draft.problem(), None);
        assert!(editor.can_save());
    }

    #[test]
    fn a_new_login_is_made_of_what_was_filled_in() {
        let draft = Draft::new_login(vec!["Work".into()]);
        let mut editor = Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        };
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "a login needs a name at the least");

        editor.draft.name = "Example".into();
        assert!(editor.can_save());
        let new = editor.new_login();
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
        let new = editor.new_login();
        assert_eq!(new.username.as_deref(), Some("someone"));
        assert_eq!(new.password.as_deref(), Some("correct horse"));
        assert_eq!(new.uris, ["https://example.com"]);
        assert_eq!(new.fields.len(), 1);
        assert_eq!(new.fields[0].name, "PIN");
        assert_eq!(new.fields[0].hidden, Some(true));
        assert_eq!(new.notes.as_deref(), Some("a note"));
        assert_eq!(new.folder.as_deref(), Some("Work"));
        assert!(new.favorite);
    }

    #[test]
    fn a_scope_shows_what_is_in_it() {
        // (trashed, favourite) for an ordinary item, a favourite, and each of them in the trash.
        let items = [(false, false), (false, true), (true, false), (true, true)];
        let shown = |scope| items.map(|(trashed, favorite)| in_scope(scope, trashed, favorite));
        assert_eq!(shown(Scope::All), [true, true, false, false]);
        assert_eq!(shown(Scope::Favorites), [false, true, false, false]);
        assert_eq!(shown(Scope::Trash), [false, false, true, true]);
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
        let detail = detail_of(&item);
        assert_eq!(detail.fields.len(), 1);
        assert_eq!(detail.fields[0].role, FieldRole::Username);
    }
}
