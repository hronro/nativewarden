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

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use tokio::runtime::Handle;

use crate::{
    error::{Error, ErrorCode, Result},
    model::{FieldKind, Item, ItemKind, ItemSummary, TwoFactorAnswer, TwoFactorProvider},
    session::{Core, LoginRequest, VaultState},
    store::unix_now,
    totp,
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
    /// The item's fields that have a value, in the order to show them.
    pub fields: Vec<DetailField>,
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
    /// The items that match the search, sorted by name, without the trash.
    pub items: Arc<Vec<Row>>,
    /// Goes up whenever `items` changes, so a shell can leave its list alone otherwise.
    pub items_revision: u64,
    /// The selected item.
    pub detail: Option<Arc<Detail>>,
    /// Goes up whenever `detail` changes.
    pub detail_revision: u64,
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
    selected: Option<String>,
    view: Arc<View>,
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
                selected: None,
                view: Arc::new(View {
                    revision: 0,
                    screen: Screen::LoggedOut,
                    activity: Activity::Idle,
                    problem: None,
                    challenge: None,
                    account: None,
                    last_sync: None,
                    search: String::new(),
                    items: Arc::new(Vec::new()),
                    items_revision: 0,
                    detail: None,
                    detail_revision: 0,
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

    /// Selects the item to show in detail, or none.
    pub fn select(&self, item_id: Option<&str>) {
        self.core.note_use();
        self.ui().selected = item_id.map(str::to_owned);
        self.refresh();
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

            let needle = ui.search.trim().to_lowercase();
            let rows: Vec<Row> = self
                .core
                .peek_list()
                .unwrap_or_default()
                .iter()
                .filter(|item| !item.trashed && matches(item, &needle))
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
                .map(|item| detail_of(&item));
            if detail.is_none() {
                // The item is gone, or the vault is locked: there is nothing selected any more.
                ui.selected = None;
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
            };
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
