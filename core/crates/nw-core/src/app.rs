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
    error::{Error, Result},
    generator::generate_password,
    icons::{Claim, Icon, Icons, icon_host},
    model::{ItemQuery, TwoFactorAnswer, TwoFactorProvider},
    session::{Core, LoginRequest, VaultState},
    write::Change,
};

mod code;
mod commands;
mod confirm;
mod detail;
mod draft;
mod editor;
mod login;
mod sends;
mod settings;
mod ssh;
mod typing;
mod view;

pub use code::{CodeUse, OfferedCode};
pub use commands::{Command, Commands};
use confirm::Confirming;
pub use confirm::{Confirm, Confirmation};
pub use detail::{
    Detail, DetailField, FieldGroup, FieldRole, PasswordAsk, TotpCode, ValueKind, Wanted,
    linked_role,
};
pub use draft::{Control, Draft, DraftField, DraftGroup, DraftPart, Makes};
pub use editor::Editing;
pub use settings::{Setting, SettingKind};
pub use ssh::{DeviceAnswer, SshHostSetup, SshQuestion, SshSetup};
pub use typing::{Typing, TypingStage};
pub use view::{
    AccountView, Activity, Challenge, Emptiness, LoginForm, Notice, Place, PlaceSection, Problem,
    Row, Scope, Screen, StatusLine, View, item_kinds,
};

use commands::commands_of;
use detail::detail_of;
use editor::Editor;
use view::{in_scope, matches, places_of};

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
    /// What the login form holds: see [`LoginForm`].
    login_server: String,
    login_allows_unencrypted: bool,
    chosen_method: usize,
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
    /// What was wanted of the item the master password has just been given for, until the
    /// shell takes it to do it: see [`App::take_granted`].
    granted: Option<Wanted>,
    /// What is being asked about before it is done: see [`View::confirm`].
    confirming: Option<Confirming>,
    /// The request to use an SSH key that the device has been asked about.
    ssh_device_asked: Option<u64>,
    /// Whether the person has come to the app while its vault was locked, and the device
    /// is to be asked to open it for that: see [`View::asks_device`].
    device_wanted: bool,
    /// Whether the device has been asked to open the vault since the vault was locked. It
    /// is asked once without the person saying so, and after that the asking is theirs to
    /// start.
    device_asked: bool,
    /// See [`View::settings_revision`].
    settings_revision: u64,
    /// The settings the view was last worked out with: when they are others, whoever
    /// changed them, the revision goes up.
    settings_shown: crate::Settings,
    /// The request to type a login into another program that is being seen through: see
    /// [`View::typing`].
    typing: Option<typing::TypingRequest>,
    /// How many such requests there have been, to tell one from the next.
    typing_count: u64,
    /// The login's code that is being offered to the person: see [`View::code`].
    code: Option<code::CodeOffer>,
    /// How many such offers there have been, to tell one from the next, and the one that
    /// was last seen to it that it is forgotten in time.
    code_count: u64,
    code_timed: u64,
    view: Arc<View>,
}

/// The master password being asked for again: see [`PasswordAsk`].
struct Asking {
    /// The item it is asked for, which is the selected one.
    item: String,
    wrong: bool,
    checking: bool,
    /// What was wanted of the item, which is what is had once the password is given.
    wanted: Wanted,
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
        let settings_shown = core.settings();
        let app = Arc::new(Self {
            core,
            runtime,
            ui: Mutex::new(Ui {
                activity: Activity::Idle,
                problem: None,
                pending: None,
                attempts: 0,
                login_server: crate::ServerUrls::DEFAULT.to_owned(),
                login_allows_unencrypted: false,
                chosen_method: 0,
                search: String::new(),
                scope: Scope::All,
                selected: None,
                editor: None,
                draft_revision: 0,
                icons_revision: 0,
                renaming: None,
                verified: None,
                asking: None,
                granted: None,
                confirming: None,
                ssh_device_asked: None,
                device_wanted: false,
                device_asked: false,
                settings_revision: 0,
                settings_shown,
                typing: None,
                typing_count: 0,
                code: None,
                code_count: 0,
                code_timed: 0,
                view: Arc::new(View {
                    revision: 0,
                    screen: Screen::LoggedOut,
                    activity: Activity::Idle,
                    problem: None,
                    status: StatusLine::Nothing,
                    challenge: None,
                    login: LoginForm {
                        server: crate::ServerUrls::DEFAULT.to_owned(),
                        ..LoginForm::default()
                    },
                    account: None,
                    last_sync: None,
                    search: String::new(),
                    scope: Scope::All,
                    places: Arc::new(Vec::new()),
                    places_revision: 0,
                    place: None,
                    icons_revision: 0,
                    settings_revision: 0,
                    device_unlock: false,
                    asks_device: false,
                    device_unlock_asked: 0,
                    items: Arc::new(Vec::new()),
                    empty: None,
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
                    confirm: None,
                    notice: None,
                    typing: None,
                    code: None,
                }),
            }),
            icons: Icons::new(),
            on_change: Box::new(on_change),
        });
        // A shell is there to ask the user with, which is what lets the SSH agent ask.
        app.core.set_ssh_can_ask(true);
        // And one that can have the device prove its owner is there, where it is able to.
        app.core.set_asks_device(true);
        // And one that has somewhere to show a login's code to the person.
        app.core.set_shows_codes(true);
        // What can be done with nobody logged in is part of the view the app starts with,
        // so that a shell is told of a change only where there is one.
        {
            let mut ui = app.ui();
            let mut first = View::clone(&ui.view);
            (first.can, first.offers) = commands_of(&first);
            ui.view = Arc::new(first);
        }
        app.refresh();

        // Follow the core, whoever changes it. The task holds the app weakly so that it ends
        // when the shell lets go of the app.
        let mut changes = app.core.subscribe();
        let weak: Weak<App> = Arc::downgrade(&app);
        app.runtime.spawn(async move {
            while changes.changed().await.is_ok() {
                match weak.upgrade() {
                    Some(app) => {
                        app.refresh();
                        // What the core said may have been that a code is to be offered.
                        app.forget_code_in_time();
                    }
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
    /// it the outcome is a problem that says so. [`crate::ServerUrls::is_unencrypted`] tells a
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
        // Written over when the attempt is done with it, as it is everywhere else it goes.
        let password = zeroize::Zeroizing::new(password.to_owned());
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

    /// Says that the person has come to the app: its window came to the front, or was in
    /// front when it was first shown. A shell says so whenever it sees that, and decides
    /// nothing itself. Whether it is a reason to ask the device to open the vault is
    /// decided here: it is for a vault that is locked and can be opened that way, once
    /// each time it is locked. The view then says so as [`View::asks_device`].
    ///
    /// Locking the vault is not coming to the app. Whoever locked it a moment ago is
    /// still sitting there and meant to, so nothing is asked until they come back.
    pub fn note_present(&self) {
        // What the view was last worked out from may be older than this. A vault that
        // has locked since then is one the device has not been asked about.
        self.refresh();
        let status = self.core.status();
        {
            let mut ui = self.ui();
            if status.state != VaultState::Locked
                || !status.device_unlock
                || ui.device_asked
                || ui.device_wanted
            {
                return;
            }
            ui.device_wanted = true;
        }
        self.refresh();
    }

    /// Asks whether to log out, which removes the account's data from this machine: the
    /// view then has the question as [`View::confirm`], and a yes to it logs out. Nothing
    /// is asked where nobody is logged in.
    pub fn logout(&self) {
        self.ask_to(Confirming::LogOut);
    }

    fn log_out_now(&self) {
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

    /// Asks whether to delete the folder called `name`: the view then has the question as
    /// [`View::confirm`], and a yes to it deletes the folder. Its items stay in the vault,
    /// in no folder. A folder that is not there is not asked about, and the problem says
    /// that it is not.
    pub fn delete_folder(self: &Arc<Self>, name: &str) {
        let is_there = self
            .core
            .peek_folders()
            .is_ok_and(|folders| folders.iter().any(|folder| folder == name));
        if is_there {
            self.ask_to(Confirming::DeleteFolder {
                name: name.to_owned(),
            });
        } else {
            self.delete_folder_now(name.to_owned());
        }
    }

    fn delete_folder_now(self: &Arc<Self>, name: String) {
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

    /// Asks whether to take an attachment off the selected item, for good, by its position
    /// in [`Detail::attachments`]: the view then has the question as [`View::confirm`], and
    /// a yes to it takes the file off. Not off an item that asks for the master password
    /// again and has not been given it: its files are kept for after that, to be read or to
    /// be lost, and that is not asked about.
    pub fn remove_attachment(self: &Arc<Self>, attachment: usize) {
        if let Err(error) = self.check_password_given_for_selected() {
            return self.fail(&error);
        }
        let detail = self.ui().view.detail.clone();
        let chosen = detail.as_ref().and_then(|detail| {
            let attachment = detail.attachments.get(attachment)?;
            Some((detail.id.clone(), attachment.id.clone()))
        });
        let Some((item, attachment)) = chosen else {
            return self.fail(&Error::NoSuchField("that attachment".into()));
        };
        self.ask_to(Confirming::RemoveAttachment { item, attachment });
    }

    fn remove_attachment_now(self: &Arc<Self>, item: String, attachment: String) {
        // Only off the item that is still the one being looked at, wherever it is now.
        let detail = self.ui().view.detail.clone();
        let Some(trashed) = detail
            .filter(|detail| detail.id == item)
            .map(|detail| detail.trashed)
        else {
            return self.refresh();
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

    /// Looks in one of the places the view lists, by its position in [`View::places`]: what
    /// choosing one in a sidebar does. Which place the list then shows is [`View::place`].
    pub fn choose_place(&self, place: usize) {
        let scope = self
            .ui()
            .view
            .places
            .get(place)
            .map(|place| place.scope.clone());
        match scope {
            Some(scope) => self.set_scope(scope),
            None => self.fail(&Error::InvalidInput(
                "there is no such place to look in".into(),
            )),
        }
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
                ui.granted = None;
            }
            if ui.asking.as_ref().map(|asking| &asking.item) != ui.selected.as_ref() {
                ui.asking = None;
            }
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

    /// Takes the password off the selected Send, so that the link alone opens it.
    pub fn remove_send_password(self: &Arc<Self>) {
        self.change_selected(false, |app: Arc<App>, id: String| async move {
            app.core.remove_send_password(&id).await.map(|_| ())
        });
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

    /// Moves the selected item to the trash. An item that asks for the master password
    /// again is not moved before it has been given: see [`App::ready_for`].
    pub fn trash_selected(self: &Arc<Self>) {
        if let Err(error) = self.check_password_given_for_selected() {
            return self.fail(&error);
        }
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

    /// Asks whether to delete the selected item for good: the view then has the question as
    /// [`View::confirm`], and a yes to it deletes the item. Only an item in the trash can
    /// be deleted: whatever is deleted has been thrown away once already. A Send has no
    /// trash, and is deleted from where it is. What cannot be deleted is not asked about,
    /// and the problem says why. Nor is an item that asks for the master password again,
    /// before it has been given: see [`App::ready_for`].
    pub fn delete_selected(self: &Arc<Self>) {
        if let Err(error) = self.check_password_given_for_selected() {
            return self.fail(&error);
        }
        let (item, can_delete) = {
            let ui = self.ui();
            (
                ui.view.detail.as_ref().map(|detail| detail.id.clone()),
                ui.view.can.has(Command::Delete),
            )
        };
        match item {
            Some(item) if can_delete => self.ask_to(Confirming::Delete { item }),
            // Nothing to ask about: doing it says what is wrong.
            _ => self.delete_now(),
        }
    }

    fn delete_now(self: &Arc<Self>) {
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
                    (Ok(_), _) => {
                        ui.pending = None;
                        // Whoever logs in next starts with an empty form.
                        login::start_over(&mut ui);
                    }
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
        // The step for the code begins with the first method, and with nothing said about
        // logging in unencrypted: that was said for the step that has just been taken.
        ui.chosen_method = 0;
        ui.login_allows_unencrypted = false;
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
            // A vault that has just been locked is one the device has not been asked to
            // open, and one that is not locked is not asked about.
            if screen != Screen::Locked {
                ui.device_wanted = false;
            } else if ui.view.screen != Screen::Locked {
                ui.device_wanted = false;
                ui.device_asked = false;
            }
            if screen != Screen::Unlocked {
                // A vault that is closed takes the editor with it, and opens again on
                // everything.
                ui.editor = None;
                ui.scope = Scope::All;
                ui.verified = None;
                ui.asking = None;
                ui.granted = None;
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
                // And the master password was given for it while it was being looked at. An
                // item that went into the trash asks again when it is come to there.
                ui.verified = None;
                ui.granted = None;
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

            // The settings change where no command of the app's changed them: when the
            // vault is unlocked and their file is held against its signature, and when
            // the account is logged out of. A shell reads them again all the same.
            let settings = self.core.settings();
            if settings != ui.settings_shown {
                ui.settings_shown = settings;
                ui.settings_revision += 1;
            }

            // What is being asked about is asked for as long as it is there to be done.
            let confirm = ui.confirming.as_ref().and_then(|confirming| {
                confirm::confirmation(
                    confirming,
                    screen,
                    status.email.as_deref(),
                    detail.as_ref(),
                    &folders,
                    ui.editor.is_some(),
                )
            });
            if confirm.is_none() {
                ui.confirming = None;
            }

            // A login's code that is offered, and a request to type a login, go on with
            // the vault as it now is. The code first: a new offer takes the place of a
            // login that was being typed.
            let code = code::settle(&mut ui, &self.core, screen);
            let typing = typing::settle(&mut ui, &self.core, screen);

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
                login: login::form(&ui),
                account: status
                    .email
                    .zip(status.server)
                    .map(|(email, server)| AccountView { email, server }),
                last_sync: status.last_sync,
                search: ui.search.clone(),
                place: places.iter().position(|place| place.scope == scope),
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
                asks_device: screen == Screen::Locked && status.device_unlock && ui.device_wanted,
                device_unlock_asked: self.core.device_unlock_asked(),
                // Nothing is said of an empty list while there is no vault to list.
                empty: (screen == Screen::Unlocked && rows.is_empty()).then_some(
                    if needle.is_empty() {
                        Emptiness::NothingThere
                    } else {
                        Emptiness::NothingFound
                    },
                ),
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
                confirm,
                notice: status.settings_reset.then_some(Notice::SettingsReset),
                typing: match typing {
                    // The same as before is the same value, and no change.
                    Some(typing) if old.typing.as_deref() == Some(&typing) => old.typing.clone(),
                    typing => typing.map(Arc::new),
                },
                code,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FieldKind, FieldView, Item, ItemKind, LoginView, UriMatch};

    pub(super) fn login_item() -> Item {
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

    /// The roles and values of a draft's fields, for comparing.
    pub(super) fn rows(draft: &Draft) -> Vec<(FieldRole, &str, &str, bool)> {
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
