//! The presentation layer's part in typing a login into another program: what a shell
//! shows from the moment its shortcut is pressed until the person is done.
//!
//! A shell has the mechanism: the shortcut, which window was in front, and the typing. It
//! says what it found with [`App::type_into`], and from then on draws
//! [`View::typing`](super::View::typing) and does what it says:
//!
//! - [`TypingStage::Unlock`]: the vault is locked. The shell shows where the vault is
//!   unlocked, and the request waits there.
//! - [`TypingStage::Choose`]: the person is asked which login they mean. The shell lists
//!   the logins of the view, passes on what is looked for with [`App::typing_search`],
//!   and says which was chosen with [`App::typing_choose`].
//! - [`TypingStage::Password`]: the login that was chosen asks for the master password
//!   first, which the shell asks for and passes to [`App::typing_password`].
//! - [`TypingStage::Fields`]: the login is there to be typed, one thing at a time. The
//!   shell lists what the view says it has, in something that does not take the keyboard
//!   from the window the person is typing into. For the one they point at it takes what
//!   to type with [`App::take_typing`], and types it where their cursor is. This goes on
//!   until the request ends.
//! - [`TypingStage::Unreachable`]: nothing typed here would reach that window. The shell
//!   says so.
//!
//! [`App::typing_cancel`] ends a request at any stage. One also ends by itself: when
//! another is made, when the vault is locked under it, when its login is gone, and when
//! nothing has been done with it for a while. The shortcut pressed again in the window a
//! login is being typed into ends it too: it is how the list is put away from the
//! keyboard.
//!
//! Where the person says which login they mean, they can have it remembered for the
//! window: [`Typing::remember`] is what is offered to remember the window by, and what
//! they make of that goes along with their choice. The login is then changed, like any
//! change to an item, and the view says how that went.
//!
//! The rules are in [`crate::autotype`]. That nothing is typed unless the person asked
//! for it, the vault is open, and a login that asks for the master password has been
//! given it, is kept here and not left to a shell: what to type is handed over only by
//! [`App::take_typing`], one thing at a time, and only at the stage that has them.

use std::{sync::Arc, time::Duration};

// The clock that what forgets a request goes by, so that the two agree.
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{Activity, App, Problem, Screen, Ui, by_id};
use crate::{
    Change, Core, FillCandidate, Shortcut,
    autotype::{self, TypeCaution, TypeTarget, TypedField},
    error::Error,
    session::VaultState,
    store::unix_now,
};

/// How long a request to type a login is kept with nothing done about it: the vault not
/// unlocked, no login chosen, nothing of the login typed. Whoever pressed the shortcut is
/// at the window they pressed it in for about that long, and a login that could still be
/// typed later than that would be one click away from whoever comes by.
const KEPT_FOR: Duration = Duration::from_secs(120);

/// A request to type a login, as it is kept between what a shell says of it.
pub(super) struct TypingRequest {
    /// Which request this is, counted from one.
    id: u64,
    target: TypeTarget,
    /// When something was last done about it.
    touched: Instant,
    /// What the person is looking for among the logins.
    search: String,
    stage: Stage,
    /// Whether it has been looked at with the vault open, which is when a login that is
    /// the only one for the window is taken without asking.
    settled: bool,
    /// What the login that was chosen is to be remembered for the window by, until it
    /// has been: the address that goes into the login, and the words it was made of.
    to_remember: Option<(String, String)>,
    /// How remembering went, once it has been tried.
    remembered: Option<std::result::Result<String, Problem>>,
}

enum Stage {
    Locked,
    Choosing,
    /// The master password is asked for this login.
    Asking {
        item: String,
        name: String,
        wrong: bool,
        checking: bool,
    },
    /// This login is there to be typed.
    Fields {
        item: String,
    },
    Unreachable,
}

/// A request to type a login into another program's window, as a shell shows it: see the
/// [module](self).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Typing {
    /// Which request this is. A shell keeps what it knows of the window under this, and
    /// hands it back with [`App::take_typing`].
    pub request: u64,
    /// The title of the window the login is typed into, to say what is being asked for.
    pub window: String,
    /// What the shell shows and does now.
    pub stage: TypingStage,
    /// Why the person is asked which login they mean, if for a reason of the window's
    /// own: a shell says so where it asks.
    pub caution: Option<TypeCaution>,
    /// What is being looked for among the logins.
    pub search: String,
    /// The logins to choose from, at [`TypingStage::Choose`]: the ones for the window
    /// while nothing is looked for, and otherwise the ones that were found.
    pub logins: Vec<FillCandidate>,
    /// The name of the login: the one the master password is asked for, at
    /// [`TypingStage::Password`], and the one that is there to be typed, at
    /// [`TypingStage::Fields`].
    pub login: Option<String>,
    /// Whether the master password that was given was not the one, and is asked for again.
    pub wrong: bool,
    /// What the login has to type, at [`TypingStage::Fields`], in the order a shell
    /// lists it. A shell asks for one of them by its place here.
    pub fields: Vec<TypedField>,
    /// At [`TypingStage::Choose`], what the window can be remembered by, for the login
    /// that is chosen to be the one for it from now on: words to look for in a window's
    /// title, which a shell offers and the person may change. `None` where nothing is
    /// remembered: for a browser's window, and in a vault this client does not change.
    pub remember: Option<String>,
    /// The words the login has been remembered for the window by, once it has been.
    pub remembered: Option<String>,
    /// Why it is not remembered, if it is not. At [`TypingStage::Choose`], that the words
    /// it was to be remembered by were refused, and nothing was chosen. Once the login is
    /// there to be typed, that the address could not be added to it: it is typed all the
    /// same.
    pub remember_problem: Option<Problem>,
}

/// Where a request to type a login has got to: see the [module](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypingStage {
    /// The vault is locked, and the request waits for it to be opened.
    Unlock,
    /// The person chooses which login they mean.
    Choose,
    /// The master password is asked for, for the login that was chosen.
    Password,
    /// The login is there to be typed, one thing at a time.
    Fields,
    /// Nothing typed here would reach the window.
    Unreachable,
}

impl TypingRequest {
    fn was_left_too_long(&self) -> bool {
        self.touched.elapsed() >= KEPT_FOR
    }

    /// Takes the login for typing, or asks for the master password first if the login
    /// asks for it.
    fn choose(&mut self, login: &FillCandidate) {
        self.touched = Instant::now();
        self.stage = if login.reprompt {
            Stage::Asking {
                item: login.id.clone(),
                name: login.name.clone(),
                wrong: false,
                checking: false,
            }
        } else {
            Stage::Fields {
                item: login.id.clone(),
            }
        };
    }
}

/// Brings the request in line with the vault, and says how a shell is to show it. Called
/// with every working out of the view.
pub(super) fn settle(ui: &mut Ui, core: &Core, screen: Screen) -> Option<Typing> {
    let is_over = {
        let request = ui.typing.as_ref()?;
        request.was_left_too_long()
            || !core.settings().autotype
            || match (&request.stage, screen) {
                (_, Screen::LoggedOut) => true,
                // Nothing waits on a locked vault but what was asked while it was
                // locked: a login that was being chosen, or was there to be typed, is
                // not typed after the vault has been closed on it.
                (Stage::Locked | Stage::Unreachable, _) => false,
                (_, Screen::Locked) => true,
                (_, Screen::Unlocked) => false,
            }
    };
    if is_over {
        ui.typing = None;
        return None;
    }
    let request = ui.typing.as_mut()?;
    if matches!(request.stage, Stage::Locked) && screen == Screen::Unlocked {
        request.stage = Stage::Choosing;
        request.touched = Instant::now();
    }
    let mut logins = Vec::new();
    if matches!(request.stage, Stage::Choosing) {
        logins = core
            .type_candidates(&request.target.title, &request.search)
            .unwrap_or_default();
        if !request.settled {
            // Looked at once with the vault open: the one login there is for the window
            // is the one that is meant, if nothing about the window says to ask.
            request.settled = true;
            if autotype::opens_at_once(&request.target, logins.len()) {
                let login = logins.remove(0);
                request.choose(&login);
                logins.clear();
            }
        }
    }
    let remember = (matches!(request.stage, Stage::Choosing) && core.check_writable().is_ok())
        .then(|| autotype::remembered_words(&request.target))
        .flatten();
    let (remembered, remember_problem) = match &request.remembered {
        Some(Ok(words)) => (Some(words.clone()), None),
        Some(Err(problem)) => (None, Some(problem.clone())),
        None => (None, None),
    };
    let (stage, login, wrong, fields) = match &request.stage {
        Stage::Locked => (TypingStage::Unlock, None, false, Vec::new()),
        Stage::Choosing => (TypingStage::Choose, None, false, Vec::new()),
        Stage::Asking { name, wrong, .. } => (
            TypingStage::Password,
            Some(name.clone()),
            *wrong,
            Vec::new(),
        ),
        Stage::Fields { item } => {
            let found = core
                .peek_item(item)
                .ok()
                .map(|item| (autotype::fields(&item, unix_now()), item.name))
                .filter(|(fields, _)| !fields.is_empty());
            // A login that has gone, into the trash or altogether, or has nothing left
            // to type, takes the request with it.
            let Some((fields, name)) = found else {
                ui.typing = None;
                return None;
            };
            (TypingStage::Fields, Some(name), false, fields)
        }
        Stage::Unreachable => (TypingStage::Unreachable, None, false, Vec::new()),
    };
    Some(Typing {
        request: request.id,
        window: request.target.title.clone(),
        stage,
        caution: autotype::caution(&request.target),
        search: request.search.clone(),
        logins,
        login,
        wrong,
        fields,
        remember,
        remembered,
        remember_problem,
    })
}

impl App {
    /// Sees to it that a request which nothing is done about is forgotten: the view is
    /// worked out again when it would have been left for too long, which is what ends it.
    fn forget_typing_in_time(self: &Arc<Self>) {
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(KEPT_FOR).await;
            if let Some(app) = app.upgrade() {
                app.refresh();
            }
        });
    }

    /// Says that the shortcut for typing a login was pressed with this window in front,
    /// and returns the number of the request that makes, or zero if it makes none: where
    /// logins are not typed, which is a setting, and where nobody is logged in.
    ///
    /// A request that was being seen through is over, and this one takes its place. What
    /// happens to it is in the view from then on. Pressed in the window whose login is
    /// listed to be typed, it ends that and makes no other: zero then, too.
    pub fn type_into(self: &Arc<Self>, target: TypeTarget) -> u64 {
        if !self.core.settings().autotype {
            return 0;
        }
        let screen = match self.core.status().state {
            VaultState::LoggedOut => return 0,
            VaultState::Locked => Screen::Locked,
            VaultState::Unlocked => Screen::Unlocked,
        };
        let id = {
            let mut ui = self.ui();
            // Pressed again in the window a login is being typed into, the shortcut
            // puts the list away: it has no other way to be reached from the keyboard.
            let is_there = ui.typing.as_ref().is_some_and(|request| {
                matches!(request.stage, Stage::Fields { .. }) && request.target == target
            });
            if is_there {
                ui.typing = None;
                drop(ui);
                self.refresh();
                return 0;
            }
            ui.typing_count += 1;
            let id = ui.typing_count;
            let stage = if !target.reachable {
                Stage::Unreachable
            } else if screen == Screen::Locked {
                Stage::Locked
            } else {
                Stage::Choosing
            };
            // One thing floats over the person's work at a time: a login's code that was
            // being offered gives way to this.
            ui.code = None;
            ui.typing = Some(TypingRequest {
                id,
                target,
                touched: Instant::now(),
                search: String::new(),
                stage,
                settled: false,
                to_remember: None,
                remembered: None,
            });
            id
        };
        self.forget_typing_in_time();
        self.refresh();
        id
    }

    /// Looks for logins to type among all there are, by what is in their name, their
    /// username or their addresses. With nothing to look for, the logins are again the
    /// ones for the window.
    pub fn typing_search(self: &Arc<Self>, text: &str) {
        let is_looking = match self.ui().typing.as_mut() {
            Some(request) if matches!(request.stage, Stage::Choosing) => {
                request.search = text.to_owned();
                request.touched = Instant::now();
                true
            }
            _ => false,
        };
        if is_looking {
            self.forget_typing_in_time();
        }
        self.refresh();
    }

    /// Chooses the login that is meant, by its id. It has to be one of the logins the
    /// view offers just now. A login that asks for the master password is not there to be
    /// typed before that has been given: see [`App::typing_password`].
    ///
    /// With `remember`, the login is remembered for the window by those words, which are
    /// what [`Typing::remember`] offered or what the person made of it: an address that
    /// says so is added to the login, once the login is there to be typed. Words that
    /// would not be for this window are refused, and nothing is chosen: why is the
    /// request's own to say, in [`Typing::remember_problem`], and not the problem of
    /// the app, which may be of something else and older.
    pub fn typing_choose(self: &Arc<Self>, item: &str, remember: Option<&str>) {
        let chosen = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) if matches!(request.stage, Stage::Choosing) => {
                    let to_remember = match remember {
                        Some(words) => autotype::remembering(words, &request.target)
                            .map(|address| Some((address, words.trim().to_owned()))),
                        None => Ok(None),
                    };
                    let login = self
                        .core
                        .type_candidates(&request.target.title, &request.search)
                        .unwrap_or_default()
                        .into_iter()
                        .find(|login| login.id == item);
                    match (to_remember, login) {
                        (Ok(to_remember), Some(login)) => {
                            request.to_remember = to_remember;
                            // What was wrong with an earlier try is no longer so.
                            request.remembered = None;
                            request.choose(&login);
                            Ok(true)
                        }
                        (Err(error), _) => {
                            request.remembered = Some(Err(Problem::from(&error)));
                            Ok(false)
                        }
                        (_, None) => Err(Error::InvalidInput(
                            "that login is not one of those offered for typing".into(),
                        )),
                    }
                }
                _ => Err(Error::InvalidInput(
                    "no login is being chosen for typing".into(),
                )),
            }
        };
        match chosen {
            Ok(is_chosen) => {
                if is_chosen {
                    // As after any command that was done: what was wrong before is
                    // no longer what there is to say.
                    self.ui().problem = None;
                    self.remember_typing();
                }
                self.forget_typing_in_time();
                self.refresh();
            }
            Err(error) => self.fail(&error),
        }
    }

    /// Remembers the login that is there to be typed for its window, if that was asked
    /// for and has not been done: the address is added to the login, as any change to an
    /// item is made, and how it went is in the view. Nothing while the login still waits
    /// for the master password.
    fn remember_typing(self: &Arc<Self>) {
        let wanted = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) => match (&request.stage, request.to_remember.take()) {
                    (Stage::Fields { item }, Some((address, words))) => {
                        Some((request.id, item.clone(), address, words))
                    }
                    (_, kept) => {
                        request.to_remember = kept;
                        None
                    }
                },
                None => None,
            }
        };
        let Some((id, item, address, words)) = wanted else {
            return;
        };
        let app = self.clone();
        self.runtime.spawn(async move {
            let saved = app
                .core
                .edit(&by_id(&item, false), vec![Change::AddUri(address)])
                .await;
            if let Some(request) = app.ui().typing.as_mut().filter(|request| request.id == id) {
                request.remembered = Some(match &saved {
                    Ok(_) => Ok(words),
                    Err(error) => Err(Problem::from(error)),
                });
            }
            app.refresh();
        });
    }

    /// Checks the master password that was given for the login that asks for it. While it
    /// is checked the activity is [`Activity::Verifying`]. If it is right the login is
    /// there to be typed. If it is wrong it is asked for again, and the view says so.
    pub fn typing_password(self: &Arc<Self>, password: &str) {
        let request = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) => match &mut request.stage {
                    Stage::Asking { checking, .. } if !*checking => {
                        *checking = true;
                        request.touched = Instant::now();
                        Some(request.id)
                    }
                    _ => None,
                },
                None => None,
            }
        };
        let Some(id) = request else {
            return self.fail(&Error::InvalidInput(
                "the master password is not being asked for".into(),
            ));
        };
        let password = Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            let checked = app.core.verify_password(&password).await;
            let is_given = {
                let mut ui = app.ui();
                // Only if it is still the request it was given for, and still asking.
                let Some(request) = ui.typing.as_mut().filter(|request| request.id == id) else {
                    return Ok(());
                };
                let Stage::Asking {
                    item,
                    wrong,
                    checking,
                    ..
                } = &mut request.stage
                else {
                    return Ok(());
                };
                match checked {
                    Ok(()) => {
                        let item = item.clone();
                        request.stage = Stage::Fields { item };
                        request.touched = Instant::now();
                        true
                    }
                    Err(Error::WrongPassword) => {
                        *wrong = true;
                        *checking = false;
                        request.touched = Instant::now();
                        false
                    }
                    Err(error) => {
                        ui.typing = None;
                        return Err(error);
                    }
                }
            };
            if is_given {
                app.forget_typing_in_time();
                app.remember_typing();
            }
            Ok(())
        });
    }

    /// The shortcut that types one of the things the login has, by its place in
    /// [`Typing::fields`], for a shell to listen for while it lists them: the keys of
    /// [`App::typing_shortcut`] with the digit of the place. `None` where a place has none.
    pub fn typing_field_shortcut(&self, field: usize) -> Option<Shortcut> {
        self.typing_shortcut().for_field(field)
    }

    /// Ends the request to type a login, at whatever stage it is. Nothing more is typed.
    pub fn typing_cancel(&self) {
        self.ui().typing = None;
        self.refresh();
    }

    /// Hands over what to type for one of the things the login has, by its place in
    /// [`Typing::fields`], for a request that has got to [`TypingStage::Fields`]. Nothing
    /// for any other request, at any other stage, with the vault locked, or for a place
    /// there is nothing at. A code is the one for this moment.
    ///
    /// The shell types it into the window the request was made in, where the cursor is,
    /// and nowhere else: it has made sure that window is the one in front. The request
    /// goes on, for the next thing to be typed.
    pub fn take_typing(self: &Arc<Self>, request: u64, field: usize) -> Option<Zeroizing<String>> {
        let item = {
            let mut ui = self.ui();
            let waiting = ui.typing.as_mut()?;
            if waiting.id != request || waiting.was_left_too_long() {
                return None;
            }
            let Stage::Fields { item } = &waiting.stage else {
                return None;
            };
            let item = item.clone();
            waiting.touched = Instant::now();
            item
        };
        if !self.core.settings().autotype {
            return None;
        }
        let text = self
            .core
            .peek_item(&item)
            .ok()
            .and_then(|item| autotype::text(&item, field, unix_now()))?;
        self.core.note_use();
        self.forget_typing_in_time();
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{
        FieldInput, ItemKind, NewItem, Paths, Setting, TypedFieldKind,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };

    /// An app over a vault with logins for windows in it, unlocked, and set to type them:
    /// one for a remote desktop, with a code and fields of its own; two for a VPN's
    /// window; and one that asks for the master password. With it, the ids of those four
    /// and the master password.
    async fn app() -> (tempfile::TempDir, Arc<App>, Vec<String>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let login = |name: &str, username: &str, secret: &str, address: &str| {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = Some(username.to_owned()).filter(|it| !it.is_empty());
            new.password = Some(secret.to_owned());
            new.uris = vec![address.into()];
            new
        };
        let mut remote = login(
            "Remote Desktop",
            "admin",
            "rdp-password",
            "apptitle://Remote Desktop",
        );
        remote.totp = Some("JBSWY3DPEHPK3PXP".into());
        let field = |name: &str, value: &str, is_hidden| FieldInput {
            name: name.into(),
            value: value.into(),
            hidden: Some(is_hidden),
            kind: None,
            linked_id: None,
        };
        remote.fields = vec![field("Domain", "CORP", false), field("PIN", "4321", true)];
        let mut guarded = login(
            "Guarded",
            "root",
            "guarded-password",
            "apptitle://Guarded Tool",
        );
        guarded.reprompt = true;
        let ids = items_on_disk(
            CLASSIC,
            &paths,
            &[
                remote,
                login("VPN one", "one", "vpn-one", "apptitle://Example VPN"),
                login("VPN two", "two", "vpn-two", "apptitle://example vpn"),
                guarded,
            ],
        );
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        let app = App::new(core, Handle::current(), || {});
        app.set_setting(Setting::Autotype, 1);
        (directory, app, ids, password)
    }

    fn window(title: &str) -> TypeTarget {
        TypeTarget {
            title: title.to_owned(),
            program: Some(r"C:\Windows\System32\mstsc.exe".into()),
            reachable: true,
        }
    }

    fn typed(app: &Arc<App>, request: u64, field: usize) -> Option<String> {
        app.take_typing(request, field)
            .map(|text| text.as_str().to_owned())
    }

    fn stage(app: &App) -> Option<TypingStage> {
        app.view().typing.as_ref().map(|typing| typing.stage)
    }

    fn names(app: &App) -> Vec<String> {
        app.view().typing.as_ref().map_or_else(Vec::new, |typing| {
            typing.logins.iter().map(|it| it.name.clone()).collect()
        })
    }

    /// Waits for what runs in the background to have finished.
    async fn idle(app: &App) {
        for _ in 0..2_000 {
            if app.view().activity == Activity::Idle {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the app did not come to rest");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_one_login_for_a_window_is_there_to_be_typed_one_thing_at_a_time() {
        let (_directory, app, _, _) = app().await;
        let title = "Remote Desktop Connection";

        // Not where logins are not typed, which is how it starts out.
        app.set_setting(Setting::Autotype, 0);
        assert_eq!(app.type_into(window(title)), 0);
        assert_eq!(app.view().typing, None);
        app.set_setting(Setting::Autotype, 1);

        // The one login for the window is the one that is meant, and what it has to type
        // is listed: nothing secret is in the list.
        let request = app.type_into(window(title));
        assert_eq!(request, 1);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Fields);
        assert_eq!((typing.request, typing.window.as_str()), (1, title));
        assert_eq!(typing.login.as_deref(), Some("Remote Desktop"));
        assert!(typing.logins.is_empty() && typing.caution.is_none());
        let listed: Vec<_> = typing
            .fields
            .iter()
            .map(|field| (field.kind, field.label.as_str(), field.shown.as_deref()))
            .collect();
        assert_eq!(
            listed,
            [
                (TypedFieldKind::Username, "", Some("admin")),
                (TypedFieldKind::Password, "", None),
                (TypedFieldKind::Code, "", None),
                (TypedFieldKind::Custom, "Domain", Some("CORP")),
                (TypedFieldKind::Custom, "PIN", None),
            ]
        );

        // Each is handed over when it is asked for, as often as it is asked for, in any
        // order, and the request goes on.
        assert_eq!(typed(&app, request, 1).as_deref(), Some("rdp-password"));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        let code = typed(&app, request, 2).unwrap();
        assert!(code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()));
        assert_eq!(typed(&app, request, 3).as_deref(), Some("CORP"));
        assert_eq!(typed(&app, request, 4).as_deref(), Some("4321"));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        // Not a place there is nothing at, and not for another request than the one it is.
        assert_eq!(typed(&app, request, 5), None);
        assert_eq!(typed(&app, request + 1, 0), None);

        // Saying that it is done ends it, and nothing is handed over after.
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
        assert_eq!(typed(&app, request, 0), None);

        // A window nothing would reach is said to be that, and gives nothing to type.
        let mut elevated = window(title);
        elevated.reachable = false;
        let request = app.type_into(elevated);
        assert_eq!(stage(&app), Some(TypingStage::Unreachable));
        assert_eq!(typed(&app, request, 0), None);
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_person_says_which_login_where_there_is_a_choice_or_a_browser() {
        let (_directory, app, ids, _) = app().await;

        // Two logins for the window: neither is taken, and both are offered.
        let request = app.type_into(window("Example VPN - Sign in"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(names(&app), ["VPN one", "VPN two"]);
        assert_eq!(typed(&app, request, 0), None, "nothing has been chosen");
        // Looked for, a login is found anywhere in the vault, and with nothing looked
        // for the logins are again the ones for the window.
        app.typing_search("remote");
        assert_eq!(names(&app), ["Remote Desktop"]);
        assert_eq!(app.view().typing.as_ref().unwrap().search, "remote");
        app.typing_search("");
        assert_eq!(names(&app), ["VPN one", "VPN two"]);
        // Only what is offered can be chosen.
        app.typing_choose(&ids[0], None);
        assert!(app.view().problem.is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose("no such login", None);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        // One of the two.
        app.typing_choose(&ids[2], None);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Fields);
        assert_eq!(typing.login.as_deref(), Some("VPN two"));
        assert_eq!(typing.fields.len(), 2);
        assert!(typing.logins.is_empty());
        assert_eq!(typed(&app, request, 0).as_deref(), Some("two"));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("vpn-two"));

        // The one login for a window is not taken where the window is a browser's: the
        // person says which they mean, and is told why they are asked.
        let mut browser = window("Remote Desktop Connection - Example");
        browser.program = Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into());
        let request = app.type_into(browser);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Choose);
        assert_eq!(typing.caution, Some(TypeCaution::Browser));
        assert_eq!(names(&app), ["Remote Desktop"]);
        app.typing_choose(&ids[0], None);
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));

        // A window there is no login for: nothing is offered, and one can be looked for.
        // Asking again takes the place of what was being asked.
        let request = app.type_into(window("Some other program"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert!(names(&app).is_empty());
        app.typing_search("vpn one");
        assert_eq!(names(&app), ["VPN one"]);
        app.typing_choose(&ids[1], None);
        assert_eq!(typed(&app, request, 0).as_deref(), Some("one"));

        // Saying no ends it.
        app.type_into(window("Example VPN"));
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
    }

    /// Where the person says which login they mean, they can have it remembered for the
    /// window. What is offered to remember it by is the core's, what is made of that
    /// has to be for the window, and the login is there to be typed whether or not it
    /// could be remembered.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_is_chosen_can_be_remembered_for_the_window() {
        let (_directory, app, ids, _) = app().await;
        let offered = |app: &App| {
            app.view()
                .typing
                .as_ref()
                .and_then(|it| it.remember.clone())
        };

        // Offered where a login is chosen: the part of the title that names the program.
        let request = app.type_into(window("Sign in - Example VPN"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(offered(&app).as_deref(), Some("Example VPN"));
        // Words that are not in the title are not what the window is remembered by,
        // and nothing is chosen with them.
        let refused = |app: &App| {
            app.view()
                .typing
                .as_ref()
                .and_then(|it| it.remember_problem.clone())
        };
        assert_eq!(refused(&app), None);
        app.typing_choose(&ids[1], Some("Another program"));
        assert!(refused(&app).is_some(), "the request says why not");
        assert!(
            app.view().problem.is_none(),
            "which is not a problem of the app's"
        );
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose(&ids[1], Some("   "));
        assert!(refused(&app).is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(
            offered(&app).as_deref(),
            Some("Example VPN"),
            "the words are still offered"
        );
        // With words of the title's, the login is there to be typed at once. Changing
        // the login takes the server, which this vault has none of: that it could not
        // be remembered is said, and takes nothing from what there is to type.
        app.typing_choose(&ids[1], Some(" sign IN "));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(
            offered(&app),
            None,
            "nothing more is offered once it is chosen"
        );
        assert_eq!(typed(&app, request, 0).as_deref(), Some("one"));
        for _ in 0..2_000 {
            if app
                .view()
                .typing
                .as_ref()
                .is_some_and(|it| it.remember_problem.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert!(
            typing.remember_problem.is_some(),
            "it says that it was not remembered"
        );
        assert_eq!(typing.remembered, None);
        assert_eq!(typing.stage, TypingStage::Fields);
        assert!(
            view.problem.is_none(),
            "which is no problem of the app's as a whole"
        );
        assert_eq!(typed(&app, request, 1).as_deref(), Some("vpn-one"));
        app.typing_cancel();

        // Nothing is remembered for a browser's window, offered or asked for.
        let mut browser = window("Example VPN - Chrome");
        browser.program = Some("chrome.exe".into());
        app.type_into(browser);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(offered(&app), None);
        app.typing_choose(&ids[1], Some("Example VPN"));
        assert!(refused(&app).is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose(&ids[1], None);
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(
            refused(&app),
            None,
            "what was refused before is not said of this"
        );
    }

    /// The list is used from the keyboard, which it never has: each thing by a shortcut
    /// of its own, and the shortcut that brought the list puts it away again.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_list_is_typed_from_and_put_away_with_shortcuts() {
        let (_directory, app, _, _) = app().await;
        let keys = |field| app.typing_field_shortcut(field).map(|it| it.to_text());
        assert_eq!(keys(0).as_deref(), Some("ctrl+alt+1"));
        assert_eq!(keys(4).as_deref(), Some("ctrl+alt+5"));
        assert_eq!(keys(9), None);
        app.set_typing_shortcut(Shortcut::parse("ctrl+shift+2").unwrap());
        assert_eq!(keys(0).as_deref(), Some("ctrl+shift+1"));
        assert_eq!(keys(1), None, "the shortcut's own key is not a place's");

        // Pressed in the window whose login is listed, the shortcut puts the list away
        // and makes no request. Pressed once more, it brings it back.
        let title = "Remote Desktop Connection";
        let first = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(app.type_into(window(title)), 0);
        assert_eq!(app.view().typing, None);
        let again = app.type_into(window(title));
        assert!(again > first);
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        // In another window it is a request for that window.
        let other = app.type_into(window("Example VPN"));
        assert!(other > again);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        // And where a login is still being chosen, pressing again asks again.
        let asked_again = app.type_into(window("Example VPN"));
        assert!(asked_again > other);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_asks_for_the_master_password_is_typed_once_that_is_given() {
        let (_directory, app, _, password) = app().await;

        // The one login for the window is taken, and asks for the master password.
        let request = app.type_into(window("Guarded Tool"));
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Password);
        assert_eq!(typing.login.as_deref(), Some("Guarded"));
        assert!(!typing.wrong && typing.fields.is_empty());
        assert_eq!(typed(&app, request, 0), None, "not before it is given");

        app.typing_password("not the master password");
        idle(&app).await;
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Password);
        assert!(typing.wrong, "a wrong one is asked for again");
        assert!(view.problem.is_none(), "and is no problem of the app's");
        assert_eq!(typed(&app, request, 1), None);

        app.typing_password(&password);
        idle(&app).await;
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("root"));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("guarded-password"));

        // Nothing asks for it where it is not being asked for.
        app.typing_password(&password);
        assert!(app.view().problem.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_waits_for_a_locked_vault_and_not_for_one_locked_under_it() {
        let (_directory, app, ids, password) = app().await;
        let title = "Remote Desktop Connection";

        // Asked of a locked vault, it waits for the vault to be opened, and then goes
        // on as it would have: here, with the one login for the window.
        app.core.lock();
        app.refresh();
        let request = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        assert_eq!(typed(&app, request, 0), None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        assert_eq!(typed(&app, request, 1).as_deref(), Some("rdp-password"));

        // A vault that is locked while the login is there to be typed takes the request
        // with it: opened again, nothing is typed that was asked for before.
        app.core.lock();
        assert_eq!(typed(&app, request, 1), None);
        app.refresh();
        assert_eq!(app.view().typing, None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(app.view().typing, None);
        assert_eq!(typed(&app, request, 1), None);

        // So with one whose login was still being chosen.
        app.type_into(window("Example VPN"));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.core.lock();
        app.refresh();
        assert_eq!(app.view().typing, None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();

        // Turning the setting off ends what was there, and so does the login going.
        let request = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        app.set_setting(Setting::Autotype, 0);
        assert_eq!(app.view().typing, None);
        assert_eq!(typed(&app, request, 0), None);
        app.set_setting(Setting::Autotype, 1);
        let request = app.type_into(window(title));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        let mut cache = crate::store::load_vault(app.core.paths()).unwrap().unwrap();
        cache.data["ciphers"]
            .as_array_mut()
            .unwrap()
            .retain(|cipher| cipher["id"] != ids[0].as_str());
        crate::store::save_vault(app.core.paths(), &cache).unwrap();
        app.core.lock();
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(typed(&app, request, 0), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_nothing_is_done_about_is_forgotten_after_a_while() {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        account_on_disk(CLASSIC, &paths);
        // On a vault that has not been opened, the setting is as its file says, on trust.
        std::fs::write(paths.settings_file(), r#"{"autotype": true}"#).unwrap();
        let core = Arc::new(Core::open(paths).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };

        let request = app.type_into(window("Remote Desktop Connection"));
        assert_eq!(request, 1);
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        settle().await;
        tokio::time::advance(KEPT_FOR - Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert_eq!(app.view().typing, None);
    }

    /// A login that is there to be typed stays for as long as something is typed from it
    /// now and then, and goes when it has been left alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_is_being_typed_from_is_kept_and_one_left_alone_is_not() {
        let (_directory, app, _, _) = app().await;
        let request = app.type_into(window("Remote Desktop Connection"));
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        // Left alone for longer than it is kept: here by putting back the moment it was
        // last touched.
        let leave = |app: &App, ago: Duration| {
            let mut ui = app.ui();
            let request = ui.typing.as_mut().unwrap();
            request.touched = Instant::now().checked_sub(ago).unwrap();
        };
        leave(&app, KEPT_FOR - Duration::from_secs(5));
        assert_eq!(typed(&app, request, 0).as_deref(), Some("admin"));
        // Typing from it is touching it: it is not over five seconds later.
        tokio::time::sleep(Duration::from_millis(20)).await;
        app.refresh();
        assert_eq!(stage(&app), Some(TypingStage::Fields));
        leave(&app, KEPT_FOR + Duration::from_secs(1));
        assert_eq!(typed(&app, request, 0), None);
        app.refresh();
        assert_eq!(app.view().typing, None);
    }
}
