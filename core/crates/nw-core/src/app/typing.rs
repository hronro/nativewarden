//! The presentation layer's part in typing a login into another program: what a shell
//! shows from the moment its shortcut is pressed until something is typed or nothing is.
//!
//! A shell has the mechanism: the shortcut, which window was in front and where the
//! keyboard was in it, and the typing. It says what it found with [`App::type_into`], and
//! from then on draws [`View::typing`](super::View::typing) and does what it says:
//!
//! - [`TypingStage::Unlock`]: the vault is locked. The shell shows where the vault is
//!   unlocked, and the request waits there.
//! - [`TypingStage::Choose`]: the person is asked which login to type. The shell lists the
//!   logins of the view, passes on what is looked for with [`App::typing_search`], and
//!   says which was chosen with [`App::typing_choose`].
//! - [`TypingStage::Password`]: the login that was chosen asks for the master password
//!   first, which the shell asks for and passes to [`App::typing_password`].
//! - [`TypingStage::Ready`]: there is something to type. The shell puts the window it
//!   was asked in back in front, takes what to type with [`App::take_typing`], and types
//!   it. Taking it ends the request.
//! - [`TypingStage::Unreachable`]: nothing typed here would reach that window. The shell
//!   says so.
//!
//! [`App::typing_cancel`] ends a request at any stage. One also ends by itself: when
//! another is made, when the vault is locked under it, and when it has waited too long.
//!
//! The rules are in [`crate::autotype`]. That nothing is typed unless the person asked
//! for it, the vault is open, and a login that asks for the master password has been
//! given it, is kept here and not left to a shell: what to type is handed over only by
//! [`App::take_typing`], and only at the last stage.

use std::{sync::Arc, time::Duration};

// The clock that what forgets a request goes by, so that the two agree.
use tokio::time::Instant;

use super::{Activity, App, Screen, Ui};
use crate::{
    Core, FillCandidate,
    autotype::{self, Keystroke, TypeCaution, TypeTarget, TypedPart},
    error::Error,
    session::VaultState,
};

/// How long a request to type a login waits for the person: to unlock the vault, to
/// choose a login, to give the master password. Whoever pressed the shortcut is at the
/// window they pressed it in for about that long, and a login typed later than that would
/// be typed at somebody who has forgotten they asked.
const AWAITED_FOR: Duration = Duration::from_secs(120);

/// A request to type a login, as it is kept between what a shell says of it.
pub(super) struct TypingRequest {
    /// Which request this is, counted from one.
    id: u64,
    target: TypeTarget,
    asked: Instant,
    /// What the person is looking for among the logins.
    search: String,
    stage: Stage,
    /// Whether it has been looked at with the vault open, which is when a login that is
    /// the only one for the window is taken without asking.
    settled: bool,
}

enum Stage {
    Locked,
    Choosing,
    /// The master password is asked for this login.
    Asking {
        item: String,
        name: String,
        part: TypedPart,
        wrong: bool,
        checking: bool,
    },
    /// This login is to be typed.
    Ready {
        item: String,
        part: TypedPart,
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
    /// Why the person is asked, if for a reason of the window's own: a shell says so
    /// where it asks.
    pub caution: Option<TypeCaution>,
    /// What is being looked for among the logins.
    pub search: String,
    /// The logins to choose from, at [`TypingStage::Choose`]: the ones for the window
    /// while nothing is looked for, and otherwise the ones that were found.
    pub logins: Vec<FillCandidate>,
    /// The name of the login the master password is asked for, at
    /// [`TypingStage::Password`].
    pub asked_for: Option<String>,
    /// Whether the master password that was given was not the one, and is asked for again.
    pub wrong: bool,
}

/// Where a request to type a login has got to: see the [module](self).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypingStage {
    /// The vault is locked, and the request waits for it to be opened.
    Unlock,
    /// The person chooses which login to type.
    Choose,
    /// The master password is asked for, for the login that was chosen.
    Password,
    /// There is something to type, for the shell to take.
    Ready,
    /// Nothing typed here would reach the window.
    Unreachable,
}

impl TypingRequest {
    fn has_waited_too_long(&self) -> bool {
        self.asked.elapsed() >= AWAITED_FOR
    }

    /// Takes the login for typing, or asks for the master password first if the login
    /// asks for it.
    fn choose(&mut self, login: &FillCandidate, part: TypedPart) {
        self.stage = if login.reprompt {
            Stage::Asking {
                item: login.id.clone(),
                name: login.name.clone(),
                part,
                wrong: false,
                checking: false,
            }
        } else {
            Stage::Ready {
                item: login.id.clone(),
                part,
            }
        };
    }
}

/// Brings the request in line with the vault, and says how a shell is to show it. Called
/// with every working out of the view.
pub(super) fn settle(ui: &mut Ui, core: &Core, screen: Screen) -> Option<Typing> {
    let is_over = {
        let request = ui.typing.as_ref()?;
        request.has_waited_too_long()
            || !core.settings().autotype
            || match (&request.stage, screen) {
                (_, Screen::LoggedOut) => true,
                // Nothing waits on a locked vault but what was asked while it was
                // locked: a login that was being chosen is not typed after the vault
                // has been closed on it.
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
    }
    let mut logins = Vec::new();
    if matches!(request.stage, Stage::Choosing) {
        logins = core
            .type_candidates(&request.target.title, &request.search)
            .unwrap_or_default();
        if !request.settled {
            // Looked at once with the vault open: the one login there is for the window
            // is the one to type, if nothing about the window says to ask.
            request.settled = true;
            if autotype::types_at_once(&request.target, logins.len()) {
                let login = logins.remove(0);
                request.choose(&login, TypedPart::Login);
                logins.clear();
            }
        }
    }
    let (stage, asked_for, wrong) = match &request.stage {
        Stage::Locked => (TypingStage::Unlock, None, false),
        Stage::Choosing => (TypingStage::Choose, None, false),
        Stage::Asking { name, wrong, .. } => (TypingStage::Password, Some(name.clone()), *wrong),
        Stage::Ready { .. } => (TypingStage::Ready, None, false),
        Stage::Unreachable => (TypingStage::Unreachable, None, false),
    };
    Some(Typing {
        request: request.id,
        window: request.target.title.clone(),
        stage,
        caution: autotype::caution(&request.target),
        search: request.search.clone(),
        logins,
        asked_for,
        wrong,
    })
}

impl App {
    /// Says that the shortcut for typing a login was pressed with this window in front,
    /// and returns the number of the request that makes, or zero if it makes none: where
    /// logins are not typed, which is a setting, and where nobody is logged in.
    ///
    /// A request that was waiting is over, and this one takes its place. What happens to
    /// it is in the view from then on. It is forgotten if it is not seen through in time.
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
            ui.typing_count += 1;
            let id = ui.typing_count;
            let stage = if !target.reachable {
                Stage::Unreachable
            } else if screen == Screen::Locked {
                Stage::Locked
            } else {
                Stage::Choosing
            };
            ui.typing = Some(TypingRequest {
                id,
                target,
                asked: Instant::now(),
                search: String::new(),
                stage,
                settled: false,
            });
            id
        };
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(AWAITED_FOR).await;
            // Working the view out again is what ends a request that has waited too long.
            if let Some(app) = app.upgrade() {
                app.refresh();
            }
        });
        self.refresh();
        id
    }

    /// Looks for logins to type among all there are, by what is in their name, their
    /// username or their addresses. With nothing to look for, the logins are again the
    /// ones for the window.
    pub fn typing_search(&self, text: &str) {
        if let Some(request) = self.ui().typing.as_mut()
            && matches!(request.stage, Stage::Choosing)
        {
            request.search = text.to_owned();
        }
        self.refresh();
    }

    /// Chooses the login to type, by its id, and how much of it. It has to be one of the
    /// logins the view offers just now. A login that asks for the master password is not
    /// typed before that has been given: see [`App::typing_password`].
    pub fn typing_choose(&self, item: &str, part: TypedPart) {
        let chosen = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) if matches!(request.stage, Stage::Choosing) => self
                    .core
                    .type_candidates(&request.target.title, &request.search)
                    .unwrap_or_default()
                    .into_iter()
                    .find(|login| login.id == item)
                    .map(|login| request.choose(&login, part))
                    .is_some(),
                _ => false,
            }
        };
        if chosen {
            self.refresh();
        } else {
            self.fail(&Error::InvalidInput(
                "that login is not one of those offered for typing".into(),
            ));
        }
    }

    /// Checks the master password that was given for the login that asks for it. While it
    /// is checked the activity is [`Activity::Verifying`]. If it is right there is
    /// something to type. If it is wrong it is asked for again, and the view says so.
    pub fn typing_password(self: &Arc<Self>, password: &str) {
        let request = {
            let mut ui = self.ui();
            match ui.typing.as_mut() {
                Some(request) => match &mut request.stage {
                    Stage::Asking { checking, .. } if !*checking => {
                        *checking = true;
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
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            let checked = app.core.verify_password(&password).await;
            let mut ui = app.ui();
            // Only if it is still the request it was given for, and still asking.
            let Some(request) = ui.typing.as_mut().filter(|request| request.id == id) else {
                return Ok(());
            };
            let Stage::Asking {
                item,
                part,
                wrong,
                checking,
                ..
            } = &mut request.stage
            else {
                return Ok(());
            };
            match checked {
                Ok(()) => {
                    let (item, part) = (item.clone(), *part);
                    request.stage = Stage::Ready { item, part };
                    Ok(())
                }
                Err(Error::WrongPassword) => {
                    *wrong = true;
                    *checking = false;
                    Ok(())
                }
                Err(error) => {
                    ui.typing = None;
                    Err(error)
                }
            }
        });
    }

    /// Ends the request to type a login, at whatever stage it is. Nothing is typed.
    pub fn typing_cancel(&self) {
        self.ui().typing = None;
        self.refresh();
    }

    /// Hands over what to type for a request that has got to [`TypingStage::Ready`], and
    /// ends the request: it is handed over once. Nothing for any other request, at any
    /// other stage, with the vault locked, or for a login that has gone meanwhile.
    ///
    /// The shell types it into the window the request was made in, and nowhere else: it
    /// has made sure that window is the one in front.
    pub fn take_typing(&self, request: u64) -> Option<Vec<Keystroke>> {
        let taken = {
            let mut ui = self.ui();
            let waiting = ui.typing.as_ref()?;
            if waiting.id != request || waiting.has_waited_too_long() {
                return None;
            }
            let Stage::Ready { item, part } = &waiting.stage else {
                return None;
            };
            let (item, part, focus) = (item.clone(), *part, waiting.target.focus);
            ui.typing = None;
            (item, part, focus)
        };
        let (item, part, focus) = taken;
        let keys = self
            .core
            .settings()
            .autotype
            .then(|| self.core.peek_item(&item).ok())
            .flatten()
            .filter(|item| !item.trashed)
            .and_then(|item| item.login)
            .map(|login| {
                autotype::keystrokes(
                    login.username.as_deref().unwrap_or_default(),
                    login.password.as_deref().unwrap_or_default(),
                    part,
                    focus,
                )
            })
            .filter(|keys| !keys.is_empty());
        if keys.is_some() {
            self.core.note_use();
        }
        self.refresh();
        keys
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{
        ItemKind, NewItem, Paths, Setting, TypeFocus,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };

    /// An app over a vault with logins for windows in it, unlocked, and set to type them:
    /// one for a remote desktop, two for a VPN's window, and one that asks for the master
    /// password. With it, the ids of those four and the master password.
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
                login(
                    "Remote Desktop",
                    "admin",
                    "rdp-password",
                    "apptitle://Remote Desktop",
                ),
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

    fn window(title: &str, focus: TypeFocus) -> TypeTarget {
        TypeTarget {
            title: title.to_owned(),
            program: Some(r"C:\Windows\System32\mstsc.exe".into()),
            focus,
            reachable: true,
        }
    }

    fn typed(keys: Option<Vec<Keystroke>>) -> Vec<String> {
        keys.unwrap_or_default()
            .into_iter()
            .map(|key| match key {
                Keystroke::Text(text) => text.as_str().to_owned(),
                Keystroke::Tab => "<tab>".to_owned(),
            })
            .collect()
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
    async fn the_one_login_for_a_window_is_typed_without_asking() {
        let (_directory, app, _, _) = app().await;

        // Not where logins are not typed, which is how it starts out.
        app.set_setting(Setting::Autotype, 0);
        let title = "Remote Desktop Connection";
        assert_eq!(app.type_into(window(title, TypeFocus::Text)), 0);
        assert_eq!(app.view().typing, None);
        app.set_setting(Setting::Autotype, 1);

        // The one login for the window, with the keyboard in a field for text: there is
        // something to type at once, and it is handed over once.
        let request = app.type_into(window(title, TypeFocus::Text));
        assert_eq!(request, 1);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Ready);
        assert_eq!((typing.request, typing.window.as_str()), (1, title));
        assert!(typing.logins.is_empty() && typing.caution.is_none());
        // Not for another request than the one it is.
        assert!(app.take_typing(request + 1).is_none());
        assert_eq!(
            typed(app.take_typing(request)),
            ["admin", "<tab>", "rdp-password"]
        );
        assert_eq!(app.view().typing, None);
        assert!(app.take_typing(request).is_none());

        // In the field for the password, the password is all there is to type.
        let request = app.type_into(window(title, TypeFocus::Password));
        assert_eq!(request, 2);
        assert_eq!(typed(app.take_typing(request)), ["rdp-password"]);

        // A window nothing would reach is said to be that, and gives nothing to type.
        let mut elevated = window(title, TypeFocus::Text);
        elevated.reachable = false;
        let request = app.type_into(elevated);
        assert_eq!(stage(&app), Some(TypingStage::Unreachable));
        assert!(app.take_typing(request).is_none());
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_person_is_asked_where_there_is_a_choice_or_a_reason_to() {
        let (_directory, app, ids, _) = app().await;

        // Two logins for the window: neither is taken, and both are offered.
        let request = app.type_into(window("Example VPN - Sign in", TypeFocus::Text));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert_eq!(names(&app), ["VPN one", "VPN two"]);
        assert!(
            app.take_typing(request).is_none(),
            "nothing has been chosen"
        );
        // Looked for, a login is found anywhere in the vault, and with nothing looked
        // for the logins are again the ones for the window.
        app.typing_search("remote");
        assert_eq!(names(&app), ["Remote Desktop"]);
        assert_eq!(app.view().typing.as_ref().unwrap().search, "remote");
        app.typing_search("");
        assert_eq!(names(&app), ["VPN one", "VPN two"]);
        // Only what is offered can be chosen.
        app.typing_choose(&ids[0], TypedPart::Login);
        assert!(app.view().problem.is_some());
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.typing_choose("no such login", TypedPart::Login);
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        // One of the two, and its password alone.
        app.typing_choose(&ids[2], TypedPart::Password);
        assert_eq!(stage(&app), Some(TypingStage::Ready));
        assert_eq!(typed(app.take_typing(request)), ["vpn-two"]);

        // The one login for a window is not typed unasked where the keyboard is not
        // known to be in a field for text, or the window is a browser's.
        let request = app.type_into(window("Remote Desktop Connection", TypeFocus::Unknown));
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Choose);
        assert_eq!(typing.caution, Some(TypeCaution::NoTextField));
        assert_eq!(names(&app), ["Remote Desktop"]);
        app.typing_choose(&ids[0], TypedPart::Login);
        assert_eq!(
            typed(app.take_typing(request)),
            ["admin", "<tab>", "rdp-password"]
        );

        let mut browser = window("Remote Desktop Connection - Example", TypeFocus::Text);
        browser.program = Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into());
        app.type_into(browser);
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Choose);
        assert_eq!(typing.caution, Some(TypeCaution::Browser));

        // A window there is no login for: nothing is offered, and one can be looked for.
        // Asking again takes the place of what was being asked.
        let request = app.type_into(window("Some other program", TypeFocus::Text));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        assert!(names(&app).is_empty());
        app.typing_search("vpn one");
        assert_eq!(names(&app), ["VPN one"]);
        app.typing_choose(&ids[1], TypedPart::Username);
        assert_eq!(typed(app.take_typing(request)), ["one"]);

        // Saying no ends it.
        app.type_into(window("Example VPN", TypeFocus::Text));
        app.typing_cancel();
        assert_eq!(app.view().typing, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_asks_for_the_master_password_is_typed_once_that_is_given() {
        let (_directory, app, _, password) = app().await;

        // The one login for the window is taken, and asks for the master password.
        let request = app.type_into(window("Guarded Tool", TypeFocus::Text));
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Password);
        assert_eq!(typing.asked_for.as_deref(), Some("Guarded"));
        assert!(!typing.wrong);
        assert!(app.take_typing(request).is_none(), "not before it is given");

        app.typing_password("not the master password");
        idle(&app).await;
        let view = app.view();
        let typing = view.typing.as_ref().unwrap();
        assert_eq!(typing.stage, TypingStage::Password);
        assert!(typing.wrong, "a wrong one is asked for again");
        assert!(view.problem.is_none(), "and is no problem of the app's");
        assert!(app.take_typing(request).is_none());

        app.typing_password(&password);
        idle(&app).await;
        assert_eq!(stage(&app), Some(TypingStage::Ready));
        assert_eq!(
            typed(app.take_typing(request)),
            ["root", "<tab>", "guarded-password"]
        );

        // Nothing asks for it where it is not being asked for.
        app.typing_password(&password);
        assert!(app.view().problem.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_waits_for_a_locked_vault_and_not_for_one_locked_under_it() {
        let (_directory, app, _, password) = app().await;
        let title = "Remote Desktop Connection";

        // Asked of a locked vault, it waits for the vault to be opened, and then goes
        // on as it would have: here, with the one login for the window.
        app.core.lock();
        app.refresh();
        let request = app.type_into(window(title, TypeFocus::Text));
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        assert!(app.take_typing(request).is_none());
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(stage(&app), Some(TypingStage::Ready));
        assert_eq!(
            typed(app.take_typing(request)),
            ["admin", "<tab>", "rdp-password"]
        );

        // A vault that is locked while a login is being chosen takes the request with
        // it: opened again, nothing is typed that was asked for before.
        let request = app.type_into(window("Example VPN", TypeFocus::Text));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.core.lock();
        app.refresh();
        assert_eq!(app.view().typing, None);
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        assert_eq!(app.view().typing, None);
        assert!(app.take_typing(request).is_none());

        // So with one that was ready and not taken.
        let request = app.type_into(window(title, TypeFocus::Text));
        assert_eq!(stage(&app), Some(TypingStage::Ready));
        app.core.lock();
        assert!(app.take_typing(request).is_none());
        assert_eq!(app.view().typing, None);

        // And turning the setting off ends what was waiting.
        app.core.unlock(&password).await.unwrap();
        app.refresh();
        app.type_into(window("Example VPN", TypeFocus::Text));
        assert_eq!(stage(&app), Some(TypingStage::Choose));
        app.set_setting(Setting::Autotype, 0);
        assert_eq!(app.view().typing, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_is_not_seen_through_is_forgotten_after_a_while() {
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

        let request = app.type_into(window("Remote Desktop Connection", TypeFocus::Text));
        assert_eq!(request, 1);
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        settle().await;
        tokio::time::advance(AWAITED_FOR - Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(stage(&app), Some(TypingStage::Unlock));
        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert_eq!(app.view().typing, None);
    }
}
