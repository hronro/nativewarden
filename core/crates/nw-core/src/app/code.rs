//! The presentation layer's part in offering a login's code once the login has been
//! filled in: what a shell shows from then until the code has been used.
//!
//! A website asks for the name and the password on one page, and for the authenticator's
//! code on the next as often as not. What filled the login in, a browser's extension or
//! the system's own way of filling in, is gone by then. So where a login that has a code
//! was filled in and nothing took the code, the core has it offered to the person at the
//! machine: see [`Core::offer_code`]. A shell shows [`View::code`](super::View::code) for
//! as long as it is there:
//!
//! - the code itself, which it asks for with [`App::offered_code`] and asks for again
//!   each time one runs out, in something that floats over what the person is doing and
//!   does not take the keyboard from it;
//! - a way to have it typed where the cursor is, which takes the code with
//!   [`App::take_code`] for [`CodeUse::Type`], where [`OfferedCode::types`] says that
//!   logins are typed at all;
//! - a way to copy it, which takes it for [`CodeUse::Copy`] and puts it on the clipboard
//!   as the shell puts its own secrets there;
//! - and a way to put it away, [`App::dismiss_code`].
//!
//! What it floats in never has the keyboard, so both are also done by shortcuts that the
//! shell listens for while the code is shown, and shows beside what they do:
//! [`App::code_shortcut`].
//!
//! An offer is over once the code was taken, for either use. It also ends by itself:
//! when another login's code is offered, when the code went where it was asked for after
//! all, when a login is to be typed into another program, which takes its place, when the
//! vault is locked, when the login is gone, and when nothing was done with it for a
//! while. That a code is handed over only for an offer that stands, and typed only where
//! logins are typed, is kept here and not left to a shell.

use std::{sync::Arc, time::Duration};

// The clock that what forgets an offer goes by, so that the two agree.
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{App, Screen, TotpCode, Ui};
use crate::{
    Core, ScreenBox, Shortcut,
    error::{Error, Result},
    store::unix_now,
    totp,
};

/// How long a code is offered with nothing done about it. Whoever filled the login in is
/// at the page that asks for the code within that time, or is not coming to it, and a
/// code that could still be had later than that would be one click away from whoever
/// comes by.
const KEPT_FOR: Duration = Duration::from_secs(120);

/// A login's code being offered, as it is kept between what a shell says of it.
pub(super) struct CodeOffer {
    /// Which offer this is, counted from one.
    id: u64,
    /// The login whose code it is.
    item: String,
    /// Where on the screen the login was filled in, where that was said.
    near: Option<ScreenBox>,
    made: Instant,
}

/// What an offered code is taken for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeUse {
    /// To be typed where the cursor is, in whichever program is in front.
    Type,
    /// To be put on the clipboard.
    Copy,
}

/// A login's code, offered to the person after the login was filled in somewhere that
/// had no place for it: see the [module](self). Nothing in it is secret. The code itself
/// is asked for with [`App::offered_code`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedCode {
    /// Which offer this is. A shell hands it back with what it asks of the offer.
    pub offer: u64,
    /// The name of the login whose code it is.
    pub login: String,
    /// Whether the code can be typed: logins are typed into other programs, which is a
    /// setting. A shell offers that only where this is so.
    pub types: bool,
    /// Where on the screen the login was filled in, where what filled it in said: the
    /// fields it went into, as a browser measures its screens. A shell shows the code
    /// beside them. Where this is nothing, it finds a place of its own: where the
    /// keyboard is, if the system says, or where the pointer is.
    pub near: Option<ScreenBox>,
}

/// The name of a login and the key its codes are made from, for one that is there and
/// has a key that makes codes.
fn key_of(core: &Core, item: &str) -> Option<(String, String)> {
    let item = core.peek_item(item).ok().filter(|item| !item.trashed)?;
    let key = item.login.as_ref()?.totp.clone()?;
    totp::code(&key, unix_now()).ok()?;
    Some((item.name, key))
}

/// Takes note of what the core has to say of codes, brings the offer in line with the
/// vault, and says how a shell is to show it. Called with every working out of the view,
/// before a request to type a login is looked at.
pub(super) fn settle(ui: &mut Ui, core: &Core, screen: Screen) -> Option<OfferedCode> {
    if let Some(offered) = core.take_code_offered() {
        ui.code_count += 1;
        ui.code = Some(CodeOffer {
            id: ui.code_count,
            item: offered.item,
            near: offered.near,
            made: Instant::now(),
        });
        // One thing floats over the person's work at a time, and it is the last that was
        // asked for: a login that was being typed gives way.
        ui.typing = None;
    }
    if let Some(item) = core.take_code_given() {
        // It went where it was asked for after all, and is not offered any more.
        ui.code.take_if(|offer| offer.item == item);
    }
    let offer = ui.code.as_ref()?;
    let found = (screen == Screen::Unlocked && offer.made.elapsed() < KEPT_FOR)
        .then(|| key_of(core, &offer.item))
        .flatten();
    let Some((login, _)) = found else {
        ui.code = None;
        return None;
    };
    Some(OfferedCode {
        offer: offer.id,
        login,
        types: core.settings().autotype,
        near: offer.near,
    })
}

impl App {
    /// Sees to it that an offer nothing is done about is forgotten: the view is worked
    /// out again when it would have been left for too long, which is what ends it. Called
    /// whenever the core has said something, which is when an offer is made.
    pub(super) fn forget_code_in_time(self: &Arc<Self>) {
        {
            let mut ui = self.ui();
            match ui.code.as_ref().map(|offer| offer.id) {
                Some(id) if ui.code_timed != id => ui.code_timed = id,
                _ => return,
            }
        }
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(KEPT_FOR).await;
            if let Some(app) = app.upgrade() {
                app.refresh();
            }
        });
    }

    /// The login of an offer that stands, by the offer's number.
    fn offered(&self, offer: u64) -> Option<String> {
        let ui = self.ui();
        ui.code
            .as_ref()
            .filter(|kept| kept.id == offer && kept.made.elapsed() < KEPT_FOR)
            .map(|kept| kept.item.clone())
    }

    /// The code that is offered, for this moment, and how long it is good for. A shell
    /// that shows it asks again each time one runs out, for as long as the offer stands.
    ///
    /// Like [`App::totp`], this does not count as use of the vault: a code that is only
    /// looked at keeps no vault open that nobody is sitting in front of.
    pub fn offered_code(&self, offer: u64) -> Result<TotpCode> {
        let no = || Error::InvalidInput("no code is being offered".into());
        let item = self.offered(offer).ok_or_else(no)?;
        let (_, key) = key_of(&self.core, &item).ok_or_else(no)?;
        let now = unix_now();
        Ok(TotpCode {
            code: totp::code(&key, now)?,
            seconds_left: totp::seconds_left(&key, now)?,
            period: totp::period(&key)?,
        })
    }

    /// The shortcut for what is done with a code while it is offered, for a shell to
    /// listen for while it shows the code, and to show beside what it does: the keys of
    /// [`App::typing_shortcut`], with the letter V for typing the code, as what is
    /// pasted is put where the cursor is, and with the letter C for copying it. As the
    /// shortcut starts out, that is Ctrl+Alt+V and Ctrl+Alt+C. `None` for the one whose
    /// key is that shortcut's own.
    pub fn code_shortcut(&self, to: CodeUse) -> Option<Shortcut> {
        let keys = self.typing_shortcut();
        match to {
            CodeUse::Type => keys.with_key('V'),
            CodeUse::Copy => keys.with_key('C'),
        }
    }

    /// Hands over the code that is offered, for this moment, to be typed or to be copied,
    /// and ends the offer: the code has been used. Nothing for any other offer, for one
    /// that was left too long, with the vault locked, or to be typed where logins are not
    /// typed, which is a setting.
    ///
    /// For [`CodeUse::Type`], the shell types it where the cursor is, in the program that
    /// is in front, and has made sure that this is not the app itself. For
    /// [`CodeUse::Copy`], it puts it on the clipboard as it puts its own secrets there.
    pub fn take_code(&self, offer: u64, to: CodeUse) -> Option<Zeroizing<String>> {
        let item = self.offered(offer)?;
        if to == CodeUse::Type && !self.core.settings().autotype {
            return None;
        }
        let (_, key) = key_of(&self.core, &item)?;
        let code = totp::code(&key, unix_now()).ok()?;
        self.core.note_use();
        self.ui().code = None;
        self.refresh();
        Some(Zeroizing::new(code))
    }

    /// Puts the offered code away. Nothing more is shown of it.
    pub fn dismiss_code(&self) {
        self.ui().code = None;
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{
        FillWanted, ItemKind, NewItem, Paths, Setting, TypeTarget, TypingStage,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };

    /// An app over an unlocked vault with three logins in it: two that have a code, and
    /// one that has none. With it, their ids in that order, and the master password.
    async fn app() -> (tempfile::TempDir, Arc<App>, Vec<String>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let login = |name: &str, key: Option<&str>| {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = Some("somebody".into());
            new.password = Some("a password".into());
            new.totp = key.map(str::to_owned);
            new
        };
        let ids = items_on_disk(
            CLASSIC,
            &paths,
            &[
                login("With a code", Some("JBSWY3DPEHPK3PXP")),
                login("With another", Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")),
                login("Without one", None),
            ],
        );
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        let app = App::new(core, Handle::current(), || {});
        (directory, app, ids, password)
    }

    /// Waits for the view to say this of the offer: what the core says of codes reaches
    /// the view when the app has heard of it.
    async fn until(app: &App, what: &str, is_so: impl Fn(Option<&OfferedCode>) -> bool) {
        for _ in 0..2_000 {
            if is_so(app.view().code.as_ref()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the view never said {what}: {:?}", app.view().code);
    }

    fn is_a_code(text: &str) -> bool {
        text.len() == 6 && text.chars().all(|it| it.is_ascii_digit())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_was_filled_in_without_its_code_has_the_code_offered_until_it_is_used() {
        let (_directory, app, ids, _) = app().await;
        assert_eq!(app.view().code, None);

        // A login without a code has none to offer. One that has, is offered by name.
        app.core.note_filled(&ids[2], FillWanted::Password);
        app.core.note_filled(&ids[0], FillWanted::Password);
        until(&app, "that a code is offered", |code| code.is_some()).await;
        let offered = app.view().code.clone().unwrap();
        assert_eq!(
            offered,
            OfferedCode {
                offer: 1,
                login: "With a code".into(),
                // Logins are not typed as the settings start out, so neither is a code.
                types: false,
                // What fills logins in for the system does not say where the fields are.
                near: None,
            }
        );

        // The code is shown for as long as the offer stands, and for no other offer.
        let shown = app.offered_code(1).unwrap();
        assert!(is_a_code(&shown.code), "{}", shown.code);
        assert!((1..=30).contains(&shown.seconds_left) && shown.period == 30);
        assert!(app.offered_code(2).is_err());
        assert!(app.offered_code(0).is_err());

        // It is not handed over to be typed where logins are not typed, and the offer
        // stands. Where they are, it is, and that is the end of the offer.
        assert_eq!(app.take_code(1, CodeUse::Type), None);
        assert_eq!(app.take_code(2, CodeUse::Copy), None);
        assert!(app.view().code.is_some());
        app.set_setting(Setting::Autotype, 1);
        assert!(app.view().code.as_ref().unwrap().types);
        let typed = app.take_code(1, CodeUse::Type).unwrap();
        assert!(is_a_code(&typed));
        assert_eq!(app.view().code, None);
        assert_eq!(app.take_code(1, CodeUse::Type), None);
        assert_eq!(app.take_code(1, CodeUse::Copy), None);
        assert!(app.offered_code(1).is_err());

        // What filled the login in may say where on the screen its fields are, which is
        // what the code is shown beside. A shell is told as it was said.
        let fields = ScreenBox {
            x: 700,
            y: 300,
            width: 220,
            height: 64,
        };
        app.core.offer_code(&ids[1], Some(fields));
        until(&app, "that another code is offered", |code| {
            code.is_some_and(|code| code.login == "With another")
        })
        .await;
        assert_eq!(app.view().code.as_ref().unwrap().near, Some(fields));
        app.dismiss_code();

        // Offered again, it is another offer, and copying it ends that one as well:
        // also where logins are not typed.
        app.set_setting(Setting::Autotype, 0);
        app.core.note_filled(&ids[0], FillWanted::Password);
        until(&app, "that it is offered again", |code| {
            code.is_some_and(|code| code.offer == 3)
        })
        .await;
        assert_eq!(app.view().code.as_ref().unwrap().near, None);
        let copied = app.take_code(3, CodeUse::Copy).unwrap();
        assert!(is_a_code(&copied));
        assert_eq!(app.view().code, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_shortcuts_for_a_code_are_the_keys_that_type_a_login_with_one_more() {
        let (_directory, app, _, _) = app().await;
        let keys = app.typing_shortcut();
        assert_eq!(
            app.code_shortcut(CodeUse::Type),
            Some(Shortcut { key: 'V', ..keys })
        );
        assert_eq!(
            app.code_shortcut(CodeUse::Copy),
            Some(Shortcut { key: 'C', ..keys })
        );
        // The shortcut's own key is the shortcut, and does nothing else.
        app.set_typing_shortcut(Shortcut { key: 'C', ..keys });
        assert_eq!(app.code_shortcut(CodeUse::Copy), None);
        assert!(app.code_shortcut(CodeUse::Type).is_some());
        app.set_typing_shortcut(Shortcut { key: 'V', ..keys });
        assert_eq!(app.code_shortcut(CodeUse::Type), None);
        assert_eq!(
            app.code_shortcut(CodeUse::Copy),
            Some(Shortcut { key: 'C', ..keys })
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_offer_ends_by_itself_when_there_is_no_more_use_for_it() {
        let (_directory, app, ids, password) = app().await;
        let offer = |item: usize| app.core.note_filled(&ids[item], FillWanted::Password);
        let offered = |number: u64| {
            let app = app.clone();
            async move {
                until(&app, "that a code is offered", |code| {
                    code.is_some_and(|code| code.offer == number)
                })
                .await;
            }
        };
        let gone = || {
            let app = app.clone();
            async move { until(&app, "that no code is offered", |code| code.is_none()).await }
        };

        // The code went where it was asked for after all.
        offer(0);
        offered(1).await;
        app.core.note_filled(&ids[0], FillWanted::Code);
        gone().await;
        // Another login's code going somewhere is nothing to this one.
        offer(0);
        offered(2).await;
        app.core.note_filled(&ids[1], FillWanted::Code);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().code.as_ref().map(|code| code.offer), Some(2));

        // Another login's code is offered, which takes its place.
        offer(1);
        offered(3).await;
        assert_eq!(app.view().code.as_ref().unwrap().login, "With another");
        assert!(app.offered_code(2).is_err());

        // A login is to be typed into another program, which takes its place, and a code
        // that is offered after that takes the place of the login.
        app.set_setting(Setting::Autotype, 1);
        let request = app.type_into(TypeTarget {
            title: "Some window".into(),
            program: None,
            reachable: true,
        });
        assert_ne!(request, 0);
        assert_eq!(app.view().code, None);
        assert_eq!(
            app.view().typing.as_ref().map(|typing| typing.stage),
            Some(TypingStage::Choose)
        );
        offer(0);
        offered(4).await;
        assert_eq!(app.view().typing, None);

        // The person puts it away.
        app.dismiss_code();
        assert_eq!(app.view().code, None);
        assert!(app.offered_code(4).is_err());

        // The vault is locked, and unlocking it brings nothing back.
        offer(0);
        offered(5).await;
        app.lock();
        gone().await;
        assert_eq!(app.take_code(5, CodeUse::Copy), None);
        app.core.unlock(&password).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().code, None);

        // It was left alone for longer than it is kept: here by putting back the moment
        // it was made at.
        offer(0);
        offered(6).await;
        app.ui().code.as_mut().unwrap().made = Instant::now()
            .checked_sub(KEPT_FOR + Duration::from_secs(1))
            .unwrap();
        assert_eq!(app.take_code(6, CodeUse::Copy), None);
        assert!(app.offered_code(6).is_err());
        app.refresh();
        assert_eq!(app.view().code, None);
    }
}
