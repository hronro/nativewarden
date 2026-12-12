//! Presentation layer for save-login and update-password prompts triggered from the browser.
//!
//! When login saving is enabled in the browser extension, submitted form values are evaluated by
//! the core (see [`Core::browser_typed`]). If a submitted login is new or updates an existing
//! item's password and navigation succeeds, the core exposes [`View::save`](super::View::save).
//! Shells render this in a non-focus-stealing floating panel:
//!
//! - Site name, username (if any), and whether saving creates a new login or updates an existing
//!   one.
//! - A Save action calling [`App::save_typed`], setting [`SaveOffer::saving`] while in flight and
//!   [`SaveOffer::problem`] if saving fails.
//! - A Dismiss action calling [`App::dismiss_save`].
//!
//! For new logins, shells can also offer Edit ([`App::edit_typed`], opening the pre-filled editor)
//! and Never for this site ([`App::never_save_typed`], adding the site to
//! [`App::never_saved_sites`], reversible via [`App::allow_saving`]). Availability is exposed in
//! [`SaveOffer::can_edit`] and [`SaveOffer::can_never`].
//!
//! Updating an item that requires master password reprompt sets [`SaveOffer::asks_password`]. The
//! shell collects the master password in the prompt and passes it to [`App::save_typed`]. The core
//! enforces this requirement and rejects missing or wrong passwords.
//!
//! The captured password is never exposed in [`View`](super::View). Offers end when saved,
//! dismissed, replaced by a newer offer, when the vault locks, or after the expiration timeout.

use std::{sync::Arc, time::Duration};

// Use the same clock as the expiration timer so elapsed checks stay in sync.
use tokio::time::Instant;

use zeroize::Zeroizing;

use super::{App, Problem, Screen, Ui, by_id};
use crate::{
    Change, Core, Error, ItemKind, NewItem, ScreenBox, autofill, error::Result,
    session::SaveOffered,
};

/// How long an unattended save-login offer remains visible before expiring.
const KEPT_FOR: Duration = Duration::from_secs(120);

/// Minimum interval between resetting the expiration timer when the user interacts with an offer.
const ATTENDED_EVERY: Duration = Duration::from_secs(5);

/// Internal state for an active browser save-login offer.
pub(super) struct SaveRequest {
    /// Monotonically increasing offer ID, starting from 1.
    id: u64,
    offered: SaveOffered,
    made: Instant,
    /// Whether a save request is currently in flight.
    saving: bool,
    /// Error from the last save attempt, if any.
    problem: Option<Problem>,
}

/// Whether accepting a [`SaveOffer`] creates a new login or updates an existing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveKind {
    /// Create a new login item.
    New,
    /// Update an existing login item's password.
    Update,
}

/// Public snapshot of a browser save-login prompt (see the [module documentation](self)).
/// Contains no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveOffer {
    /// Offer ID passed back when accepting, editing, or excluding the site.
    pub offer: u64,
    /// Site display name (also used as the default name for a new login).
    pub site: String,
    /// Submitted username, if any.
    pub username: Option<String>,
    /// Whether saving creates a new login or updates an existing one.
    pub kind: SaveKind,
    /// Name of the existing login item being updated, for [`SaveKind::Update`].
    pub login: Option<String>,
    /// Whether saving requires the master password (the target login has master password reprompt
    /// enabled). Shells prompt for the password inline and pass it to [`App::save_typed`].
    pub asks_password: bool,
    /// Whether the user can open this login in the editor via [`App::edit_typed`] (new logins
    /// only, while no other editor is open).
    pub can_edit: bool,
    /// Whether the user can add this site to the never-save list via [`App::never_save_typed`]
    /// (new logins only).
    pub can_never: bool,
    /// Whether a save request is currently in flight.
    pub saving: bool,
    /// Error from the last save attempt, if any. The offer remains open to retry or dismiss.
    pub problem: Option<Problem>,
    /// Screen rectangle of the submitted form fields (in browser screen coordinates), if reported.
    pub near: Option<ScreenBox>,
}

/// Reconciles pending save offers from `core` with the current vault state and returns the offer
/// to display, if any. Called on every view refresh.
pub(super) fn settle(ui: &mut Ui, core: &Core, screen: Screen) -> Option<SaveOffer> {
    if let Some(offered) = core.take_save_offered() {
        ui.save_count += 1;
        ui.save = Some(SaveRequest {
            id: ui.save_count,
            offered,
            made: Instant::now(),
            saving: false,
            problem: None,
        });
    }
    let request = ui.save.as_ref()?;
    let stands =
        screen == Screen::Unlocked && (request.saving || request.made.elapsed() < KEPT_FOR);
    if !stands {
        ui.save = None;
        return None;
    }
    Some(SaveOffer {
        offer: request.id,
        site: request.offered.site.clone(),
        username: request.offered.username.clone(),
        kind: if request.offered.update.is_some() {
            SaveKind::Update
        } else {
            SaveKind::New
        },
        login: request
            .offered
            .update
            .as_ref()
            .map(|(_, name)| name.clone()),
        asks_password: request.offered.update.is_some() && request.offered.guarded,
        can_edit: request.offered.update.is_none() && !request.saving && ui.editor.is_none(),
        can_never: request.offered.update.is_none() && !request.saving,
        saving: request.saving,
        problem: request.problem.clone(),
        near: request.offered.near,
    })
}

/// Normalizes a never-save entry to its registrable domain (falling back to the raw string if it
/// is not a web hostname).
fn site_named(written: &str) -> String {
    autofill::site(written).unwrap_or_else(|| written.to_owned())
}

/// Normalizes, sorts, and deduplicates the never-save site list. Legacy host-specific entries are
/// folded into their registrable domain.
fn sites(written: &[String]) -> Vec<String> {
    let mut sites: Vec<String> = written.iter().map(|site| site_named(site)).collect();
    sites.sort();
    sites.dedup();
    sites
}

impl App {
    /// Schedules a view refresh when the active save offer expires so unattended offers dismiss
    /// automatically.
    pub(super) fn forget_save_in_time(self: &Arc<Self>) {
        {
            let mut ui = self.ui();
            match ui.save.as_ref().map(|request| request.id) {
                Some(id) if ui.save_timed != id => ui.save_timed = id,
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

    /// Saves the offered login to the server (creating a new login or updating an existing one's
    /// password).
    ///
    /// Sets [`SaveOffer::saving`] while in flight and clears the offer on success. On failure,
    /// keeps the offer open with [`SaveOffer::problem`] populated.
    ///
    /// Pass `password` when [`SaveOffer::asks_password`] is `true`. Updating an item with master
    /// password reprompt requires a valid master password; missing or incorrect passwords fail
    /// with [`Error::PasswordRequired`] or [`Error::WrongPassword`]. Ignored for other offers.
    ///
    /// No-op if `offer` does not match the active offer or a save is already in progress.
    pub fn save_typed(self: &Arc<Self>, offer: u64, password: Option<&str>) {
        let wanted = {
            let mut ui = self.ui();
            match ui.save.as_mut() {
                Some(request) if request.id == offer && !request.saving => {
                    request.saving = true;
                    request.problem = None;
                    Some(request.offered.clone())
                }
                _ => None,
            }
        };
        let Some(offered) = wanted else {
            return;
        };
        // Zeroized on drop, like all other copies of the master password.
        let given = password.map(|password| Zeroizing::new(password.to_owned()));
        self.refresh();
        let app = self.clone();
        self.runtime.spawn(async move {
            let kept = app
                .keep_typed(&offered, given.as_ref().map(|given| given.as_str()))
                .await;
            drop(given);
            {
                let mut ui = app.ui();
                match kept {
                    // Only clear if this is still the active offer.
                    Ok(()) => {
                        ui.save.take_if(|request| request.id == offer);
                    }
                    Err(error) => {
                        if let Some(request) = ui.save.as_mut().filter(|it| it.id == offer) {
                            request.saving = false;
                            // Reflect reprompt requirement if it was enabled after the offer was
                            // created.
                            if matches!(error, Error::PasswordRequired | Error::WrongPassword) {
                                request.offered.guarded = true;
                            }
                            request.problem = Some(Problem::from(&error));
                            // Reset the expiration timer so the user can read the error and retry.
                            request.made = Instant::now();
                        }
                    }
                }
            }
            app.forget_save_again(offer);
            app.refresh();
        });
    }

    /// Persists the offered login to the server.
    ///
    /// Checks the item's live `reprompt` flag in the vault (rather than trusting the snapshot from
    /// when the offer was created) before updating its password.
    async fn keep_typed(&self, offered: &SaveOffered, given: Option<&str>) -> Result<()> {
        let typed = offered.password.as_str().to_owned();
        let Some((item, _)) = &offered.update else {
            let mut new = NewItem::named(ItemKind::Login, &offered.site);
            new.username = offered.username.clone();
            new.password = Some(typed);
            new.uris = vec![offered.address.as_str().into()];
            return self.core.create_item(new).await.map(|_| ());
        };
        if self.core.peek_item(item)?.reprompt {
            let given = given
                .filter(|given| !given.is_empty())
                .ok_or(Error::PasswordRequired)?;
            self.core.verify_password(given).await?;
        }
        self.core
            .edit(&by_id(item, false), vec![Change::Password(Some(typed))])
            .await
            .map(|_| ())
    }

    /// Opens the item editor pre-filled with the offered new login and dismisses the offer.
    /// Nothing is saved until the user saves in the editor. Shells should bring the main window
    /// forward when this returns `true`.
    ///
    /// Only available when [`SaveOffer::can_edit`] is `true` (new logins, with no editor already
    /// open). Returns whether the editor opened; if `false`, the offer remains active.
    pub fn edit_typed(&self, offer: u64) -> bool {
        let offered = {
            let ui = self.ui();
            match ui.save.as_ref() {
                Some(request)
                    if request.id == offer
                        && !request.saving
                        && request.offered.update.is_none()
                        && ui.editor.is_none() =>
                {
                    request.offered.clone()
                }
                _ => return false,
            }
        };
        let is_open = self.open_new_login(
            &offered.site,
            offered.username.as_deref(),
            &offered.password,
            &offered.address,
        );
        if is_open {
            // The editor now owns the draft; dismiss the floating offer.
            self.ui().save.take_if(|request| request.id == offer);
            self.refresh();
        }
        is_open
    }

    /// Adds the offered login's registrable domain to the never-save list in settings and
    /// dismisses the offer.
    ///
    /// Matches at the registrable domain level (for example, excluding `login.example.com`
    /// excludes all `example.com` hosts). Only applies to new logins ([`SaveOffer::can_never`]);
    /// password updates for existing vault items are still offered. Reversed with
    /// [`App::allow_saving`].
    pub fn never_save_typed(&self, offer: u64) {
        {
            // Hold the UI lock across the settings write so `settings_revision` is only bumped once.
            let mut ui = self.ui();
            let Some(site) = ui
                .save
                .as_ref()
                .filter(|request| {
                    request.id == offer && !request.saving && request.offered.update.is_none()
                })
                // Store the registrable domain rather than a single subdomain.
                .map(|request| {
                    autofill::site(&request.offered.address)
                        .unwrap_or_else(|| request.offered.site.clone())
                })
            else {
                return;
            };
            let mut settings = self.core.settings();
            settings.browser_never_saves.push(site);
            settings.browser_never_saves = sites(&settings.browser_never_saves);
            match self.core.set_settings(settings) {
                Ok(()) => ui.save = None,
                Err(error) => {
                    if let Some(request) = ui.save.as_mut() {
                        request.problem = Some(Problem::from(&error));
                        request.made = Instant::now();
                    }
                }
            }
            ui.settings_revision += 1;
            ui.settings_shown = self.core.settings();
        }
        self.refresh();
    }

    /// Returns the sorted list of sites excluded from browser save-login prompts (added via
    /// [`App::never_save_typed`]) for display in settings.
    pub fn never_saved_sites(&self) -> Vec<String> {
        sites(&self.core.settings().browser_never_saves)
    }

    /// Removes `site` from the never-save list so browser save-login prompts resume for it. No-op
    /// if `site` is not in the list; settings persistence errors are reported as [`Problem`].
    pub fn allow_saving(&self, site: &str) {
        {
            let mut ui = self.ui();
            let mut settings = self.core.settings();
            let site = site_named(site);
            let before = settings.browser_never_saves.len();
            settings
                .browser_never_saves
                .retain(|never| site_named(never) != site);
            if settings.browser_never_saves.len() == before {
                return;
            }
            settings.browser_never_saves = sites(&settings.browser_never_saves);
            let result = self.core.set_settings(settings);
            ui.settings_revision += 1;
            ui.settings_shown = self.core.settings();
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Resets the expiration timer for `offer` while the user is actively interacting with it
    /// (for example, typing the master password) so the prompt does not disappear mid-input.
    pub fn attend_save(self: &Arc<Self>, offer: u64) {
        {
            let mut ui = self.ui();
            let Some(request) = ui.save.as_mut().filter(|request| request.id == offer) else {
                return;
            };
            if request.made.elapsed() < ATTENDED_EVERY {
                return;
            }
            request.made = Instant::now();
        }
        self.forget_save_again(offer);
    }

    /// Schedules a fresh expiration check for `offer` after its timer was reset.
    fn forget_save_again(self: &Arc<Self>, offer: u64) {
        if self
            .ui()
            .save
            .as_ref()
            .is_none_or(|request| request.id != offer)
        {
            return;
        }
        let app = Arc::downgrade(self);
        self.runtime.spawn(async move {
            tokio::time::sleep(KEPT_FOR).await;
            if let Some(app) = app.upgrade() {
                app.refresh();
            }
        });
    }

    /// Dismisses the active save-login offer without saving. Any save already in flight completes
    /// normally.
    pub fn dismiss_save(&self) {
        self.ui().save = None;
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{
        Activity, Error, ErrorCode, HeldField, PageField, Paths, Setting,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };

    const PAGE: &str = "https://www.example.com/login?next=%2Faccount";

    /// Creates an app with an unlocked vault and browser integration enabled, containing one
    /// normal login for `example.com` and one reprompt-protected login for `guarded.example`.
    async fn app() -> (tempfile::TempDir, Arc<App>, Vec<String>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let login = |name: &str, username: &str, secret: &str, address: &str| {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = Some(username.to_owned());
            new.password = Some(secret.to_owned());
            new.uris = vec![address.into()];
            new
        };
        let mut guarded = login(
            "Guarded",
            "guard",
            "guarded-password",
            "https://guarded.example",
        );
        guarded.reprompt = true;
        let ids = items_on_disk(
            CLASSIC,
            &paths,
            &[
                login(
                    "Example",
                    "me@example.com",
                    "kept-password",
                    "https://example.com",
                ),
                guarded,
            ],
        );
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        let app = App::new(core, Handle::current(), || {});
        app.set_setting(Setting::Browser, 1);
        (directory, app, ids, password)
    }

    /// Builds a pair of submitted form fields (optional email + password).
    fn fields(username: Option<&str>, password: &str) -> Vec<HeldField> {
        let field = |field, kind: &str, value: &str| HeldField {
            field: PageField {
                field,
                kind: kind.to_owned(),
                form: Some(0),
                shown: true,
                editable: true,
                ..PageField::default()
            },
            value: value.to_owned(),
        };
        let mut held = Vec::new();
        if let Some(username) = username {
            held.push(field(0, "email", username));
        }
        held.push(field(1, "password", password));
        held
    }

    /// Waits until the view's save offer satisfies `is_so`.
    async fn until(app: &App, what: &str, is_so: impl Fn(Option<&SaveOffer>) -> bool) {
        for _ in 0..2_000 {
            if is_so(app.view().save.as_ref()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the view never reflected {what}: {:?}", app.view().save);
    }

    /// Simulates submitting a login in `tab`, landing without a password prompt, and waiting for
    /// the resulting [`SaveOffer`].
    async fn offered(app: &App, tab: u64, page: &str, held: &[HeldField]) -> SaveOffer {
        let before = app.view().save.as_ref().map_or(0, |offer| offer.offer);
        assert!(app.core.browser_typed(tab, page, held).unwrap());
        app.core.browser_landed(tab, false).unwrap();
        until(app, "that a login is offered", |offer| {
            offer.is_some_and(|offer| offer.offer > before)
        })
        .await;
        app.view().save.clone().unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_was_typed_and_taken_is_offered_to_be_kept() {
        let (_directory, app, _, _) = app().await;
        let core = &app.core;
        assert_eq!(app.view().save, None);

        // An already-stored login still returns true from `browser_typed` (to avoid leaking vault
        // contents), but produces no offer after landing.
        let known = fields(Some("me@example.com"), "kept-password");
        assert!(core.browser_typed(1, PAGE, &known).unwrap());
        core.browser_landed(1, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        // Empty password submissions are ignored.
        assert!(
            !core
                .browser_typed(1, PAGE, &fields(Some("me@example.com"), ""))
                .unwrap()
        );

        // If the page still shows a password field after submission, login failed: no offer.
        let another = fields(Some("second@example.com"), "another-password");
        assert!(core.browser_typed(1, PAGE, &another).unwrap());
        core.browser_landed(1, true).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        // Subsequent landings for the same tab are ignored once consumed.
        core.browser_landed(1, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);

        // Successful submission on tab 1 produces an offer; tab 2's landing does not affect it.
        assert!(core.browser_typed(1, PAGE, &another).unwrap());
        core.browser_landed(2, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        core.browser_landed(1, false).unwrap();
        until(&app, "that a login is offered", |offer| offer.is_some()).await;
        assert_eq!(
            app.view().save,
            Some(SaveOffer {
                offer: 1,
                site: "example.com".into(),
                username: Some("second@example.com".into()),
                kind: SaveKind::New,
                login: None,
                asks_password: false,
                can_edit: true,
                can_never: true,
                saving: false,
                problem: None,
                near: None,
            })
        );

        // Accepting fails against this offline vault, reporting the error on the offer itself
        // without touching the main app problem or activity.
        app.save_typed(7, None);
        assert!(!app.view().save.as_ref().unwrap().saving);
        app.save_typed(1, None);
        until(&app, "why it was not kept", |offer| {
            offer.is_some_and(|offer| offer.problem.is_some() && !offer.saving)
        })
        .await;
        let view = app.view();
        let problem = view.save.as_ref().unwrap().problem.clone().unwrap();
        assert_ne!(problem.code, ErrorCode::Internal, "{}", problem.message);
        assert!(!problem.message.is_empty());
        assert_eq!(
            (view.problem.clone(), view.activity),
            (None, Activity::Idle)
        );
        // Dismissing clears the offer.
        app.dismiss_save();
        assert_eq!(app.view().save, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_the_vault_has_with_another_password_is_offered_to_be_brought_up_to_date() {
        let (_directory, app, _, _) = app().await;

        // Matching username (case-insensitive) with a new password offers an update.
        let changed = fields(Some("ME@example.com"), "changed-password");
        let offer = offered(&app, 4, PAGE, &changed).await;
        assert_eq!(
            (offer.kind, offer.login.as_deref(), offer.site.as_str()),
            (SaveKind::Update, Some("Example"), "example.com")
        );
        // Password-only submission also matches when there is a single login for the site.
        let offer = offered(&app, 4, PAGE, &fields(None, "typed-alone")).await;
        assert_eq!(
            (
                offer.offer,
                offer.kind,
                offer.login.as_deref(),
                offer.username
            ),
            (2, SaveKind::Update, Some("Example"), None)
        );
        // Accepting an older offer ID is ignored.
        app.save_typed(1, None);
        assert!(!app.view().save.as_ref().unwrap().saving);

        // Normal logins do not require master password reprompt.
        assert!(!offer.asks_password);
        // Unknown site produces a New offer named after its host.
        let offer = offered(
            &app,
            5,
            "http://localhost:8080/login",
            &fields(None, "local"),
        )
        .await;
        assert_eq!(
            (offer.kind, offer.site.as_str(), offer.username),
            (SaveKind::New, "localhost", None)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_that_asks_for_the_master_password_is_brought_up_to_date_only_with_it() {
        let (_directory, app, ids, password) = app().await;
        let core = &app.core;
        const GUARDED: &str = "https://guarded.example/";
        let kept = || {
            let login = core.peek_item(&ids[1]).unwrap().login.unwrap();
            login.password.unwrap()
        };

        // Unchanged credentials for a reprompt item produce no offer.
        let known = fields(Some("guard"), "guarded-password");
        assert!(core.browser_typed(5, GUARDED, &known).unwrap());
        core.browser_landed(5, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);

        // Changed password produces an Update offer with `asks_password` set.
        let offer = offered(&app, 5, GUARDED, &fields(Some("guard"), "another-password")).await;
        assert_eq!(
            (offer.kind, offer.login.as_deref(), offer.asks_password),
            (SaveKind::Update, Some("Guarded"), true)
        );

        // Missing, empty, and wrong master passwords are rejected without modifying the item.
        let said = |given: Option<&'static str>| {
            let app = app.clone();
            async move {
                app.save_typed(offer.offer, given);
                until(&app, "what came of the yes", |offer| {
                    offer.is_some_and(|offer| offer.problem.is_some() && !offer.saving)
                })
                .await;
                let view = app.view();
                let standing = view.save.as_ref().unwrap();
                assert!(standing.asks_password);
                standing.problem.as_ref().unwrap().code
            }
        };
        assert_eq!(said(None).await, ErrorCode::PasswordRequired);
        assert_eq!(said(Some("")).await, ErrorCode::PasswordRequired);
        assert_eq!(
            said(Some("not the master password")).await,
            ErrorCode::WrongPassword
        );
        assert_eq!(kept(), "guarded-password");

        // The correct master password passes verification and reaches the server call (which
        // fails only because this test vault is offline).
        app.save_typed(offer.offer, Some(&password));
        until(&app, "what came of the yes", |offer| {
            offer.is_some_and(|offer| offer.problem.is_some() && !offer.saving)
        })
        .await;
        let code = app.view().save.clone().unwrap().problem.unwrap().code;
        assert!(
            !matches!(
                code,
                ErrorCode::PasswordRequired | ErrorCode::WrongPassword | ErrorCode::Internal
            ),
            "{code:?}"
        );

        // Non-reprompt logins ignore any password argument passed to `save_typed`.
        let offer = offered(&app, 4, PAGE, &fields(Some("me@example.com"), "changed")).await;
        assert!(!offer.asks_password);
        app.save_typed(offer.offer, Some("not the master password"));
        until(&app, "what came of the yes", |offer| {
            offer.is_some_and(|offer| offer.problem.is_some() && !offer.saving)
        })
        .await;
        let code = app.view().save.clone().unwrap().problem.unwrap().code;
        assert!(
            !matches!(code, ErrorCode::PasswordRequired | ErrorCode::WrongPassword),
            "{code:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_login_that_is_offered_can_be_looked_over_in_the_editor_first() {
        use crate::{FieldRole, ItemKind};

        let (_directory, app, _, _) = app().await;
        let typed = fields(Some("second@example.com"), "another-password");
        let offer = offered(&app, 1, PAGE, &typed).await;
        assert!(offer.can_edit && offer.can_never);
        assert_eq!(app.view().editing, None);

        // Mismatched offer IDs are ignored.
        assert!(!app.edit_typed(offer.offer + 1));
        assert!(app.view().save.is_some() && app.draft().is_none());

        // Opening in the editor pre-fills the draft, marks it saveable, and dismisses the offer.
        assert!(app.edit_typed(offer.offer));
        let view = app.view();
        assert_eq!(view.save, None);
        assert!(view.editing.is_some() && view.draft_can_save);
        let draft = app.draft().unwrap();
        let value = |role: FieldRole| {
            let field = draft.fields.iter().find(|field| field.role == role);
            field.map(|field| field.value.clone()).unwrap()
        };
        assert_eq!(
            (draft.kind, draft.name.as_str()),
            (ItemKind::Login, "example.com")
        );
        assert_eq!(value(FieldRole::Username), "second@example.com");
        assert_eq!(value(FieldRole::Password), "another-password");
        assert_eq!(value(FieldRole::Uri), "https://www.example.com");
        assert_eq!(value(FieldRole::Totp), "");

        // While the editor is open, a new offer cannot open another editor.
        let third = fields(Some("third@example.com"), "a third");
        let offer = offered(&app, 1, PAGE, &third).await;
        assert!(!offer.can_edit && offer.can_never);
        assert!(!app.edit_typed(offer.offer));
        assert_eq!(app.draft().unwrap().name, "example.com");
        assert_eq!(
            app.view().save.as_ref().map(|it| it.offer),
            Some(offer.offer)
        );

        // Update offers do not support Edit or Never for this site.
        app.close_editor();
        let changed = fields(Some("me@example.com"), "changed-password");
        let offer = offered(&app, 1, PAGE, &changed).await;
        assert!(!offer.can_edit && !offer.can_never);
        assert!(!app.edit_typed(offer.offer));
        app.never_save_typed(offer.offer);
        assert_eq!(
            app.view().save.as_ref().map(|it| it.offer),
            Some(offer.offer)
        );
        assert!(app.never_saved_sites().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_site_can_be_left_out_for_good_and_taken_back() {
        let (directory, app, _, password) = app().await;
        let core = &app.core;
        let typed = fields(Some("second@example.com"), "another-password");
        let revision = app.view().settings_revision;

        // Excluding a site persists it to settings and dismisses the offer.
        let offer = offered(&app, 1, PAGE, &typed).await;
        app.never_save_typed(offer.offer + 1);
        assert!(app.never_saved_sites().is_empty());
        app.never_save_typed(offer.offer);
        assert_eq!(app.view().save, None);
        assert_eq!(app.never_saved_sites(), ["example.com"]);
        assert!(app.view().settings_revision > revision);
        // Verify persistence across reopening the core.
        let again = Core::open(Paths::in_dir(directory.path())).unwrap();
        again.unlock(&password).await.unwrap();
        assert_eq!(again.settings().browser_never_saves, ["example.com"]);
        drop(again);

        // New logins on any host under the excluded domain are suppressed.
        for page in [
            PAGE,
            "https://example.com/again",
            "https://login.example.com/",
        ] {
            assert!(core.browser_typed(1, page, &typed).unwrap());
            core.browser_landed(1, false).unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(app.view().save, None);
        }
        // Password updates for existing items and new logins on other sites are still offered.
        let changed = fields(Some("me@example.com"), "changed-password");
        assert_eq!(
            offered(&app, 1, PAGE, &changed).await.kind,
            SaveKind::Update
        );
        let elsewhere = offered(&app, 1, "https://other.example/", &typed).await;
        assert_eq!(elsewhere.kind, SaveKind::New);
        // Never-save list stays sorted and deduplicated.
        app.never_save_typed(elsewhere.offer);
        assert_eq!(app.never_saved_sites(), ["example.com", "other.example"]);

        // Re-allowing a site resumes save offers for it.
        app.allow_saving("not among them");
        app.allow_saving("example.com");
        assert_eq!(app.never_saved_sites(), ["other.example"]);
        assert_eq!(offered(&app, 1, PAGE, &typed).await.kind, SaveKind::New);

        // Multi-part public suffixes exclude the registrable domain, not sibling domains.
        let offer = offered(&app, 1, "https://bar.shop.example.co.uk/login", &typed).await;
        assert_eq!(offer.site, "bar.shop.example.co.uk");
        app.never_save_typed(offer.offer);
        assert_eq!(app.never_saved_sites(), ["example.co.uk", "other.example"]);
        assert!(
            core.browser_typed(1, "https://baz.example.co.uk/", &typed)
                .unwrap()
        );
        core.browser_landed(1, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        let other = offered(&app, 1, "https://another.co.uk/", &typed).await;
        assert_eq!(other.kind, SaveKind::New);
        app.dismiss_save();

        // Legacy host-specific entries are normalized to their registrable domain.
        let mut settings = core.settings();
        settings
            .browser_never_saves
            .push("login.old.example".into());
        core.set_settings(settings).unwrap();
        assert_eq!(
            app.never_saved_sites(),
            ["example.co.uk", "old.example", "other.example"]
        );
        assert!(
            core.browser_typed(1, "https://www.old.example/", &typed)
                .unwrap()
        );
        core.browser_landed(1, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        app.allow_saving("old.example");
        assert_eq!(
            core.settings().browser_never_saves,
            ["example.co.uk", "other.example"]
        );

        // Like other settings, the never-save list cannot be modified while locked.
        app.lock();
        app.allow_saving("other.example");
        assert_eq!(app.never_saved_sites(), ["example.co.uk", "other.example"]);
        assert!(app.view().problem.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_offer_that_is_being_answered_is_not_forgotten() {
        let (_directory, app, _, _) = app().await;
        let offer = offered(
            &app,
            5,
            "https://guarded.example/",
            &fields(Some("guard"), "new"),
        )
        .await;
        // Interacting with an almost-expired offer refreshes its timer.
        app.ui().save.as_mut().unwrap().made = Instant::now()
            .checked_sub(KEPT_FOR - Duration::from_secs(1))
            .unwrap();
        app.attend_save(offer.offer + 1);
        assert!(app.ui().save.as_ref().unwrap().made.elapsed() > ATTENDED_EVERY);
        app.attend_save(offer.offer);
        assert!(app.ui().save.as_ref().unwrap().made.elapsed() < ATTENDED_EVERY);
        app.refresh();
        assert!(app.view().save.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_offered_where_it_should_not_be_and_an_offer_ends_by_itself() {
        let (_directory, app, _, password) = app().await;
        let core = &app.core;
        let typed = fields(Some("second@example.com"), "another-password");

        // Non-web URLs and disabled browser integration are rejected.
        for other in ["chrome://settings/", "file:///etc/passwd", "not a page"] {
            assert!(matches!(
                core.browser_typed(1, other, &typed),
                Err(Error::InvalidInput(_))
            ));
        }
        app.set_setting(Setting::Browser, 0);
        assert!(matches!(
            core.browser_typed(1, PAGE, &typed),
            Err(Error::InvalidInput(_))
        ));
        app.set_setting(Setting::Browser, 1);
        // Without a UI shell to show offers (e.g., standalone CLI agent), nothing is queued.
        core.set_shows_offers(false);
        assert!(!core.browser_typed(1, PAGE, &typed).unwrap());
        core.set_shows_offers(true);

        // Locking clears both pending submissions and active offers.
        assert!(core.browser_typed(1, PAGE, &typed).unwrap());
        app.lock();
        core.unlock(&password).await.unwrap();
        core.browser_landed(1, false).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        let offer = offered(&app, 1, PAGE, &typed).await;
        app.lock();
        until(&app, "that the offer went with the vault", |offer| {
            offer.is_none()
        })
        .await;
        core.unlock(&password).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(app.view().save, None);
        app.save_typed(offer.offer, None);
        assert_eq!(app.view().save, None);

        // Expired offers are cleared on refresh and cannot be accepted.
        let offer = offered(&app, 1, PAGE, &typed).await;
        app.ui().save.as_mut().unwrap().made = Instant::now()
            .checked_sub(KEPT_FOR + Duration::from_secs(1))
            .unwrap();
        app.refresh();
        assert_eq!(app.view().save, None);
        app.save_typed(offer.offer, None);
        assert_eq!(app.view().save, None);
    }
}
