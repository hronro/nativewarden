//! Detecting logins submitted in a browser and offering to save or update them.
//!
//! When save prompts are enabled in the browser extension, it reports submitted form fields
//! and later reports whether the resulting page still asks for a password. The core decides
//! what to do:
//!
//! - Only form submissions containing a password count as a login (see
//!   [`browser::typed`](crate::browser)).
//! - Submitted credentials are compared against existing vault logins for the page; exact
//!   matches produce no prompt (see `browser::judge`).
//! - Pending submissions wait for [`Core::browser_landed`]. If the page still asks for a
//!   password, the login failed and the pending entry is discarded.
//! - The extension is never told whether a submission matched the vault—both known and unknown
//!   logins return `true` from [`Core::browser_typed`] so the extension cannot act as a
//!   password oracle.
//! - New-login prompts are suppressed for sites listed in
//!   [`Settings::browser_never_saves`](crate::Settings), though password updates for existing
//!   logins are still offered.
//! - Accepted logins are handed to the desktop UI to prompt the user to save or update
//!   (see [`Core::take_save_offered`] and `View::save`).
//!
//! Nothing is saved without explicit user confirmation. Pending submissions stay in memory for
//! at most [`HEARD_WITHIN`] and are cleared on vault lock.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::Core;
use crate::{
    FillTarget, autofill,
    browser::{self, HeldField, Judged, Kept, ScreenBox},
    error::Result,
};

/// Maximum time a submitted login waits for [`Core::browser_landed`] before expiring.
const HEARD_WITHIN: Duration = Duration::from_secs(60);

/// Maximum number of pending browser tab submissions tracked concurrently.
const MOST_WAITING: usize = 8;

/// A submitted browser login waiting for the post-submission page check.
pub(crate) struct WaitingTyped {
    /// Browser tab ID assigned by the extension.
    tab: u64,
    since: Instant,
    /// Save offer to display if the login succeeds (`None` if already saved or suppressed,
    /// tracked identically so the extension learns nothing about vault contents).
    offered: Option<SaveOffered>,
}

/// Credentials accepted by a web page, ready to be offered to the user for saving or updating.
/// Deliberately omits `Debug` because it holds a password.
#[derive(Clone)]
pub(crate) struct SaveOffered {
    /// Registrable site name, used as the default name for a new login.
    pub(crate) site: String,
    /// Site origin URL stored on a new login.
    pub(crate) address: String,
    pub(crate) username: Option<String>,
    pub(crate) password: Zeroizing<String>,
    /// Existing vault login `(item_id, item_name)` to update when changing its password.
    pub(crate) update: Option<(String, String)>,
    /// Whether the existing login requires master password reprompt before updating.
    pub(crate) guarded: bool,
    /// On-screen bounding box of the submitted form fields, if reported.
    pub(crate) near: Option<ScreenBox>,
}

impl Core {
    /// Records form field values submitted in browser `tab` on `page`.
    ///
    /// Returns `true` if the submission is waiting for [`Core::browser_landed`], or `false` if
    /// no password was submitted, the vault is read-only, or no UI host is showing offers.
    /// Returns `true` even when the credentials already match the vault so the extension never
    /// learns whether a password exists in the vault.
    pub fn browser_typed(&self, tab: u64, page: &str, fields: &[HeldField]) -> Result<bool> {
        let page = self.browser_page(page)?;
        // Replace any earlier pending submission in this tab.
        self.state().typed.retain(|waiting| waiting.tab != tab);
        if !self.state().shows_offers || self.check_writable().is_err() {
            return Ok(false);
        }
        let (Some(typed), Some((site, address))) = (browser::typed(fields), browser::kept_as(page))
        else {
            return Ok(false);
        };
        let logins: Vec<Kept> = self
            .fill_candidates(&[FillTarget::Url(page.to_owned())], "")?
            .into_iter()
            .filter_map(|candidate| {
                let item = self.peek_item(&candidate.id).ok()?;
                let login = item.login?;
                Some(Kept {
                    id: item.id,
                    name: item.name,
                    username: login.username,
                    password: Zeroizing::new(login.password.unwrap_or_default()),
                    reprompt: item.reprompt,
                })
            })
            .collect();
        let update = match browser::judge(&typed, &logins) {
            Judged::Known => None,
            // Suppress new-login prompts for never-save sites while still returning `true`.
            Judged::New if self.never_saves_at(page) => None,
            Judged::New => Some((None, false)),
            Judged::Update {
                item,
                name,
                guarded,
            } => Some((Some((item, name)), guarded)),
        };
        let offered = update.map(|(update, guarded)| SaveOffered {
            site,
            address,
            username: typed.username.clone().filter(|name| !name.is_empty()),
            password: typed.password.clone(),
            update,
            guarded,
            near: typed.near,
        });
        let mut state = self.state();
        state
            .typed
            .retain(|waiting| waiting.since.elapsed() < HEARD_WITHIN);
        if state.typed.len() >= MOST_WAITING {
            state.typed.remove(0);
        }
        state.typed.push(WaitingTyped {
            tab,
            since: Instant::now(),
            offered,
        });
        Ok(true)
    }

    /// Reports the post-submission state of `tab`: `asks` is true if the page still displays a
    /// password field. When `asks` is false, promotes any pending new/updated login to the UI
    /// save offer; otherwise discards it.
    pub fn browser_landed(&self, tab: u64, asks: bool) -> Result<()> {
        if !self.settings().browser {
            return Ok(());
        }
        {
            let mut state = self.state();
            let Some(at) = state.typed.iter().position(|waiting| waiting.tab == tab) else {
                return Ok(());
            };
            let waiting = state.typed.remove(at);
            let is_offered = !asks
                && waiting.since.elapsed() < HEARD_WITHIN
                && state.shows_offers
                && state.unlocked.is_some();
            let Some(offered) = waiting.offered.filter(|_| is_offered) else {
                return Ok(());
            };
            state.save_offered = Some(offered);
        }
        self.announce_change();
        Ok(())
    }

    /// Returns whether `page` belongs to a site in
    /// [`Settings::browser_never_saves`](crate::Settings), comparing by registrable base domain
    /// (so `login.example.com` and `www.example.com` share the same entry).
    pub(crate) fn never_saves_at(&self, page: &str) -> bool {
        let Some(site) = autofill::site(page) else {
            return false;
        };
        let never = self.settings().browser_never_saves;
        never
            .iter()
            .any(|left_out| autofill::site(left_out).as_deref() == Some(site.as_str()))
    }

    /// Takes and clears the pending browser save offer for the UI layer.
    pub(crate) fn take_save_offered(&self) -> Option<SaveOffered> {
        self.state().save_offered.take()
    }
}
