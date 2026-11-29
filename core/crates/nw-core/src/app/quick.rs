//! A quick look into the vault, from wherever a shell offers one: a menu bar, a tray, a
//! window that comes up on a key.
//!
//! It is for getting at one thing fast: the password of the login whose name was typed, its
//! username, the code that goes with it. So it is a search over everything, whatever the
//! main window happens to be showing, and it has no state: what was typed goes in, the best
//! few answers come out, and the main window is as it was.

use super::{App, FieldRole, fields_of, matches};
use crate::{
    error::{Error, Result},
    icons::icon_host,
    model::{ItemKind, ItemSummary},
    store::unix_now,
    totp,
};

/// One answer to a quick search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickRow {
    /// The item's id, which is what [`App::quick_value`] and [`App::select`] take.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// A second line: the username, for logins that have one.
    pub subtitle: String,
    /// What kind of item it is, for an icon.
    pub kind: ItemKind,
    /// The host whose icon stands for the item. See [`super::Row::icon`].
    pub icon: Option<String>,
    /// Whether there is a username to hand over, a password, and an authenticator code.
    pub has_username: bool,
    /// See [`QuickRow::has_username`].
    pub has_password: bool,
    /// See [`QuickRow::has_username`].
    pub has_totp: bool,
    /// Whether the item asks for the master password before its secrets are given. Then
    /// nothing of it is handed over here: it is opened in the main window, which asks.
    pub needs_password: bool,
}

impl App {
    /// The items that best answer what was typed, at most `limit` of them: those whose
    /// name begins with it, then those whose name has it somewhere, then those that have it
    /// in a username or an address. With nothing typed, the favourites and then the rest.
    /// Nothing from the trash, and nothing while the vault is locked.
    pub fn quick_search(&self, text: &str, limit: usize) -> Vec<QuickRow> {
        let Ok(everything) = self.core.peek_list() else {
            return Vec::new();
        };
        let needle = text.trim().to_lowercase();
        if !needle.is_empty() {
            // Looking for something is use of the vault.
            self.core.note_use();
        }
        // How good an answer an item is: the lower the better. The list is by name already,
        // and stays so among equals.
        let rank = |item: &ItemSummary| -> u8 {
            let name = item.name.to_lowercase();
            if needle.is_empty() {
                u8::from(!item.favorite)
            } else if name.starts_with(&needle) {
                0
            } else if name.contains(&needle) {
                1
            } else {
                2
            }
        };
        let mut found: Vec<&ItemSummary> = everything
            .iter()
            .filter(|item| !item.trashed && matches(item, &needle))
            .collect();
        found.sort_by_key(|item| rank(item));
        let shows_icons = self.core.settings().website_icons;
        found
            .into_iter()
            .take(limit)
            .map(|summary| {
                // What the item has to hand over is in the item, not in its outline.
                let item = self.core.peek_item(&summary.id).ok();
                let login = item.as_ref().and_then(|item| item.login.as_ref());
                let has = |value: Option<&String>| value.is_some_and(|value| !value.is_empty());
                QuickRow {
                    id: summary.id.clone(),
                    name: summary.name.clone(),
                    subtitle: summary.username.clone().unwrap_or_default(),
                    kind: summary.kind,
                    icon: icon_host(&summary.uris).filter(|_| shows_icons),
                    has_username: has(login.and_then(|login| login.username.as_ref())),
                    has_password: has(login.and_then(|login| login.password.as_ref())),
                    has_totp: has(login.and_then(|login| login.totp.as_ref())),
                    needs_password: item.as_ref().is_some_and(|item| item.reprompt),
                }
            })
            .collect()
    }

    /// One thing out of an item, to copy: its username, its password, or with
    /// [`FieldRole::Totp`] the authenticator code that is good now. An item that asks for
    /// the master password first gives nothing here.
    pub fn quick_value(&self, item_id: &str, role: FieldRole) -> Result<String> {
        self.core.note_use();
        let item = self.core.peek_item(item_id)?;
        if item.reprompt {
            return Err(Error::InvalidInput(
                "this item asks for the master password first; open it in the app".into(),
            ));
        }
        let value = fields_of(&item)
            .into_iter()
            .find(|field| field.role == role)
            .map(|field| field.secret)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Error::NoSuchField(format!("{role:?}").to_lowercase()))?;
        match role {
            FieldRole::Totp => totp::code(&value, unix_now()),
            _ => Ok(value),
        }
    }
}
