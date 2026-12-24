//! The icons the app shows: a symbol for each kind of thing, and the websites' own icons.
//!
//! The symbols go by their names in the icon naming of Linux desktops, so that each desktop
//! draws them its own way. GTK and libadwaita bring a few of them along; the rest are only
//! there if the desktop's icon theme has them, and outside GNOME it often does not, which
//! shows as a broken picture. So the app carries a plain copy of each of those, built into
//! it under the same name, where GTK looks after the theme: a copy is shown only where the
//! theme has no icon of that name. That holds for what libadwaita's own widgets ask for by
//! name too, such as the pencil in a field that can be edited.
//!
//! The app's own icon is built into it the same way. An installed app has it among the
//! system's icons, which is where the desktop looks for it; the app itself shows it too,
//! on the login form, and a program run from wherever it was built has nothing installed.

use std::{cell::RefCell, collections::HashMap, sync::Arc};

use gtk::{gdk, gio, glib};
use nw_core::{App, ItemKind, Scope, SendKind};

/// Where GTK finds the app's own copies, once [`register`] has told it to look there.
const OWN_ICONS: &str = "/app/nativewarden/icons";

/// The icons the app carries a copy of. The others it shows come with GTK and libadwaita.
pub const OWN: [&str; 15] = [
    "accessories-text-editor-symbolic",
    "auth-smartcard-symbolic",
    "camera-photo-symbolic",
    "document-edit-symbolic",
    "folder-open-symbolic",
    "input-keyboard-symbolic",
    "mail-attachment-symbolic",
    "mail-send-symbolic",
    "non-starred-symbolic",
    "preferences-system-symbolic",
    "starred-symbolic",
    "system-lock-screen-symbolic",
    "user-info-symbolic",
    "utilities-terminal-symbolic",
    "web-browser-symbolic",
];

/// Makes the app's own copies of icons known to GTK. Called before any window is built.
pub fn register() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Err(error) = gio::resources_register_include!("nativewarden.gresource") {
            eprintln!("the app's own icons could not be loaded: {error}");
        }
    });
    if let Some(display) = gdk::Display::default() {
        let theme = gtk::IconTheme::for_display(&display);
        if !theme.resource_path().iter().any(|path| path == OWN_ICONS) {
            theme.add_resource_path(OWN_ICONS);
        }
    }
}

/// The symbol for an item of this kind, or for a Send.
pub fn kind_icon(kind: ItemKind, send: Option<SendKind>) -> &'static str {
    if send.is_some() {
        return "mail-send-symbolic";
    }
    match kind {
        ItemKind::Login => "dialog-password-symbolic",
        ItemKind::SecureNote => "accessories-text-editor-symbolic",
        ItemKind::Card => "auth-smartcard-symbolic",
        ItemKind::Identity => "user-info-symbolic",
        ItemKind::SshKey => "utilities-terminal-symbolic",
        ItemKind::Other => "dialog-question-symbolic",
    }
}

/// The symbol for a place in the sidebar.
pub fn scope_icon(scope: &Scope) -> &'static str {
    match scope {
        Scope::All => "view-grid-symbolic",
        Scope::Favorites => "starred-symbolic",
        Scope::Trash => "user-trash-symbolic",
        Scope::Kind(kind) => kind_icon(*kind, None),
        Scope::Folder(_) => "folder-symbolic",
        Scope::NoFolder => "folder-open-symbolic",
        Scope::Sends => "mail-send-symbolic",
        Scope::Collection(_) => "folder-publicshare-symbolic",
    }
}

/// The websites' icons the core has fetched, decoded once each.
#[derive(Default)]
pub struct Favicons {
    /// By website: its icon, or `None` for one the core had nothing for when last asked.
    known: RefCell<HashMap<String, Option<gdk::Texture>>>,
}

impl Favicons {
    /// The icon of the website at `host`, if the core has it. Asking is what has the core
    /// fetch one it does not have; it says so in the view when one arrives, which is when to
    /// call [`Favicons::look_again`].
    pub fn of(&self, app: &Arc<App>, host: &str) -> Option<gdk::Texture> {
        if let Some(known) = self.known.borrow().get(host) {
            return known.clone();
        }
        let picture = app.icon(host).and_then(|icon| {
            // An icon that cannot be read is treated as one the website does not have.
            gdk::Texture::from_bytes(&glib::Bytes::from(icon.as_slice())).ok()
        });
        self.known
            .borrow_mut()
            .insert(host.to_owned(), picture.clone());
        picture
    }

    /// Asks again for the websites that had no icon, and returns those that have one now.
    pub fn arrived(&self, app: &Arc<App>) -> Vec<String> {
        let waiting: Vec<String> = self
            .known
            .borrow()
            .iter()
            .filter(|(_, icon)| icon.is_none())
            .map(|(host, _)| host.clone())
            .collect();
        self.known.borrow_mut().retain(|_, icon| icon.is_some());
        waiting
            .into_iter()
            .filter(|host| self.of(app, host).is_some())
            .collect()
    }

    /// Forgets every icon, as when the setting that shows them is turned off.
    pub fn forget(&self) {
        self.known.borrow_mut().clear();
    }
}
