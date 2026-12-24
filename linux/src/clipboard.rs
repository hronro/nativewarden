//! Copying to the clipboard, and clearing a copied secret after a while.
//!
//! The core decides how long a secret may stay; putting it on the clipboard, telling clipboard
//! managers not to keep it, and taking it off again are this desktop's mechanisms.
//!
//! Clipboard managers that keep a history leave out what is marked as a secret: beside its
//! text it has a type of its own that says so. GTK can name that type but not hand it out. It
//! only answers for types named like "text/plain", and the mark's name has no slash, so a
//! clipboard manager that asks what the mark says gets nothing, and keeps the secret. A
//! secret is therefore put on the clipboard without GTK wherever the display allows that:
//! see [`wayland`] and [`x11`]. Where it does not, GTK's way is what is left.

pub mod wayland;
pub mod x11;

use std::{
    cell::{OnceCell, RefCell},
    rc::Rc,
    time::Duration,
};

use gtk::{gdk, glib, prelude::*};

/// The type by which clipboard managers are asked not to keep a value. KDE's Klipper introduced
/// it, and the other managers that keep a history honor it too.
pub const SECRET_HINT: &str = "x-kde-passwordManagerHint";
/// What a clipboard manager reads under that type.
pub const SECRET_HINT_SAYS: &[u8] = b"secret";

/// A display's own way of having a secret on the clipboard, with the mark that says it is one.
pub trait Marked {
    /// Puts `text` on the clipboard, marked as a secret, in place of whatever is there.
    /// Returns `false` if it could not, and nothing has changed.
    fn hold(&self, text: &str) -> bool;
    /// Takes off the clipboard what [`hold`](Self::hold) put there, unless something else
    /// has been copied since.
    fn release(&self);
    /// Whether what [`hold`](Self::hold) put on the clipboard is still there.
    fn holds(&self) -> bool;
}

/// A secret on the clipboard, by the way it was put there.
enum Held {
    /// Through GTK, which names the mark and cannot hand it out.
    Named(gdk::ContentProvider),
    /// By the display's own way, mark and all.
    Marked(Rc<dyn Marked>),
}

impl Held {
    /// Takes the secret off the clipboard if it is still there: what the person copied
    /// since, here or in another app, is theirs to keep.
    fn clear(&self) {
        match self {
            Self::Named(content) => clear_if_still(content),
            Self::Marked(marked) => marked.release(),
        }
    }
}

/// What this app last put on the clipboard, so it can be taken off again.
#[derive(Default)]
pub struct Clipboard {
    /// The secret this app put on the clipboard and has yet to clear, with the timer that will.
    held: Rc<RefCell<Option<(Held, glib::SourceId)>>>,
    /// The display's own way of marking a secret, looked for when the first one is copied.
    marked: OnceCell<Option<Rc<dyn Marked>>>,
}

impl Clipboard {
    /// Puts `text` on the clipboard. A `secret` is marked as one for clipboard managers, and is
    /// taken off again after `clear_after` seconds unless something else was copied meanwhile;
    /// zero seconds means it stays.
    pub fn copy(&self, text: &str, secret: bool, clear_after: u64) {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        self.forget();
        let clipboard = display.clipboard();
        if !secret {
            clipboard.set_text(text);
            return;
        }
        let secret = match self.marked() {
            Some(marked) if marked.hold(text) => Held::Marked(marked),
            _ => {
                // The mark is at least named: some clipboard managers go by that alone.
                let content = gdk::ContentProvider::new_union(&[
                    gdk::ContentProvider::for_value(&text.to_value()),
                    gdk::ContentProvider::for_bytes(
                        SECRET_HINT,
                        &glib::Bytes::from_static(SECRET_HINT_SAYS),
                    ),
                ]);
                if clipboard.set_content(Some(&content)).is_err() {
                    return;
                }
                Held::Named(content)
            }
        };
        if clear_after == 0 {
            return;
        }
        let held = self.held.clone();
        let timer = glib::timeout_add_local_once(Duration::from_secs(clear_after), move || {
            // The timer is spent once it fires, so only the secret is still of use.
            if let Some((secret, _)) = held.take() {
                secret.clear();
            }
        });
        *self.held.borrow_mut() = Some((secret, timer));
    }

    /// Takes the copied secret off the clipboard now, if it is still there.
    pub fn clear(&self) {
        if let Some((secret, timer)) = self.held.take() {
            timer.remove();
            secret.clear();
        }
    }

    /// The display's own way of marking a secret, if it has one.
    fn marked(&self) -> Option<Rc<dyn Marked>> {
        self.marked
            .get_or_init(|| match gdk::Display::default()?.backend() {
                gdk::Backend::Wayland => {
                    wayland::Wayland::connect(None).map(|marked| marked as Rc<dyn Marked>)
                }
                gdk::Backend::X11 => x11::X11::connect(None).map(|marked| marked as Rc<dyn Marked>),
                _ => None,
            })
            .clone()
    }

    /// Stops the timer for a secret that something else is about to replace.
    fn forget(&self) {
        if let Some((_, timer)) = self.held.take() {
            timer.remove();
        }
    }
}

/// Empties the clipboard if `content` is still what it holds: what the person copied since,
/// here or in another app, is theirs to keep.
fn clear_if_still(content: &gdk::ContentProvider) {
    let Some(display) = gdk::Display::default() else {
        return;
    };
    let clipboard = display.clipboard();
    if clipboard.content().as_ref() == Some(content) {
        // Failing to clear leaves the secret where it is, which nothing here can change.
        let _ = clipboard.set_content(None::<&gdk::ContentProvider>);
    }
}
