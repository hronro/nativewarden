//! Typing a login into another app's window.
//!
//! Which login, which of its fields, and whether the master password is asked for first are
//! the core's to decide. What the desktop has to do for it is here: say which window has the
//! keyboard, hand the keyboard back to that window, and type into it. Display servers differ
//! in all three, and some allow none of it, in which case the app does not offer Auto-Type.
//!
//! Each kind of display server is spoken to on a connection of the app's own, beside the one
//! GTK has, so that none of this depends on how GTK was built or which of them it draws on.

use std::{
    rc::Rc,
    time::{Duration, Instant},
};

use gtk::glib;
use nw_core::Shortcut;

pub mod keys;
pub mod wayland;
pub mod x11;

/// A window of another app, as the desktop knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// What this connection to the desktop knows the window by.
    pub id: u64,
    /// The window's title.
    pub title: String,
    /// The ID the desktop knows the window's app by, if it has one.
    pub app: Option<String>,
}

/// What a display server does for Auto-Type.
pub trait Desktop {
    /// The window that has the keyboard, unless it is one of this app's own or none has.
    fn focused(&self) -> Option<Window>;

    /// Asks for the keyboard to go to `window`. Whether it has gone there is seen in
    /// [`Desktop::focused`] a little later; [`hand_back`] waits for that.
    fn give_keyboard(&self, window: u64);

    /// Types `text` into the window that has the keyboard.
    fn type_text(&self, text: &str) -> Result<(), String>;

    /// Has `heard` called whenever the keyboard has gone to another window.
    fn on_focus(&self, heard: Rc<dyn Fn()>);

    /// Keeps this app's window called `title` in front of the other windows, where windows
    /// overlap and the display server lets an app say so. The window that lists what can be
    /// typed must stay in view while the keyboard is in the window being typed into.
    fn keep_in_view(&self, _title: &str) {}

    /// Whether the display server lets an app hear keyboard shortcuts while another app has
    /// the keyboard. Where it does not, the person has the desktop start Auto-Type instead.
    fn hears_shortcuts(&self) -> bool {
        false
    }

    /// Listens for `shortcuts` everywhere, in place of any listened for before, and has
    /// `pressed` called with the place of the one that was pressed. Returns whether the first
    /// of them, which is the one that starts Auto-Type, is being listened for.
    fn listen(&self, _shortcuts: &[Shortcut], _pressed: Rc<dyn Fn(usize)>) -> bool {
        false
    }
}

/// How long a window is given to take the keyboard back.
const HANDED_BACK_WITHIN: Duration = Duration::from_millis(1500);

/// The display server this session runs on, if it is one that allows Auto-Type.
pub fn connect() -> Option<Rc<dyn Desktop>> {
    let set = |variable: &str| std::env::var_os(variable).is_some_and(|value| !value.is_empty());
    if set("WAYLAND_DISPLAY") {
        // An X server inside a Wayland session only knows of the windows of X apps, so it is
        // never used in place of the compositor.
        return wayland::Wayland::connect(None).map(|desktop| desktop as Rc<dyn Desktop>);
    }
    if set("DISPLAY") {
        return x11::X11::connect(None).map(|desktop| desktop as Rc<dyn Desktop>);
    }
    None
}

/// Gives the keyboard back to `window`, and calls `done` with whether the window has it.
///
/// Typing goes to whichever window has the keyboard, so nothing may be typed before this
/// says yes: the person may have gone elsewhere, or the window may be gone.
pub fn hand_back(desktop: &Rc<dyn Desktop>, window: u64, done: impl FnOnce(bool) + 'static) {
    desktop.give_keyboard(window);
    let desktop = desktop.clone();
    let began = Instant::now();
    let mut done = Some(done);
    glib::timeout_add_local(Duration::from_millis(15), move || {
        let has = desktop
            .focused()
            .is_some_and(|focused| focused.id == window);
        if !has && began.elapsed() < HANDED_BACK_WITHIN {
            return glib::ControlFlow::Continue;
        }
        if let Some(done) = done.take() {
            done(has);
        }
        glib::ControlFlow::Break
    });
}
