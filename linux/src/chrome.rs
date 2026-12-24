//! Whose title bar a window has: the app's own header bar, or the window manager's.
//!
//! libadwaita windows draw their own title bar, which is what GNOME expects and what desktops
//! that decorate windows themselves do not. Where the window manager draws title bars, the app
//! lets it, and keeps its own controls in a bar below.

use adw::prelude::*;

use crate::preferences::TitleBar;

/// The title bar a window is built with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chrome {
    /// The app's header bar is the title bar, with the window's buttons in it.
    HeaderBar,
    /// The window manager draws the title bar, if it draws one at all; the app's header bars
    /// are toolbars inside the window, without the window's buttons.
    WindowManager,
}

impl Chrome {
    /// The title bar to build a window with, for the person's preference.
    pub fn of(preference: TitleBar) -> Self {
        match preference {
            TitleBar::App => Chrome::HeaderBar,
            TitleBar::WindowManager => Chrome::WindowManager,
            TitleBar::Automatic if window_manager_draws_title_bars() => Chrome::WindowManager,
            TitleBar::Automatic => Chrome::HeaderBar,
        }
    }

    /// A header bar for the top of a pane. Under the window manager's title bar it is a
    /// toolbar: the window's buttons are the window manager's to draw.
    pub fn header_bar(self) -> adw::HeaderBar {
        let bar = adw::HeaderBar::new();
        if self == Chrome::WindowManager {
            bar.set_show_start_title_buttons(false);
            bar.set_show_end_title_buttons(false);
        }
        bar
    }

    /// A header bar for one of the app's small windows, which come up on their own and are
    /// closed to say no. Under the app's own title bar it is that bar. Under the window
    /// manager's it has nothing but the button that closes the window, in the corner where
    /// a dialog has it: nothing says whether the window manager's title bar has one, and a
    /// window manager that tiles draws no title bars at all.
    pub fn small_window_bar(self) -> adw::HeaderBar {
        let bar = adw::HeaderBar::new();
        if self == Chrome::WindowManager {
            bar.set_show_title(false);
            bar.set_show_start_title_buttons(false);
            bar.set_decoration_layout(Some(":close"));
        }
        bar
    }
}

/// Whether the window manager decorates windows by default, so that a window which brings no
/// title bar of its own is given one, or is left without one by a window manager that draws
/// none.
///
/// GTK already works this out for a window without a title bar of its own: on X11 the window
/// manager decorates, and on Wayland the compositor says which side it prefers. A window that
/// GTK decides to decorate itself is marked as such once it is realized, so the answer is read
/// from a window that is realized and never shown.
pub fn window_manager_draws_title_bars() -> bool {
    let probe = gtk::Window::new();
    WidgetExt::realize(&probe);
    let decorates_itself = probe.has_css_class("csd") || probe.has_css_class("solid-csd");
    probe.destroy();
    !decorates_itself
}
