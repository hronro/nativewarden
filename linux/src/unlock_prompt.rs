//! The small window that asks for the master password when the browser extension wants a
//! locked vault opened.
//!
//! The person is in their browser when this happens, so the app does not put its whole window
//! in front of it. The core says when the extension asked; this window asks for the password
//! and goes away again. Unlocking by any other means takes it away too.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use gtk::glib;
use nw_core::{Activity, ErrorCode, Problem, Screen, View};
use zeroize::Zeroizing;

use crate::{
    chrome::Chrome,
    shell::Shell,
    ui::{self, weakly},
    words,
};

/// The window that unlocks the vault for the browser extension.
pub struct UnlockPrompt {
    /// The window itself.
    pub window: gtk::Window,
    shell: Rc<Shell>,
    account: gtk::Label,
    password: adw::PasswordEntryRow,
    problem: gtk::Label,
    unlock: gtk::Button,
    /// The request of the extension's that the window is open for.
    asked: Cell<Option<u64>>,
    /// The problem last shown, to tell a new wrong password from one already answered.
    shown: RefCell<Option<Problem>>,
}

impl UnlockPrompt {
    /// Builds the window, which stays out of sight until the core says the extension asked.
    pub fn new(shell: &Rc<Shell>, application: Option<&adw::Application>) -> Rc<Self> {
        let chrome = Chrome::of(shell.preferences.title_bar());
        let icon = gtk::Image::from_icon_name("system-lock-screen-symbolic");
        icon.set_pixel_size(48);
        icon.add_css_class("dim-label");
        let title = gtk::Label::new(Some("Unlock NativeWarden"));
        title.add_css_class("title-2");
        let why = ui::paragraph("Your browser is waiting for your vault to be unlocked.");
        why.set_xalign(0.5);
        why.set_justify(gtk::Justification::Center);
        let account = ui::paragraph("");
        account.set_xalign(0.5);
        account.set_justify(gtk::Justification::Center);
        account.add_css_class("dim-label");
        account.set_widget_name("prompt.account");
        let password = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();
        password.set_widget_name("prompt.password");
        let group = adw::PreferencesGroup::new();
        group.add(&password);
        let problem = ui::problem_label();
        problem.set_widget_name("prompt.problem");
        let unlock = ui::pill_button("Unlock");
        unlock.add_css_class("suggested-action");
        unlock.set_widget_name("prompt.submit");

        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        content.set_margin_top(12);
        content.set_margin_bottom(24);
        content.set_margin_start(24);
        content.set_margin_end(24);
        content.append(&icon);
        content.append(&title);
        content.append(&why);
        content.append(&account);
        content.append(&group);
        content.append(&problem);
        content.append(&unlock);

        // What the window is for is said in it, so its bar has only the window's buttons:
        // under the window manager's title bar, the one that closes it.
        let view = adw::ToolbarView::new();
        let bar = chrome.small_window_bar();
        bar.set_show_title(false);
        view.add_top_bar(&bar);
        view.set_content(Some(&content));
        let window: gtk::Window = match chrome {
            Chrome::HeaderBar => {
                let window = adw::Window::new();
                window.set_content(Some(&view));
                window.upcast()
            }
            Chrome::WindowManager => {
                let window = gtk::Window::new();
                window.set_child(Some(&view));
                window
            }
        };
        if let Some(application) = application {
            window.set_application(Some(application));
        }
        window.set_title(Some("Unlock NativeWarden"));
        window.set_icon_name(Some(crate::APP_ID));
        window.set_default_size(400, -1);
        window.set_resizable(false);
        window.set_hide_on_close(true);
        window.set_widget_name("prompt");

        let prompt = Rc::new(Self {
            window,
            shell: shell.clone(),
            account,
            password,
            problem,
            unlock,
            asked: Cell::new(None),
            shown: RefCell::default(),
        });
        prompt
            .unlock
            .connect_clicked(weakly!(&prompt => move |me, _| me.submit()));
        prompt
            .password
            .connect_entry_activated(weakly!(&prompt => move |me, _| me.submit()));
        // Closing the window is how the person says not now.
        prompt.window.connect_close_request(
            weakly!(&prompt, else glib::Propagation::Proceed => move |me, _| {
                me.shell.app().dismiss_browser_unlock();
                glib::Propagation::Proceed
            }),
        );
        prompt
    }

    fn submit(&self) {
        let password = Zeroizing::new(self.password.text().to_string());
        if !password.is_empty() {
            self.shell.app().unlock(&password);
        }
    }

    /// Opens the window while the core says the extension is waiting, and closes it once it
    /// no longer is.
    pub fn render(&self, view: &View) {
        let asked = view
            .browser_unlock
            .filter(|_| view.screen == Screen::Locked);
        let Some(asked) = asked else {
            if self.asked.take().is_some() {
                self.password.set_text("");
                self.shown.take();
                self.window.set_visible(false);
            }
            return;
        };
        let account = view
            .account
            .as_ref()
            .map_or_else(String::new, |account| account.email.clone());
        self.account.set_label(&account);
        let busy = view.activity == Activity::Unlocking;
        self.password.set_sensitive(!busy);
        self.unlock.set_sensitive(!busy);
        self.unlock
            .set_label(if busy { "Unlocking…" } else { "Unlock" });
        let problem = view.problem.as_ref().map(words::problem_text);
        ui::show_problem(&self.problem, problem.as_deref());
        if *self.shown.borrow() != view.problem && !busy {
            if view
                .problem
                .as_ref()
                .is_some_and(|problem| problem.code == ErrorCode::WrongPassword)
            {
                self.password.set_text("");
                self.password.grab_focus();
            }
            self.shown.replace(view.problem.clone());
        }
        // Each time the extension asks, the window comes to where the person is.
        if self.asked.replace(Some(asked)) != Some(asked) {
            self.window.present();
            self.password.grab_focus();
        }
    }
}
