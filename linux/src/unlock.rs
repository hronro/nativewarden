//! The screen for unlocking the vault with the master password.

use std::{cell::RefCell, rc::Rc};

use adw::prelude::*;
use nw_core::{Activity, ErrorCode, Problem, Screen, View};
use zeroize::Zeroizing;

use crate::{
    chrome::Chrome,
    shell::Shell,
    ui::{self, weakly},
    words,
};

/// The lock screen.
pub struct UnlockPage {
    /// The screen's top widget.
    pub root: adw::ToolbarView,
    shell: Rc<Shell>,
    account: gtk::Label,
    /// Says what is waiting for the vault to unlock, such as a request to use an SSH key.
    waiting: gtk::Label,
    password: adw::PasswordEntryRow,
    problem: gtk::Label,
    unlock: gtk::Button,
    log_out: gtk::Button,
    /// The problem last shown, to tell a new wrong password from one already answered.
    shown: RefCell<Option<Problem>>,
}

impl UnlockPage {
    /// Builds the screen. `menu` is the window's menu button for this screen's header bar.
    pub fn new(shell: &Rc<Shell>, chrome: Chrome, menu: &gtk::MenuButton) -> Rc<Self> {
        let icon = gtk::Image::from_icon_name("system-lock-screen-symbolic");
        icon.set_pixel_size(64);
        icon.add_css_class("dim-label");
        let title = gtk::Label::new(Some("Vault Locked"));
        title.add_css_class("title-1");
        let account = ui::paragraph("");
        account.set_xalign(0.5);
        account.set_justify(gtk::Justification::Center);
        account.add_css_class("dim-label");
        account.set_widget_name("unlock.account");
        let waiting = ui::paragraph("");
        waiting.set_xalign(0.5);
        waiting.set_justify(gtk::Justification::Center);
        waiting.set_visible(false);
        waiting.set_widget_name("unlock.waiting");

        let password = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();
        password.set_widget_name("unlock.password");
        let group = adw::PreferencesGroup::new();
        group.add(&password);
        group.set_margin_top(12);

        let problem = ui::problem_label();
        problem.set_widget_name("unlock.problem");
        let unlock = ui::pill_button("Unlock");
        unlock.add_css_class("suggested-action");
        unlock.set_widget_name("unlock.submit");
        let log_out = ui::pill_button("Log Out…");
        log_out.add_css_class("flat");
        log_out.set_widget_name("unlock.logOut");

        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        content.set_valign(gtk::Align::Center);
        content.append(&icon);
        content.append(&title);
        content.append(&account);
        content.append(&waiting);
        content.append(&group);
        content.append(&problem);
        content.append(&unlock);
        content.append(&log_out);

        let bar = chrome.header_bar();
        bar.set_show_title(false);
        bar.pack_end(menu);
        let root = adw::ToolbarView::new();
        root.add_top_bar(&bar);
        root.set_content(Some(&ui::column(&content, 420)));

        let page = Rc::new(Self {
            root,
            shell: shell.clone(),
            account,
            waiting,
            password,
            problem,
            unlock,
            log_out,
            shown: RefCell::default(),
        });
        page.unlock
            .connect_clicked(weakly!(&page => move |me, _| me.submit()));
        page.password
            .connect_entry_activated(weakly!(&page => move |me, _| me.submit()));
        page.log_out
            .connect_clicked(weakly!(&page => move |me, _| me.shell.app().logout()));
        page
    }

    fn submit(&self) {
        let password = Zeroizing::new(self.password.text().to_string());
        if !password.is_empty() {
            self.shell.app().unlock(&password);
        }
    }

    /// Shows the lock screen as the core has it.
    pub fn render(&self, view: &View) {
        if view.screen != Screen::Locked {
            self.password.set_text("");
            self.shown.take();
            return;
        }
        let account = view.account.as_ref().map_or_else(String::new, |account| {
            format!("{}\n{}", account.email, account.server)
        });
        self.account.set_label(&account);

        let waiting = view
            .ssh_request
            .as_ref()
            .map(|request| words::ssh_waiting_note(request, view.device_unlock));
        self.waiting
            .set_label(waiting.as_deref().unwrap_or_default());
        self.waiting.set_visible(waiting.is_some());

        let busy = view.activity == Activity::Unlocking;
        self.password.set_sensitive(!busy);
        self.unlock.set_sensitive(!busy);
        self.unlock
            .set_label(if busy { "Unlocking…" } else { "Unlock" });
        self.log_out.set_sensitive(!busy);

        let problem = view.problem.as_ref().map(words::problem_text);
        ui::show_problem(&self.problem, problem.as_deref());
        // A wrong password is typed again from the start, in a field that is ready for it.
        let is_new = *self.shown.borrow() != view.problem;
        if is_new && !busy {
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
    }

    /// Puts the cursor in the password field.
    pub fn focus(&self) {
        self.password.grab_focus();
    }
}
