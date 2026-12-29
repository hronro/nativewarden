//! The page of Preferences that chooses the proxy.
//!
//! No proxy and the system's are used as soon as they are chosen. A proxy entered by hand is
//! used once it is saved, when the core has found that what was typed can be one.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use nw_core::{Command, Problem, ProxyInput, ProxyKind, ProxyMode, View};
use zeroize::Zeroizing;

use crate::{
    shell::Shell,
    ui::{self, weakly},
    words,
};

const MODES: [ProxyMode; 3] = [ProxyMode::Off, ProxyMode::System, ProxyMode::Manual];
const KINDS: [ProxyKind; 3] = [ProxyKind::Http, ProxyKind::Socks4, ProxyKind::Socks5];

/// The page with the choice of proxy.
pub struct ProxyPage {
    /// The page itself.
    pub root: adw::PreferencesPage,
    shell: Rc<Shell>,
    modes: Vec<(ProxyMode, gtk::CheckButton)>,
    /// What a proxy entered by hand takes, shown while that is chosen.
    manual: adw::PreferencesGroup,
    kind: adw::ComboRow,
    host: adw::EntryRow,
    port: adw::EntryRow,
    username: adw::EntryRow,
    password: adw::PasswordEntryRow,
    save: gtk::Button,
    problem: gtk::Label,
    /// The problem there was when the page was opened. It is about something else, unless it is
    /// about the proxy.
    earlier: RefCell<Option<Problem>>,
    /// The [`nw_core::ProxyForm::revision`] that the fields were last filled in for.
    revision: Cell<Option<u64>>,
    /// Set while the page writes to its own controls, so that their signals are not taken for
    /// the person's choices.
    updating: Cell<bool>,
}

impl ProxyPage {
    /// Builds the page. It shows the choice once it is [rendered](ProxyPage::render).
    pub fn new(shell: &Rc<Shell>) -> Rc<Self> {
        let choice = adw::PreferencesGroup::new();
        let mut modes: Vec<(ProxyMode, gtk::CheckButton)> = Vec::new();
        for mode in MODES {
            let (title, note) = words::proxy_mode(mode);
            let button = gtk::CheckButton::builder()
                .valign(gtk::Align::Center)
                .build();
            button.set_widget_name(&format!("settings.proxy.{mode:?}"));
            // Buttons in one group are drawn round, and only one of them is on.
            button.set_group(modes.first().map(|(_, first)| first));
            let row = adw::ActionRow::builder()
                .title(title)
                .subtitle(note)
                .build();
            row.add_prefix(&button);
            row.set_activatable_widget(Some(&button));
            choice.add(&row);
            modes.push((mode, button));
        }

        let kinds: Vec<&str> = KINDS.iter().map(|kind| words::proxy_kind(*kind)).collect();
        let kind = adw::ComboRow::builder()
            .title("Type")
            .model(&gtk::StringList::new(&kinds))
            .build();
        kind.set_widget_name("settings.proxy.kind");
        let entry = |title: &str, name: &str| {
            let row = adw::EntryRow::builder().title(title).build();
            row.set_widget_name(name);
            row
        };
        let host = entry("Server Address", "settings.proxy.host");
        host.set_input_purpose(gtk::InputPurpose::Url);
        let port = entry("Port", "settings.proxy.port");
        port.set_input_purpose(gtk::InputPurpose::Digits);
        let username = entry("User Name (Optional)", "settings.proxy.username");
        let password = adw::PasswordEntryRow::new();
        password.set_widget_name("settings.proxy.password");
        let manual = adw::PreferencesGroup::new();
        manual.add(&kind);
        for row in [&host, &port, &username] {
            manual.add(row);
        }
        manual.add(&password);

        let problem = ui::problem_label();
        problem.set_widget_name("settings.proxy.problem");
        let save = ui::pill_button("Save");
        save.add_css_class("suggested-action");
        save.set_halign(gtk::Align::Center);
        save.set_widget_name("settings.proxy.save");
        let below = gtk::Box::new(gtk::Orientation::Vertical, 18);
        below.append(&problem);
        below.append(&save);
        let ending = adw::PreferencesGroup::new();
        ending.add(&below);

        let root = adw::PreferencesPage::builder()
            .title("Proxy")
            .name("proxy")
            .icon_name("network-workgroup-symbolic")
            .build();
        root.set_widget_name("settings.page.proxy");
        root.add(&choice);
        root.add(&manual);
        root.add(&ending);

        let page = Rc::new(Self {
            root,
            shell: shell.clone(),
            modes,
            manual,
            kind,
            host,
            port,
            username,
            password,
            save,
            problem,
            earlier: RefCell::new(shell.view().problem.clone()),
            revision: Cell::new(None),
            updating: Cell::new(false),
        });
        page.connect();
        page
    }

    fn connect(self: &Rc<Self>) {
        for (mode, button) in &self.modes {
            let mode = *mode;
            button.connect_active_notify(weakly!(self => move |me, button| {
                if button.is_active() && !me.updating.get() {
                    me.earlier.take();
                    me.shell.app().choose_proxy(mode);
                }
            }));
        }
        self.kind
            .connect_selected_notify(weakly!(self => move |me, _| me.show_kind()));
        self.save
            .connect_clicked(weakly!(self => move |me, _| me.save()));
        // Return in any field saves, as in any form with one obvious action.
        for row in [&self.host, &self.port, &self.username] {
            row.connect_entry_activated(weakly!(self => move |me, _| me.save()));
        }
        self.password
            .connect_entry_activated(weakly!(self => move |me, _| me.save()));
    }

    fn chosen_kind(&self) -> ProxyKind {
        KINDS
            .get(self.kind.selected() as usize)
            .copied()
            .unwrap_or_default()
    }

    /// Shows the fields that the chosen kind of proxy has.
    fn show_kind(&self) {
        let kind = self.chosen_kind();
        self.port
            .set_title(&format!("Port (Usually {})", kind.usual_port()));
        self.username.set_visible(kind.takes_login());
        self.password.set_visible(kind.takes_login());
    }

    fn save(&self) {
        let password = Zeroizing::new(self.password.text().to_string());
        self.earlier.take();
        self.shell.app().save_proxy(ProxyInput {
            kind: self.chosen_kind(),
            host: &self.host.text(),
            port: &self.port.text(),
            username: &self.username.text(),
            password: &password,
        });
    }

    /// Shows the choice as the core has it.
    pub fn render(&self, view: &View) {
        let form = self.shell.app().proxy();
        self.updating.set(true);
        for (mode, button) in &self.modes {
            button.set_active(*mode == form.mode);
        }
        if self.revision.replace(Some(form.revision)) != Some(form.revision) {
            let kind = KINDS.iter().position(|kind| *kind == form.kind);
            self.kind.set_selected(kind.unwrap_or_default() as u32);
            self.host.set_text(&form.host);
            self.port.set_text(&form.port);
            self.username.set_text(&form.username);
            self.password.set_text("");
            self.password.set_title(if form.has_password {
                "Password (Saved)"
            } else {
                "Password (Optional)"
            });
            self.show_kind();
        }
        self.updating.set(false);
        let is_manual = form.mode == ProxyMode::Manual;
        self.manual.set_visible(is_manual);
        self.save.set_visible(is_manual);
        self.manual
            .set_description((!form.in_use).then_some("This proxy is not used until you save it."));

        // The window's own place for a problem is under this dialog.
        let problem = view.problem.as_ref().filter(|problem| {
            view.offers.has(Command::ChangeProxy)
                || self.earlier.borrow().as_ref() != Some(*problem)
        });
        let problem = problem.map(words::problem_text);
        ui::show_problem(&self.problem, problem.as_deref());
    }
}
