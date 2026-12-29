//! Preferences: the core's settings, and the few choices that are the app's own.
//!
//! The core holds each setting's value, the values it may take, and whether settings may be
//! changed at all, which is only while the vault is unlocked. The proxy may be changed while
//! logged out as well, and is then all that Preferences shows. A change is sent as soon as it is
//! made, and the rows show whatever the core then says, so a change the core refuses goes back
//! by itself.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use gtk::glib;
use nw_core::{Command, Setting, SettingKind, View};

use crate::{
    autostart,
    preferences::TitleBar,
    proxy::ProxyPage,
    shell::Shell,
    ui::{self, weakly},
    words,
};

/// The control that shows one setting.
enum SettingRow {
    /// A setting that is on or off.
    Switch(adw::SwitchRow),
    /// A setting with a list of values, which are kept beside the row in the order listed.
    Choice(adw::ComboRow, RefCell<Vec<u64>>),
}

/// Rows for some of the core's settings: they show the core's values, and send the core what
/// the person picks.
pub struct SettingRows {
    shell: Rc<Shell>,
    rows: RefCell<Vec<(Setting, SettingRow)>>,
    /// Set while the rows are written to, so that their signals are not taken for the
    /// person's changes.
    updating: Cell<bool>,
    /// Told once the core has been sent a change the person made in a row.
    changed: RefCell<Option<Rc<dyn Fn()>>>,
}

impl SettingRows {
    /// Starts with no rows; [`SettingRows::group`] adds them.
    pub fn new(shell: &Rc<Shell>) -> Rc<Self> {
        Rc::new(Self {
            shell: shell.clone(),
            rows: RefCell::default(),
            updating: Cell::new(false),
            changed: RefCell::default(),
        })
    }

    /// Has `changed` called after each change the person makes in a row has been sent to
    /// the core, which by then has taken it or refused it.
    pub fn on_change(&self, changed: impl Fn() + 'static) {
        self.changed.replace(Some(Rc::new(changed)));
    }

    /// Sends the core a value the person chose, and says so to whoever asked to hear.
    fn send(&self, setting: Setting, value: u64) {
        self.shell.app().set_setting(setting, value);
        let changed = self.changed.borrow().clone();
        if let Some(changed) = changed {
            changed();
        }
    }

    /// A group called `title` with a row for each of `settings`.
    pub fn group(self: &Rc<Self>, title: &str, settings: &[Setting]) -> adw::PreferencesGroup {
        let group = adw::PreferencesGroup::builder().title(title).build();
        for setting in settings {
            let setting = *setting;
            let row = setting_row(setting);
            match &row {
                SettingRow::Switch(row) => {
                    group.add(row);
                    row.connect_active_notify(weakly!(self => move |me, row| {
                        if !me.updating.get() {
                            me.send(setting, u64::from(row.is_active()));
                        }
                    }));
                }
                SettingRow::Choice(row, _) => {
                    group.add(row);
                    row.connect_selected_notify(weakly!(self => move |me, row| {
                        if !me.updating.get() {
                            me.choose(setting, row.selected() as usize);
                        }
                    }));
                }
            }
            self.rows.borrow_mut().push((setting, row));
        }
        group
    }

    /// Sends the value the person picked for `setting`, by its place in the row's list.
    fn choose(&self, setting: Setting, chosen: usize) {
        let value = self.rows.borrow().iter().find_map(|(of, row)| match row {
            SettingRow::Choice(_, values) if *of == setting => values.borrow().get(chosen).copied(),
            _ => None,
        });
        if let Some(value) = value {
            self.send(setting, value);
        }
    }

    /// Shows each setting as the core has it now.
    pub fn show(&self) {
        self.updating.set(true);
        for (setting, row) in self.rows.borrow().iter() {
            let (value, choices) = self.shell.app().setting(*setting);
            match row {
                SettingRow::Switch(row) => row.set_active(value != 0),
                SettingRow::Choice(row, values) => {
                    if *values.borrow() != choices {
                        let labels: Vec<String> = choices
                            .iter()
                            .map(|choice| words::setting_value_label(*setting, *choice))
                            .collect();
                        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
                        row.set_model(Some(&gtk::StringList::new(&labels)));
                        values.replace(choices.clone());
                    }
                    if let Some(chosen) = choices.iter().position(|choice| *choice == value) {
                        row.set_selected(chosen as u32);
                    }
                }
            }
        }
        self.updating.set(false);
    }

    /// Lets the rows be changed, or not, as the core says settings can be.
    pub fn set_sensitive(&self, sensitive: bool) {
        for (_, row) in self.rows.borrow().iter() {
            match row {
                SettingRow::Switch(row) => row.set_sensitive(sensitive),
                SettingRow::Choice(row, _) => row.set_sensitive(sensitive),
            }
        }
    }
}

/// The Preferences dialog.
pub struct Settings {
    /// The dialog itself.
    pub dialog: adw::PreferencesDialog,
    shell: Rc<Shell>,
    rows: Rc<SettingRows>,
    proxy: Rc<ProxyPage>,
    /// Whether the dialog was opened with every page, and not only the one for the proxy.
    whole: bool,
    /// The settings revision the rows show.
    revision: Cell<Option<u64>>,
    /// Whether the title bar was changed, which the window takes up once the dialog closes.
    title_bar_changed: Cell<bool>,
    /// The sites for which saving a typed login is never offered, one row each.
    never_saved: adw::ExpanderRow,
    never_saved_rows: RefCell<Vec<adw::ActionRow>>,
    /// The row that shows the shortcut that starts Auto-Type, where the app listens for it.
    shortcut: Option<adw::ActionRow>,
}

impl Settings {
    /// Builds the dialog for the settings as they are now.
    pub fn new(shell: &Rc<Shell>) -> Rc<Self> {
        let rows = SettingRows::new(shell);

        // One page for each thing the settings are about, as the other apps have them. A
        // page that is about one thing leaves its group unnamed: the page already says it.
        let page = |title: &str, icon: &str, name: &str| {
            let page = adw::PreferencesPage::builder()
                .title(title)
                .name(name)
                .icon_name(icon)
                .build();
            page.set_widget_name(&format!("settings.page.{name}"));
            page
        };

        let general = page("General", "preferences-system-symbolic", "general");
        let background = rows.group("In the Background", &[Setting::StatusIcon]);
        if !shell.has_tray.get() {
            background.set_description(Some(
                "No system tray was found on this desktop, so closing the window quits NativeWarden.",
            ));
        }
        background.add(&at_login_row());
        general.add(&background);
        general.add(&rows.group("Vault", &[Setting::SyncInterval, Setting::WebsiteIcons]));
        let title_bar = title_bar_row(shell);
        let window = adw::PreferencesGroup::builder().title("Window").build();
        window.add(&title_bar);
        general.add(&window);

        let security = page("Security", "system-lock-screen-symbolic", "security");
        security.add(&rows.group("Locking", &[Setting::LockTimeout, Setting::LockWhenAway]));
        security.add(&rows.group("Clipboard", &[Setting::ClearClipboard]));

        let browsers = page("Browser", "web-browser-symbolic", "browser");
        let browser = rows.group("", &[Setting::Browser, Setting::BrowserFillsAtOnce]);
        browser.set_description(Some(
            "For the NativeWarden extension in Chrome, Firefox, and browsers built on Chromium.",
        ));
        browsers.add(&browser);
        let never_saved = adw::ExpanderRow::builder()
            .title("Sites Never Asked About")
            .build();
        never_saved.set_widget_name("settings.neverSaved");
        let saving = adw::PreferencesGroup::builder()
            .title("Saving Logins")
            .build();
        saving.add(&never_saved);
        browsers.add(&saving);

        // Auto-Type is only there to be set where the desktop allows it at all.
        let desktop = shell.desktop.borrow().clone();
        let mut shortcut = None;
        let mut typing_page = None;
        if let Some(desktop) = desktop {
            let typing = rows.group("", &[Setting::Autotype, Setting::AutotypeByShortcut]);
            if desktop.hears_shortcuts() {
                typing.set_description(Some(
                    "Types a login into the window of another app, one field at a time.",
                ));
                let row = shortcut_row(shell);
                typing.add(&row);
                shortcut = Some(row);
            } else {
                typing.set_description(Some(
                    "Types a login into the window of another app, one field at a time. This desktop does not let an app listen for a keyboard shortcut: bind a key to the command below in your compositor’s settings.",
                ));
                typing.add(&copied_row(
                    shell,
                    "settings.typeCommand",
                    "Command That Starts Auto-Type",
                    &type_command(),
                ));
            }
            let page = page("Auto-Type", "input-keyboard-symbolic", "auto-type");
            page.add(&typing);
            typing_page = Some(page);
        }

        let agent = page("SSH Agent", "utilities-terminal-symbolic", "ssh-agent");
        let ssh = rows.group("", &[Setting::SshAgent, Setting::SshAgentAsk]);
        ssh.set_description(Some(
            "Lets ssh and git use the SSH keys in your vault while NativeWarden is running.",
        ));
        agent.add(&ssh);
        let setup = shell.app().ssh_setup();
        let pointing = adw::PreferencesGroup::builder().title("Setup").build();
        pointing.add(&copied_row(
            shell,
            "settings.sshSocket",
            "Agent Socket",
            &setup.address,
        ));
        pointing.add(&copied_row(
            shell,
            "settings.sshSetup",
            "Use in a Terminal",
            &setup.shell,
        ));
        pointing.add(&copied_row(
            shell,
            "settings.sshConfig",
            "For ~/.ssh/config",
            &setup.config,
        ));
        agent.add(&pointing);

        // What a generated password is made of is not here: it is set where passwords are
        // made, in the Password Generator and beside the button for one in an editor.
        let dialog = adw::PreferencesDialog::new();
        dialog.set_widget_name("settings");
        dialog.set_title("Preferences");
        let proxy = ProxyPage::new(shell);
        // Before anyone has logged in there is only the proxy to set, to log in through.
        let whole = shell.view().can.has(Command::ChangeSettings);
        let mut pages = 1;
        if whole {
            for page in [&general, &security, &browsers] {
                dialog.add(page);
            }
            if let Some(typing_page) = &typing_page {
                dialog.add(typing_page);
            }
            dialog.add(&agent);
            pages += 4 + i32::from(typing_page.is_some());
        }
        dialog.add(&proxy.root);
        if !whole {
            // Opened at the height of the three choices, it would stay at that when a manual
            // proxy brings up its fields.
            dialog.set_content_height(PROXY_ONLY_HEIGHT);
        }
        // libadwaita has the pages' names side by side above them while the dialog is wider
        // than 110 points for each page, and in a bar under them once it is not, as in a
        // narrow window. A dialog is 640 pixels wide unless told otherwise, which is room
        // for four pages and not for more.
        dialog.set_content_width((pages * PAGE_NAME_WIDTH + 65).max(640));

        let settings = Rc::new(Self {
            dialog,
            shell: shell.clone(),
            rows,
            proxy,
            whole,
            revision: Cell::new(None),
            title_bar_changed: Cell::new(false),
            never_saved,
            never_saved_rows: RefCell::default(),
            shortcut,
        });
        title_bar.connect_selected_notify(weakly!(&settings => move |me, row| {
            if let Some(choice) = TitleBar::ALL.get(row.selected() as usize)
                && me.shell.preferences.title_bar() != *choice
            {
                me.shell.preferences.set_title_bar(*choice);
                me.title_bar_changed.set(true);
            }
        }));
        settings.show_values();
        settings.proxy.render(&shell.view());
        settings
    }

    /// Goes to the page for the proxy.
    pub fn show_proxy(&self) {
        self.dialog.set_visible_page(&self.proxy.root);
    }

    /// Whether the person chose another title bar while the dialog was open.
    pub fn changed_title_bar(&self) -> bool {
        self.title_bar_changed.get()
    }

    /// Shows the settings as the core has them, and closes once they can no longer be
    /// changed, as when the vault locks.
    pub fn render(&self, view: &View) {
        let needed = if self.whole {
            Command::ChangeSettings
        } else {
            Command::ChangeProxy
        };
        if !view.can.has(needed) {
            ui::close_for_good(&self.dialog);
            return;
        }
        self.proxy.render(view);
        if self.revision.get() != Some(view.settings_revision) {
            self.revision.set(Some(view.settings_revision));
            self.show_values();
        }
    }

    /// Lists the sites the core never offers to save a typed login for, each with a button
    /// that has it asked about again.
    fn show_never_saved(&self) {
        for row in self.never_saved_rows.take() {
            self.never_saved.remove(&row);
        }
        let sites = self.shell.app().never_saved_sites();
        self.never_saved.set_subtitle(&match sites.len() {
            0 => "None".to_owned(),
            1 => "1 site".to_owned(),
            count => format!("{count} sites"),
        });
        self.never_saved.set_enable_expansion(!sites.is_empty());
        for site in sites {
            let row = ui::plain_row(&site, "");
            let allow = ui::icon_button("user-trash-symbolic", "Ask About This Site Again");
            let app = self.shell.app().clone();
            let asked = site.clone();
            allow.connect_clicked(move |_| app.allow_saving(&asked));
            row.add_suffix(&allow);
            self.never_saved.add_row(&row);
            self.never_saved_rows.borrow_mut().push(row);
        }
    }

    fn show_values(&self) {
        self.show_never_saved();
        self.rows.show();
        if let Some(shortcut) = &self.shortcut {
            shortcut.set_subtitle(&words::shortcut_label(&self.shell.app().typing_shortcut()));
        }
    }
}

/// The width in pixels that libadwaita wants for each page of a preferences dialog before it
/// shows the pages' names above them: 110 points, at the usual 96 dots to the inch.
const PAGE_NAME_WIDTH: i32 = 147;

/// The height in pixels that shows the page for the proxy whole, fields and all.
const PROXY_ONLY_HEIGHT: i32 = 660;

/// The row for one of the core's settings, by the kind of value it has.
fn setting_row(setting: Setting) -> SettingRow {
    let title = words::setting_label(setting);
    let note = words::setting_note(setting).unwrap_or_default();
    let name = format!("settings.{setting:?}");
    match setting.kind() {
        SettingKind::YesOrNo => {
            let row = adw::SwitchRow::builder()
                .title(title)
                .subtitle(note)
                .build();
            row.set_widget_name(&name);
            SettingRow::Switch(row)
        }
        SettingKind::Duration | SettingKind::Count | SettingKind::SshAsk => {
            let row = adw::ComboRow::builder().title(title).subtitle(note).build();
            row.set_widget_name(&name);
            SettingRow::Choice(row, RefCell::default())
        }
    }
}

/// The row that has the app start when the person logs in. That is this desktop's to arrange,
/// so the row keeps to itself and does not go through the core.
fn at_login_row() -> adw::SwitchRow {
    let row = adw::SwitchRow::builder()
        .title("Open at Login")
        .active(autostart::is_on())
        .build();
    row.set_widget_name("settings.atLogin");
    row.connect_active_notify(|row| {
        if let Err(error) = autostart::set(row.is_active()) {
            eprintln!("failed to change whether NativeWarden opens at login: {error}");
            // The switch says what is so, which is not what was asked for.
            if row.is_active() != autostart::is_on() {
                row.set_active(autostart::is_on());
            }
        }
    });
    row
}

/// The row that chooses whose title bar the window has.
fn title_bar_row(shell: &Shell) -> adw::ComboRow {
    let labels: Vec<&str> = TitleBar::ALL.iter().map(|choice| choice.label()).collect();
    let row = adw::ComboRow::builder()
        .title("Title Bar")
        .subtitle("Who draws the window’s title bar")
        .model(&gtk::StringList::new(&labels))
        .build();
    row.set_widget_name("settings.titleBar");
    let chosen = TitleBar::ALL
        .iter()
        .position(|choice| *choice == shell.preferences.title_bar())
        .unwrap_or(0);
    row.set_selected(chosen as u32);
    row
}

/// The command that starts Auto-Type: this program, asked to type.
fn type_command() -> String {
    let program = std::env::current_exe()
        .map(|program| program.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "nativewarden".to_owned());
    let program = if program.contains(char::is_whitespace) {
        format!("\"{program}\"")
    } else {
        program
    };
    format!("{program} --{}", crate::application::TYPE)
}

/// The row that shows the shortcut that starts Auto-Type, with a button to choose another.
fn shortcut_row(shell: &Rc<Shell>) -> adw::ActionRow {
    let row = ui::plain_row("Shortcut", "");
    row.add_css_class("property");
    row.set_widget_name("settings.typingShortcut");
    let change = gtk::Button::builder()
        .label("Change…")
        .valign(gtk::Align::Center)
        .build();
    change.set_widget_name("settings.typingShortcut.change");
    let shell = shell.clone();
    change.connect_clicked(move |button| ask_for_shortcut(button, &shell));
    row.add_suffix(&change);
    row
}

/// Asks for the key combination that starts Auto-Type, by having it pressed. What makes a
/// shortcut is the core's rule; a combination it turns down is simply not taken.
fn ask_for_shortcut(over: &gtk::Button, shell: &Rc<Shell>) {
    let dialog = adw::AlertDialog::new(
        Some("Press the New Shortcut"),
        Some("A letter or a digit together with Ctrl, Alt, or Super."),
    );
    dialog.add_response("cancel", "Cancel");
    dialog.set_widget_name("settings.typingShortcut.ask");
    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    keys.connect_key_pressed({
        let shell = shell.clone();
        let dialog = dialog.downgrade();
        move |_, key, _, held| {
            use gtk::gdk::ModifierType;
            let pressed = key
                .to_unicode()
                .filter(char::is_ascii_alphanumeric)
                .map(|key| nw_core::Shortcut {
                    control: held.contains(ModifierType::CONTROL_MASK),
                    alt: held.contains(ModifierType::ALT_MASK),
                    shift: held.contains(ModifierType::SHIFT_MASK),
                    meta: held.intersects(ModifierType::SUPER_MASK | ModifierType::META_MASK),
                    key: key.to_ascii_uppercase(),
                });
            match pressed {
                Some(shortcut) if shortcut.is_one() => {
                    shell.app().set_typing_shortcut(shortcut);
                    if let Some(dialog) = dialog.upgrade() {
                        dialog.close();
                    }
                    glib::Propagation::Stop
                }
                // A modifier on its way down, or a key that makes no shortcut.
                _ => glib::Propagation::Proceed,
            }
        }
    });
    dialog.add_controller(keys);
    dialog.present(Some(over));
}

/// A row that shows a line of text to use elsewhere, such as in a terminal, with a button
/// that copies it.
fn copied_row(shell: &Rc<Shell>, name: &str, title: &str, text: &str) -> adw::ActionRow {
    let row = ui::plain_row(title, text);
    row.set_subtitle_selectable(true);
    row.add_css_class("property");
    row.add_css_class("exact");
    row.set_widget_name(name);
    let copy = ui::icon_button("edit-copy-symbolic", "Copy");
    let shell = shell.clone();
    let text = text.to_owned();
    copy.connect_clicked(move |_| shell.clipboard.copy(&text, false, 0));
    row.add_suffix(&copy);
    row
}
