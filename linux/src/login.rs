//! The screen for logging in, and for the verification code a server asks for afterwards.
//!
//! The form's rules are the core's: which server address needs a warning, which two-step
//! methods there are, whether a code can be typed or sent by email. This screen shows that
//! state and passes on what is typed.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use nw_core::{Activity, Challenge, Command, Screen, TwoFactorProvider, View};
use zeroize::Zeroizing;

use crate::{
    chrome::Chrome,
    shell::Shell,
    ui::{self, weakly},
    words,
};

/// The login screen.
pub struct LoginPage {
    /// The screen's top widget.
    pub root: adw::ToolbarView,
    shell: Rc<Shell>,
    /// Shows either the address and password, or the verification code.
    form: gtk::Stack,
    server: adw::EntryRow,
    email: adw::EntryRow,
    password: adw::PasswordEntryRow,
    unencrypted: adw::PreferencesGroup,
    allows_unencrypted: adw::SwitchRow,
    problem: gtk::Label,
    log_in: gtk::Button,
    instructions: gtk::Label,
    methods: adw::ComboRow,
    code: adw::EntryRow,
    code_problem: gtk::Label,
    answer: gtk::Button,
    email_code: gtk::Button,
    cancel: gtk::Button,
    /// The way to the choice of proxy, while a problem is about that.
    proxy: gtk::Button,
    /// The two-step methods the picker lists now.
    listed: RefCell<Vec<TwoFactorProvider>>,
    /// Set while the screen writes to its own controls, so that their signals are not taken
    /// for the person's typing.
    updating: Cell<bool>,
}

impl LoginPage {
    /// Builds the screen. `menu` is the window's menu button for this screen's header bar.
    pub fn new(shell: &Rc<Shell>, chrome: Chrome, menu: &gtk::MenuButton) -> Rc<Self> {
        let server = adw::EntryRow::builder().title("Server Address").build();
        server.set_input_purpose(gtk::InputPurpose::Url);
        server.set_widget_name("login.server");
        let email = adw::EntryRow::builder().title("Email").build();
        email.set_input_purpose(gtk::InputPurpose::Email);
        email.set_widget_name("login.email");
        let password = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();
        password.set_widget_name("login.password");
        let account = adw::PreferencesGroup::new();
        account.add(&server);
        account.add(&email);
        account.add(&password);

        let allows_unencrypted = adw::SwitchRow::builder()
            .title("Log In Without Encryption")
            .subtitle(
                "This address uses plain HTTP, so your email address, the proof of your master password, and your encrypted vault would cross the network unprotected.",
            )
            .build();
        allows_unencrypted.set_widget_name("login.allowsUnencrypted");
        let unencrypted = adw::PreferencesGroup::new();
        unencrypted.add(&allows_unencrypted);

        let problem = ui::problem_label();
        problem.set_widget_name("login.problem");
        let log_in = ui::pill_button("Log In");
        log_in.add_css_class("suggested-action");
        log_in.set_widget_name("login.submit");

        let credentials = gtk::Box::new(gtk::Orientation::Vertical, 18);
        credentials.append(&account);
        credentials.append(&unencrypted);
        credentials.append(&problem);
        credentials.append(&log_in);

        let instructions = ui::paragraph("");
        instructions.set_xalign(0.5);
        instructions.set_justify(gtk::Justification::Center);
        instructions.set_widget_name("login.instructions");
        let methods = adw::ComboRow::builder().title("Method").build();
        methods.set_widget_name("login.methods");
        let code = adw::EntryRow::builder().title("Verification Code").build();
        code.set_widget_name("login.code");
        let challenge = adw::PreferencesGroup::new();
        challenge.add(&methods);
        challenge.add(&code);
        let code_problem = ui::problem_label();
        code_problem.set_widget_name("login.codeProblem");
        let answer = ui::pill_button("Continue");
        answer.add_css_class("suggested-action");
        answer.set_widget_name("login.answer");
        let email_code = ui::pill_button("Send Code by Email");
        email_code.set_widget_name("login.emailCode");
        let cancel = ui::pill_button("Cancel");
        cancel.add_css_class("flat");
        cancel.set_widget_name("login.cancel");

        let verification = gtk::Box::new(gtk::Orientation::Vertical, 18);
        verification.append(&instructions);
        verification.append(&challenge);
        verification.append(&code_problem);
        verification.append(&answer);
        verification.append(&email_code);
        verification.append(&cancel);

        let form = gtk::Stack::new();
        form.set_vhomogeneous(false);
        form.set_transition_type(gtk::StackTransitionType::Crossfade);
        form.add_named(&credentials, Some("credentials"));
        form.add_named(&verification, Some("verification"));

        let icon = gtk::Image::from_icon_name(crate::APP_ID);
        icon.set_pixel_size(96);
        let title = gtk::Label::new(Some("NativeWarden"));
        title.add_css_class("title-1");
        let about = ui::paragraph("Log in to your Bitwarden or Vaultwarden account.");
        about.set_xalign(0.5);
        about.set_justify(gtk::Justification::Center);
        about.add_css_class("dim-label");

        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        content.set_valign(gtk::Align::Center);
        content.append(&icon);
        content.append(&title);
        content.append(&about);
        form.set_margin_top(12);
        content.append(&form);
        let proxy = ui::pill_button("Proxy Settings…");
        proxy.set_action_name(Some("win.proxy-settings"));
        proxy.set_widget_name("login.proxy");
        proxy.set_margin_top(6);
        proxy.set_visible(false);
        content.append(&proxy);

        let bar = chrome.header_bar();
        bar.set_show_title(false);
        bar.pack_end(menu);
        let root = adw::ToolbarView::new();
        root.add_top_bar(&bar);
        root.set_content(Some(&ui::column(&content, 420)));

        let page = Rc::new(Self {
            root,
            shell: shell.clone(),
            form,
            server,
            email,
            password,
            unencrypted,
            allows_unencrypted,
            problem,
            log_in,
            instructions,
            methods,
            code,
            code_problem,
            answer,
            email_code,
            cancel,
            proxy,
            listed: RefCell::default(),
            updating: Cell::new(false),
        });
        page.connect();
        page
    }

    fn connect(self: &Rc<Self>) {
        self.server.connect_changed(weakly!(self => move |me, row| {
            if !me.updating.get() {
                me.shell.app().set_login_server(&row.text());
            }
        }));
        self.allows_unencrypted
            .connect_active_notify(weakly!(self => move |me, row| {
                if !me.updating.get() {
                    me.shell.app().set_login_allows_unencrypted(row.is_active());
                }
            }));
        self.log_in
            .connect_clicked(weakly!(self => move |me, _| me.submit()));
        // Return in either field logs in, as in any form with one obvious action.
        self.email
            .connect_entry_activated(weakly!(self => move |me, _| me.submit()));
        self.password
            .connect_entry_activated(weakly!(self => move |me, _| me.submit()));
        self.methods
            .connect_selected_notify(weakly!(self => move |me, row| {
                if !me.updating.get() {
                    me.shell.app().choose_two_factor(row.selected() as usize);
                }
            }));
        self.answer
            .connect_clicked(weakly!(self => move |me, _| me.answer()));
        self.code
            .connect_entry_activated(weakly!(self => move |me, _| me.answer()));
        self.email_code
            .connect_clicked(weakly!(self => move |me, _| me.shell.app().request_email_code()));
        self.cancel
            .connect_clicked(weakly!(self => move |me, _| me.shell.app().cancel_login()));
    }

    fn submit(&self) {
        let password = Zeroizing::new(self.password.text().to_string());
        self.shell
            .app()
            .submit_login(self.email.text().trim(), &password);
    }

    fn answer(&self) {
        self.shell.app().answer_code(self.code.text().trim());
    }

    /// Shows the login form as the core has it.
    pub fn render(&self, view: &View) {
        if view.screen != Screen::LoggedOut {
            // Nothing typed here outlives the login it was typed for.
            self.updating.set(true);
            self.password.set_text("");
            self.code.set_text("");
            self.updating.set(false);
            return;
        }
        self.updating.set(true);
        let login = &view.login;
        if self.server.text() != login.server {
            self.server.set_text(&login.server);
        }
        self.unencrypted.set_visible(login.warns_unencrypted);
        self.allows_unencrypted.set_active(login.allows_unencrypted);

        let busy = view.activity == Activity::LoggingIn;
        for row in [&self.server, &self.email] {
            row.set_sensitive(!busy);
        }
        self.password.set_sensitive(!busy);
        self.log_in.set_sensitive(!busy);
        self.log_in
            .set_label(if busy { "Logging In…" } else { "Log In" });

        self.proxy
            .set_visible(view.offers.has(Command::ChangeProxy));
        let problem = view.problem.as_ref().map(words::problem_text);
        match &view.challenge {
            None => {
                if self.form.visible_child_name().as_deref() != Some("credentials") {
                    self.form.set_visible_child_name("credentials");
                    self.code.set_text("");
                }
                ui::show_problem(&self.problem, problem.as_deref());
            }
            Some(challenge) => {
                self.form.set_visible_child_name("verification");
                self.show_challenge(challenge, view, busy);
                ui::show_problem(&self.code_problem, problem.as_deref());
            }
        }
        self.updating.set(false);
    }

    fn show_challenge(&self, challenge: &Challenge, view: &View, busy: bool) {
        let login = &view.login;
        let providers: &[TwoFactorProvider] = match challenge {
            Challenge::TwoFactor(providers) => providers,
            Challenge::DeviceVerification => &[],
        };
        if *self.listed.borrow() != providers {
            let labels: Vec<&str> = providers
                .iter()
                .map(|provider| words::two_factor_label(*provider))
                .collect();
            self.methods.set_model(Some(&gtk::StringList::new(&labels)));
            *self.listed.borrow_mut() = providers.to_vec();
        }
        self.methods.set_visible(login.offers_methods);
        if let Some(chosen) = login.chosen_method {
            self.methods.set_selected(chosen as u32);
        }
        let instructions = match challenge {
            Challenge::DeviceVerification => {
                "This is a new device for your account. Enter the verification code sent to your email address."
            }
            Challenge::TwoFactor(providers) => login
                .chosen_method
                .and_then(|chosen| providers.get(chosen))
                .map_or("", |provider| words::two_factor_instructions(*provider)),
        };
        self.instructions.set_label(instructions);
        self.code.set_sensitive(login.takes_code && !busy);
        self.answer.set_sensitive(login.takes_code && !busy);
        self.answer
            .set_label(if busy { "Verifying…" } else { "Continue" });
        self.email_code.set_visible(login.offers_email_code);
        self.email_code.set_sensitive(!busy);
    }

    /// Puts the cursor where the person starts typing.
    pub fn focus(&self) {
        if self.form.visible_child_name().as_deref() == Some("verification") {
            self.code.grab_focus();
        } else {
            self.email.grab_focus();
        }
    }
}
