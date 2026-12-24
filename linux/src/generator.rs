//! The password generator: a password made by the core, with the options it is made from.
//!
//! The options are the core's settings. They are shown by one component,
//! [`GeneratorOptions`], in the two places a password is made: the Password Generator, and
//! beside the button that generates one in an item's editor. Nothing made here is kept
//! anywhere.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use nw_core::{Command, Setting, View};
use zeroize::Zeroizing;

use crate::{
    settings::SettingRows,
    shell::{Following, Shell},
    ui::{self, weakly},
    words,
};

/// The settings of the password generator, in the order they are listed.
pub const GENERATOR_SETTINGS: [Setting; 6] = [
    Setting::GeneratorLength,
    Setting::GeneratorLowercase,
    Setting::GeneratorUppercase,
    Setting::GeneratorDigits,
    Setting::GeneratorSymbols,
    Setting::GeneratorAvoidAmbiguous,
];

/// The options a generated password is made from: how long it is, which kinds of character
/// it has, and whether it leaves out the ones that look alike.
///
/// It follows the core by itself for as long as it is there: it shows the core's values,
/// lets them be changed only while the core says settings can be, and says under the rows
/// why the core refused a change, as it does one that would leave no kind of character.
pub struct GeneratorOptions {
    /// The options, as a group of rows to put wherever they are shown.
    pub group: adw::PreferencesGroup,
    shell: Rc<Shell>,
    rows: Rc<SettingRows>,
    /// Why the core refused the last change made here, if it did.
    problem: gtk::Label,
    /// The settings revision the rows show.
    revision: Cell<Option<u64>>,
    following: Cell<Option<Following>>,
}

impl GeneratorOptions {
    /// Builds the options as the core has them now, in a group called `title`.
    pub fn new(shell: &Rc<Shell>, title: &str) -> Rc<Self> {
        let rows = SettingRows::new(shell);
        let group = rows.group(title, &GENERATOR_SETTINGS);
        let problem = ui::problem_label();
        problem.set_margin_top(6);
        problem.set_widget_name("generator.problem");
        group.add(&problem);
        let options = Rc::new(Self {
            group,
            shell: shell.clone(),
            rows,
            problem,
            revision: Cell::new(None),
            following: Cell::new(None),
        });
        // The core has taken a change or refused it by the time the row says so.
        options.rows.on_change(weakly!(&options => move |me| {
            let refused = me.shell.app().view().problem.clone();
            me.problem
                .set_label(&refused.as_ref().map(words::problem_text).unwrap_or_default());
            me.problem.set_visible(refused.is_some());
        }));
        let following = shell.follow(weakly!(&options => move |me, view| me.render(view)));
        options.following.set(Some(following));
        options.render(&shell.view());
        options
    }

    /// Shows the options as the core has them. They are the core's settings, which are
    /// only changed while the vault is unlocked; a password can be made either way.
    fn render(&self, view: &View) {
        let unlocked = view.can.has(Command::ChangeSettings);
        self.rows.set_sensitive(unlocked);
        self.group
            .set_description((!unlocked).then_some("Unlock the vault to change these."));
        if self.revision.get() != Some(view.settings_revision) {
            self.revision.set(Some(view.settings_revision));
            self.rows.show();
        }
    }
}

impl Drop for GeneratorOptions {
    fn drop(&mut self) {
        if let Some(following) = self.following.take() {
            self.shell.unfollow(following);
        }
    }
}

/// The Password Generator dialog.
pub struct Generator {
    /// The dialog itself.
    pub dialog: adw::Dialog,
    shell: Rc<Shell>,
    toasts: adw::ToastOverlay,
    row: adw::ActionRow,
    /// The password shown, which is what Copy copies.
    password: RefCell<Zeroizing<String>>,
    /// The options the password is made from, which keep themselves up to date.
    _options: Rc<GeneratorOptions>,
    /// The settings revision the shown password was made for.
    revision: Cell<Option<u64>>,
}

impl Generator {
    /// Builds the dialog with a first password in it.
    pub fn new(shell: &Rc<Shell>) -> Rc<Self> {
        // The password is shown in color, as a revealed one is, which takes markup. The
        // row's title is the app's own word and reads the same either way.
        let password = adw::ActionRow::builder()
            .title("Password")
            .use_markup(true)
            .build();
        password.add_css_class("property");
        password.add_css_class("exact");
        password.set_subtitle_selectable(true);
        password.set_subtitle_lines(0);
        password.set_widget_name("generator.password");
        let again = ui::icon_button("view-refresh-symbolic", "Generate Another");
        again.set_widget_name("generator.again");
        let copy = ui::icon_button("edit-copy-symbolic", "Copy");
        copy.set_widget_name("generator.copy");
        password.add_suffix(&again);
        password.add_suffix(&copy);
        let made = adw::PreferencesGroup::new();
        made.add(&password);

        let options = GeneratorOptions::new(shell, "Options");
        let page = adw::PreferencesPage::new();
        page.add(&made);
        page.add(&options.group);

        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&page));
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&toasts));
        // The dialog is given its size. One that is left to work it out from its content
        // gets it wrong on libadwaita 1.5 when the content wraps.
        let dialog = adw::Dialog::builder()
            .title("Password Generator")
            .content_width(460)
            .content_height(520)
            .child(&view)
            .build();
        dialog.set_widget_name("generator");

        let generator = Rc::new(Self {
            dialog,
            shell: shell.clone(),
            toasts,
            row: password,
            password: RefCell::default(),
            _options: options,
            revision: Cell::new(None),
        });
        again.connect_clicked(weakly!(&generator => move |me, _| me.generate()));
        copy.connect_clicked(weakly!(&generator => move |me, _| me.copy()));
        generator.render(&shell.view());
        generator
    }

    /// Makes another password with the options as they are.
    fn generate(&self) {
        match self.shell.app().generate_password() {
            Ok(password) => {
                let password = Zeroizing::new(password);
                self.row.set_subtitle(&ui::secret_markup(&password));
                self.password.replace(password);
            }
            Err(error) => {
                self.row.set_subtitle("");
                self.password.take();
                let toast = adw::Toast::new("");
                toast.set_use_markup(false);
                toast.set_title(&error.to_string());
                self.toasts.add_toast(toast);
            }
        }
    }

    fn copy(&self) {
        let password = self.password.borrow();
        if password.is_empty() {
            return;
        }
        let clear_after = self.shell.app().clear_clipboard_secs();
        self.shell.clipboard.copy(&password, true, clear_after);
        self.toasts.add_toast(adw::Toast::new("Password copied"));
    }

    /// Shows a new password whenever the options it is made from change.
    pub fn render(&self, view: &View) {
        if self.revision.get() != Some(view.settings_revision) {
            self.revision.set(Some(view.settings_revision));
            self.generate();
        }
    }
}
