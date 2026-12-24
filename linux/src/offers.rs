//! What the core offers after the browser extension filled a login or saw one typed: the
//! verification code that goes with the filled login, and saving the typed one.
//!
//! On other systems these appear in a small panel beside the web page. A Wayland app cannot
//! place a window beside another app's, so here an offer is a desktop notification (see
//! `application`) and, in the app's own window, this bar. Which offers there are, how long they
//! last, and what saving one does are the core's; a typed password never reaches the app.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use gtk::glib;
use nw_core::{CodeUse, SaveKind, SaveOffer, View, grouped_code};
use zeroize::Zeroizing;

use crate::{
    shell::Shell,
    ui::{self, weakly},
    words,
};

/// The bar at the top of the window that shows the core's offers.
pub struct OfferBar {
    /// The bar's top widget, out of sight while there is nothing on offer.
    pub root: gtk::Revealer,
    shell: Rc<Shell>,
    toasts: adw::ToastOverlay,
    code: adw::ActionRow,
    /// The offer of a code that the bar shows, by the core's number for it.
    code_offer: Cell<Option<u64>>,
    /// The timer that keeps the offered code current while it is shown.
    ticking: RefCell<Option<glib::SourceId>>,
    save: adw::ActionRow,
    save_password: adw::PasswordEntryRow,
    save_problem: gtk::Label,
    save_it: gtk::Button,
    edit_it: gtk::Button,
    never: gtk::Button,
    /// The offer to save that the bar shows.
    save_offer: Cell<Option<u64>>,
    /// Called when an offer leads into the window, so that the window comes forward.
    come_forward: RefCell<Option<Rc<dyn Fn()>>>,
}

impl OfferBar {
    /// Builds the bar. Word of what was copied goes to `toasts`.
    pub fn new(shell: &Rc<Shell>, toasts: &adw::ToastOverlay) -> Rc<Self> {
        let code = ui::plain_row("", "");
        code.add_css_class("exact");
        code.set_widget_name("offer.code");
        code.add_prefix(&gtk::Image::from_icon_name("dialog-password-symbolic"));
        let copy = gtk::Button::builder()
            .label("Copy")
            .valign(gtk::Align::Center)
            .build();
        copy.set_widget_name("offer.code.copy");
        let dismiss_code = ui::icon_button("window-close-symbolic", "Dismiss");
        dismiss_code.set_widget_name("offer.code.dismiss");
        code.add_suffix(&copy);
        code.add_suffix(&dismiss_code);

        let save = ui::plain_row("", "");
        save.set_widget_name("offer.save");
        save.add_prefix(&gtk::Image::from_icon_name("document-save-symbolic"));
        let save_it = gtk::Button::builder()
            .label("Save")
            .valign(gtk::Align::Center)
            .build();
        save_it.add_css_class("suggested-action");
        save_it.set_widget_name("offer.save.save");
        let edit_it = gtk::Button::builder()
            .label("Edit…")
            .tooltip_text("Review and edit this login before saving it")
            .valign(gtk::Align::Center)
            .build();
        edit_it.set_widget_name("offer.save.edit");
        let never = gtk::Button::builder()
            .label("Never for This Site")
            .tooltip_text(
                "Stop offering to save logins for this site. Preferences lists such sites.",
            )
            .valign(gtk::Align::Center)
            .build();
        never.set_widget_name("offer.save.never");
        let dismiss_save = ui::icon_button("window-close-symbolic", "Dismiss");
        dismiss_save.set_widget_name("offer.save.dismiss");
        save.add_suffix(&never);
        save.add_suffix(&edit_it);
        save.add_suffix(&save_it);
        save.add_suffix(&dismiss_save);
        let save_password = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();
        save_password.set_widget_name("offer.save.password");

        let rows = adw::PreferencesGroup::new();
        rows.add(&code);
        rows.add(&save);
        rows.add(&save_password);
        let save_problem = ui::problem_label();
        save_problem.set_widget_name("offer.save.problem");
        let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
        content.set_margin_top(12);
        content.set_margin_bottom(6);
        content.set_margin_start(12);
        content.set_margin_end(12);
        content.append(&rows);
        content.append(&save_problem);
        let root = gtk::Revealer::builder()
            .child(
                &adw::Clamp::builder()
                    .maximum_size(860)
                    .child(&content)
                    .build(),
            )
            .build();

        let bar = Rc::new(Self {
            root,
            shell: shell.clone(),
            toasts: toasts.clone(),
            code,
            code_offer: Cell::new(None),
            ticking: RefCell::default(),
            save,
            save_password,
            save_problem,
            save_it,
            edit_it,
            never,
            save_offer: Cell::new(None),
            come_forward: RefCell::default(),
        });
        copy.connect_clicked(weakly!(&bar => move |me, _| me.copy_code()));
        dismiss_code.connect_clicked(weakly!(&bar => move |me, _| me.shell.app().dismiss_code()));
        dismiss_save.connect_clicked(weakly!(&bar => move |me, _| me.shell.app().dismiss_save()));
        bar.save_it
            .connect_clicked(weakly!(&bar => move |me, _| me.save_typed()));
        bar.save_password
            .connect_entry_activated(weakly!(&bar => move |me, _| me.save_typed()));
        // The offer does not lapse while its password is being typed.
        bar.save_password
            .connect_changed(weakly!(&bar => move |me, _| {
                if let Some(offer) = me.save_offer.get() {
                    me.shell.app().attend_save(offer);
                }
            }));
        bar.edit_it.connect_clicked(weakly!(&bar => move |me, _| {
            if let Some(offer) = me.save_offer.get()
                && me.shell.app().edit_typed(offer)
            {
                me.forward();
            }
        }));
        bar.never.connect_clicked(weakly!(&bar => move |me, _| {
            if let Some(offer) = me.save_offer.get() {
                me.shell.app().never_save_typed(offer);
            }
        }));
        bar
    }

    /// Has `forward` called when an offer leads into the window: the login it offered to save
    /// is opened in the editor.
    pub fn on_forward(&self, forward: impl Fn() + 'static) {
        self.come_forward.replace(Some(Rc::new(forward)));
    }

    fn forward(&self) {
        let forward = self.come_forward.borrow().clone();
        if let Some(forward) = forward {
            forward();
        }
    }

    /// Takes the offered code from the core, which ends the offer, and puts it on the
    /// clipboard as the secret it is.
    pub fn copy_code(&self) {
        let Some(offer) = self.code_offer.get() else {
            return;
        };
        if let Some(code) = self.shell.app().take_code(offer, CodeUse::Copy) {
            let clear_after = self.shell.app().clear_clipboard_secs();
            self.shell.clipboard.copy(&code, true, clear_after);
            self.toasts
                .add_toast(adw::Toast::new("Verification code copied"));
        }
    }

    fn save_typed(&self) {
        let Some(offer) = self.save_offer.get() else {
            return;
        };
        let password = Zeroizing::new(self.save_password.text().to_string());
        self.save_password.set_text("");
        let password = self.save_password.is_visible().then_some(password);
        self.shell
            .app()
            .save_typed(offer, password.as_ref().map(|password| password.as_str()));
    }

    /// Shows the offers the core makes now.
    pub fn render(self: &Rc<Self>, view: &View) {
        let code = view.code.as_ref();
        self.code.set_visible(code.is_some());
        if self.code_offer.replace(code.map(|code| code.offer)) != code.map(|code| code.offer) {
            self.stop_ticking();
        }
        if let Some(code) = code {
            self.code
                .set_title(&format!("Verification Code for “{}”", code.login));
            self.tick();
            self.start_ticking();
        }

        let save = view.save.as_ref();
        self.save.set_visible(save.is_some());
        if self.save_offer.replace(save.map(|save| save.offer)) != save.map(|save| save.offer) {
            self.save_password.set_text("");
        }
        self.save_password
            .set_visible(save.is_some_and(|save| save.asks_password));
        let problem = save
            .and_then(|save| save.problem.as_ref())
            .map(words::problem_text);
        ui::show_problem(&self.save_problem, problem.as_deref());
        if let Some(save) = save {
            let (asks, does) = save_words(save);
            self.save.set_title(asks);
            self.save.set_subtitle(&save_about(save));
            self.save_it
                .set_label(if save.saving { "Saving…" } else { does });
            self.save_it.set_sensitive(!save.saving);
            self.edit_it.set_visible(save.can_edit);
            self.edit_it.set_sensitive(!save.saving);
            self.never.set_visible(save.can_never);
            self.never.set_sensitive(!save.saving);
            self.save_password.set_sensitive(!save.saving);
        }
        self.root.set_reveal_child(code.is_some() || save.is_some());
    }

    /// Shows the offered code as it is now, and how long it is still good for.
    fn tick(&self) {
        let Some(offer) = self.code_offer.get() else {
            return;
        };
        if let Ok(code) = self.shell.app().offered_code(offer) {
            self.code.set_subtitle(&format!(
                "{}   ·   {} s",
                grouped_code(&code.code),
                code.seconds_left
            ));
        }
    }

    fn start_ticking(self: &Rc<Self>) {
        if self.ticking.borrow().is_some() {
            return;
        }
        let timer = glib::timeout_add_seconds_local(
            1,
            weakly!(self, else glib::ControlFlow::Break => move |me| {
                me.tick();
                glib::ControlFlow::Continue
            }),
        );
        self.ticking.replace(Some(timer));
    }

    fn stop_ticking(&self) {
        if let Some(timer) = self.ticking.take() {
            timer.remove();
        }
    }
}

impl Drop for OfferBar {
    fn drop(&mut self) {
        self.stop_ticking();
    }
}

/// What an offer to save asks, and what the button that takes it up says.
pub fn save_words(save: &SaveOffer) -> (&'static str, &'static str) {
    match save.kind {
        SaveKind::New => ("Save this login?", "Save"),
        SaveKind::Update => ("Update the password?", "Update"),
    }
}

/// Whose login an offer to save is about: the name typed and the site it was typed on, and
/// for a password that changed, the login it belongs to.
pub fn save_about(save: &SaveOffer) -> String {
    let who = match save.username.as_deref().filter(|name| !name.is_empty()) {
        Some(username) => format!("{username} on {}", save.site),
        None => save.site.clone(),
    };
    match save.login.as_deref().filter(|login| *login != save.site) {
        Some(login) => format!("{who}, in “{login}”"),
        None => who,
    }
}
