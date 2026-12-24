//! Auto-Type: typing a login into the window of another app.
//!
//! The core runs each request: it matches the window's title to logins, asks for the vault to
//! be unlocked or for the master password where that comes first, and hands out one field's
//! text at a time. This is the small window that shows where a request stands and takes the
//! person's answers, and the part that goes between the core and the desktop: which window
//! has the keyboard when a request starts, and handing the keyboard back to that window
//! before anything is typed.
//!
//! The window is an ordinary one. It takes the keyboard when it opens, as any window does,
//! and the window being typed into gets the keyboard back each time before a field is typed.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use adw::prelude::*;
use gtk::glib;
use nw_core::{
    Activity, CodeUse, Command, Screen, Shortcut, TypeCaution, TypeTarget, Typing, TypingStage,
    View,
};
use zeroize::Zeroizing;

use crate::{
    chrome::Chrome,
    shell::Shell,
    typing::{self, Desktop, Window},
    ui::{self, weakly},
    words,
};

/// What the window is called, which is also how the desktop is told to keep it in view.
const TITLE: &str = "NativeWarden Auto-Type";
/// How long a window that has the keyboard back is given before keys are sent to it.
const BEFORE_TYPING: Duration = Duration::from_millis(80);

/// What takes the app's own window out of the way, or with `false` brings it back.
type SteppingAside = Box<dyn Fn(bool)>;

/// What a shortcut that is listened for does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Does {
    /// Starts a request for the window that has the keyboard.
    Start,
    /// Types the field at this place of the login the fields are shown of.
    Field(usize),
    /// Types, or copies, the verification code the core offers after a login was filled.
    Code(CodeUse),
}

/// The window that follows an Auto-Type request, and what goes with it.
pub struct AutoType {
    /// The window itself.
    pub window: gtk::Window,
    shell: Rc<Shell>,
    desktop: Rc<dyn Desktop>,
    stages: gtk::Stack,
    /// What the request is for: the title of the window being typed into.
    into: gtk::Label,
    unlock_password: adw::PasswordEntryRow,
    unlock: gtk::Button,
    caution: gtk::Label,
    search: gtk::SearchEntry,
    logins: gtk::ListBox,
    remember: adw::SwitchRow,
    remember_words: adw::EntryRow,
    remembering: adw::PreferencesGroup,
    asked_password: adw::PasswordEntryRow,
    answer: gtk::Button,
    login: gtk::Label,
    fields: gtk::ListBox,
    /// What is said under the forms: what is wrong, or what was remembered.
    note: gtk::Label,
    /// The request the window shows, with the window it types into once that is known.
    request: Cell<Option<(u64, Option<u64>)>>,
    /// What the window last showed of the request, to leave alone what has not changed.
    shown: RefCell<Option<Arc<Typing>>>,
    /// What the search field last sent to the core.
    searched: RefCell<String>,
    /// Set while the window writes to its own fields.
    updating: Cell<bool>,
    /// The shortcuts listened for, each with what it does.
    listened: RefCell<Vec<(Shortcut, Does)>>,
    /// Takes the app's own window out of the way, for a login chosen in it, or with `false`
    /// brings it back.
    step_aside: RefCell<Option<SteppingAside>>,
}

impl AutoType {
    /// Builds the window, which stays out of sight until there is a request to follow.
    pub fn new(
        shell: &Rc<Shell>,
        application: Option<&adw::Application>,
        desktop: Rc<dyn Desktop>,
    ) -> Rc<Self> {
        let chrome = Chrome::of(shell.preferences.title_bar());
        let into = ui::paragraph("");
        into.add_css_class("dim-label");
        into.set_widget_name("typing.into");

        // The vault is locked.
        let unlock_password = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();
        unlock_password.set_widget_name("typing.unlock.password");
        let unlock = ui::pill_button("Unlock");
        unlock.add_css_class("suggested-action");
        unlock.set_widget_name("typing.unlock.submit");
        let locked = page(&[
            ui::paragraph("Unlock your vault to choose a login to type.").upcast(),
            group_of(&unlock_password).upcast(),
            unlock.clone().upcast(),
        ]);

        // Which login.
        let caution = ui::paragraph("");
        caution.add_css_class("warning");
        caution.set_widget_name("typing.caution");
        let search = gtk::SearchEntry::builder()
            .placeholder_text("Search Logins")
            .build();
        search.set_widget_name("typing.search");
        let logins = gtk::ListBox::new();
        logins.add_css_class("boxed-list");
        logins.set_selection_mode(gtk::SelectionMode::None);
        logins.set_widget_name("typing.logins");
        let none = ui::paragraph("No login matches.");
        none.add_css_class("dim-label");
        none.set_margin_top(12);
        none.set_margin_bottom(12);
        logins.set_placeholder(Some(&none));
        let listed = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(260)
            .child(&logins)
            .build();
        let remember = adw::SwitchRow::builder()
            .title("Remember for This Window")
            .subtitle("Offer the login chosen whenever a window’s title has these words.")
            .build();
        remember.set_widget_name("typing.remember");
        let remember_words = adw::EntryRow::builder().title("Words in the Title").build();
        remember_words.set_widget_name("typing.remember.words");
        let remembering = adw::PreferencesGroup::new();
        remembering.add(&remember);
        remembering.add(&remember_words);
        let choosing = page(&[
            caution.clone().upcast(),
            search.clone().upcast(),
            listed.upcast(),
            remembering.clone().upcast(),
        ]);

        // The login asks for the master password again.
        let asked_password = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();
        asked_password.set_widget_name("typing.password");
        let answer = ui::pill_button("Continue");
        answer.add_css_class("suggested-action");
        answer.set_widget_name("typing.password.submit");
        let asking = page(&[
            ui::paragraph("This login asks for your master password before it is used.").upcast(),
            group_of(&asked_password).upcast(),
            answer.clone().upcast(),
        ]);

        // What to type.
        let fields = gtk::ListBox::new();
        fields.add_css_class("boxed-list");
        fields.set_selection_mode(gtk::SelectionMode::None);
        fields.set_widget_name("typing.fields");
        let typed = page(&[
            ui::paragraph("Put the cursor where the text goes, then choose what to type.").upcast(),
            fields.clone().upcast(),
        ]);

        let waiting = page(&[ui::paragraph(
            "Go to the window to type into. NativeWarden follows you there.",
        )
        .upcast()]);
        let unreachable =
            page(&[ui::paragraph("NativeWarden cannot type into this window.").upcast()]);

        let stages = gtk::Stack::new();
        stages.set_vhomogeneous(false);
        stages.add_named(&locked, Some("unlock"));
        stages.add_named(&choosing, Some("choose"));
        stages.add_named(&asking, Some("password"));
        stages.add_named(&typed, Some("fields"));
        stages.add_named(&waiting, Some("target"));
        stages.add_named(&unreachable, Some("unreachable"));

        let login = gtk::Label::new(None);
        login.add_css_class("title-3");
        login.set_ellipsize(gtk::pango::EllipsizeMode::End);
        login.set_widget_name("typing.login");
        let note = ui::problem_label();
        note.set_widget_name("typing.note");
        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        content.set_margin_top(6);
        content.set_margin_bottom(18);
        content.set_margin_start(18);
        content.set_margin_end(18);
        content.append(&login);
        content.append(&into);
        content.append(&stages);
        content.append(&note);

        // Under the window manager's title bar, which already says what the window is,
        // the bar has only the button that closes the window.
        let view = adw::ToolbarView::new();
        view.add_top_bar(&chrome.small_window_bar());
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
        window.set_title(Some(TITLE));
        window.set_icon_name(Some(crate::APP_ID));
        window.set_default_size(400, -1);
        // A window of a fixed size is what tiling window managers take for one that is not
        // to be tiled: they float it over the others, where it does not move the window
        // that is to be typed into. There is no asking for that outright. The window is as
        // tall as what it shows, which changes from one step to the next.
        window.set_resizable(false);
        window.set_hide_on_close(true);
        window.set_widget_name("typing");

        let auto = Rc::new(Self {
            window,
            shell: shell.clone(),
            desktop,
            stages,
            into,
            unlock_password,
            unlock,
            caution,
            search,
            logins,
            remember,
            remember_words,
            remembering,
            asked_password,
            answer,
            login,
            fields,
            note,
            request: Cell::new(None),
            shown: RefCell::default(),
            searched: RefCell::default(),
            updating: Cell::new(false),
            listened: RefCell::default(),
            step_aside: RefCell::default(),
        });
        auto.connect();
        auto
    }

    fn connect(self: &Rc<Self>) {
        // Closing the window is calling the request off.
        self.window.connect_close_request(
            weakly!(self, else glib::Propagation::Proceed => move |me, _| {
                me.shell.app().typing_cancel();
                glib::Propagation::Proceed
            }),
        );
        let escape = gtk::ShortcutController::new();
        escape.add_shortcut(gtk::Shortcut::new(
            Some(gtk::KeyvalTrigger::new(
                gtk::gdk::Key::Escape,
                gtk::gdk::ModifierType::empty(),
            )),
            Some(gtk::CallbackAction::new(
                weakly!(self, else glib::Propagation::Proceed => move |me, _, _| {
                    me.shell.app().typing_cancel();
                    glib::Propagation::Stop
                }),
            )),
        ));
        self.window.add_controller(escape);

        self.unlock
            .connect_clicked(weakly!(self => move |me, _| me.submit_unlock()));
        self.unlock_password
            .connect_entry_activated(weakly!(self => move |me, _| me.submit_unlock()));
        self.answer
            .connect_clicked(weakly!(self => move |me, _| me.submit_password()));
        self.asked_password
            .connect_entry_activated(weakly!(self => move |me, _| me.submit_password()));
        self.search
            .connect_search_changed(weakly!(self => move |me, search| {
                if !me.updating.get() {
                    let text = search.text().to_string();
                    me.searched.replace(text.clone());
                    me.shell.app().typing_search(&text);
                }
            }));
        self.remember
            .connect_active_notify(weakly!(self => move |me, remember| {
                me.remember_words.set_visible(remember.is_active());
            }));

        // The keyboard going to another window is how a login chosen in the app finds the
        // window it is for.
        self.desktop
            .on_focus(Rc::new(weakly!(self => move |me| me.follow())));
        // The settings say whether the shortcut is in use, and the view says when they change.
        self.shell
            .follow(weakly!(self => move |me, view| me.render(view)));
        self.render(&self.shell.view());
    }

    /// Has `step_aside` called with `true` when a login chosen in the app waits for the
    /// window to type it into, as the app's own window is in the way of that one, and with
    /// `false` if the wait ends without the person having gone to another window.
    pub fn on_step_aside(&self, step_aside: impl Fn(bool) + 'static) {
        self.step_aside.replace(Some(Box::new(step_aside)));
    }

    /// Whether a login chosen in the app is waiting for the window to type it into.
    pub fn waits_for_a_window(&self) -> bool {
        self.shown
            .borrow()
            .as_ref()
            .is_some_and(|typing| typing.stage == TypingStage::Target)
    }

    /// Starts a request for the window that has the keyboard, as the shortcut does. Returns
    /// whether there is a request now: the core starts none while Auto-Type is off or nobody
    /// is logged in, and pressing the shortcut again in the same window ends the one there was.
    pub fn start(&self) -> bool {
        // Pressed in one of the app's own windows, the shortcut has nothing to type into.
        let Some(window) = self.desktop.focused() else {
            return false;
        };
        let request = self.shell.app().type_into(target_of(&window));
        self.request
            .set((request != 0).then_some((request, Some(window.id))));
        request != 0
    }

    /// Starts typing the login selected in the app, which the core has agreed to: the app
    /// gets out of the way, and the window the person goes to is the one typed into.
    pub fn start_selected(&self) {
        let request = self.shell.app().type_selected();
        if request == 0 {
            return;
        }
        self.request.set(Some((request, None)));
        if let Some(step_aside) = self.step_aside.borrow().as_ref() {
            step_aside(true);
        }
        self.follow();
    }

    /// Tells the core which window the person went to, if a request is waiting for that.
    fn follow(&self) {
        let Some((request, None)) = self.request.get() else {
            return;
        };
        let waits =
            self.shell.view().typing.as_ref().is_some_and(|typing| {
                typing.request == request && typing.stage == TypingStage::Target
            });
        if let (true, Some(window)) = (waits, self.desktop.focused()) {
            self.request.set(Some((request, Some(window.id))));
            self.shell.app().typing_target(request, target_of(&window));
        }
    }

    /// Types the field at `field` of the login into the window the request is for, once
    /// that window has the keyboard back.
    pub fn type_field(self: &Rc<Self>, field: usize) {
        let Some((request, Some(window))) = self.request.get() else {
            return;
        };
        self.note.set_visible(false);
        let typing = Rc::downgrade(self);
        typing::hand_back(&self.desktop, window, move |has_the_keyboard| {
            let Some(me) = typing.upgrade() else {
                return;
            };
            if !has_the_keyboard {
                // Typing now would go to whichever window does have it.
                return me
                    .say("The window to type into did not come forward. Go to it and try again.");
            }
            glib::timeout_add_local_once(BEFORE_TYPING, move || {
                // The core hands the text out only while the request still stands.
                let Some(text) = me.shell.app().take_typing(request, field) else {
                    return;
                };
                if let Err(problem) = me.desktop.type_text(&text) {
                    me.say(&format!("Nothing was typed: {problem}."));
                }
            });
        });
    }

    fn say(&self, words: &str) {
        self.note.set_label(words);
        self.note.set_visible(true);
        self.window.present();
    }

    /// Types the verification code the core offers into the window that has the keyboard,
    /// which is the browser the login was just filled in, or copies it. Nothing is typed
    /// into one of the app's own windows.
    pub fn use_code(&self, offer: u64, to: CodeUse) {
        let app = self.shell.app();
        if to == CodeUse::Type && self.desktop.focused().is_none() {
            return;
        }
        let Some(code) = app.take_code(offer, to) else {
            return;
        };
        match to {
            CodeUse::Type => {
                let _ = self.desktop.type_text(&code);
            }
            CodeUse::Copy => {
                self.shell
                    .clipboard
                    .copy(&code, true, app.clear_clipboard_secs());
            }
        }
    }

    fn submit_unlock(&self) {
        let password = Zeroizing::new(self.unlock_password.text().to_string());
        if !password.is_empty() {
            self.shell.app().unlock(&password);
        }
    }

    fn submit_password(&self) {
        let password = Zeroizing::new(self.asked_password.text().to_string());
        if !password.is_empty() {
            self.shell.app().typing_password(&password);
        }
    }

    /// Shows where the core's request stands, and listens for the shortcuts in use.
    pub fn render(self: &Rc<Self>, view: &View) {
        self.listen(view);
        let Some(typing) = view.typing.as_ref() else {
            if let Some(last) = self.shown.take() {
                self.forget();
                // A login that never found its window leaves the app where it was.
                if last.stage == TypingStage::Target
                    && let Some(step_aside) = self.step_aside.borrow().as_ref()
                {
                    step_aside(false);
                }
            }
            return;
        };
        let before = self.shown.replace(Some(typing.clone()));
        let is_new = before.as_ref().map(|before| before.request) != Some(typing.request);
        let moved_on = is_new || before.as_ref().map(|before| before.stage) != Some(typing.stage);
        if is_new {
            self.unlock_password.set_text("");
            self.asked_password.set_text("");
            self.searched.replace(String::new());
            self.remember.set_active(false);
            self.note.set_visible(false);
            // A request started elsewhere than here is not for a window this knows of.
            if self.request.get().map(|(request, _)| request) != Some(typing.request) {
                self.request.set(Some((typing.request, None)));
            }
        }
        let busy = matches!(view.activity, Activity::Unlocking | Activity::Verifying);
        self.login
            .set_label(typing.login.as_deref().unwrap_or_default());
        self.login.set_visible(typing.login.is_some());
        self.into.set_label(&typing.window);
        self.into.set_visible(!typing.window.is_empty());

        let stage = match typing.stage {
            TypingStage::Target => "target",
            TypingStage::Unlock => "unlock",
            TypingStage::Choose => "choose",
            TypingStage::Password => "password",
            TypingStage::Fields => "fields",
            TypingStage::Unreachable => "unreachable",
        };
        self.stages.set_visible_child_name(stage);
        match typing.stage {
            TypingStage::Unlock => {
                self.unlock_password.set_sensitive(!busy);
                self.unlock.set_sensitive(!busy);
                self.unlock
                    .set_label(if busy { "Unlocking…" } else { "Unlock" });
                let wrong = view
                    .problem
                    .as_ref()
                    .filter(|_| view.screen == Screen::Locked)
                    .map(words::problem_text);
                self.show_note(wrong.as_deref());
            }
            TypingStage::Choose => {
                self.show_choices(typing, before.as_deref().filter(|_| !is_new));
                self.show_note(
                    typing
                        .remember_problem
                        .as_ref()
                        .map(words::problem_text)
                        .as_deref(),
                );
            }
            TypingStage::Password => {
                self.asked_password.set_sensitive(!busy);
                self.answer.set_sensitive(!busy);
                self.answer
                    .set_label(if busy { "Verifying…" } else { "Continue" });
                if typing.wrong && !busy {
                    self.asked_password.set_text("");
                }
                self.show_note(
                    typing
                        .wrong
                        .then_some("Incorrect master password. Please try again."),
                );
            }
            TypingStage::Fields => {
                if moved_on || before.as_ref().map(|before| &before.fields) != Some(&typing.fields)
                {
                    self.show_fields(typing);
                }
                if let Some(problem) = &typing.remember_problem {
                    self.show_note(Some(&format!(
                        "The window was not remembered: {}",
                        words::problem_text(problem)
                    )));
                } else if moved_on {
                    self.note.set_visible(false);
                }
            }
            TypingStage::Target | TypingStage::Unreachable => self.note.set_visible(false),
        }

        if !moved_on {
            return;
        }
        // A login chosen in the app waits for the person to go to another window, which a
        // window of the app's own coming up would be in the way of.
        if typing.stage == TypingStage::Target {
            self.window.set_visible(false);
            return;
        }
        self.window.present();
        self.desktop.keep_in_view(TITLE);
        match typing.stage {
            TypingStage::Unlock => {
                self.unlock_password.grab_focus();
            }
            TypingStage::Choose => {
                self.search.grab_focus();
            }
            TypingStage::Password => {
                self.asked_password.grab_focus();
            }
            // The fields are for the other window, so the keyboard goes back to it: the
            // person puts the cursor where the text goes.
            TypingStage::Fields => {
                if let Some((_, Some(window))) = self.request.get() {
                    self.hand_back_once_shown(window);
                }
            }
            TypingStage::Target | TypingStage::Unreachable => {}
        }
    }

    /// Gives the keyboard back to `window`, the one being typed into, once this window has
    /// come up. A compositor hands a new window the keyboard when it has put the window on
    /// screen, which is a moment after the app asked for it: the keyboard handed back before
    /// then would be taken again.
    fn hand_back_once_shown(self: &Rc<Self>, window: u64) {
        let began = std::time::Instant::now();
        glib::timeout_add_local(
            Duration::from_millis(30),
            weakly!(self, else glib::ControlFlow::Break => move |me| {
                // Either this window has the keyboard now, or the compositor left it where
                // it was, which shows after a moment.
                let has_come_up = me.window.is_active() || me.desktop.focused().is_none();
                if !has_come_up && began.elapsed() < Duration::from_millis(600) {
                    return glib::ControlFlow::Continue;
                }
                typing::hand_back(&me.desktop, window, |_| {});
                glib::ControlFlow::Break
            }),
        );
    }

    /// Takes the window away once the request is over, and keeps nothing of it.
    fn forget(&self) {
        self.request.set(None);
        self.window.set_visible(false);
        self.unlock_password.set_text("");
        self.asked_password.set_text("");
        self.updating.set(true);
        self.search.set_text("");
        self.updating.set(false);
        self.searched.replace(String::new());
        clear(&self.logins);
        clear(&self.fields);
    }

    fn show_note(&self, words: Option<&str>) {
        self.note.set_label(words.unwrap_or_default());
        self.note.set_visible(words.is_some());
    }

    /// Lists the logins the core offers for the window, or for what was searched for.
    fn show_choices(self: &Rc<Self>, typing: &Typing, before: Option<&Typing>) {
        let caution = match typing.caution {
            Some(TypeCaution::Browser) => {
                "This is a web browser, and a web page chooses the title of its window. Make sure the login is the one for the page."
            }
            None => "",
        };
        self.caution.set_label(caution);
        self.caution.set_visible(typing.caution.is_some());
        // The field keeps what the person is typing. It takes the core's text only when that
        // is not what the field itself sent.
        if *self.searched.borrow() != typing.search {
            self.searched.replace(typing.search.clone());
            self.updating.set(true);
            self.search.set_text(&typing.search);
            self.updating.set(false);
        }
        self.remembering.set_visible(typing.remember.is_some());
        if before.map(|before| &before.remember) != Some(&typing.remember) {
            self.remember_words
                .set_text(typing.remember.as_deref().unwrap_or_default());
            self.remember_words.set_visible(self.remember.is_active());
        }
        if before.map(|before| &before.logins) == Some(&typing.logins) {
            return;
        }
        clear(&self.logins);
        for (place, login) in typing.logins.iter().enumerate() {
            let row = ui::plain_row(&login.name, login.username.as_deref().unwrap_or_default());
            row.set_activatable(true);
            row.set_widget_name(&format!("typing.login.{place}"));
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let item = login.id.clone();
            row.connect_activated(weakly!(self => move |me, _| me.choose(&item)));
            self.logins.append(&row);
        }
    }

    fn choose(&self, item: &str) {
        let words = self.remember_words.text();
        let remembers = self.remembering.is_visible() && self.remember.is_active();
        self.shell
            .app()
            .typing_choose(item, remembers.then_some(words.as_str()));
    }

    /// Lists what of the login can be typed, each with the button that types it.
    fn show_fields(self: &Rc<Self>, typing: &Typing) {
        clear(&self.fields);
        for (place, field) in typing.fields.iter().enumerate() {
            let row = ui::plain_row(
                &words::typed_field_label(field),
                field.shown.as_deref().unwrap_or_default(),
            );
            row.set_widget_name(&format!("typing.field.{place}"));
            // Where the desktop lets the app hear them, each field has a shortcut as well.
            let shortcut = self
                .shell
                .app()
                .typing_field_shortcut(place)
                .filter(|_| self.desktop.hears_shortcuts());
            if let Some(shortcut) = shortcut {
                let keys = gtk::Label::new(Some(&words::shortcut_label(&shortcut)));
                keys.add_css_class("dim-label");
                keys.add_css_class("caption");
                row.add_suffix(&keys);
            }
            let button = gtk::Button::builder()
                .label("Type")
                .valign(gtk::Align::Center)
                .build();
            button.set_widget_name(&format!("typing.field.{place}.type"));
            button.connect_clicked(weakly!(self => move |me, _| me.type_field(place)));
            row.add_suffix(&button);
            self.fields.append(&row);
        }
        if let Some(words) = &typing.remembered {
            self.show_note(None);
            let remembered = ui::plain_row("Remembered for Windows Titled", words);
            remembered.add_css_class("property");
            remembered.set_widget_name("typing.remembered");
            self.fields.append(&remembered);
        }
    }

    /// Listens everywhere for the shortcuts in use now, where the desktop lets an app: the
    /// one that starts a request, and one for each field while the fields are shown.
    fn listen(self: &Rc<Self>, view: &View) {
        if !self.desktop.hears_shortcuts() {
            return;
        }
        let app = self.shell.app();
        let mut wanted: Vec<(Shortcut, Does)> = Vec::new();
        if app.uses_typing_shortcut() {
            wanted.push((app.typing_shortcut(), Does::Start));
            let fields = view
                .typing
                .as_ref()
                .filter(|typing| typing.stage == TypingStage::Fields)
                .map_or(0, |typing| typing.fields.len());
            wanted.extend(
                (0..fields).filter_map(|field| {
                    Some((app.typing_field_shortcut(field)?, Does::Field(field)))
                }),
            );
            // While a verification code is offered, it has shortcuts of its own.
            if let Some(code) = &view.code {
                let uses = [CodeUse::Copy]
                    .into_iter()
                    .chain(code.types.then_some(CodeUse::Type));
                wanted.extend(uses.filter_map(|to| Some((app.code_shortcut(to)?, Does::Code(to)))));
            }
        }
        if *self.listened.borrow() == wanted {
            return;
        }
        let shortcuts: Vec<Shortcut> = wanted.iter().map(|(shortcut, _)| *shortcut).collect();
        self.listened.replace(wanted);
        let typing = Rc::downgrade(self);
        self.desktop.listen(
            &shortcuts,
            Rc::new(move |place| {
                let Some(me) = typing.upgrade() else {
                    return;
                };
                let does = me.listened.borrow().get(place).map(|(_, does)| *does);
                match does {
                    Some(Does::Start) => {
                        me.start();
                    }
                    Some(Does::Field(field)) => me.type_field(field),
                    Some(Does::Code(to)) => {
                        // The offer may have lapsed since the key went down.
                        if let Some(code) = me.shell.view().code.as_ref() {
                            me.use_code(code.offer, to);
                        }
                    }
                    None => {}
                }
            }),
        );
    }
}

/// What the core is told of a window to type into.
fn target_of(window: &Window) -> TypeTarget {
    TypeTarget {
        title: window.title.clone(),
        program: window.app.clone(),
        // Nothing on these desktops keeps one app's keys from another app's window.
        reachable: true,
    }
}

/// One of the window's pages: its parts under one another.
fn page(parts: &[gtk::Widget]) -> gtk::Box {
    let page = gtk::Box::new(gtk::Orientation::Vertical, 12);
    for part in parts {
        page.append(part);
    }
    page
}

/// A group with one row in it.
fn group_of(row: &impl IsA<gtk::Widget>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.add(row);
    group
}

fn clear(list: &gtk::ListBox) {
    while let Some(row) = list.row_at_index(0) {
        list.remove(&row);
    }
}

/// Whether the core offers typing the selected login into another app.
pub fn offered(view: &View) -> bool {
    view.offers.has(Command::TypeIntoApp)
}
