//! The application: one instance per session, which starts the core, opens the window, and
//! keeps the app within reach while the window is closed.
//!
//! Whether the app shows itself in the system tray, and whether it starts without a window, are
//! the core's to decide from its settings and from how the app was launched. What only this
//! desktop knows is how it was launched, and whether there is a tray at all.

use std::{
    cell::{Cell, RefCell},
    ops::ControlFlow,
    path::Path,
    rc::Rc,
    time::Duration,
};

use adw::prelude::*;
use gtk::{gio, glib};
use nw_core::{Command, Setting, View};

use crate::{
    APP_ID,
    autostart::AT_LOGIN,
    autotype::AutoType,
    away::Away,
    offers,
    shell::Shell,
    tray::{Tray, TrayAction},
    typing::{self, Desktop},
    ui,
    unlock_prompt::UnlockPrompt,
    window, words,
};

/// The argument `nw` launches the app with when the browser extension asks for a locked vault
/// to be opened.
const UNLOCK_FOR_BROWSER: &str = "unlock-for-browser";

/// The argument that starts Auto-Type for the window that has the keyboard. On desktops that
/// do not let an app listen for a shortcut, the person binds a key to the app with this.
pub const TYPE: &str = "type";

/// How this process was launched, which only it knows.
#[derive(Default)]
struct Launch {
    /// By the session when the person logged in, and not by the person.
    at_login: Cell<bool>,
    /// By `nw`, for the browser extension.
    for_browser: Cell<bool>,
    /// To type a login into the window that has the keyboard.
    to_type: Cell<bool>,
}

/// What runs while the app does: the core, the window, and what keeps the app within reach
/// while the window is closed.
pub struct Running {
    application: glib::WeakRef<adw::Application>,
    shell: Rc<Shell>,
    window: RefCell<Rc<window::MainWindow>>,
    /// The app's icon in the system tray, where there is a session bus to offer it on.
    tray: Option<Rc<Tray>>,
    /// The small window that unlocks the vault for the browser extension.
    prompt: Rc<UnlockPrompt>,
    /// The offer of a verification code that a notification is up for.
    noted_code: Cell<Option<u64>>,
    /// The offer to save a login that a notification is up for, with what it said of it.
    noted_save: RefCell<Option<(u64, bool, Option<String>)>>,
    /// Auto-Type, on a desktop that allows it.
    typist: RefCell<Option<Rc<AutoType>>>,
    /// Set once the app has been asked to quit by its window being closed.
    ended: Cell<bool>,
    _away: Option<Away>,
}

/// How long a tray is given to appear when the app starts with the session, which is when
/// the desktop's panel is starting too.
pub const TRAY_APPEARS_WITHIN: Duration = Duration::from_secs(5);

/// Runs the app until it quits, and returns what the process exits with.
pub fn run() -> glib::ExitCode {
    // What desktops call the app where they name it themselves, as over a notification.
    glib::set_application_name("NativeWarden");
    let application = adw::Application::builder().application_id(APP_ID).build();
    application.add_main_option(
        UNLOCK_FOR_BROWSER,
        glib::Char::from(0),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        "Unlock the vault for the browser extension",
        None,
    );
    application.add_main_option(
        AT_LOGIN,
        glib::Char::from(0),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        "Start as when logging in: without a window if the app is kept in the system tray",
        None,
    );
    application.add_main_option(
        TYPE,
        glib::Char::from(0),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        "Type a login into the window that has the keyboard",
        None,
    );
    let launch = Rc::new(Launch::default());
    application.connect_handle_local_options({
        let launch = launch.clone();
        move |application, options| {
            launch.at_login.set(options.contains(AT_LOGIN));
            launch.for_browser.set(options.contains(UNLOCK_FOR_BROWSER));
            launch.to_type.set(options.contains(TYPE));
            // The app that is already running is the one with the vault. It is asked to
            // type, and is not brought forward: the keyboard stays where the person is.
            if launch.to_type.get()
                && application.register(gio::Cancellable::NONE).is_ok()
                && application.is_remote()
            {
                application.activate_action("type", None);
                if let Some(bus) = application.dbus_connection() {
                    let _ = bus.flush_sync(gio::Cancellable::NONE);
                }
                return ControlFlow::Break(glib::ExitCode::SUCCESS);
            }
            ControlFlow::Continue(())
        }
    });
    let running: Rc<RefCell<Option<Rc<Running>>>> = Rc::default();
    application.connect_startup(|application| {
        ui::load_style();
        for (action, keys) in window::SHORTCUTS {
            application.set_accels_for_action(action, keys);
        }
        let quit = gio::SimpleAction::new("quit", None);
        quit.connect_activate({
            let application = application.downgrade();
            move |_, _| {
                if let Some(application) = application.upgrade() {
                    application.quit();
                }
            }
        });
        application.add_action(&quit);
        application.set_accels_for_action("app.quit", &["<Control>q"]);
    });
    application.connect_activate({
        let running = running.clone();
        move |application| {
            // A second launch lands here in the first instance, which comes forward.
            let started = running.borrow().clone();
            if let Some(started) = started {
                started.show_window();
                return;
            }
            match Running::start(application, None) {
                Ok(started) => {
                    started.set_desktop(typing::connect());
                    // Started to type, the app stays out of the way if there is something
                    // to type. An app that was not running has nobody logged in or a locked
                    // vault; where the core starts no request, the app opens as usual.
                    if !(launch.to_type.get() && started.type_now()) {
                        started.open(launch.at_login.get(), launch.for_browser.get());
                    }
                    running.replace(Some(started));
                }
                Err(reason) => say_it_cannot_start(application, &reason),
            }
        }
    });
    application.connect_shutdown(move |_| {
        if let Some(started) = running.take() {
            // A copied secret does not outlive the app that would have cleared it.
            started.shell.clipboard.clear();
        }
    });
    application.run()
}

impl Running {
    /// Starts the core on the profile in `data_dir`, or on the default one when `None`,
    /// serving `nw`, the browser extension, and `ssh` from this process, and builds the window
    /// without showing it yet. Tests name a profile of their own.
    pub fn start(
        application: &adw::Application,
        data_dir: Option<&Path>,
    ) -> Result<Rc<Self>, String> {
        let shell = Shell::start(data_dir, true)?;
        // The app asks for the master password in a window of its own when the browser
        // extension wants the vault opened.
        shell.set_unlocks_for_browser(true);
        let main = window::MainWindow::new(Some(application), &shell);
        let running = Rc::new_cyclic(|weak: &std::rc::Weak<Self>| Self {
            application: application.downgrade(),
            // Only the person's own profile locks when they step away from the computer.
            _away: data_dir.is_none().then(|| Away::watch(shell.app())),
            prompt: UnlockPrompt::new(&shell, Some(application)),
            tray: Tray::new({
                let weak = weak.clone();
                move |action| {
                    if let Some(running) = weak.upgrade() {
                        running.tray_asked(action);
                    }
                }
            }),
            window: RefCell::new(main),
            noted_code: Cell::new(None),
            noted_save: RefCell::default(),
            typist: RefCell::default(),
            ended: Cell::new(false),
            shell,
        });
        running.add_actions(application);
        running.follow_window();
        running.shell.follow({
            let weak = Rc::downgrade(&running);
            move |view| {
                if let Some(running) = weak.upgrade() {
                    running.render(view);
                }
            }
        });
        running.render(&running.shell.view());
        Ok(running)
    }

    /// Shows what the launch calls for: the window, the prompt for the browser extension, or
    /// nothing but the tray icon. `at_login` says the session launched the app when the
    /// person logged in, and `for_browser` that `nw` did for the browser extension.
    pub fn open(self: &Rc<Self>, at_login: bool, for_browser: bool) {
        let app = self.shell.app();
        // Launched for the browser extension, the app asks for the master password in its
        // small window, if the core says that is what the extension is waiting for.
        if for_browser && app.unlock_for_browser() {
            return;
        }
        // Launched at login, the app stays out of the way if it is kept in the tray. That
        // is the core's rule; how it was launched is all it needs to be told.
        if app.starts_quietly(!at_login) {
            // The rule is there so that the app can be reached by its icon. On a desktop
            // that turns out to have no tray, the window opens after all.
            if !self.has_tray() {
                let weak = Rc::downgrade(self);
                glib::timeout_add_local_once(TRAY_APPEARS_WITHIN, move || {
                    if let Some(running) = weak.upgrade()
                        && !running.has_tray()
                        && !running.has_ended()
                    {
                        running.show_window();
                    }
                });
            }
            return;
        }
        self.show_window();
    }

    /// Whether the desktop has a tray for the app's icon right now.
    fn has_tray(&self) -> bool {
        self.tray.as_ref().is_some_and(|tray| tray.has_tray())
    }

    /// Brings the window to the person.
    pub fn show_window(&self) {
        // Coming back to the app is not going to the window a login was to be typed into.
        let typist = self.typist.borrow().clone();
        if typist.is_some_and(|typist| typist.waits_for_a_window()) {
            self.shell.app().typing_cancel();
        }
        self.window.borrow().window.present();
    }

    /// Sets Auto-Type up on `desktop`, the display server as far as it allows Auto-Type, and
    /// tells the core whether this app types into other apps at all. The app finds the
    /// desktop it runs on; tests hand in one of their own.
    pub fn set_desktop(self: &Rc<Self>, desktop: Option<Rc<dyn Desktop>>) {
        self.shell.set_types_into_apps(desktop.is_some());
        self.shell.desktop.replace(desktop.clone());
        let typist = desktop.map(|desktop| {
            let typist = AutoType::new(&self.shell, self.application.upgrade().as_ref(), desktop);
            let running = Rc::downgrade(self);
            typist.on_step_aside(move |aside| {
                if let Some(running) = running.upgrade() {
                    running.window.borrow().window.set_visible(!aside);
                }
            });
            let starting = Rc::downgrade(&typist);
            self.shell.on_type_selected(move || {
                if let Some(typist) = starting.upgrade() {
                    typist.start_selected();
                }
            });
            typist
        });
        self.typist.replace(typist);
        self.shell.changed();
    }

    /// Auto-Type, on a desktop that allows it.
    pub fn typist(&self) -> Option<Rc<AutoType>> {
        self.typist.borrow().clone()
    }

    /// Starts Auto-Type for the window that has the keyboard, as its shortcut does. Returns
    /// whether a request was started.
    pub fn type_now(&self) -> bool {
        let typist = self.typist.borrow().clone();
        typist.is_some_and(|typist| typist.start())
    }

    /// The core as the app's windows see it.
    pub fn shell(&self) -> &Rc<Shell> {
        &self.shell
    }

    /// The main window as it is now; choosing another title bar replaces it.
    pub fn window(&self) -> Rc<window::MainWindow> {
        self.window.borrow().clone()
    }

    /// The small window that unlocks the vault for the browser extension.
    pub fn prompt(&self) -> &Rc<UnlockPrompt> {
        &self.prompt
    }

    /// Whether closing the window has ended the app, as it does where there is no tray.
    pub fn has_ended(&self) -> bool {
        self.ended.get()
    }

    fn tray_asked(&self, action: TrayAction) {
        match action {
            TrayAction::Open => self.show_window(),
            TrayAction::Lock => self.shell.app().lock(),
            TrayAction::Quit => {
                if let Some(application) = self.application.upgrade() {
                    application.quit();
                }
            }
        }
    }

    /// Whether the app is kept in the system tray: the core's setting says to, and there is
    /// a tray to keep it in. Without one, an app with no window would be out of reach.
    fn stays_in_tray(&self) -> bool {
        let wanted = self.shell.app().setting(Setting::StatusIcon).0 != 0;
        wanted && self.has_tray()
    }

    /// Follows what the core says that is not the window's to show.
    fn render(&self, view: &View) {
        if let Some(tray) = &self.tray {
            tray.set_shown(self.shell.app().setting(Setting::StatusIcon).0 != 0);
            tray.set_can_lock(view.can.has(Command::Lock));
            self.shell.has_tray.set(tray.has_tray());
        }
        self.prompt.render(view);
        self.note_offers(view);
    }

    /// Adds the actions the buttons of the app's notifications do. A notification's button
    /// can only name an action of the application's, and says which offer it is about.
    fn add_actions(self: &Rc<Self>, application: &adw::Application) {
        let offer = Some(glib::VariantTy::UINT64);
        let weak = Rc::downgrade(self);
        let add = |name: &str, takes, run: fn(&Rc<Running>, Option<u64>)| {
            let action = gio::SimpleAction::new(name, takes);
            let weak = weak.clone();
            action.connect_activate(move |_, offer| {
                if let Some(running) = weak.upgrade() {
                    run(&running, offer.and_then(|offer| offer.get::<u64>()));
                }
            });
            application.add_action(&action);
        };
        add("offer-show", None, |running, _| running.show_window());
        add("type", None, |running, _| {
            running.type_now();
        });
        add("offer-copy-code", offer, |running, offer| {
            // The offer may have lapsed since its notification went up.
            if offer == running.shell.view().code.as_ref().map(|code| code.offer) {
                running.window().copy_offered_code();
            }
        });
        add("offer-type-code", offer, |running, offer| {
            let typist = running.typist.borrow().clone();
            if let (Some(typist), Some(offer)) = (typist, offer) {
                typist.use_code(offer, nw_core::CodeUse::Type);
            }
        });
        add("offer-save", offer, |running, offer| {
            if let Some(offer) = offer {
                running.shell.app().save_typed(offer, None);
            }
        });
        add("offer-never", offer, |running, offer| {
            if let Some(offer) = offer {
                running.shell.app().never_save_typed(offer);
            }
        });
        add("offer-edit", offer, |running, offer| {
            if let Some(offer) = offer
                && running.shell.app().edit_typed(offer)
            {
                running.show_window();
            }
        });
    }

    /// Puts up a notification for what the core newly offers, and takes it down again once
    /// the offer is over. The person is in their browser when an offer is made, so the app's
    /// window is not where they would see it.
    fn note_offers(&self, view: &View) {
        let Some(application) = self.application.upgrade() else {
            return;
        };
        let in_front = self.window.borrow().is_in_front();

        let code = view.code.as_ref();
        if self.noted_code.replace(code.map(|code| code.offer)) != code.map(|code| code.offer) {
            application.withdraw_notification("code-offer");
            if let Some(code) = code.filter(|_| !in_front) {
                // The code itself is never in the notification, which a desktop may keep.
                let notice =
                    gio::Notification::new(&format!("Verification code for {}", code.login));
                notice.set_body(Some("The login you just filled has a verification code."));
                notice.add_button_with_target_value(
                    "Copy Code",
                    "app.offer-copy-code",
                    Some(&code.offer.to_variant()),
                );
                // The core says whether Auto-Type is on, and it is only on where the app
                // can type into the browser.
                if code.types && self.typist.borrow().is_some() {
                    notice.add_button_with_target_value(
                        "Type Code",
                        "app.offer-type-code",
                        Some(&code.offer.to_variant()),
                    );
                }
                notice.set_default_action("app.offer-show");
                application.send_notification(Some("code-offer"), &notice);
            }
        }

        let save = view.save.as_ref();
        let problem = save
            .and_then(|save| save.problem.as_ref())
            .map(words::problem_text);
        let said = save.map(|save| (save.offer, save.asks_password, problem.clone()));
        if *self.noted_save.borrow() == said {
            return;
        }
        self.noted_save.replace(said);
        application.withdraw_notification("save-offer");
        let Some(save) = save.filter(|_| !in_front) else {
            return;
        };
        let (asks, does) = offers::save_words(save);
        let notice = gio::Notification::new(asks);
        let mut body = offers::save_about(save);
        if let Some(problem) = &problem {
            body = format!("{body}\n{problem}");
        }
        let offer = save.offer.to_variant();
        if save.asks_password {
            // A notification cannot ask for the master password; the window does.
            body = format!("{body}\nOpen NativeWarden to enter your master password.");
        } else {
            notice.add_button_with_target_value(does, "app.offer-save", Some(&offer));
        }
        if save.can_never {
            notice.add_button_with_target_value(
                "Never for This Site",
                "app.offer-never",
                Some(&offer),
            );
        }
        if save.can_edit {
            notice.add_button_with_target_value("Edit…", "app.offer-edit", Some(&offer));
        }
        notice.set_body(Some(&body));
        notice.set_default_action("app.offer-show");
        application.send_notification(Some("save-offer"), &notice);
    }

    /// Has the window ask this, when it is closed, whether the app stays, and has it replaced
    /// by one with the other title bar when the person chooses that.
    fn follow_window(self: &Rc<Self>) {
        let main = self.window.borrow().clone();
        let weak = Rc::downgrade(self);
        main.on_close({
            let weak = weak.clone();
            move || {
                let Some(running) = weak.upgrade() else {
                    return false;
                };
                if running.stays_in_tray() {
                    return true;
                }
                // With no tray to be found in, closing the window ends the app. Its other
                // windows, which only show when something asks for them, would otherwise
                // keep it running where nobody can reach it.
                running.ended.set(true);
                if let Some(application) = running.application.upgrade() {
                    // Once the window has closed, which is under way.
                    glib::idle_add_local_once(move || application.quit());
                }
                false
            }
        });
        main.on_title_bar_changed(move || {
            let Some(running) = weak.upgrade() else {
                return;
            };
            let Some(application) = running.application.upgrade() else {
                return;
            };
            // Everything a window shows comes from the core, so a new one picks up where
            // the old one was. The new one opens before the old one closes, so the app is
            // never without a window, which would end it.
            let replacement = window::MainWindow::new(Some(&application), &running.shell);
            replacement.window.present();
            let old = running.window.replace(replacement);
            old.window.destroy();
            running.follow_window();
        });
    }
}

/// Says why the app cannot start, and quits once that has been read.
fn say_it_cannot_start(application: &adw::Application, reason: &str) {
    eprintln!("NativeWarden cannot start: {reason}");
    let dialog = adw::AlertDialog::new(Some("NativeWarden Cannot Start"), Some(reason));
    dialog.add_responses(&[("quit", "Quit")]);
    dialog.set_close_response("quit");
    // Nothing else keeps the app running while the dialog is open.
    let hold = RefCell::new(Some(application.hold()));
    dialog.connect_response(None, move |_, _| drop(hold.take()));
    dialog.present(None::<&gtk::Widget>);
}
