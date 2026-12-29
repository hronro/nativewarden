//! The app's main window.
//!
//! The window shows the screen the core says to show (logging in, unlocking, or the vault),
//! offers the core's commands as actions, enabled exactly while the core says they are, and
//! opens the dialogs for what the core asks. It is built for one kind of title bar and can be
//! thrown away and built again at any time, since everything it shows comes from the core.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use gtk::{gio, glib};
use nw_core::{Command, Problem, Scope, Screen, SendKind, StatusLine, View, Wanted, item_kinds};

use crate::{
    APP_ID,
    asks::{self, Asks},
    chrome::Chrome,
    generator::Generator,
    login::LoginPage,
    offers::OfferBar,
    settings::Settings,
    shell::{Following, Shell},
    ui::{self, weakly},
    unlock::UnlockPage,
    vault::{VaultPage, kind_word},
};

/// The main window and everything in it.
pub struct MainWindow {
    /// The window itself: libadwaita's where the app draws the title bar, GTK's plain one
    /// where the window manager does.
    pub window: gtk::ApplicationWindow,
    shell: Rc<Shell>,
    /// Whose title bar the window was built with.
    pub chrome: Chrome,
    /// Where a problem is said over whichever pane is in front.
    toasts: adw::ToastOverlay,
    /// The problem last said there, to say each one once.
    said: RefCell<Option<Problem>>,
    /// What the core offers after the browser extension filled a login or saw one typed.
    offers: Rc<OfferBar>,
    /// Shows one of the three screens.
    screens: gtk::Stack,
    login: Rc<LoginPage>,
    unlock: Rc<UnlockPage>,
    vault: Rc<VaultPage>,
    asks: Rc<Asks>,
    /// Preferences, while they are open.
    settings: RefCell<Option<Rc<Settings>>>,
    /// The password generator, while it is open.
    generator: RefCell<Option<Rc<Generator>>>,
    /// The actions that stand for one of the core's commands, to be enabled with it.
    commands: RefCell<Vec<(Command, gio::SimpleAction)>>,
    /// The actions that are enabled while an editor is open, or while something can be let
    /// go of with Escape.
    cancel_edit: gio::SimpleAction,
    back: gio::SimpleAction,
    /// The screen shown, to notice when it changes.
    screen: Cell<Option<Screen>>,
    /// Called when the person has chosen another title bar, which takes a new window.
    on_title_bar_changed: RefCell<Option<Rc<dyn Fn()>>>,
    /// Asked when the person closes the window: whether the app stays running without it.
    stays_without_window: RefCell<Option<Rc<dyn Fn() -> bool>>>,
    /// By which the window follows the core's view, until it is dropped.
    following: Cell<Option<Following>>,
}

impl MainWindow {
    /// Builds the window for `shell` with the title bar the person prefers, and shows in it
    /// what the core has now. `application` is left out by tests that only need the window.
    pub fn new(application: Option<&adw::Application>, shell: &Rc<Shell>) -> Rc<Self> {
        let chrome = Chrome::of(shell.preferences.title_bar());
        let toasts = adw::ToastOverlay::new();
        let screens = gtk::Stack::new();
        screens.set_transition_type(gtk::StackTransitionType::Crossfade);
        screens.set_vexpand(true);
        // What the core offers for the browser is shown above whichever screen is up.
        let offers = OfferBar::new(shell, &toasts);
        let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
        column.append(&offers.root);
        column.append(&screens);
        toasts.set_child(Some(&column));
        // Narrowing the window folds the vault's panes, which needs a size to measure.
        let bin = adw::BreakpointBin::new();
        bin.set_size_request(360, 294);
        bin.set_child(Some(&toasts));

        let window: gtk::ApplicationWindow = match chrome {
            Chrome::HeaderBar => {
                let window = adw::ApplicationWindow::builder().build();
                window.set_content(Some(&bin));
                window.upcast()
            }
            // A window without a title bar of its own is what the window manager decorates.
            Chrome::WindowManager => {
                let window = gtk::ApplicationWindow::builder().build();
                window.set_child(Some(&bin));
                window
            }
        };
        if let Some(application) = application {
            window.set_application(Some(application));
        }
        window.set_title(Some("NativeWarden"));
        window.set_icon_name(Some(APP_ID));
        let (width, height) = shell.preferences.window_size().unwrap_or((1080, 680));
        window.set_default_size(width, height);
        if shell.preferences.window_is_maximized() {
            window.maximize();
        }

        let about_only = gio::Menu::new();
        about_only.append(Some("Password Generator"), Some("win.generator"));
        // While logged out these are for the proxy only, which logging in may take.
        about_only.append(Some("Preferences"), Some("win.preferences"));
        about_only.append(Some("About NativeWarden"), Some("win.about"));
        let login = LoginPage::new(shell, chrome, &menu_button(&about_only));
        let unlock = UnlockPage::new(shell, chrome, &menu_button(&about_only));
        let vault = VaultPage::new(shell, chrome, &menu_button(&vault_menu()), &toasts);
        vault.adapt(&bin);
        screens.add_named(&login.root, Some("login"));
        screens.add_named(&unlock.root, Some("unlock"));
        screens.add_named(&vault.root, Some("vault"));

        let main = Rc::new(Self {
            asks: Asks::new(shell, &window),
            cancel_edit: gio::SimpleAction::new("cancel-edit", None),
            back: gio::SimpleAction::new("back", None),
            window,
            shell: shell.clone(),
            chrome,
            toasts,
            said: RefCell::default(),
            offers,
            screens,
            login,
            unlock,
            vault,
            settings: RefCell::default(),
            generator: RefCell::default(),
            commands: RefCell::default(),
            screen: Cell::new(None),
            on_title_bar_changed: RefCell::default(),
            stays_without_window: RefCell::default(),
            following: Cell::new(None),
        });
        main.add_actions();
        main.connect();
        main.offers
            .on_forward(weakly!(&main => move |me| me.window.present()));
        main.following.set(Some(
            shell.follow(weakly!(&main => move |me, view| me.render(view))),
        ));
        main.render(&shell.view());
        main
    }

    /// Has `changed` called once the person has chosen another title bar in Preferences.
    pub fn on_title_bar_changed(&self, changed: impl Fn() + 'static) {
        self.on_title_bar_changed.replace(Some(Rc::new(changed)));
    }

    /// Whether the person is looking at the window: it is on screen and has the keyboard.
    /// A window that was closed to the tray is neither, whatever it last heard about the
    /// keyboard, which older versions of GTK leave as it was.
    pub fn is_in_front(&self) -> bool {
        self.window.is_visible() && self.window.is_active()
    }

    /// Has `stays` asked when the person closes the window. Where it says yes, the window
    /// goes out of sight and the app keeps running; otherwise closing the window is closing
    /// the app.
    pub fn on_close(&self, stays: impl Fn() -> bool + 'static) {
        self.stays_without_window.replace(Some(Rc::new(stays)));
    }

    fn connect(self: &Rc<Self>) {
        // Escape lets go of what is in front, but only when nothing inside the window had a
        // use for the key first: a menu, a list of choices, or a dialog closes on it, and
        // must not take the editor or the selection with it. So this listens after them,
        // not before as the application's shortcuts do.
        let escape = gtk::ShortcutController::new();
        escape.add_shortcut(gtk::Shortcut::new(
            Some(gtk::KeyvalTrigger::new(
                gtk::gdk::Key::Escape,
                gtk::gdk::ModifierType::empty(),
            )),
            Some(gtk::NamedAction::new("win.back")),
        ));
        self.window.add_controller(escape);
        // Coming back to the window is when the core may offer to unlock.
        self.window
            .connect_is_active_notify(weakly!(self => move |me, window| {
                if window.is_active() {
                    me.shell.app().note_present();
                }
            }));
        self.window.connect_close_request(
            weakly!(self, else glib::Propagation::Proceed => move |me, window| {
                let (width, height) = window.default_size();
                me.shell
                    .preferences
                    .set_window(width, height, window.is_maximized());
                let stays = me.stays_without_window.borrow().clone();
                if stays.is_some_and(|stays| stays()) {
                    window.set_visible(false);
                    return glib::Propagation::Stop;
                }
                glib::Propagation::Proceed
            }),
        );
    }

    /// Adds an action that stands for `command`: it is enabled while the core says the
    /// command is.
    fn command(self: &Rc<Self>, command: Command, name: &str, run: impl Fn(&Rc<Self>) + 'static) {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(weakly!(self => move |me, _, _| run(&me)));
        self.window.add_action(&action);
        self.commands.borrow_mut().push((command, action));
    }

    fn add_actions(self: &Rc<Self>) {
        use Command::*;
        self.command(Sync, "sync", |me| me.shell.app().sync());
        self.command(Lock, "lock", |me| me.shell.app().lock());
        self.command(LogOut, "log-out", |me| me.shell.app().logout());
        self.command(Find, "find", |me| me.vault.find());
        self.command(NewFolder, "new-folder", |me| me.name_folder(false));
        self.command(RenameFolder, "rename-folder", |me| me.name_folder(true));
        self.command(DeleteFolder, "delete-folder", |me| {
            if let Scope::Folder(name) = &me.shell.view().scope {
                me.shell.app().delete_folder(name);
            }
        });
        self.command(Edit, "edit", |me| me.vault.detail.want(Wanted::Editor));
        self.command(Save, "save", |me| me.shell.app().save());
        self.command(ToggleFavorite, "favorite", |me| {
            if let Some(detail) = &me.shell.view().detail {
                me.shell.app().set_favorite(!detail.favorite);
            }
        });
        self.command(AttachFile, "attach", |me| me.vault.detail.attach());
        self.command(MoveToTrash, "trash", |me| {
            me.vault.detail.want(Wanted::Trash)
        });
        self.command(Restore, "restore", |me| me.shell.app().restore_selected());
        self.command(Delete, "delete", |me| me.vault.detail.want(Wanted::Delete));
        for (command, name) in [
            (CopyUsername, "copy-username"),
            (CopyPassword, "copy-password"),
            (CopyCode, "copy-code"),
            (CopySendLink, "copy-send-link"),
        ] {
            self.command(command, name, move |me| me.vault.detail.copy_for(command));
        }
        self.command(RemoveSendPassword, "remove-send-password", |me| {
            me.shell.app().remove_send_password();
        });
        self.command(SetUpSsh, "ssh-setup", |me| me.show_ssh_setup());
        self.command(TypeIntoApp, "type-into-app", |me| {
            me.vault.detail.want(Wanted::TypeIntoApp);
        });
        self.command(ChangeProxy, "preferences", |me| me.open_settings());
        self.command(ChangeProxy, "proxy-settings", |me| {
            me.open_settings();
            if let Some(settings) = &*me.settings.borrow() {
                settings.show_proxy();
            }
        });
        // The buttons beside each attachment say which attachment they mean themselves.
        // These two actions only make them unavailable while the core's commands are.
        self.command(SaveAttachment, "save-attachments", |_| {});
        self.command(RemoveAttachment, "remove-attachments", |_| {});

        let new_item = gio::SimpleAction::new("new-item", Some(glib::VariantTy::STRING));
        new_item.connect_activate(weakly!(self => move |me, _, kind| {
            let word = kind.and_then(|kind| kind.str().map(str::to_owned));
            let kind = item_kinds()
                .iter()
                .find(|kind| Some(kind_word(**kind)) == word.as_deref());
            if let Some(kind) = kind {
                me.shell.app().new_item(*kind);
            }
        }));
        self.window.add_action(&new_item);
        self.commands.borrow_mut().push((NewItem, new_item));

        let new_send = gio::SimpleAction::new("new-send", Some(glib::VariantTy::STRING));
        new_send.connect_activate(weakly!(self => move |me, _, kind| {
            match kind.and_then(|kind| kind.str().map(str::to_owned)).as_deref() {
                Some("text") => me.shell.app().new_send(SendKind::Text),
                Some("file") => me.shell.app().new_send(SendKind::File),
                _ => {}
            }
        }));
        self.window.add_action(&new_send);
        self.commands.borrow_mut().push((NewSend, new_send));

        self.cancel_edit
            .connect_activate(weakly!(self => move |me, _, _| me.shell.app().cancel_edit()));
        self.window.add_action(&self.cancel_edit);
        // Escape lets go of whatever is in front: the editor, or else the selected item.
        self.back.connect_activate(weakly!(self => move |me, _, _| {
            if me.shell.view().editing.is_some() {
                me.shell.app().cancel_edit();
            } else {
                me.shell.app().select(None);
            }
        }));
        self.window.add_action(&self.back);

        // A password can be made whatever state the vault is in.
        let generator = gio::SimpleAction::new("generator", None);
        generator.connect_activate(weakly!(self => move |me, _, _| me.open_generator()));
        self.window.add_action(&generator);

        let about = gio::SimpleAction::new("about", None);
        about.connect_activate(weakly!(self => move |me, _, _| me.show_about()));
        self.window.add_action(&about);
    }

    /// Shows what the core has now: the screen, the commands, and what it asks.
    pub fn render(self: &Rc<Self>, view: &View) {
        if self.screen.replace(Some(view.screen)) != Some(view.screen) {
            let name = match view.screen {
                Screen::LoggedOut => "login",
                Screen::Locked => "unlock",
                Screen::Unlocked => "vault",
            };
            self.screens.set_visible_child_name(name);
            if view.screen == Screen::Unlocked {
                // A window too narrow for the sidebar opens on the list of items, which is
                // what an unlocked vault is opened for; the places are one step back.
                self.vault.root.set_show_content(true);
            }
            // The cursor goes where the person types next, once the screen is in place.
            ui::soon(weakly!(self => move |me| match me.screen.get() {
                Some(Screen::LoggedOut) => me.login.focus(),
                Some(Screen::Locked) => me.unlock.focus(),
                Some(Screen::Unlocked) | None => {}
            }));
        }
        self.login.render(view);
        self.unlock.render(view);
        // A locked vault has nothing in its view, which is what empties this screen.
        self.vault.render(view);

        for (command, action) in self.commands.borrow().iter() {
            action.set_enabled(view.can.has(*command));
        }
        let editing = view.editing.is_some();
        self.cancel_edit.set_enabled(editing);
        self.back
            .set_enabled(editing || view.can.has(Command::Deselect));

        self.offers.render(view);
        self.say_problem(view);
        self.asks.render(view);
        let settings = self.settings.borrow().clone();
        if let Some(settings) = settings {
            settings.render(view);
        }
        let generator = self.generator.borrow().clone();
        if let Some(generator) = generator {
            generator.render(view);
        }
        // What waited for the master password is done now that it was given.
        if let Some(granted) = self.shell.app().take_granted() {
            self.vault.detail.perform(granted);
        }
    }

    /// Says a new problem of the unlocked vault over the window. It also stays in the list's
    /// status line until the next command, but the list is out of sight while a narrow
    /// window shows an item. The login screen, the lock screen, and the editor say their
    /// problems in place.
    fn say_problem(&self, view: &View) {
        let problem = view
            .problem
            .as_ref()
            .filter(|_| view.screen == Screen::Unlocked && view.status == StatusLine::Problem);
        if *self.said.borrow() == problem.cloned() {
            return;
        }
        self.said.replace(problem.cloned());
        if let Some(problem) = problem {
            let toast = adw::Toast::new("");
            // A problem may quote what a server said, which is text and not markup.
            toast.set_use_markup(false);
            toast.set_title(&crate::words::problem_line(problem));
            toast.set_timeout(8);
            if view.offers.has(Command::ChangeProxy) {
                toast.set_button_label(Some("Proxy Settings…"));
                toast.set_action_name(Some("win.proxy-settings"));
            }
            self.toasts.add_toast(toast);
        }
    }

    /// Copies the verification code the core offers, as its notification's button asks.
    ///
    /// A Wayland app may only put something on the clipboard while one of its windows has
    /// the keyboard, so there the window comes forward first and the code is copied once it
    /// has. Elsewhere the code is copied where the person is.
    pub fn copy_offered_code(self: &Rc<Self>) {
        let needs_the_keyboard =
            gtk::gdk::Display::default().is_some_and(|display| display.backend().is_wayland());
        if !needs_the_keyboard || self.is_in_front() {
            return self.offers.copy_code();
        }
        // The window asks for the keyboard and copies once it has it. A compositor that does
        // not hand the keyboard over leaves the code where it was, in the bar, with its own
        // button.
        self.window.present();
        let began = std::time::Instant::now();
        glib::timeout_add_local(
            std::time::Duration::from_millis(50),
            weakly!(self, else glib::ControlFlow::Break => move |me| {
                if me.is_in_front() {
                    me.offers.copy_code();
                    return glib::ControlFlow::Break;
                }
                if began.elapsed() < std::time::Duration::from_secs(3) {
                    glib::ControlFlow::Continue
                } else {
                    glib::ControlFlow::Break
                }
            }),
        );
    }

    /// Asks for the name of a new folder, or for another name for the one being shown.
    fn name_folder(self: &Rc<Self>, rename: bool) {
        let current = match (&self.shell.view().scope, rename) {
            (Scope::Folder(name), true) => Some(name.clone()),
            (_, true) => return,
            (_, false) => None,
        };
        let app = self.shell.app().clone();
        let was = current.clone();
        asks::ask_folder_name(&self.window, current.as_deref(), move |name| match &was {
            Some(was) => app.rename_folder(was, name),
            None => app.create_folder(name),
        });
    }

    fn show_ssh_setup(self: &Rc<Self>) {
        let Some(item) = self
            .shell
            .view()
            .detail
            .as_ref()
            .map(|detail| detail.id.clone())
        else {
            return;
        };
        if let Ok(setup) = self.shell.app().ssh_host_setup(&item) {
            asks::show_ssh_host_setup(&self.window, &self.shell, setup);
        }
    }

    /// Opens Preferences, or brings them forward if they are open.
    pub fn open_settings(self: &Rc<Self>) {
        if self.settings.borrow().is_some() {
            return;
        }
        let settings = Settings::new(&self.shell);
        settings
            .dialog
            .connect_closed(weakly!(self => move |me, _| {
                let Some(settings) = me.settings.take() else {
                    return;
                };
                if settings.changed_title_bar() {
                    let changed = me.on_title_bar_changed.borrow().clone();
                    if let Some(changed) = changed {
                        // The window is replaced once this dialog is done closing in it.
                        ui::soon(move || changed());
                    }
                }
            }));
        settings.dialog.present(Some(&self.window));
        self.settings.replace(Some(settings));
    }

    /// Opens the password generator, unless it is open.
    pub fn open_generator(self: &Rc<Self>) {
        if self.generator.borrow().is_some() {
            return;
        }
        let generator = Generator::new(&self.shell);
        generator
            .dialog
            .connect_closed(weakly!(self => move |me, _| {
                me.generator.take();
            }));
        generator.dialog.present(Some(&self.window));
        self.generator.replace(Some(generator));
    }

    fn show_about(&self) {
        let about = adw::AboutDialog::builder()
            .application_name("NativeWarden")
            .application_icon(APP_ID)
            .version(nw_core::VERSION)
            .developer_name("The NativeWarden contributors")
            .website("https://github.com/hronro/nativewarden")
            .issue_url("https://github.com/hronro/nativewarden/issues")
            .license_type(gtk::License::Gpl30)
            .comments("An unofficial client for Bitwarden and Vaultwarden.")
            .build();
        about.present(Some(&self.window));
    }
}

impl Drop for MainWindow {
    fn drop(&mut self) {
        if let Some(following) = self.following.take() {
            self.shell.unfollow(following);
        }
    }
}

/// A button that opens `menu`, as at the end of a header bar.
fn menu_button(menu: &gio::Menu) -> gtk::MenuButton {
    gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main Menu")
        .menu_model(menu)
        .primary(true)
        .build()
}

/// The main menu of the vault screen.
fn vault_menu() -> gio::Menu {
    let menu = gio::Menu::new();
    let section = |items: &[(&str, &str)]| {
        let part = gio::Menu::new();
        for (label, action) in items {
            part.append(Some(label), Some(action));
        }
        menu.append_section(None, &part);
    };
    section(&[("Sync", "win.sync"), ("Lock", "win.lock")]);
    section(&[
        ("New Folder…", "win.new-folder"),
        ("Rename Folder…", "win.rename-folder"),
        ("Delete Folder…", "win.delete-folder"),
    ]);
    section(&[
        ("Password Generator", "win.generator"),
        ("Preferences", "win.preferences"),
        ("About NativeWarden", "win.about"),
    ]);
    section(&[("Log Out…", "win.log-out")]);
    menu
}

/// The keys that do the window's actions, for the application to set. They work wherever the
/// cursor is, so none of them is a key that means something else while typing. Escape is not
/// among them: the window listens for it after everything inside it has.
pub const SHORTCUTS: [(&str, &[&str]); 11] = [
    ("win.find", &["<Control>f"]),
    ("win.sync", &["<Control>r", "F5"]),
    ("win.lock", &["<Control>l"]),
    ("win.edit", &["<Control>e"]),
    ("win.save", &["<Control>s"]),
    ("win.preferences", &["<Control>comma"]),
    ("win.generator", &["<Control>g"]),
    ("win.copy-username", &["<Control>b"]),
    ("win.copy-password", &["<Control><Shift>c"]),
    ("win.copy-code", &["<Control>t"]),
    ("win.new-item::login", &["<Control>n"]),
];
