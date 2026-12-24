//! The running core as the app's windows see it: the latest view, and word of each change to it.
//!
//! The core is the only thing the windows show. A command to it returns at once, and what it led
//! to arrives here as a new view, which every part of the window then draws. Nothing in the
//! window keeps a copy of what the core decides.

use std::{
    cell::{Cell, RefCell},
    path::{Path, PathBuf},
    rc::{Rc, Weak},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use gtk::glib;
use nw_agent::ShellHost;
use nw_core::{App, View};

use crate::{clipboard::Clipboard, icons::Favicons, preferences::Preferences, typing::Desktop};

thread_local! {
    /// The shell that word of a change goes to. The core calls from its own threads, which can
    /// only reach the one on the main thread through here.
    static CURRENT: RefCell<Weak<Shell>> = const { RefCell::new(Weak::new()) };
}

/// Whether word of a change is already on its way to the main thread, so that many changes in
/// a row are drawn once.
static CHANGE_IS_COMING: AtomicBool = AtomicBool::new(false);

/// Something that is shown each new view.
type Follower = Rc<dyn Fn(&View)>;

/// What [`Shell::follow`] hands out, to stop following with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Following(u64);

/// The core, started for this app, and what the app's windows share: the latest view, the
/// clipboard, the website icons, and the app's own preferences.
pub struct Shell {
    host: ShellHost,
    view: RefCell<Arc<View>>,
    followers: RefCell<Vec<(Following, Follower)>>,
    /// The number the next follower goes by.
    next_follower: Cell<u64>,
    /// Where copied values go, and when they are cleared.
    pub clipboard: Clipboard,
    /// The website icons fetched so far, as pictures.
    pub favicons: Favicons,
    /// What this app remembers for itself, such as which title bar its window has.
    pub preferences: Preferences,
    /// Whether the desktop has a system tray to keep the app's icon in, as the application
    /// finds out. Preferences says so beside the setting that needs one.
    pub has_tray: Cell<bool>,
    /// The display server as Auto-Type uses it, where it is one that allows Auto-Type.
    /// Preferences shows the settings for it only then.
    pub desktop: RefCell<Option<Rc<dyn Desktop>>>,
    /// Types the selected login into another app, once the application has set that up.
    type_selected: RefCell<Option<Rc<dyn Fn()>>>,
}

impl Shell {
    /// Starts the core on the profile in `data_dir`, or on the default one when `None`. With
    /// `host_agent`, the app also serves `nw`, the browser extension, and `ssh`.
    ///
    /// Must be called on the main thread, which is where every change is then reported.
    pub fn start(data_dir: Option<&Path>, host_agent: bool) -> Result<Rc<Self>, String> {
        let host = ShellHost::start(data_dir, host_agent, || {
            // The core may call from any thread, and in the middle of a command the window
            // just sent. Either way the change is drawn later, from the main loop, and never
            // from inside whatever the window is doing.
            if !CHANGE_IS_COMING.swap(true, Ordering::SeqCst) {
                glib::timeout_add_once(Duration::ZERO, || {
                    CHANGE_IS_COMING.store(false, Ordering::SeqCst);
                    let shell = CURRENT.with(|current| current.borrow().upgrade());
                    if let Some(shell) = shell {
                        shell.changed();
                    }
                });
            }
        })?;
        // This app does not type into other apps yet, so the core keeps Auto-Type off and
        // never offers it.
        host.set_types_into_apps(false);
        let folder = match data_dir {
            Some(dir) => dir.to_owned(),
            None => nw_agent::default_paths()
                .map(|paths| paths.data_dir)
                .unwrap_or_else(|_| PathBuf::from(".")),
        };
        let view = host.app().view();
        let shell = Rc::new(Self {
            host,
            view: RefCell::new(view),
            followers: RefCell::default(),
            next_follower: Cell::new(0),
            clipboard: Clipboard::default(),
            favicons: Favicons::default(),
            preferences: Preferences::open(&folder),
            has_tray: Cell::new(false),
            desktop: RefCell::default(),
            type_selected: RefCell::default(),
        });
        CURRENT.with(|current| *current.borrow_mut() = Rc::downgrade(&shell));
        Ok(shell)
    }

    /// The core's presentation layer: every command goes to it.
    pub fn app(&self) -> &Arc<App> {
        self.host.app()
    }

    /// The latest view.
    pub fn view(&self) -> Arc<View> {
        self.view.borrow().clone()
    }

    /// Has `follower` called with each new view, on the main thread, until it is told to
    /// [`Shell::unfollow`].
    pub fn follow(&self, follower: impl Fn(&View) + 'static) -> Following {
        let following = Following(self.next_follower.get());
        self.next_follower.set(following.0 + 1);
        self.followers
            .borrow_mut()
            .push((following, Rc::new(follower)));
        following
    }

    /// Stops calling a follower, as when the window it draws is closed.
    pub fn unfollow(&self, following: Following) {
        self.followers
            .borrow_mut()
            .retain(|(of, _)| *of != following);
    }

    /// Stops calling everyone who follows.
    pub fn unfollow_all(&self) {
        self.followers.borrow_mut().clear();
    }

    /// Declares that this app asks for the master password in a small window of its own
    /// when the browser extension wants a locked vault opened, so that the core passes such
    /// requests on in the view instead of having the app brought forward.
    pub fn set_unlocks_for_browser(&self, unlocks: bool) {
        self.host.set_unlocks_for_browser(unlocks);
    }

    /// Declares whether this app can type into other apps here, which depends on what the
    /// desktop allows. The core keeps Auto-Type off, and never offers it, where it cannot.
    pub fn set_types_into_apps(&self, types: bool) {
        self.host.set_types_into_apps(types);
    }

    /// Has `start` called to type the selected login into another app.
    pub fn on_type_selected(&self, start: impl Fn() + 'static) {
        self.type_selected.replace(Some(Rc::new(start)));
    }

    /// Types the selected login into another app, which the core has agreed to.
    pub fn type_selected(&self) {
        let start = self.type_selected.borrow().clone();
        if let Some(start) = start {
            start();
        }
    }

    /// Reads the view again and shows it to everyone who follows. The core's own changes lead
    /// here by themselves; this is for a change the core cannot see, such as a preference of
    /// the app's own.
    pub fn changed(&self) {
        let view = self.app().view();
        *self.view.borrow_mut() = view.clone();
        // A follower may add another while it draws, so the list is not held meanwhile.
        let followers: Vec<Follower> = self
            .followers
            .borrow()
            .iter()
            .map(|(_, follower)| follower.clone())
            .collect();
        for follower in followers {
            follower(&view);
        }
    }
}
