//! What the app remembers for itself: which title bar its window has, and how large it was.
//!
//! These are not the core's settings. The core's are the same in every app and are only
//! changed while the vault is unlocked; these are about this desktop's window, are read before
//! anything is unlocked, and hold nothing that needs protecting.

use std::path::{Path, PathBuf};

use gtk::glib;

/// The file the preferences are kept in, inside the profile's folder, so that a profile used
/// for a test or a trial has its own.
const FILE: &str = "linux-app.ini";
const WINDOW: &str = "window";

/// Whose title bar the main window has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TitleBar {
    /// The window manager's where it draws one by default, and the app's own elsewhere.
    #[default]
    Automatic,
    /// The app's own header bar, with the window's buttons in it.
    App,
    /// The window manager's, with the app's controls in a bar below it.
    WindowManager,
}

impl TitleBar {
    /// Every choice, in the order Preferences lists them.
    pub const ALL: [TitleBar; 3] = [TitleBar::Automatic, TitleBar::App, TitleBar::WindowManager];

    /// The word the choice is saved as.
    fn word(self) -> &'static str {
        match self {
            TitleBar::Automatic => "automatic",
            TitleBar::App => "app",
            TitleBar::WindowManager => "window-manager",
        }
    }

    /// What the choice is called in Preferences.
    pub fn label(self) -> &'static str {
        match self {
            TitleBar::Automatic => "Automatic",
            TitleBar::App => "Built-In",
            TitleBar::WindowManager => "Window Manager",
        }
    }
}

/// The app's own preferences, saved as they change.
pub struct Preferences {
    file: PathBuf,
    keys: glib::KeyFile,
}

impl Preferences {
    /// Reads the preferences kept in `folder`. A file that is missing or cannot be read leaves
    /// every preference at its default.
    pub fn open(folder: &Path) -> Self {
        let file = folder.join(FILE);
        let keys = glib::KeyFile::new();
        // Nothing here is needed to start, so a file that cannot be read is started over.
        let _ = keys.load_from_file(&file, glib::KeyFileFlags::NONE);
        Self { file, keys }
    }

    /// Whose title bar the main window has.
    pub fn title_bar(&self) -> TitleBar {
        let word = self.keys.string(WINDOW, "title-bar").ok();
        TitleBar::ALL
            .into_iter()
            .find(|choice| Some(choice.word()) == word.as_deref())
            .unwrap_or_default()
    }

    /// Chooses whose title bar the main window has. The window takes it up when it is next
    /// built.
    pub fn set_title_bar(&self, title_bar: TitleBar) {
        self.keys.set_string(WINDOW, "title-bar", title_bar.word());
        self.save();
    }

    /// The size the main window last had, if it is known and plausible.
    pub fn window_size(&self) -> Option<(i32, i32)> {
        let width = self.keys.integer(WINDOW, "width").ok()?;
        let height = self.keys.integer(WINDOW, "height").ok()?;
        (width >= 360 && height >= 294).then_some((width, height))
    }

    /// Whether the main window was last maximized.
    pub fn window_is_maximized(&self) -> bool {
        self.keys.boolean(WINDOW, "maximized").unwrap_or(false)
    }

    /// Remembers the main window's size for the next time it opens.
    pub fn set_window(&self, width: i32, height: i32, maximized: bool) {
        self.keys.set_integer(WINDOW, "width", width);
        self.keys.set_integer(WINDOW, "height", height);
        self.keys.set_boolean(WINDOW, "maximized", maximized);
        self.save();
    }

    fn save(&self) {
        if let Err(error) = self.keys.save_to_file(&self.file) {
            eprintln!("failed to save the app's preferences: {error}");
        }
    }
}
