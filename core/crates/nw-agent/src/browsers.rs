//! Telling browsers where the command line is.
//!
//! A browser's extension reaches this program by having the browser start the command
//! line, and a browser starts only what it has been told of: see `nw_core::browser`. What
//! a browser is told is a small file that names the program and the extension, and each
//! browser looks for it in a place of its own. On a Mac and on Linux that is a folder among
//! what the browser keeps for its user. On Windows it is a key in the registry, which says
//! where the file is.
//!
//! Whoever holds the vault keeps this in line with the settings, for as long as it runs:
//! see [`keep_browsers_told`]. The command line says what was told with `nw browser`.
//!
//! Only browsers that are there are told. One that has never been run has no folder and no
//! key of its own, and none is made for it: it is told the next time this runs.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use nw_core::{BROWSER_HOST, BrowserKind, Core, Paths, browser_manifest};

use crate::platform;

/// A browser that can be told, and where it looks.
struct Browser {
    /// What it is called.
    name: &'static str,
    kind: BrowserKind,
    /// What is there once the browser has been run: a folder under the person's own, or on
    /// Windows a key of the person's in the registry.
    its_own: &'static str,
    /// Where it looks for what it is told: the folders that the file goes into, or on
    /// Windows the keys.
    looks_in: &'static [&'static str],
}

const fn chromium(
    name: &'static str,
    its_own: &'static str,
    looks_in: &'static [&'static str],
) -> Browser {
    Browser {
        name,
        kind: BrowserKind::Chromium,
        its_own,
        looks_in,
    }
}

/// The browsers that are told on a Mac.
#[cfg(target_os = "macos")]
const BROWSERS: &[Browser] = &[
    chromium(
        "Chrome",
        "Library/Application Support/Google/Chrome",
        &["Library/Application Support/Google/Chrome/NativeMessagingHosts"],
    ),
    chromium(
        "Chromium",
        "Library/Application Support/Chromium",
        &["Library/Application Support/Chromium/NativeMessagingHosts"],
    ),
    chromium(
        "Edge",
        "Library/Application Support/Microsoft Edge",
        &["Library/Application Support/Microsoft Edge/NativeMessagingHosts"],
    ),
    chromium(
        "Brave",
        "Library/Application Support/BraveSoftware/Brave-Browser",
        &["Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"],
    ),
    chromium(
        "Vivaldi",
        "Library/Application Support/Vivaldi",
        &["Library/Application Support/Vivaldi/NativeMessagingHosts"],
    ),
    Browser {
        name: "Firefox",
        kind: BrowserKind::Firefox,
        its_own: "Library/Application Support/Firefox",
        looks_in: &["Library/Application Support/Mozilla/NativeMessagingHosts"],
    },
];

/// The browsers that are told on Linux and the other systems of its kind.
#[cfg(all(unix, not(target_os = "macos")))]
const BROWSERS: &[Browser] = &[
    chromium(
        "Chrome",
        ".config/google-chrome",
        &[".config/google-chrome/NativeMessagingHosts"],
    ),
    chromium(
        "Chromium",
        ".config/chromium",
        &[".config/chromium/NativeMessagingHosts"],
    ),
    chromium(
        "Edge",
        ".config/microsoft-edge",
        &[".config/microsoft-edge/NativeMessagingHosts"],
    ),
    chromium(
        "Brave",
        ".config/BraveSoftware/Brave-Browser",
        &[".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"],
    ),
    chromium(
        "Vivaldi",
        ".config/vivaldi",
        &[".config/vivaldi/NativeMessagingHosts"],
    ),
    Browser {
        name: "Firefox",
        kind: BrowserKind::Firefox,
        its_own: ".mozilla",
        looks_in: &[".mozilla/native-messaging-hosts"],
    },
];

/// The browsers that are told on Windows, by the keys they have under the person's own
/// part of the registry. The browsers that are made from Chromium and are not named here
/// look where Chrome does.
#[cfg(windows)]
const BROWSERS: &[Browser] = &[
    chromium(
        "Chrome",
        r"Software\Google\Chrome",
        &[r"Software\Google\Chrome\NativeMessagingHosts"],
    ),
    chromium(
        "Chromium",
        r"Software\Chromium",
        &[r"Software\Chromium\NativeMessagingHosts"],
    ),
    chromium(
        "Edge",
        r"Software\Microsoft\Edge",
        &[r"Software\Microsoft\Edge\NativeMessagingHosts"],
    ),
    chromium(
        "Brave",
        r"Software\BraveSoftware\Brave-Browser",
        &[r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts"],
    ),
    chromium(
        "Vivaldi",
        r"Software\Vivaldi",
        &[r"Software\Vivaldi\NativeMessagingHosts"],
    ),
    Browser {
        name: "Firefox",
        kind: BrowserKind::Firefox,
        its_own: r"Software\Mozilla",
        looks_in: &[r"Software\Mozilla\NativeMessagingHosts"],
    },
];

/// The command line that a browser is to start, going by where this program is: this
/// program if it is the command line, and otherwise the one that came with it, beside an
/// app or in the folder an app has for it. Nothing where there is none: an app that was
/// built without one, or a test.
pub fn browser_program() -> Option<PathBuf> {
    let this = std::env::current_exe().ok()?;
    let name = if cfg!(windows) { "nw.exe" } else { "nw" };
    if this.file_name().is_some_and(|it| it == name) {
        return Some(this);
    }
    let beside = this.parent()?;
    [beside.join(name), beside.join("bin").join(name)]
        .into_iter()
        .find(|program| program.is_file())
}

/// Whether the files at `paths` are the ones a browser's extension is answered from: the
/// ones the command line finds when a browser starts it, which tells it nothing. Whoever
/// holds another profile, a test for one, tells no browser about itself: the browser would
/// start the command line, and that would look for the vault elsewhere.
pub fn is_what_browsers_reach(paths: &Paths) -> bool {
    Paths::usual_as(platform::package_family().as_deref())
        .is_ok_and(|usual| usual.data_dir == paths.data_dir)
}

/// Whether browsers can be told anything from here, or why not: a copy of the app that
/// Windows runs as a package cannot tell them yet. Asked before the answering of browsers
/// is turned on, so that it is not turned on where no browser would ever find the app.
pub(crate) fn can_tell_browsers(paths: &Paths) -> io::Result<()> {
    Places::of(paths).map(|_| ())
}

/// Tells every browser that is there where `program`, the command line, is. Says which
/// browsers were told, by name.
///
/// Where one of them cannot be told, the rest still are, and the first thing that went
/// wrong is the answer.
pub fn tell_browsers(paths: &Paths, program: &Path) -> io::Result<Vec<&'static str>> {
    let places = Places::of(paths)?;
    let program = program.to_string_lossy();
    let mut told = Vec::new();
    let mut failed = None;
    for browser in BROWSERS {
        if !places.has(browser.its_own) {
            continue;
        }
        let manifest = browser_manifest(browser.kind, &program);
        match places.tell(browser, &manifest) {
            Ok(()) => told.push(browser.name),
            Err(error) => failed = failed.or(Some(error)),
        }
    }
    match failed {
        Some(error) => Err(error),
        None => Ok(told),
    }
}

/// Takes back what browsers were told: every browser this knows of, whether it is still
/// there or not.
pub fn untell_browsers(paths: &Paths) -> io::Result<()> {
    let places = Places::of(paths)?;
    let mut failed = None;
    for browser in BROWSERS {
        if let Err(error) = places.untell(browser) {
            failed = failed.or(Some(error));
        }
    }
    failed.map_or(Ok(()), Err)
}

/// The browsers that have been told where the command line is, by name.
pub fn browsers_told(paths: &Paths) -> Vec<&'static str> {
    let Ok(places) = Places::of(paths) else {
        return Vec::new();
    };
    BROWSERS
        .iter()
        .filter(|browser| places.is_told(browser))
        .map(|browser| browser.name)
        .collect()
}

/// How often the browsers that are there are looked for again, while browsers are answered.
/// A browser that is installed, or first run, after the setting was turned on has nothing
/// that tells it where the command line is, and its extension cannot ask for it either:
/// asking is what it cannot do. So the looking is done from here, by the clock.
const LOOKS_AGAIN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Keeps what browsers are told in line with the settings, until the future is dropped:
/// they are told where the command line is while the settings say that browsers are
/// answered, and it is taken back when they no longer do. Whoever holds the vault does
/// this, an app above all, at its start and whenever a setting changes.
///
/// While browsers are answered it also looks again for browsers that were not there
/// before, whenever anything about the vault changes and once a minute besides, so that
/// one that came later is told without anybody turning the setting off and on. Telling a
/// browser what it was told already writes nothing.
///
/// It does nothing for a profile that a browser would not reach, and tells nothing where
/// there is no command line to tell of.
pub(crate) async fn keep_browsers_told(core: Arc<Core>) {
    let paths = core.paths().clone();
    if !is_what_browsers_reach(&paths) {
        return;
    }
    let mut changes = core.subscribe();
    let mut stands: Option<bool> = None;
    // What went wrong the last time, so that the same thing is not said once a minute.
    let mut said: Option<String> = None;
    loop {
        let wanted = core.settings().browser;
        if wanted || stands != Some(false) {
            stands = Some(wanted);
            let done = if wanted {
                match browser_program() {
                    Some(program) => tell_browsers(&paths, &program).map(|_| ()),
                    None => Ok(()),
                }
            } else {
                untell_browsers(&paths)
            };
            let wrong = done.err().map(|error| error.to_string());
            if let Some(error) = wrong.as_ref().filter(|_| wrong != said) {
                eprintln!("browsers could not be told where the command line is: {error}");
            }
            said = wrong;
        }
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = tokio::time::sleep(LOOKS_AGAIN_EVERY), if wanted => {}
        }
    }
}

/// The name of the file a browser is told with, where it looks for a file by its name.
#[cfg(unix)]
fn manifest_name() -> String {
    format!("{BROWSER_HOST}.json")
}

/// Writes a file unless it already says this, so that nothing is written at every start.
fn write_if_changed(file: &Path, contents: &str) -> io::Result<()> {
    if fs::read_to_string(file).is_ok_and(|there| there == contents) {
        return Ok(());
    }
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    fs::write(file, contents)
}

fn remove_if_there(file: &Path) -> io::Result<()> {
    match fs::remove_file(file) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Where browsers look on a Mac and on Linux: folders under the person's own.
#[cfg(unix)]
struct Places {
    home: PathBuf,
}

#[cfg(unix)]
impl Places {
    fn of(_paths: &Paths) -> io::Result<Self> {
        nw_core::home_dir()
            .map(|home| Self { home })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cannot find the home directory")
            })
    }

    fn has(&self, its_own: &str) -> bool {
        self.home.join(its_own).is_dir()
    }

    fn files<'a>(&'a self, browser: &'a Browser) -> impl Iterator<Item = PathBuf> + 'a {
        browser
            .looks_in
            .iter()
            .map(|folder| self.home.join(folder).join(manifest_name()))
    }

    fn tell(&self, browser: &Browser, manifest: &str) -> io::Result<()> {
        self.files(browser)
            .try_for_each(|file| write_if_changed(&file, manifest))
    }

    fn untell(&self, browser: &Browser) -> io::Result<()> {
        self.files(browser)
            .try_for_each(|file| remove_if_there(&file))
    }

    fn is_told(&self, browser: &Browser) -> bool {
        self.has(browser.its_own) && self.files(browser).all(|file| file.is_file())
    }
}

/// Where browsers look on Windows: keys in the person's part of the registry, each of
/// which says where a file is. The files are kept with the rest of what this program
/// keeps, one for each kind of browser.
#[cfg(windows)]
struct Places {
    folder: PathBuf,
    /// What every key is under, in the person's part of the registry: nothing, but for a
    /// test, which keeps to keys of its own.
    under: String,
}

#[cfg(windows)]
impl Places {
    fn of(paths: &Paths) -> io::Result<Self> {
        // What a package writes into the registry, Windows keeps apart for it, where only
        // the package sees it and no browser does. Until a package says that these keys
        // are to be written for everyone to see, which is for Microsoft to allow, a
        // package tells no browser anything.
        if platform::package_family().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a copy of the app from the Microsoft Store cannot tell browsers where it is yet",
            ));
        }
        Ok(Self {
            folder: paths.data_dir.join("browsers"),
            under: String::new(),
        })
    }

    fn has(&self, its_own: &str) -> bool {
        platform::registry::has_key(&format!("{}{its_own}", self.under))
    }

    fn file(&self, browser: &Browser) -> PathBuf {
        self.folder.join(match browser.kind {
            BrowserKind::Chromium => "chromium.json",
            BrowserKind::Firefox => "firefox.json",
        })
    }

    fn keys<'a>(&'a self, browser: &'a Browser) -> impl Iterator<Item = String> + 'a {
        browser
            .looks_in
            .iter()
            .map(|key| format!(r"{}{key}\{BROWSER_HOST}", self.under))
    }

    fn tell(&self, browser: &Browser, manifest: &str) -> io::Result<()> {
        let file = self.file(browser);
        write_if_changed(&file, manifest)?;
        let says = file.to_string_lossy();
        self.keys(browser)
            .try_for_each(|key| platform::registry::set_text(&key, &says))
    }

    fn untell(&self, browser: &Browser) -> io::Result<()> {
        self.keys(browser)
            .try_for_each(|key| platform::registry::remove_key(&key))?;
        remove_if_there(&self.file(browser))
    }

    fn is_told(&self, browser: &Browser) -> bool {
        let file = self.file(browser);
        file.is_file()
            && self.keys(browser).all(|key| {
                platform::registry::text(&key)
                    .is_some_and(|says| Path::new(&says) == file.as_path())
            })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn places() -> (tempfile::TempDir, Places) {
        let home = tempfile::tempdir().unwrap();
        let places = Places {
            home: home.path().to_owned(),
        };
        (home, places)
    }

    fn browser(name: &str) -> &'static Browser {
        BROWSERS.iter().find(|it| it.name == name).unwrap()
    }

    #[test]
    fn a_browser_that_is_there_is_told_where_it_looks_and_untold_again() {
        let (home, places) = places();
        let chromium = browser("Chromium");
        let firefox = browser("Firefox");
        // Neither has ever been run here.
        assert!(!places.has(chromium.its_own) && !places.has(firefox.its_own));
        assert!(!places.is_told(chromium));

        fs::create_dir_all(home.path().join(chromium.its_own)).unwrap();
        fs::create_dir_all(home.path().join(firefox.its_own)).unwrap();
        assert!(places.has(chromium.its_own));
        for told in [chromium, firefox] {
            let manifest = browser_manifest(
                told.kind,
                "/Applications/NativeWarden.app/Contents/MacOS/nw",
            );
            places.tell(told, &manifest).unwrap();
            assert!(places.is_told(told), "{}", told.name);
            for file in places.files(told) {
                assert_eq!(file.file_name().unwrap(), "app.nativewarden.json");
                let written: serde_json::Value =
                    serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
                assert_eq!(written["name"], "app.nativewarden");
                assert_eq!(
                    written["path"],
                    "/Applications/NativeWarden.app/Contents/MacOS/nw"
                );
                // Each kind of browser is told who may ask in its own way.
                let (said, not_said) = match told.kind {
                    BrowserKind::Chromium => ("allowed_origins", "allowed_extensions"),
                    BrowserKind::Firefox => ("allowed_extensions", "allowed_origins"),
                };
                assert!(written[said].is_array() && written.get(not_said).is_none());
            }
            // Told again, the same thing, nothing is written anew.
            let file = places.files(told).next().unwrap();
            let before = fs::metadata(&file).unwrap().modified().unwrap();
            places.tell(told, &manifest).unwrap();
            assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), before);
            // Told of another place, it is.
            places
                .tell(told, &browser_manifest(told.kind, "/usr/local/bin/nw"))
                .unwrap();
            assert!(
                fs::read_to_string(&file)
                    .unwrap()
                    .contains("/usr/local/bin/nw")
            );

            places.untell(told).unwrap();
            assert!(!places.is_told(told));
            assert!(places.files(told).all(|file| !file.exists()));
            // What the browser keeps is still there, and taking back twice is nothing.
            assert!(places.has(told.its_own));
            places.untell(told).unwrap();
        }
    }

    #[test]
    fn every_browser_is_told_under_the_name_it_asks_by() {
        for browser in BROWSERS {
            assert!(!browser.looks_in.is_empty(), "{}", browser.name);
            for folder in browser.looks_in {
                assert!(!folder.starts_with('/'), "{folder}");
            }
        }
        // No two go by one name, which is what `nw browser` says.
        let mut names: Vec<_> = BROWSERS.iter().map(|it| it.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), BROWSERS.len());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// Keys of a test's own, which stand for the person's part of the registry and are
    /// taken away with the test.
    struct Scratch {
        places: Places,
        _folder: tempfile::TempDir,
    }

    impl Scratch {
        fn new(name: &str) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let under = format!(
                r"Software\nativewarden-tests\{}-{name}\",
                std::process::id()
            );
            Self {
                places: Places {
                    folder: folder.path().join("browsers"),
                    under,
                },
                _folder: folder,
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = platform::registry::remove_tree(self.places.under.trim_end_matches('\\'));
            // And what the tests' keys were under, once the last of them has gone.
            let _ = platform::registry::remove_key(r"Software\nativewarden-tests");
        }
    }

    fn browser(name: &str) -> &'static Browser {
        BROWSERS.iter().find(|it| it.name == name).unwrap()
    }

    #[test]
    fn a_browser_that_is_there_is_told_by_a_key_that_says_where_the_file_is() {
        let scratch = Scratch::new("told");
        let places = &scratch.places;
        let edge = browser("Edge");
        let firefox = browser("Firefox");
        // Neither has ever been run here.
        assert!(!places.has(edge.its_own) && !places.has(firefox.its_own));
        assert!(!places.is_told(edge));

        for told in [edge, firefox] {
            // The browser has a key of its own once it has been run.
            platform::registry::set_text(&format!("{}{}", places.under, told.its_own), "").unwrap();
            assert!(places.has(told.its_own), "{}", told.name);
            let program = r"C:\Users\somebody\AppData\Local\Programs\NativeWarden\bin\nw.exe";
            places
                .tell(told, &browser_manifest(told.kind, program))
                .unwrap();
            assert!(places.is_told(told), "{}", told.name);
            // The key says where the file is, and the file says where the program is.
            let key = places.keys(told).next().unwrap();
            assert!(
                key.ends_with(r"\NativeMessagingHosts\app.nativewarden"),
                "{key}"
            );
            let file = platform::registry::text(&key).unwrap();
            assert_eq!(Path::new(&file), places.file(told));
            let written: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
            assert_eq!(written["name"], "app.nativewarden");
            assert_eq!(written["path"], program);
            // Told again, of another place, it is.
            places
                .tell(told, &browser_manifest(told.kind, r"D:\nw.exe"))
                .unwrap();
            assert!(fs::read_to_string(&file).unwrap().contains(r"D:\\nw.exe"));

            places.untell(told).unwrap();
            assert!(!places.is_told(told));
            assert!(platform::registry::text(&key).is_none());
            assert!(!Path::new(&file).exists());
            // What the browser keeps is still there, and taking back twice is nothing.
            assert!(places.has(told.its_own));
            places.untell(told).unwrap();
        }
        // Each kind of browser has a file of its own, since what they are told differs.
        assert_ne!(places.file(edge), places.file(firefox));
    }
}
