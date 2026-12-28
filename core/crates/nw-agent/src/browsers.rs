//! Native messaging host registration for supported web browsers.
//!
//! The browser extension communicates with NativeWarden by having the browser launch `nw`
//! via native messaging (see `nw_core::browser`). Each browser looks for a JSON host
//! manifest in a browser-specific user directory (macOS/Linux) or via an `HKCU` registry
//! key pointing to the manifest file (Windows).
//!
//! On Windows an MSIX package (the Microsoft Store build) registers the same way: its
//! manifest turns off the registry write virtualization packaged apps get (see
//! `windows/NativeWarden/Package.appxmanifest`), its data directory is a real folder browsers
//! can read, and browsers are pointed at the package's `nw.exe` execution alias.
//!
//! While the agent runs, [`keep_browsers_told`] keeps these manifests in sync with the
//! `browser` setting. Only browsers whose user profile directory/registry key already exists
//! are registered; browsers installed or run later are picked up on the next check.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use nw_core::{BROWSER_HOST, BrowserKind, Core, Paths, browser_manifest};

use crate::platform;

/// Browser native messaging registration locations.
struct Browser {
    /// Display name shown in status output.
    name: &'static str,
    kind: BrowserKind,
    /// Directories (Unix) or `HKCU` registry keys (Windows), any of which is there once the
    /// browser has run: more than one where a browser keeps its own things in different
    /// places from one version or packaging to another, or where other browsers are built
    /// from it and read what it reads.
    its_own: &'static [&'static str],
    /// Native messaging manifest directories (Unix) or `HKCU` registry keys (Windows).
    looks_in: &'static [&'static str],
}

const fn chromium(
    name: &'static str,
    its_own: &'static [&'static str],
    looks_in: &'static [&'static str],
) -> Browser {
    Browser {
        name,
        kind: BrowserKind::Chromium,
        its_own,
        looks_in,
    }
}

const fn firefox(
    name: &'static str,
    its_own: &'static [&'static str],
    looks_in: &'static [&'static str],
) -> Browser {
    Browser {
        name,
        kind: BrowserKind::Firefox,
        its_own,
        looks_in,
    }
}

impl Browser {
    /// Whether the browser has run for this user, so that it is worth telling.
    fn is_there(&self, places: &Places) -> bool {
        self.its_own.iter().any(|its_own| places.has(its_own))
    }
}

/// Supported browsers on macOS.
#[cfg(target_os = "macos")]
const BROWSERS: &[Browser] = &[
    chromium(
        "Chrome",
        &["Library/Application Support/Google/Chrome"],
        &["Library/Application Support/Google/Chrome/NativeMessagingHosts"],
    ),
    chromium(
        "Chromium",
        &["Library/Application Support/Chromium"],
        &["Library/Application Support/Chromium/NativeMessagingHosts"],
    ),
    chromium(
        "Edge",
        &["Library/Application Support/Microsoft Edge"],
        &["Library/Application Support/Microsoft Edge/NativeMessagingHosts"],
    ),
    chromium(
        "Brave",
        &["Library/Application Support/BraveSoftware/Brave-Browser"],
        &["Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"],
    ),
    chromium(
        "Vivaldi",
        &["Library/Application Support/Vivaldi"],
        &["Library/Application Support/Vivaldi/NativeMessagingHosts"],
    ),
    firefox(
        "Firefox",
        &["Library/Application Support/Firefox"],
        &["Library/Application Support/Mozilla/NativeMessagingHosts"],
    ),
];

/// Supported browsers on Linux and other Unix systems.
#[cfg(all(unix, not(target_os = "macos")))]
const BROWSERS: &[Browser] = &[
    chromium(
        "Chrome",
        &[".config/google-chrome"],
        &[".config/google-chrome/NativeMessagingHosts"],
    ),
    chromium(
        "Chromium",
        &[".config/chromium"],
        &[".config/chromium/NativeMessagingHosts"],
    ),
    chromium(
        "Edge",
        &[".config/microsoft-edge"],
        &[".config/microsoft-edge/NativeMessagingHosts"],
    ),
    chromium(
        "Brave",
        &[".config/BraveSoftware/Brave-Browser"],
        &[".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"],
    ),
    chromium(
        "Vivaldi",
        &[".config/vivaldi"],
        &[".config/vivaldi/NativeMessagingHosts"],
    ),
    chromium(
        "Opera",
        &[".config/opera"],
        &[".config/opera/NativeMessagingHosts"],
    ),
    chromium(
        "Yandex Browser",
        &[".config/yandex-browser"],
        &[".config/yandex-browser/NativeMessagingHosts"],
    ),
    chromium(
        "Helium",
        &[".config/net.imput.helium"],
        &[".config/net.imput.helium/NativeMessagingHosts"],
    ),
    // Firefox reads `~/.mozilla/native-messaging-hosts` wherever it keeps its profiles: in
    // `~/.mozilla/firefox`, or in `~/.config/mozilla/firefox` for somebody new to it since
    // version 147, or under `~/snap/firefox` where it is Ubuntu's snap, to which the desktop's
    // portal hands that folder's manifests. `~/.mozilla` itself says nothing: Firefox no
    // longer makes it, and telling any of the browsers below does.
    firefox(
        "Firefox",
        &[
            ".mozilla/firefox",
            ".config/mozilla/firefox",
            "snap/firefox",
        ],
        &[".mozilla/native-messaging-hosts"],
    ),
    // Browsers built from Firefox that read the folder Firefox reads, each known by where it
    // keeps its own profiles: under `~/.config` since they followed Firefox there, and in a
    // folder of their own in the home folder before.
    firefox(
        "Zen",
        &[".config/zen", ".zen"],
        &[".mozilla/native-messaging-hosts"],
    ),
    firefox(
        "Floorp",
        &[".config/floorp", ".floorp"],
        &[".mozilla/native-messaging-hosts"],
    ),
    firefox(
        "Mullvad Browser",
        &[".mullvad/mullvadbrowser"],
        &[".mozilla/native-messaging-hosts"],
    ),
    // Browsers built from Firefox that read a folder of their own instead.
    firefox(
        "LibreWolf",
        &[".config/librewolf", ".librewolf"],
        &[".librewolf/native-messaging-hosts"],
    ),
    firefox(
        "Waterfox",
        &[".waterfox"],
        &[".waterfox/native-messaging-hosts"],
    ),
];

/// Supported browsers on Windows, keyed under `HKEY_CURRENT_USER`. Other Chromium-based
/// browsers fall back to Chrome's registry path.
#[cfg(windows)]
const BROWSERS: &[Browser] = &[
    chromium(
        "Chrome",
        &[r"Software\Google\Chrome"],
        &[r"Software\Google\Chrome\NativeMessagingHosts"],
    ),
    chromium(
        "Chromium",
        &[r"Software\Chromium"],
        &[r"Software\Chromium\NativeMessagingHosts"],
    ),
    chromium(
        "Edge",
        &[r"Software\Microsoft\Edge"],
        &[r"Software\Microsoft\Edge\NativeMessagingHosts"],
    ),
    chromium(
        "Brave",
        &[r"Software\BraveSoftware\Brave-Browser"],
        &[r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts"],
    ),
    chromium(
        "Vivaldi",
        &[r"Software\Vivaldi"],
        &[r"Software\Vivaldi\NativeMessagingHosts"],
    ),
    firefox(
        "Firefox",
        &[r"Software\Mozilla"],
        &[r"Software\Mozilla\NativeMessagingHosts"],
    ),
];

/// Locates the `nw` CLI binary to register in browser manifests: the current executable if
/// it is `nw`, otherwise a sibling `nw` or `bin/nw` alongside the app binary. In an MSIX
/// package it is the package's `nw.exe` execution alias instead, because other programs may
/// start a program inside a package only through one of its aliases. Returns `None` if no CLI
/// binary is present (e.g., in unit tests or standalone builds).
pub fn browser_program() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(family) = platform::package_family() {
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .or_else(|| nw_core::home_dir().map(|home| home.join("AppData").join("Local")))?;
        return Some(packaged_program(&local, &family));
    }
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

/// The `nw.exe` execution alias Windows makes for the package `family`. Windows makes each
/// alias twice, in `%LOCALAPPDATA%\Microsoft\WindowsApps` and in a folder of the package's
/// own there; the package's own one is used, so another package's `nw.exe` alias can never
/// stand in for it.
#[cfg(windows)]
fn packaged_program(local_app_data: &Path, family: &str) -> PathBuf {
    local_app_data
        .join("Microsoft")
        .join("WindowsApps")
        .join(family)
        .join("nw.exe")
}

/// Returns whether `paths` is the default user profile that `nw` opens when launched by a
/// browser. Non-default profiles (such as test profiles) never modify browser manifests.
pub fn is_what_browsers_reach(paths: &Paths) -> bool {
    Paths::usual_as(platform::package_family().as_deref())
        .is_ok_and(|usual| usual.data_dir == paths.data_dir)
}

/// Checks whether this build can register native messaging manifests with browsers.
/// Called before enabling browser integration so a system where it cannot (such as one
/// without a home directory) fails cleanly instead of saving an unusable setting.
pub(crate) fn can_tell_browsers(paths: &Paths) -> io::Result<()> {
    Places::of(paths).map(|_| ())
}

/// Writes native messaging host manifests pointing to `program` for every detected browser,
/// returning the names of registered browsers.
///
/// Continues through all browsers even if one fails, returning the first error encountered.
pub fn tell_browsers(paths: &Paths, program: &Path) -> io::Result<Vec<&'static str>> {
    let places = Places::of(paths)?;
    let program = program.to_string_lossy();
    let mut told = Vec::new();
    let mut failed = None;
    for browser in BROWSERS {
        if !browser.is_there(&places) {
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

/// Removes native messaging host manifests for every known browser, even if that browser is
/// no longer installed.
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

/// Returns the names of browsers that currently have a native messaging manifest registered.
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

/// Interval for re-scanning for newly installed or newly launched browsers while browser
/// integration is enabled.
const LOOKS_AGAIN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Background task that keeps browser native messaging manifests synced with the `browser`
/// setting until dropped.
///
/// While enabled, also re-checks on state changes and every minute so newly installed
/// browsers are registered automatically. Unchanged manifests are not rewritten. Does nothing
/// for non-default profiles or builds without a `nw` binary.
pub(crate) async fn keep_browsers_told(core: Arc<Core>) {
    let paths = core.paths().clone();
    if !is_what_browsers_reach(&paths) {
        return;
    }
    let mut changes = core.subscribe();
    let mut stands: Option<bool> = None;
    // Deduplicate repeated error messages across periodic scans.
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
                eprintln!("failed to update browser native messaging hosts: {error}");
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

/// Filename of the native messaging manifest on Unix.
#[cfg(unix)]
fn manifest_name() -> String {
    format!("{BROWSER_HOST}.json")
}

/// Writes `contents` to `file` only if the existing contents differ, avoiding unnecessary
/// disk writes on startup or periodic scans.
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

/// Unix browser manifest locations under the user's home directory.
#[cfg(unix)]
struct Places {
    home: PathBuf,
}

#[cfg(unix)]
impl Places {
    fn of(_paths: &Paths) -> io::Result<Self> {
        nw_core::home_dir()
            .map(|home| Self { home })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "could not find home directory"))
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
        browser.is_there(self) && self.files(browser).all(|file| file.is_file())
    }
}

/// Windows browser manifest storage: manifest files live in NativeWarden's data directory
/// (one per browser family) and are referenced by `HKEY_CURRENT_USER` registry keys. In an
/// MSIX package the data directory is the package's `LocalState` folder, which browsers can
/// read, and the package's manifest turns off registry write virtualization.
#[cfg(windows)]
struct Places {
    folder: PathBuf,
    /// Optional `HKCU` subkey prefix (empty in production; isolated prefix in tests).
    under: String,
}

#[cfg(windows)]
impl Places {
    fn of(paths: &Paths) -> io::Result<Self> {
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
        // Neither browser has a profile directory yet.
        assert!(!chromium.is_there(&places) && !firefox.is_there(&places));
        assert!(!places.is_told(chromium));

        fs::create_dir_all(home.path().join(chromium.its_own[0])).unwrap();
        fs::create_dir_all(home.path().join(firefox.its_own[0])).unwrap();
        assert!(chromium.is_there(&places));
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
                // Chromium uses `allowed_origins`, Firefox uses `allowed_extensions`.
                let (said, not_said) = match told.kind {
                    BrowserKind::Chromium => ("allowed_origins", "allowed_extensions"),
                    BrowserKind::Firefox => ("allowed_extensions", "allowed_origins"),
                };
                assert!(written[said].is_array() && written.get(not_said).is_none());
            }
            // Re-registering identical manifest contents does not rewrite the file.
            let file = places.files(told).next().unwrap();
            let before = fs::metadata(&file).unwrap().modified().unwrap();
            places.tell(told, &manifest).unwrap();
            assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), before);
            // Updating to a new path rewrites the manifest.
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
            // Browser profile directory stays intact, and removing twice is a no-op.
            assert!(told.is_there(&places));
            places.untell(told).unwrap();
        }
    }

    /// Firefox since version 147, and the browsers built from it, keep their profiles in
    /// folders of their own and no longer make `~/.mozilla`, where most of them still look
    /// for native messaging hosts. Each is told where it looks, by any folder it may keep its
    /// profiles in, and telling one does not make another seem to be there.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_browser_built_from_firefox_is_told_where_it_looks() {
        let mozilla = ".mozilla/native-messaging-hosts";
        for (name, its_own, looks_in) in [
            ("Firefox", ".mozilla/firefox", mozilla),
            ("Firefox", ".config/mozilla/firefox", mozilla),
            ("Firefox", "snap/firefox", mozilla),
            ("Zen", ".config/zen", mozilla),
            ("Zen", ".zen", mozilla),
            ("Floorp", ".config/floorp", mozilla),
            ("Floorp", ".floorp", mozilla),
            ("Mullvad Browser", ".mullvad/mullvadbrowser", mozilla),
            (
                "LibreWolf",
                ".config/librewolf",
                ".librewolf/native-messaging-hosts",
            ),
            (
                "LibreWolf",
                ".librewolf",
                ".librewolf/native-messaging-hosts",
            ),
            ("Waterfox", ".waterfox", ".waterfox/native-messaging-hosts"),
        ] {
            let (home, places) = places();
            let told = browser(name);
            assert!(
                !told.is_there(&places) && !places.is_told(told),
                "{its_own}"
            );

            fs::create_dir_all(home.path().join(its_own)).unwrap();
            let there: Vec<_> = BROWSERS
                .iter()
                .filter(|it| it.is_there(&places))
                .map(|it| it.name)
                .collect();
            assert_eq!(there, [name], "{its_own}");
            places
                .tell(told, &browser_manifest(told.kind, "/usr/bin/nw"))
                .unwrap();
            assert!(places.is_told(told), "{its_own}");
            let file = home.path().join(looks_in).join(manifest_name());
            let written: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
            assert_eq!(written["path"], "/usr/bin/nw", "{its_own}");
            assert_eq!(written["allowed_extensions"][0], "firefox@nativewarden.app");

            // The folder the manifest is in does not make another browser seem to be there.
            let there: Vec<_> = BROWSERS
                .iter()
                .filter(|it| it.is_there(&places))
                .map(|it| it.name)
                .collect();
            assert_eq!(there, [name], "{its_own}");
            places.untell(told).unwrap();
            assert!(!places.is_told(told) && told.is_there(&places), "{its_own}");
        }
    }

    #[test]
    fn every_browser_is_told_under_the_name_it_asks_by() {
        for browser in BROWSERS {
            assert!(!browser.looks_in.is_empty(), "{}", browser.name);
            assert!(!browser.its_own.is_empty(), "{}", browser.name);
            for folder in browser.looks_in.iter().chain(browser.its_own) {
                assert!(!folder.starts_with('/'), "{folder}");
            }
        }
        // Browser names displayed by `nw browser` must be unique.
        let mut names: Vec<_> = BROWSERS.iter().map(|it| it.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), BROWSERS.len());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// Isolated `HKCU` registry subtree and temp folder cleaned up on drop.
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
            // Remove the parent test key once empty.
            let _ = platform::registry::remove_key(r"Software\nativewarden-tests");
        }
    }

    fn browser(name: &str) -> &'static Browser {
        BROWSERS.iter().find(|it| it.name == name).unwrap()
    }

    #[test]
    fn a_package_points_browsers_at_its_own_alias_for_nw() {
        assert_eq!(
            packaged_program(
                Path::new(r"C:\Users\someone\AppData\Local"),
                "12345Someone.NativeWarden_abcdefghjkmnp"
            ),
            Path::new(
                r"C:\Users\someone\AppData\Local\Microsoft\WindowsApps\12345Someone.NativeWarden_abcdefghjkmnp\nw.exe"
            )
        );
    }

    #[test]
    fn a_browser_that_is_there_is_told_by_a_key_that_says_where_the_file_is() {
        let scratch = Scratch::new("told");
        let places = &scratch.places;
        let edge = browser("Edge");
        let firefox = browser("Firefox");
        // Neither browser has a registry key yet.
        assert!(!edge.is_there(places) && !firefox.is_there(places));
        assert!(!places.is_told(edge));

        for told in [edge, firefox] {
            // Simulate a browser that has created its own registry key.
            platform::registry::set_text(&format!("{}{}", places.under, told.its_own[0]), "")
                .unwrap();
            assert!(told.is_there(places), "{}", told.name);
            let program = r"C:\Users\somebody\AppData\Local\Programs\NativeWarden\bin\nw.exe";
            places
                .tell(told, &browser_manifest(told.kind, program))
                .unwrap();
            assert!(places.is_told(told), "{}", told.name);
            // The registry value points to the manifest file, which points to `nw.exe`.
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
            // Updating to a new path rewrites the manifest.
            places
                .tell(told, &browser_manifest(told.kind, r"D:\nw.exe"))
                .unwrap();
            assert!(fs::read_to_string(&file).unwrap().contains(r"D:\\nw.exe"));

            places.untell(told).unwrap();
            assert!(!places.is_told(told));
            assert!(platform::registry::text(&key).is_none());
            assert!(!Path::new(&file).exists());
            // Browser key stays intact, and removing twice is a no-op.
            assert!(told.is_there(places));
            places.untell(told).unwrap();
        }
        // Chromium and Firefox use separate manifest files because their formats differ.
        assert_ne!(places.file(edge), places.file(firefox));
    }
}
