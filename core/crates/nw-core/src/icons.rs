//! The icons of the websites that logins are for.
//!
//! A Bitwarden server has an icon service: asked for a host name, it answers with that
//! site's icon. The icons are fetched from there, one for each host as a shell first asks
//! for it, and kept on disk so that each is fetched once a month and not once a launch.
//!
//! Asking tells the icon service which sites the vault has logins for. Bitwarden's own
//! clients do the same, and like them this can be switched off: see
//! [`Settings::website_icons`](crate::Settings::website_icons). What is kept from the
//! service's answer does not tell anyone else. The cache is encrypted with a key derived from
//! the user key, and each file in it is named by a keyed hash of its host, so that without
//! the master password the cache says no more than how many icons are in it.
//!
//! Nothing is asked about an address that is plainly not on the public internet: an IP
//! address, a name without a dot, a name under `.local` and the like. The icon service could
//! not reach those, and their names are nobody's business.

use std::{
    collections::HashMap,
    fs,
    io::ErrorKind,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::Duration,
};

use tokio::sync::Semaphore;

use crate::{crypto::LocalKey, model::host_of, paths::create_private_dir, session::Core, store};

/// How long an icon is used before it is asked for again, in seconds.
const ICON_KEPT_FOR: u64 = 30 * 24 * 60 * 60;
/// How long the answer that a site has no icon is believed.
const ABSENCE_KEPT_FOR: u64 = 3 * 24 * 60 * 60;
/// Nothing larger than this is an icon.
const LARGEST_ICON: usize = 256 * 1024;
/// How many icons are fetched at the same time.
const AT_ONCE: usize = 4;
/// What the cache's key is derived for. Changing this orphans every cache there is.
const PURPOSE: &str = "website icons";

/// The image of an icon, as the icon service sent it: a PNG, an ICO, or another format that
/// a shell's toolkit reads.
pub type Icon = Arc<Vec<u8>>;

/// The icons known so far, and the ones being fetched.
pub(crate) struct Icons {
    known: Mutex<HashMap<String, Slot>>,
    at_once: Arc<Semaphore>,
    http: OnceLock<Option<reqwest::Client>>,
}

enum Slot {
    /// Someone is finding out.
    Loading,
    /// Found out: the icon, or that there is none.
    Known(Option<Icon>),
}

/// What [`Icons::claim`] says about a host.
pub(crate) enum Claim {
    /// Whether it has an icon is known, and here it is.
    Known(Option<Icon>),
    /// Someone else is finding out.
    Loading,
    /// Nobody was: now the caller is, and has to call [`Icons::load`].
    Mine,
}

impl Icons {
    pub(crate) fn new() -> Self {
        Self {
            known: Mutex::new(HashMap::new()),
            at_once: Arc::new(Semaphore::new(AT_ONCE)),
            http: OnceLock::new(),
        }
    }

    /// Says what is known about a host's icon, and makes the caller the one to find out if
    /// nobody has.
    pub(crate) fn claim(&self, host: &str) -> Claim {
        let mut known = self.known();
        match known.get(host) {
            Some(Slot::Known(icon)) => Claim::Known(icon.clone()),
            Some(Slot::Loading) => Claim::Loading,
            None => {
                known.insert(host.to_owned(), Slot::Loading);
                Claim::Mine
            }
        }
    }

    /// Finds out about a host's icon, from the cache if what is there is fresh and from the
    /// icon service if not, and remembers the answer. Returns whether there is an icon.
    ///
    /// When the vault is not open there is nothing to read the cache with, and the question
    /// is forgotten again, to be asked the next time.
    pub(crate) async fn load(&self, core: &Core, host: &str) -> bool {
        let found = self.find(core, host).await;
        let mut known = self.known();
        match found {
            Some(icon) => {
                let has_icon = icon.is_some();
                known.insert(host.to_owned(), Slot::Known(icon));
                has_icon
            }
            None => {
                known.remove(host);
                false
            }
        }
    }

    /// Forgets every icon, which is done when the vault closes: which sites it has logins
    /// for is not to be read out of a locked program's memory.
    pub(crate) fn clear(&self) {
        self.known().clear();
    }

    fn known(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `None` if the vault is not open; otherwise the icon or the lack of one.
    async fn find(&self, core: &Core, host: &str) -> Option<Option<Icon>> {
        let _turn = self.at_once.acquire().await.ok()?;
        let key = core.local_key(PURPOSE).ok()?;
        let server = core.status().server?;
        let file = core.paths().icons_dir().join(key.name(host));
        let now = store::unix_now();

        let kept = read(&file, &key);
        if let Some((fetched_at, icon)) = &kept {
            let kept_for = if icon.is_some() {
                ICON_KEPT_FOR
            } else {
                ABSENCE_KEPT_FOR
            };
            if now.saturating_sub(*fetched_at) < kept_for {
                return Some(icon.clone());
            }
        }
        let Some(http) = self.http() else {
            return Some(kept.and_then(|(_, icon)| icon));
        };
        match fetch(http, &icon_url(&server, host)).await {
            Fetched::Icon(bytes) => {
                write(core, &file, &key, now, &bytes);
                Some(Some(Arc::new(bytes)))
            }
            Fetched::Nothing => {
                write(core, &file, &key, now, &[]);
                Some(None)
            }
            // The service could not be asked. An old answer is better than none, and it is
            // asked again the next time the vault is opened.
            Fetched::Unreachable => Some(kept.and_then(|(_, icon)| icon)),
        }
    }

    fn http(&self) -> Option<&reqwest::Client> {
        self.http
            .get_or_init(|| {
                let _ = rustls::crypto::ring::default_provider().install_default();
                reqwest::Client::builder()
                    .user_agent(concat!("nativewarden/", env!("CARGO_PKG_VERSION")))
                    .connect_timeout(Duration::from_secs(10))
                    .timeout(Duration::from_secs(20))
                    .redirect(reqwest::redirect::Policy::limited(5))
                    .build()
                    .ok()
            })
            .as_ref()
    }
}

/// The host whose icon stands for a login with these addresses: that of the first address
/// that is a website on the public internet. `None` if none of them is.
pub(crate) fn icon_host(uris: &[String]) -> Option<String> {
    uris.iter().find_map(|uri| {
        let is_web = match uri.split_once("://") {
            Some((scheme, _)) => {
                let scheme = scheme.trim();
                scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
            }
            None => true,
        };
        host_of(uri).filter(|host| is_web && is_public_name(host))
    })
}

/// Whether a host is a name that could be on the public internet.
pub(crate) fn is_public_name(host: &str) -> bool {
    const PRIVATE_ENDINGS: [&str; 14] = [
        // Names that exist only inside a network that hides who is asking for what: to ask
        // an icon service about one would be to tell it that this vault has a login there.
        "onion",
        "i2p",
        "local",
        "localhost",
        "localdomain",
        "lan",
        "home",
        "internal",
        "intranet",
        "corp",
        "private",
        "test",
        "invalid",
        "arpa",
    ];
    let labels: Vec<&str> = host.split('.').collect();
    let well_formed = host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    let ending = labels.last().copied().unwrap_or_default();
    well_formed
        && host.parse::<IpAddr>().is_err()
        // A name that is all numbers is an address written in an unusual way, or nothing.
        && !ending.bytes().all(|byte| byte.is_ascii_digit())
        && !PRIVATE_ENDINGS.contains(&ending.to_ascii_lowercase().as_str())
}

/// Where a server's icon service has the icon of a host. Bitwarden's own service keeps its
/// icons on a host of their own; every other server has them under its own address.
fn icon_url(server: &str, host: &str) -> String {
    let server = server.trim_end_matches('/');
    match server {
        "https://vault.bitwarden.com" => format!("https://icons.bitwarden.net/{host}/icon.png"),
        "https://vault.bitwarden.eu" => format!("https://icons.bitwarden.eu/{host}/icon.png"),
        _ => format!("{server}/icons/{host}/icon.png"),
    }
}

enum Fetched {
    Icon(Vec<u8>),
    /// The service answered, and not with an icon.
    Nothing,
    Unreachable,
}

async fn fetch(http: &reqwest::Client, url: &str) -> Fetched {
    let Ok(mut response) = http.get(url).send().await else {
        return Fetched::Unreachable;
    };
    let status = response.status();
    if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Fetched::Unreachable;
    }
    if !status.is_success() {
        return Fetched::Nothing;
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len() + chunk.len() > LARGEST_ICON {
                    return Fetched::Nothing;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Fetched::Unreachable,
        }
    }
    if is_image(&bytes) {
        Fetched::Icon(bytes)
    } else {
        Fetched::Nothing
    }
}

/// Whether these bytes begin the way an image in one of the formats icons come in begins.
/// It is the shell's toolkit that decodes them; this only keeps what is plainly something
/// else, such as an error page, out of the cache.
fn is_image(bytes: &[u8]) -> bool {
    const BEGINNINGS: [&[u8]; 6] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"\x00\x00\x01\x00",
        b"BM",
    ];
    BEGINNINGS
        .iter()
        .any(|beginning| bytes.starts_with(beginning))
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"))
}

/// What the cache has for a host: when it was fetched, and the icon or the lack of one.
/// A file that is missing, damaged, or was written under another key is no answer.
fn read(file: &PathBuf, key: &LocalKey) -> Option<(u64, Option<Icon>)> {
    let kept = fs::read(file).ok()?;
    let opened = key.open(&kept).ok()?;
    let (fetched_at, icon) = opened.split_first_chunk::<8>()?;
    let icon = (!icon.is_empty()).then(|| Arc::new(icon.to_vec()));
    Some((u64::from_be_bytes(*fetched_at), icon))
}

/// Keeps an answer. That it cannot be kept is nobody's problem: it is fetched again.
fn write(core: &Core, file: &PathBuf, key: &LocalKey, fetched_at: u64, icon: &[u8]) {
    let mut contents = Vec::with_capacity(8 + icon.len());
    contents.extend_from_slice(&fetched_at.to_be_bytes());
    contents.extend_from_slice(icon);
    let Ok(sealed) = key.seal(&contents) else {
        return;
    };
    let directory = core.paths().icons_dir();
    if create_private_dir(&core.paths().data_dir).is_err()
        || create_private_dir(&directory).is_err()
    {
        return;
    }
    let temporary = file.with_extension(format!("tmp-{}", std::process::id()));
    if fs::write(&temporary, sealed).is_err() || fs::rename(&temporary, file).is_err() {
        let _ = fs::remove_file(&temporary);
    }
}

/// Removes the cache, when the account it was for is logged out.
pub(crate) fn remove_cache(directory: &PathBuf) -> std::io::Result<()> {
    match fs::remove_dir_all(directory) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_icon_is_that_of_the_first_address_that_is_a_public_website() {
        let host = |uris: &[&str]| {
            icon_host(&uris.iter().map(|uri| (*uri).to_owned()).collect::<Vec<_>>())
        };
        assert_eq!(
            host(&["https://github.com/login"]).as_deref(),
            Some("github.com")
        );
        assert_eq!(host(&["GitHub.com"]).as_deref(), Some("github.com"));
        assert_eq!(
            host(&["http://www.example.co.uk:8080/x?y"]).as_deref(),
            Some("www.example.co.uk")
        );
        // Not the first address, but the first that is a website.
        assert_eq!(
            host(&[
                "androidapp://com.example",
                "ssh://git.example.com",
                "192.168.1.1",
                "https://example.com"
            ])
            .as_deref(),
            Some("example.com")
        );
        // International names are asked about in the form they travel in.
        assert_eq!(
            host(&["https://bücher.example"]).as_deref(),
            Some("xn--bcher-kva.example")
        );

        // What is not on the public internet is not asked about.
        for private in [
            "http://192.168.1.1/admin",
            "https://[::1]:8443",
            "http://localhost:3000",
            "http://router",
            "https://nas.local",
            "https://wiki.corp",
            "printer.lan",
            "https://intranet.example.internal",
            // Nor about what exists only inside a network that hides who asks for what.
            "http://expyuzz4wqqyqhjn.onion/login",
            "http://example.i2p",
            "https://10.0.0.1.",
            "https://1.2.3.4.5",
            "ftp://files.example.com",
            "androidapp://com.example.app",
            "not an address",
            "",
        ] {
            assert_eq!(host(&[private]), None, "{private:?}");
        }
        assert_eq!(host(&[]), None);
    }

    #[test]
    fn each_server_keeps_its_icons_where_it_says() {
        assert_eq!(
            icon_url("https://vault.bitwarden.com", "example.com"),
            "https://icons.bitwarden.net/example.com/icon.png"
        );
        assert_eq!(
            icon_url("https://vault.bitwarden.eu", "example.com"),
            "https://icons.bitwarden.eu/example.com/icon.png"
        );
        assert_eq!(
            icon_url("https://warden.example/base/", "example.com"),
            "https://warden.example/base/icons/example.com/icon.png"
        );
    }

    #[test]
    fn only_what_begins_like_an_image_is_kept() {
        assert!(is_image(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"));
        assert!(is_image(b"\xff\xd8\xff\xe0"));
        assert!(is_image(b"GIF89a.."));
        assert!(is_image(b"\x00\x00\x01\x00\x01\x00"));
        assert!(is_image(b"RIFF\x10\0\0\0WEBPVP8 "));
        assert!(!is_image(b"<!DOCTYPE html>"));
        assert!(!is_image(b"<svg xmlns"));
        assert!(!is_image(b"RIFF\x10\0\0\0WAVE"));
        assert!(!is_image(b""));
    }
}
