//! Fetching and caching website icons for login items.
//!
//! Bitwarden servers expose an icon service that returns a site's favicon for a given hostname.
//! Icons are fetched lazily on first request and cached on disk for 30 days.
//!
//! Requesting icons reveals which hostnames are in the vault to the icon service. Like official
//! Bitwarden clients, this feature can be disabled via
//! [`Settings::website_icons`](crate::Settings::website_icons). Cached icons are encrypted with
//! a key derived from the user key and stored under keyed-hash filenames, so an attacker without
//! the master password learns only the cache entry count.
//!
//! Private and non-public hosts (IP addresses, single-label names, `.local`, `.onion`, etc.) are
//! never queried.

use std::{
    collections::HashMap,
    fs,
    io::ErrorKind,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use tokio::sync::Semaphore;

use crate::{
    crypto::LocalKey, model::host_of, paths::create_private_dir, proxy::Route, session::Core, store,
};

/// Cache TTL for fetched icons, in seconds (30 days).
const ICON_KEPT_FOR: u64 = 30 * 24 * 60 * 60;
/// Cache TTL for negative results (no icon available), in seconds (3 days).
const ABSENCE_KEPT_FOR: u64 = 3 * 24 * 60 * 60;
/// Maximum allowed icon payload size (256 KiB).
const LARGEST_ICON: usize = 256 * 1024;
/// Maximum concurrent icon fetches.
const AT_ONCE: usize = 4;
/// Key derivation purpose string for the icon cache. Changing this invalidates existing caches.
const PURPOSE: &str = "website icons";

/// Raw icon image bytes returned by the icon service (PNG, ICO, JPEG, GIF, BMP, or WebP) for
/// decoding by the client's UI toolkit.
pub type Icon = Arc<Vec<u8>>;

/// In-memory cache and fetch coordinator for website icons.
pub(crate) struct Icons {
    known: Mutex<HashMap<String, Slot>>,
    at_once: Arc<Semaphore>,
    /// The client for fetching, with the route it was made for.
    http: Mutex<Option<(Arc<Route>, reqwest::Client)>>,
}

enum Slot {
    /// A fetch is currently in flight.
    Loading,
    /// Fetch completed: either the icon bytes or `None` if unavailable.
    Known(Option<Icon>),
}

/// Result of [`Icons::claim`] for a hostname.
pub(crate) enum Claim {
    /// Already resolved in memory.
    Known(Option<Icon>),
    /// Another task is already fetching this icon.
    Loading,
    /// Caller claimed the slot and should invoke [`Icons::load`].
    Mine,
}

impl Icons {
    pub(crate) fn new() -> Self {
        Self {
            known: Mutex::new(HashMap::new()),
            at_once: Arc::new(Semaphore::new(AT_ONCE)),
            http: Mutex::new(None),
        }
    }

    /// Looks up a hostname's icon status, claiming the fetch slot if no fetch is in progress.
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

    /// Loads an icon for `host` from the encrypted disk cache or the icon service, updates the
    /// in-memory cache, and returns whether an icon was found.
    ///
    /// If the vault is locked while loading, the slot is cleared so it will be retried later.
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

    /// Clears the in-memory icon cache on vault lock so visited hostnames do not remain in RAM.
    pub(crate) fn clear(&self) {
        self.known().clear();
    }

    fn known(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns `None` if the vault is locked; otherwise `Some(icon)` or `Some(None)`.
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
        let Some(http) = core.route().await.ok().and_then(|route| self.http(route)) else {
            return Some(kept.and_then(|(_, icon)| icon));
        };
        match fetch(&http, &icon_url(&server, host)).await {
            Fetched::Icon(bytes) => {
                write(core, &file, &key, now, &bytes);
                Some(Some(Arc::new(bytes)))
            }
            Fetched::Nothing => {
                write(core, &file, &key, now, &[]);
                Some(None)
            }
            // Service unreachable: fall back to any stale cached icon and retry next unlock.
            Fetched::Unreachable => Some(kept.and_then(|(_, icon)| icon)),
        }
    }

    /// Returns the client for fetching by `route`. Icons share one, and with it their
    /// connections to the icon service, until the route changes.
    fn http(&self, route: Arc<Route>) -> Option<reqwest::Client> {
        let mut http = self
            .http
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((made_for, client)) = &*http
            && *made_for == route
        {
            return Some(client.clone());
        }
        let client = crate::proxy::client(&route)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .ok()?;
        *http = Some((route, client.clone()));
        Some(client)
    }
}

/// Returns the first public website hostname from `uris`, or `None` if none qualifies.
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

/// Returns whether `host` looks like a public Internet hostname safe to query on the icon service.
pub(crate) fn is_public_name(host: &str) -> bool {
    const PRIVATE_ENDINGS: [&str; 14] = [
        // Anonymity-network TLDs: never leak these hostnames to an external icon service.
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
        // Reject all-numeric TLDs (not valid public TLDs; often non-standard IP notation).
        && !ending.bytes().all(|byte| byte.is_ascii_digit())
        && !PRIVATE_ENDINGS.contains(&ending.to_ascii_lowercase().as_str())
}

/// Builds the icon URL for `host` on `server`. Hosted Bitwarden uses dedicated icon domains;
/// self-hosted servers serve icons under `/icons/`.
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
    /// The service responded without a valid icon (e.g., 404 or non-image body).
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

/// Checks magic bytes for common raster icon formats to avoid caching HTML error pages.
/// Actual decoding is handled by each client's UI toolkit.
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

/// Reads and decrypts a cached icon entry, returning `(fetched_at, icon)`.
/// Returns `None` if missing, corrupted, or encrypted under a different key.
fn read(file: &PathBuf, key: &LocalKey) -> Option<(u64, Option<Icon>)> {
    let kept = fs::read(file).ok()?;
    let opened = key.open(&kept).ok()?;
    let (fetched_at, icon) = opened.split_first_chunk::<8>()?;
    let icon = (!icon.is_empty()).then(|| Arc::new(icon.to_vec()));
    Some((u64::from_be_bytes(*fetched_at), icon))
}

/// Encrypts and writes a cache entry atomically. Write errors are ignored (the icon will simply
/// be fetched again later).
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

/// Deletes the on-disk icon cache directory (called on logout).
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
        // Skips non-web and private addresses to pick the first public website.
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
        // Internationalized domain names are punycode-encoded.
        assert_eq!(
            host(&["https://bücher.example"]).as_deref(),
            Some("xn--bcher-kva.example")
        );

        // Non-public, local, and non-HTTP hosts are never queried.
        for private in [
            "http://192.168.1.1/admin",
            "https://[::1]:8443",
            "http://localhost:3000",
            "http://router",
            "https://nas.local",
            "https://wiki.corp",
            "printer.lan",
            "https://intranet.example.internal",
            // Anonymity-network domains are excluded as well.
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
