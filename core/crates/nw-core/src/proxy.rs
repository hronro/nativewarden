//! Which proxy, if any, a connection to a server goes through.
//!
//! Every connection the core makes starts from [`client`]: API requests, file transfers, website
//! icons, and live sync notifications. The person chooses between no proxy, one they entered,
//! and the system's ([`ProxyMode`]), which is the default and means, in this order:
//!
//! 1. The environment variables `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`, as `curl` does. If
//!    any of them is set, they decide alone.
//! 2. The proxy in the operating system's settings, which the hosting process reads (see
//!    [`Core::set_system_proxy`](crate::Core::set_system_proxy)) because that takes platform APIs
//!    this crate avoids. What the settings mean is decided here, the same for every platform.
//!
//! `NO_PROXY` lists addresses to reach directly in both of these cases.
//!
//! A proxy that cannot be used is an error. The connection is never made without it: that would
//! show the network an address the person meant to keep from it.

use std::{
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use hyper_util::client::proxy::matcher::Matcher;
use reqwest::{StatusCode, Url};
use url::Host;

use crate::{
    error::{Error, Result},
    paths::Paths,
    store,
};

mod choice;

pub(crate) use choice::{ManualProxy, ProxyChoice};
pub use choice::{ProxyInput, ProxyKind, ProxyMode};

/// How long settings are used before they are read again. Long enough that a screenful of icons
/// reads them once, and short enough that a changed setting is in effect by the time somebody is
/// back in the app.
const KEPT_FOR: Duration = Duration::from_secs(2);

/// The proxy that the operating system's settings name.
///
/// A proxy is a URL whose scheme says how to speak to it: `http://`, `https://`, `socks4://`
/// (host names are resolved on this computer), `socks4a://`, or `socks5h://` (host names are
/// resolved by the proxy).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemProxy {
    /// The proxy for `http://` addresses.
    pub http: Option<String>,
    /// The proxy for `https://` addresses. This is usually an `http://` URL: the connection to
    /// the proxy is plain, and what goes through it is encrypted up to the server.
    pub https: Option<String>,
    /// The SOCKS proxy, for addresses that neither of the others is for.
    pub socks: Option<String>,
    /// Addresses to reach directly. Each is a host name in which `*` stands for anything, an IP
    /// address, a network such as `10.0.0.0/8` or `169.254/16`, or `<local>` for host names
    /// without a dot. A host may be followed by a port and preceded by a scheme, and then only
    /// covers those. This computer itself is always reached directly.
    pub bypass: Vec<String>,
}

impl SystemProxy {
    /// Adds a [`bypass`](Self::bypass) entry that also covers the subdomains of the host it
    /// names, as in GNOME's and KDE's settings and in `NO_PROXY`.
    pub fn bypass_with_subdomains(&mut self, entry: &str) {
        let entry = entry.trim();
        let name = entry
            .strip_prefix("*.")
            .or_else(|| entry.strip_prefix('.'))
            .unwrap_or(entry);
        if name.is_empty() {
            return;
        }
        self.bypass.push(name.to_owned());
        if !name.contains('/') && name.parse::<IpAddr>().is_err() {
            self.bypass.push(format!("*.{name}"));
        }
    }

    /// Whether every address is reached directly.
    fn is_none(&self) -> bool {
        self.http.is_none() && self.https.is_none() && self.socks.is_none()
    }

    /// Whether each proxy is a URL that reqwest can use. It would pass over any other, and
    /// connect directly.
    fn is_usable(&self) -> bool {
        [&self.http, &self.https, &self.socks]
            .into_iter()
            .flatten()
            .all(|proxy| {
                Url::parse(proxy).is_ok_and(|url| {
                    let schemes = ["http", "https", "socks4", "socks4a", "socks5", "socks5h"];
                    url.has_host() && schemes.contains(&url.scheme())
                })
            })
    }

    /// The proxy to reach `address` through, or `None` to connect directly.
    fn proxy_for(&self, address: &Url) -> Option<&str> {
        let own = match address.scheme() {
            "http" => &self.http,
            "https" => &self.https,
            _ => return None,
        };
        let proxy = own.as_deref().or(self.socks.as_deref())?;
        let direct = is_this_computer(address)
            || self
                .bypass
                .iter()
                .any(|entry| covers(entry.trim(), address));
        (!direct).then_some(proxy)
    }
}

/// Whether `address` is on this computer, which no proxy could reach for us.
fn is_this_computer(address: &Url) -> bool {
    match address.host() {
        Some(Host::Domain(name)) => name == "localhost" || name.ends_with(".localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether the [`SystemProxy::bypass`] entry covers `address`.
fn covers(entry: &str, address: &Url) -> bool {
    let (name, ip) = match address.host() {
        Some(Host::Domain(name)) => (name.to_owned(), None),
        Some(Host::Ipv4(ip)) => (ip.to_string(), Some(IpAddr::V4(ip))),
        Some(Host::Ipv6(ip)) => (ip.to_string(), Some(IpAddr::V6(ip))),
        None => return false,
    };
    if entry == "<local>" {
        return ip.is_none() && !name.contains('.');
    }
    let entry = match entry.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case(address.scheme()) => rest,
        Some(_) => return false,
        None => entry,
    };
    if let Some((network, bits)) = entry.split_once('/') {
        return ip.is_some_and(|ip| is_in_network(ip, network, bits));
    }
    // The colons of an IPv6 address are only told from a port's when it is in brackets.
    let (host, port) = match entry.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => (host, Some(port)),
        _ => (entry, None),
    };
    if port.is_some_and(|port| port.parse().ok() != address.port_or_known_default()) {
        return false;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(listed) => ip == Some(listed),
        Err(_) => {
            // `.corp.example` is short for `*.corp.example`.
            let any = if host.starts_with('.') { "*" } else { "" };
            fits(&format!("{any}{}", host.to_ascii_lowercase()), &name)
        }
    }
}

/// Whether `ip` is in `network`, whose first `bits` bits count. The zeros an IPv4 network ends in
/// may be left out, as in macOS's own `169.254/16`.
fn is_in_network(ip: IpAddr, network: &str, bits: &str) -> bool {
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    match ip {
        IpAddr::V4(ip) => {
            let given = network.split('.').count();
            let whole = format!("{network}{}", ".0".repeat(4_usize.saturating_sub(given)));
            whole.parse::<Ipv4Addr>().is_ok_and(|network| {
                let differs = u32::from(ip) ^ u32::from(network);
                bits <= 32 && differs.checked_shr(32 - bits).unwrap_or(0) == 0
            })
        }
        IpAddr::V6(ip) => network.parse::<Ipv6Addr>().is_ok_and(|network| {
            let differs = u128::from(ip) ^ u128::from(network);
            bits <= 128 && differs.checked_shr(128 - bits).unwrap_or(0) == 0
        }),
    }
}

/// Whether `text` fits `pattern`, in which `*` stands for any number of characters.
fn fits(pattern: &str, text: &str) -> bool {
    let Some((start, pattern)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(mut rest) = text.strip_prefix(start) else {
        return false;
    };
    let (middle, end) = pattern.rsplit_once('*').unwrap_or(("", pattern));
    for piece in middle.split('*') {
        let Some(at) = rest.find(piece) else {
            return false;
        };
        rest = &rest[at + piece.len()..];
    }
    rest.ends_with(end)
}

/// The way connections take now.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) enum Route {
    /// As the environment says: through the proxy it names, or directly.
    #[default]
    Environment,
    /// Directly, whatever the environment and the system say.
    Direct,
    /// Through the proxy that the operating system's settings name.
    System(SystemProxy),
    /// Through the proxy entered by hand.
    Manual(ManualUrl),
}

/// The URL of a proxy entered by hand. It holds the password, which is kept out of logs.
#[derive(PartialEq, Eq)]
pub(crate) struct ManualUrl(Url);

impl std::fmt::Debug for ManualUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}:{:?}", self.0.host_str(), self.0.port())
    }
}

impl Route {
    /// The route through a proxy entered by hand.
    fn manual(proxy: Option<&ManualProxy>) -> Result<Self> {
        proxy
            .and_then(ManualProxy::url)
            .map(|url| Route::Manual(ManualUrl(url)))
            .ok_or_else(|| Error::ManualProxy("no valid proxy has been entered".into()))
    }

    /// The proxy to reach `address` through, or `None` if that is up to the environment or
    /// `address` is reached directly.
    fn proxy_for(&self, address: &Url) -> Option<&str> {
        match self {
            Route::Environment | Route::Direct => None,
            Route::System(proxy) => proxy.proxy_for(address),
            Route::Manual(ManualUrl(proxy)) => {
                (!is_this_computer(address)).then_some(proxy.as_str())
            }
        }
    }

    /// Whether `address` is reached through a proxy.
    fn is_proxied(&self, address: &Url) -> bool {
        match self {
            Route::Environment => intercepts(&Matcher::from_env(), address),
            _ => self.proxy_for(address).is_some(),
        }
    }

    /// The error for a proxy that did not do its part in reaching `address`, for the reason
    /// `why`. `None` if no proxy was in between.
    fn blame(&self, address: &Url, why: String) -> Option<Error> {
        self.is_proxied(address).then_some(match self {
            Route::Manual(_) => Error::ManualProxy(why),
            _ => Error::SystemProxy(why),
        })
    }

    /// What a request that got no response is reported as.
    ///
    /// With a proxy in between, no connection was made to the server itself. A connection that
    /// could not be made is then the proxy's doing, except where the server was reached and it
    /// was encryption that failed.
    pub(crate) fn failure(&self, error: reqwest::Error) -> Error {
        let address = error.url().cloned();
        let by_proxy = error.is_connect() && !failed_to_encrypt(&error);
        // The URL makes for a noisy message and can hold a token.
        let why = causes(&error.without_url());
        address
            .filter(|_| by_proxy)
            .and_then(|address| self.blame(&address, why.clone()))
            .unwrap_or(Error::Network(why))
    }

    /// The error in `response` if it is the proxy's and not the server's: that the proxy wants a
    /// user name and password, or others than it was given. For an encrypted address the proxy
    /// says so before there is a response, which [`Route::failure`] reports.
    pub(crate) fn refusal(&self, response: &reqwest::Response) -> Option<Error> {
        (response.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .then(|| self.blame(response.url(), "proxy authorization required".into()))
            .flatten()
    }
}

/// Whether the variables that `environment` was read from name a proxy for `address`.
fn intercepts(environment: &Matcher, address: &Url) -> bool {
    address
        .as_str()
        .parse()
        .is_ok_and(|address| environment.intercept(&address).is_some())
}

/// `error` with all that caused it, in one line.
pub(crate) fn causes(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    message
}

/// Whether `error` comes from setting up encryption, as for a certificate that is not trusted.
fn failed_to_encrypt(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(error);
    while let Some(error) = next {
        let within = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        if error.is::<rustls::Error>() || within.is_some_and(|within| within.is::<rustls::Error>())
        {
            return true;
        }
        next = error.source();
    }
    false
}

/// Whether the environment names a proxy, in the variables that reqwest reads by itself.
fn environment_decides() -> bool {
    ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
        .iter()
        .flat_map(|name| [(*name).to_owned(), name.to_ascii_lowercase()])
        .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// Reads the operating system's proxy settings.
type Reader = Arc<dyn Fn() -> SystemProxy + Send + Sync>;

/// The way connections take, worked out again as they are made so that a change applies without a
/// restart, whether it was made in the system's settings or by another process of NativeWarden's.
pub(crate) struct Proxies {
    paths: Paths,
    reader: OnceLock<Reader>,
    last: Mutex<Option<(Instant, Arc<Route>)>>,
    /// Counts the choices made in this process.
    chosen: tokio::sync::watch::Sender<u64>,
}

impl Proxies {
    /// The routes for the profile at `paths`.
    pub(crate) fn new(paths: Paths) -> Self {
        Self {
            paths,
            reader: OnceLock::new(),
            last: Mutex::default(),
            chosen: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Sets how the system's settings are read. Only the first call counts.
    pub(crate) fn read_with(&self, reader: Reader) {
        let _ = self.reader.set(reader);
    }

    /// The route to connect by now.
    pub(crate) async fn current(&self) -> Result<Arc<Route>> {
        // Not kept for later if another choice is made while this one is being worked out.
        let choices = *self.chosen.borrow();
        if let Some((read_at, route)) = &*self.last()
            && read_at.elapsed() < KEPT_FOR
        {
            return Ok(route.clone());
        }
        let paths = self.paths.clone();
        let reader = self.reader.get().cloned();
        // Reading may run a program, so it is kept off the threads that drive connections.
        let route = tokio::task::spawn_blocking(move || route(&paths, reader.as_ref()))
            .await
            .unwrap_or_else(|_| {
                Err(Error::SystemProxy(
                    "the system's proxy settings could not be read".into(),
                ))
            })?;
        let route = Arc::new(route);
        let mut last = self.last();
        if *self.chosen.borrow() == choices {
            *last = Some((Instant::now(), route.clone()));
        }
        Ok(route)
    }

    /// The person's choice. One that cannot be read shows as the default, though connections
    /// then fail rather than follow it.
    pub(crate) fn choice(&self) -> ProxyChoice {
        store::load_proxy(&self.paths).unwrap_or_default()
    }

    /// Keeps the person's choice, for this and every later connection.
    pub(crate) fn choose(&self, choice: &ProxyChoice) -> Result<()> {
        store::save_proxy(&self.paths, choice)?;
        let mut last = self.last();
        self.chosen.send_modify(|count| *count += 1);
        *last = None;
        Ok(())
    }

    /// Hears of each choice made in this process.
    pub(crate) fn choices(&self) -> tokio::sync::watch::Receiver<u64> {
        self.chosen.subscribe()
    }

    fn last(&self) -> std::sync::MutexGuard<'_, Option<(Instant, Arc<Route>)>> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Works out the route for the choice kept at `paths`, with the system's settings from `reader`.
fn route(paths: &Paths, reader: Option<&Reader>) -> Result<Route> {
    let choice = store::load_proxy(paths)?;
    match choice.mode {
        ProxyMode::Off => return Ok(Route::Direct),
        ProxyMode::Manual => return Route::manual(choice.manual.as_ref()),
        ProxyMode::System => {}
    }
    let Some(reader) = reader.filter(|_| !environment_decides()) else {
        return Ok(Route::Environment);
    };
    let mut settings = reader();
    if !settings.is_usable() {
        return Err(Error::SystemProxy(
            "the proxy address in the system's settings is not valid".into(),
        ));
    }
    let direct = env::var("NO_PROXY").or_else(|_| env::var("no_proxy"));
    for entry in direct.unwrap_or_default().split(',') {
        settings.bypass_with_subdomains(entry);
    }
    Ok(Route::System(settings))
}

/// Starts an HTTP client that connects by `route`. It identifies itself as NativeWarden and uses
/// the system's certificate store.
pub(crate) fn client(route: &Arc<Route>) -> reqwest::ClientBuilder {
    // Install rustls's ring provider once per process (ignore if already installed).
    // rustls deprecates its ring provider for lacking post-quantum key exchange; ring is
    // still what this crate is built and tested with, so it is kept on purpose.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let client =
        reqwest::Client::builder().user_agent(concat!("nativewarden/", env!("CARGO_PKG_VERSION")));
    match &**route {
        Route::Environment => client,
        Route::Direct => client.no_proxy(),
        Route::System(proxy) if proxy.is_none() => client.no_proxy(),
        Route::System(_) | Route::Manual(_) => {
            let route = route.clone();
            client.proxy(reqwest::Proxy::custom(move |address| {
                route.proxy_for(address).map(str::to_owned)
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    use super::*;

    fn at(address: &str) -> Url {
        Url::parse(address).unwrap()
    }

    #[test]
    fn each_kind_of_address_has_its_own_proxy_and_socks_takes_the_rest() {
        let mut settings = SystemProxy {
            http: Some("http://one:1".into()),
            https: Some("http://two:2".into()),
            socks: Some("socks5h://three:3".into()),
            bypass: Vec::new(),
        };
        let (plain, encrypted) = (at("http://vault.example"), at("https://vault.example"));
        assert_eq!(settings.proxy_for(&plain), Some("http://one:1"));
        assert_eq!(settings.proxy_for(&encrypted), Some("http://two:2"));

        settings.https = None;
        assert_eq!(settings.proxy_for(&plain), Some("http://one:1"));
        assert_eq!(settings.proxy_for(&encrypted), Some("socks5h://three:3"));

        settings.socks = None;
        assert_eq!(settings.proxy_for(&encrypted), None);
        assert!(!settings.is_none());
        assert!(SystemProxy::default().is_none());
    }

    #[test]
    fn this_computer_is_always_reached_directly() {
        let settings = SystemProxy {
            socks: Some("socks5h://proxy:1".into()),
            ..SystemProxy::default()
        };
        for here in [
            "http://localhost:8080",
            "https://vault.localhost",
            "http://127.0.0.1:8181",
            "http://127.1.2.3",
            "http://[::1]:8181",
        ] {
            assert_eq!(settings.proxy_for(&at(here)), None, "{here}");
        }
        for elsewhere in [
            "http://localhost.example",
            "http://192.168.1.2",
            "http://nas",
        ] {
            assert!(settings.proxy_for(&at(elsewhere)).is_some(), "{elsewhere}");
        }
    }

    #[test]
    fn an_entry_covers_what_the_systems_mean_by_it() {
        let cases: [(&str, &[&str], &[&str]); 14] = [
            // A name is that host only; its subdomains take a `*`.
            (
                "Vault.example",
                &["https://vault.example", "http://VAULT.example:81"],
                &["https://a.vault.example", "https://myvault.example"],
            ),
            (
                "*.local",
                &["http://nas.local", "http://a.nas.local"],
                &["http://local", "http://nas.local.example"],
            ),
            (
                ".corp.example",
                &["http://a.corp.example"],
                &["http://corp.example"],
            ),
            ("*", &["https://vault.example", "http://10.0.0.1"], &[]),
            (
                "va*.ex*le",
                &["https://vault.example", "https://va.exle"],
                &["https://vault.example.org", "https://ava.exle"],
            ),
            (
                "<local>",
                &["http://nas", "http://nas:8080"],
                &["http://nas.lan", "http://10.0.0.1", "http://[fd00::1]"],
            ),
            // Addresses and networks, whole and shortened.
            (
                "192.168.1.2",
                &["http://192.168.1.2:81"],
                &["http://192.168.1.20"],
            ),
            (
                "192.168.*",
                &["http://192.168.7.1"],
                &["http://192.169.7.1"],
            ),
            (
                "169.254/16",
                &["http://169.254.9.9"],
                &["http://169.255.0.1", "http://a.example"],
            ),
            (
                "10.1.2.0/23",
                &["http://10.1.2.9", "http://10.1.3.9"],
                &["http://10.1.4.9", "http://[fd00::1]"],
            ),
            (
                "fd00::/8",
                &["http://[fd12::1]"],
                &["http://[fe80::1]", "http://10.0.0.1"],
            ),
            // A port and a scheme narrow an entry down.
            (
                "vault.example:8443",
                &["https://vault.example:8443"],
                &["https://vault.example"],
            ),
            (
                "[fd00::1]:443",
                &["https://[fd00::1]"],
                &["http://[fd00::1]", "https://[fd00::2]"],
            ),
            (
                "https://*.example",
                &["https://vault.example"],
                &["http://vault.example"],
            ),
        ];
        for (entry, covered, others) in cases {
            for address in covered {
                assert!(covers(entry, &at(address)), "{entry} covers {address}");
            }
            for address in others {
                assert!(!covers(entry, &at(address)), "{entry} and {address}");
            }
        }
        // What makes no sense covers nothing.
        for nonsense in [
            "",
            "/",
            "10.0.0.0/33",
            "10.0.0.0/x",
            "1.2.3.4.5/8",
            ":",
            "[",
            "://",
        ] {
            assert!(!covers(nonsense, &at("http://10.0.0.1")), "{nonsense}");
        }
        assert!(covers("0.0.0.0/0", &at("http://10.0.0.1")));
    }

    #[test]
    fn an_entry_can_be_added_with_its_subdomains() {
        for entry in [
            "corp.example",
            ".corp.example",
            "*.corp.example",
            " corp.example ",
        ] {
            let mut settings = SystemProxy::default();
            settings.bypass_with_subdomains(entry);
            assert_eq!(
                settings.bypass,
                ["corp.example", "*.corp.example"],
                "{entry}"
            );
        }
        let mut settings = SystemProxy::default();
        for entry in ["", " ", "10.0.0.0/8", "::1"] {
            settings.bypass_with_subdomains(entry);
        }
        assert_eq!(settings.bypass, ["10.0.0.0/8", "::1"]);
    }

    /// Plays a proxy for one connection: `greet` speaks its protocol and says where the client
    /// wanted to go. Returns that with the HTTP request that came through, which is answered
    /// with an empty page.
    async fn through<F>(
        scheme: &str,
        address: &str,
        greet: impl FnOnce(TcpStream) -> F,
    ) -> (String, String)
    where
        F: Future<Output = (TcpStream, String)>,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("{scheme}://{}", listener.local_addr().unwrap());
        let settings = Arc::new(Route::System(SystemProxy {
            http: Some(proxy),
            ..SystemProxy::default()
        }));
        let request = client(&settings).build().unwrap().get(address).send();
        let serve = async {
            let (wire, _) = listener.accept().await.unwrap();
            let (mut wire, wanted) = greet(wire).await;
            let mut request = vec![0; 4096];
            let length = wire.read(&mut request).await.unwrap();
            wire.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            (
                wanted,
                String::from_utf8_lossy(&request[..length]).into_owned(),
            )
        };
        let (response, seen) = tokio::join!(request, serve);
        assert_eq!(response.unwrap().status(), 204);
        seen
    }

    /// Reads exactly `count` bytes.
    async fn take(wire: &mut TcpStream, count: usize) -> Vec<u8> {
        let mut bytes = vec![0; count];
        wire.read_exact(&mut bytes).await.unwrap();
        bytes
    }

    #[tokio::test]
    async fn requests_go_through_http_and_socks_proxies() {
        // An HTTP proxy is asked for the whole address.
        let (_, request) = through("http", "http://vault.example/alive", |wire| async {
            (wire, String::new())
        })
        .await;
        assert!(
            request.starts_with("GET http://vault.example/alive "),
            "{request}"
        );

        // A SOCKS 5 proxy is given the name to resolve.
        let (wanted, request) =
            through("socks5h", "http://vault.example/alive", |mut wire| async {
                let methods = take(&mut wire, 2).await;
                assert_eq!(methods[0], 5);
                take(&mut wire, methods[1].into()).await;
                wire.write_all(&[5, 0]).await.unwrap();
                // Version 5, connect, reserved, and a host name.
                assert_eq!(take(&mut wire, 4).await, [5, 1, 0, 3]);
                let length = take(&mut wire, 1).await[0];
                let name = String::from_utf8(take(&mut wire, length.into()).await).unwrap();
                assert_eq!(take(&mut wire, 2).await, 80_u16.to_be_bytes());
                wire.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                (wire, name)
            })
            .await;
        assert_eq!(wanted, "vault.example");
        assert!(request.starts_with("GET /alive "), "{request}");

        // A SOCKS 4 proxy is given an IP address.
        let (wanted, request) = through("socks4", "http://192.0.2.7:81/alive", |mut wire| async {
            assert_eq!(take(&mut wire, 2).await, [4, 1]);
            assert_eq!(take(&mut wire, 2).await, 81_u16.to_be_bytes());
            let ip: [u8; 4] = take(&mut wire, 4).await.try_into().unwrap();
            // The user name, which is empty.
            assert_eq!(take(&mut wire, 1).await, [0]);
            wire.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
            (wire, Ipv4Addr::from(ip).to_string())
        })
        .await;
        assert_eq!(wanted, "192.0.2.7");
        assert!(request.starts_with("GET /alive "), "{request}");
    }

    /// Plays a proxy for one connection that is asked for `address` and does not make it: `greet`
    /// gives its answer. Returns what that said it had seen, and the error reported.
    async fn stopped<F>(
        address: &str,
        route: impl FnOnce(std::net::SocketAddr) -> Route,
        greet: impl FnOnce(TcpStream) -> F,
    ) -> (String, Error)
    where
        F: Future<Output = String>,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let route = Arc::new(route(listener.local_addr().unwrap()));
        let request = client(&route).build().unwrap().get(address).send();
        let serve = async { greet(listener.accept().await.unwrap().0).await };
        let (response, seen) = tokio::join!(request, serve);
        let error = match response {
            Ok(response) => route.refusal(&response).expect("a refusal"),
            Err(error) => route.failure(error),
        };
        (seen, error)
    }

    /// Reads an HTTP request and answers it with `answer`.
    async fn answered(mut wire: TcpStream, answer: &[u8]) -> String {
        let mut request = vec![0; 4096];
        let length = wire.read(&mut request).await.unwrap();
        wire.write_all(answer).await.unwrap();
        // Until the client, having understood, hangs up.
        let _ = wire.read(&mut [0; 4096]).await;
        String::from_utf8_lossy(&request[..length]).into_owned()
    }

    fn system(proxy: std::net::SocketAddr) -> Route {
        Route::System(SystemProxy {
            http: Some(format!("http://{proxy}")),
            https: Some(format!("http://{proxy}")),
            ..SystemProxy::default()
        })
    }

    fn manual(kind: ProxyKind, proxy: std::net::SocketAddr) -> Route {
        let typed = ProxyInput {
            kind,
            host: &proxy.ip().to_string(),
            port: &proxy.port().to_string(),
            username: "al ice@x",
            password: "p:a/ss%40\u{e9}",
        };
        Route::manual(Some(&ManualProxy::read(typed, None).unwrap())).unwrap()
    }

    #[tokio::test]
    async fn an_encrypted_address_is_only_named_to_the_proxy_and_a_refusal_is_final() {
        let refuse = |wire| answered(wire, b"HTTP/1.1 403 Forbidden\r\n\r\n");
        let (asked, error) = stopped("https://vault.example/secret?token=1", system, refuse).await;
        assert!(asked.starts_with("CONNECT vault.example:443 "), "{asked}");
        assert!(!asked.contains("secret"), "{asked}");
        assert!(matches!(&error, Error::SystemProxy(_)), "{error}");
        assert!(!error.to_string().contains("vault.example"), "{error}");
    }

    #[tokio::test]
    async fn a_proxy_that_wants_a_login_is_told_from_a_server_that_does() {
        const WANTS: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
            Proxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n";
        for address in ["https://vault.example/x", "http://vault.example/x"] {
            let (asked, error) = stopped(address, system, |wire| answered(wire, WANTS)).await;
            assert!(!asked.contains("proxy-authorization"), "{asked}");
            let Error::SystemProxy(why) = &error else {
                panic!("{address}: {error}");
            };
            assert!(why.contains("proxy authorization required"), "{why}");
        }
        // The same answer from a server that no proxy is in front of is the server's own.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let route = Arc::new(system("192.0.2.1:9".parse().unwrap()));
        let request = client(&route).build().unwrap().get(address).send();
        let serve = async { answered(listener.accept().await.unwrap().0, WANTS).await };
        let (response, _) = tokio::join!(
            async {
                let response = request.await.unwrap();
                route.refusal(&response).is_none()
            },
            serve
        );
        assert!(response);
    }

    #[tokio::test]
    async fn a_proxy_entered_by_hand_is_given_its_login() {
        let encoded = |text: &str| data_encoding::BASE64.encode(text.as_bytes());
        let login = "al ice@x:p:a/ss%40\u{e9}";
        let http = |proxy| manual(ProxyKind::Http, proxy);
        for address in ["https://vault.example/x", "http://vault.example/x"] {
            // Even so it refuses, as if the password were wrong.
            let answer = b"HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n";
            let (asked, error) = stopped(address, http, |wire| answered(wire, answer)).await;
            let given = format!("proxy-authorization: Basic {}", encoded(login));
            assert!(
                asked.to_lowercase().contains(&given.to_lowercase())
                    && asked.contains(&encoded(login)),
                "{asked}"
            );
            assert!(matches!(&error, Error::ManualProxy(_)), "{error}");
            assert!(!error.to_string().contains("ss%40"), "{error}");
        }

        let socks = |proxy| manual(ProxyKind::Socks5, proxy);
        let (given, error) = stopped("https://vault.example/x", socks, |mut wire| async move {
            let methods = take(&mut wire, 2).await;
            let methods = take(&mut wire, methods[1].into()).await;
            assert!(methods.contains(&2), "{methods:?}");
            wire.write_all(&[5, 2]).await.unwrap();
            assert_eq!(take(&mut wire, 1).await, [1]);
            let mut given = Vec::new();
            for _ in 0..2 {
                let length = take(&mut wire, 1).await[0];
                given.push(String::from_utf8(take(&mut wire, length.into()).await).unwrap());
            }
            wire.write_all(&[1, 1]).await.unwrap();
            given.join(":")
        })
        .await;
        assert_eq!(given, login);
        assert!(matches!(&error, Error::ManualProxy(_)), "{error}");
    }

    #[tokio::test]
    async fn only_what_the_proxy_did_is_blamed_on_it() {
        // Nothing listens there.
        let nowhere = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let tried = async |route: Route, address: &str| {
            let route = Arc::new(route);
            let request = client(&route).build().unwrap().get(address).send();
            route.failure(request.await.unwrap_err())
        };
        for address in ["http://vault.example", "https://vault.example"] {
            let error = tried(system(nowhere), address).await;
            assert!(matches!(&error, Error::SystemProxy(_)), "{error}");
            for kind in [ProxyKind::Http, ProxyKind::Socks5] {
                let error = tried(manual(kind, nowhere), address).await;
                assert!(matches!(&error, Error::ManualProxy(_)), "{kind:?}: {error}");
            }
        }
        // A server on this computer is reached without the proxy, so it is what is down.
        let here = format!("http://{nowhere}");
        for route in [
            system(nowhere),
            manual(ProxyKind::Http, nowhere),
            Route::Direct,
            Route::Environment,
        ] {
            let error = tried(route, &here).await;
            assert!(matches!(&error, Error::Network(_)), "{error}");
        }

        // The proxy did connect, to a server that does not speak TLS.
        let (_, error) = stopped("https://vault.example", system, |mut wire| async move {
            let mut request = vec![0; 4096];
            let _ = wire.read(&mut request).await.unwrap();
            wire.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let _ = wire.read(&mut request).await.unwrap();
            wire.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await
                .unwrap();
            String::new()
        })
        .await;
        assert!(matches!(&error, Error::Network(_)), "{error}");
    }

    #[test]
    fn a_proxy_the_environment_names_is_known_to_be_in_between() {
        let environment = Matcher::builder()
            .http("http://proxy.example:8080")
            .no("near.example")
            .build();
        for (address, expected) in [
            ("http://vault.example/x?y=z", true),
            ("https://vault.example/x", false),
            ("http://near.example/x", false),
        ] {
            assert_eq!(
                intercepts(&environment, &at(address)),
                expected,
                "{address}"
            );
        }
        let nothing = Matcher::builder().build();
        assert!(!intercepts(&nothing, &at("http://vault.example")));
    }

    /// The routes of a new profile, in a folder that goes with the first value.
    fn proxies() -> (tempfile::TempDir, Proxies) {
        let directory = tempfile::tempdir().unwrap();
        let proxies = Proxies::new(Paths::in_dir(directory.path()));
        (directory, proxies)
    }

    #[tokio::test]
    async fn settings_are_read_again_once_they_are_old() {
        let (_directory, proxies) = proxies();
        if environment_decides() {
            // Then the settings are never read, which is all there would be to see.
            proxies.read_with(Arc::new(|| panic!("the environment decides")));
            assert_eq!(*proxies.current().await.unwrap(), Route::Environment);
            return;
        }
        assert_eq!(*proxies.current().await.unwrap(), Route::Environment);
        proxies.last().take();

        let reads = Arc::new(Mutex::new(0));
        let counted = reads.clone();
        proxies.read_with(Arc::new(move || {
            let mut reads = counted.lock().unwrap();
            *reads += 1;
            SystemProxy {
                http: Some(format!("http://proxy:{reads}")),
                ..SystemProxy::default()
            }
        }));
        let address = at("http://vault.example");
        let first = proxies.current().await.unwrap();
        assert_eq!(first.proxy_for(&address), Some("http://proxy:1"));
        assert_eq!(proxies.current().await.unwrap(), first);
        // As if they had been read a while ago.
        if let Some((read_at, _)) = &mut *proxies.last() {
            *read_at -= KEPT_FOR;
        }
        let second = proxies.current().await.unwrap();
        assert_eq!(second.proxy_for(&address), Some("http://proxy:2"));
    }

    #[tokio::test]
    async fn the_persons_choice_comes_before_the_systems_and_applies_at_once() {
        let (directory, proxies) = proxies();
        proxies.read_with(Arc::new(|| SystemProxy {
            socks: Some("socks5h://system:1".into()),
            ..SystemProxy::default()
        }));
        let address = at("https://vault.example");
        let through = async || {
            let route = proxies.current().await?;
            Ok::<_, Error>(route.proxy_for(&address).map(str::to_owned))
        };
        if !environment_decides() {
            assert_eq!(
                through().await.unwrap().as_deref(),
                Some("socks5h://system:1")
            );
        }
        let choices = proxies.choices();
        let mut choice = ProxyChoice {
            mode: ProxyMode::Off,
            manual: None,
        };
        proxies.choose(&choice).unwrap();
        assert!(choices.has_changed().unwrap());
        assert_eq!(*proxies.current().await.unwrap(), Route::Direct);

        choice.mode = ProxyMode::Manual;
        choice.manual = Some(ManualProxy {
            kind: ProxyKind::Socks4,
            host: "mine.example".into(),
            port: 2,
            username: String::new(),
            password: Default::default(),
        });
        proxies.choose(&choice).unwrap();
        assert_eq!(
            through().await.unwrap().as_deref(),
            Some("socks4://mine.example:2")
        );
        assert_eq!(proxies.choice(), choice);
        assert_eq!(
            proxies
                .current()
                .await
                .unwrap()
                .proxy_for(&at("http://localhost:1")),
            None
        );

        // A choice that cannot be read is not taken for none, which would connect directly.
        std::fs::write(directory.path().join("proxy.json"), "{\"mode\":\"new\"}").unwrap();
        proxies.last().take();
        assert!(matches!(through().await, Err(Error::Storage(_))));
        std::fs::write(directory.path().join("proxy.json"), "{\"mode\":\"manual\"}").unwrap();
        assert!(matches!(through().await, Err(Error::ManualProxy(_))));
        // It can be made again.
        proxies.choose(&choice).unwrap();
        assert!(through().await.is_ok());
    }

    #[tokio::test]
    async fn a_system_proxy_that_makes_no_sense_is_an_error_and_not_passed_over() {
        if environment_decides() {
            return;
        }
        for nonsense in [
            "",
            "proxy:8080",
            "http://",
            "http://a b:1",
            "ftp://proxy:21",
        ] {
            let (_directory, proxies) = proxies();
            proxies.read_with(Arc::new(move || SystemProxy {
                https: Some(nonsense.into()),
                ..SystemProxy::default()
            }));
            let route = proxies.current().await;
            assert!(matches!(route, Err(Error::SystemProxy(_))), "{nonsense}");
        }
        let (_directory, proxies) = proxies();
        proxies.read_with(Arc::new(|| panic!("cannot be read")));
        assert!(matches!(
            proxies.current().await,
            Err(Error::SystemProxy(_))
        ));
    }
}
