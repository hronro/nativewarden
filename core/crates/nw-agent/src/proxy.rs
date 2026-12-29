//! Reading the proxy that the operating system's settings name.
//!
//! This only translates each system's settings into a [`SystemProxy`]; which connections go
//! through the proxy is decided in `nw-core`. It lives here rather than there because reading the
//! settings takes platform APIs that the core avoids.
//!
//! Automatic configuration (a PAC script or WPAD) and the password of a proxy that asks for one
//! are not read.

use nw_core::SystemProxy;

/// Reads the proxy that the operating system's settings name for this user, for
/// [`nw_core::Core::set_system_proxy`]. On Linux these are KDE's settings on KDE's desktop and
/// GNOME's, which other desktops and proxy tools use too, everywhere else.
///
/// Settings that cannot be read count as naming no proxy. May block for a moment.
pub fn system_proxy() -> SystemProxy {
    platform::read()
}

/// The URL of the proxy at `address`, which is `host:port` with or without a scheme, or `None` if
/// there is no such proxy. `usual` is the scheme of an address without one, and `socks` that of
/// one that says `socks://` without a version.
#[cfg(any(not(target_os = "macos"), test))]
fn url(address: &str, usual: &str, socks: &str) -> Option<String> {
    let address = address.trim();
    let (scheme, address) = address.split_once("://").unwrap_or((usual, address));
    let address = address.trim_end_matches('/');
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "socks" => socks.to_owned(),
        // As browsers do, leave resolving host names to a proxy that can.
        "socks5" => "socks5h".to_owned(),
        known @ ("http" | "https" | "socks4" | "socks4a" | "socks5h") => known.to_owned(),
        _ => return None,
    };
    (!address.is_empty()).then(|| format!("{scheme}://{address}"))
}

/// The URL of the proxy at `host` and `port`, which settings keep apart, or `None` if either is
/// missing.
#[cfg(any(not(windows), test))]
fn url_of(scheme: &str, host: &str, port: u16) -> Option<String> {
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return None;
    }
    Some(if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    })
}

#[cfg(target_os = "macos")]
mod platform {
    use core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::{CFDictionary, CFDictionaryRef},
        number::CFNumber,
        string::CFString,
    };

    use super::*;

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyProxies(store: *const std::ffi::c_void) -> CFDictionaryRef;
    }

    pub(super) fn read() -> SystemProxy {
        // SAFETY: a null store means a temporary session; the result is null or ours to release.
        let settings = unsafe { SCDynamicStoreCopyProxies(std::ptr::null()) };
        if settings.is_null() {
            return SystemProxy::default();
        }
        // SAFETY: a live dictionary with string keys, owned here. Its values are only used after
        // their type is checked.
        translate(&unsafe { CFDictionary::wrap_under_create_rule(settings) })
    }

    /// Translates the proxy dictionary, whose keys SystemConfiguration's
    /// `SCSchemaDefinitions.h` documents.
    pub(super) fn translate(settings: &CFDictionary<CFString, CFType>) -> SystemProxy {
        let value = |name: &str| settings.find(CFString::new(name));
        let number = |name: &str| value(name)?.downcast::<CFNumber>()?.to_i64();
        let proxy = |kind: &str, scheme: &str| {
            if number(&format!("{kind}Enable")) != Some(1) {
                return None;
            }
            let host = value(&format!("{kind}Proxy"))?.downcast::<CFString>()?;
            let port = number(&format!("{kind}Port"))?.try_into().ok()?;
            url_of(scheme, &host.to_string(), port)
        };
        let mut bypass: Vec<String> = value("ExceptionsList")
            .and_then(|list| list.downcast::<CFArray>())
            .iter()
            .flat_map(|list| list.iter())
            .filter_map(|entry| {
                // SAFETY: the array holds live CoreFoundation objects; this retains one.
                let entry = unsafe { CFType::wrap_under_get_rule(*entry) };
                Some(entry.downcast::<CFString>()?.to_string())
            })
            .collect();
        if number("ExcludeSimpleHostnames") == Some(1) {
            bypass.push("<local>".into());
        }
        SystemProxy {
            http: proxy("HTTP", "http"),
            https: proxy("HTTPS", "http"),
            // macOS speaks version 5.
            socks: proxy("SOCKS", "socks5h"),
            bypass,
        }
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::{
        Win32::{
            Foundation::GlobalFree,
            Networking::WinHttp::{
                WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WinHttpGetIEProxyConfigForCurrentUser,
            },
        },
        core::PWSTR,
    };

    use super::*;

    pub(super) fn read() -> SystemProxy {
        let mut settings = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
        // SAFETY: `settings` is a valid structure for the call to fill in.
        if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut settings) } == 0 {
            return SystemProxy::default();
        }
        // SAFETY: each is null or a string that the call allocated, and is taken only once.
        let [_, proxy, bypass] = unsafe {
            [
                take(settings.lpszAutoConfigUrl),
                take(settings.lpszProxy),
                take(settings.lpszProxyBypass),
            ]
        };
        windows_settings(&proxy, &bypass)
    }

    /// Copies a string that WinHTTP allocated, and frees it. Null is an empty string.
    ///
    /// # Safety
    ///
    /// `text` must be null or a null-terminated string from `GlobalAlloc`, and not used again.
    unsafe fn take(text: PWSTR) -> String {
        if text.is_null() {
            return String::new();
        }
        // SAFETY: the caller vouches for the string, which ends at its first zero.
        let copy = unsafe {
            let length = (0..).take_while(|at| *text.add(*at) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
        };
        // SAFETY: the caller vouches that this was allocated for us and is not used again.
        unsafe { GlobalFree(text.cast()) };
        copy
    }
}

/// Translates Windows' proxy settings: one proxy for everything, or `http=`, `https=`, and
/// `socks=` with one each, and the exceptions. Both are lists set apart by semicolons or spaces.
#[cfg(any(windows, test))]
fn windows_settings(proxy: &str, bypass: &str) -> SystemProxy {
    fn list(text: &str) -> impl Iterator<Item = &str> {
        text.split(|c: char| c == ';' || c.is_whitespace())
            .filter(|entry| !entry.is_empty())
    }

    let mut settings = SystemProxy {
        bypass: list(bypass).map(str::to_owned).collect(),
        ..SystemProxy::default()
    };
    // Windows itself, and Edge and Chrome with it, speak SOCKS version 4 unless told otherwise.
    const SOCKS: &str = "socks4";
    for entry in list(proxy) {
        match entry.split_once('=') {
            None => {
                settings.http = url(entry, "http", SOCKS);
                settings.https = settings.http.clone();
            }
            Some((kind, address)) => match kind.to_ascii_lowercase().as_str() {
                "http" => settings.http = url(address, "http", SOCKS),
                "https" => settings.https = url(address, "http", SOCKS),
                "socks" => settings.socks = url(address, SOCKS, SOCKS),
                _ => {}
            },
        }
    }
    settings
}

#[cfg(not(any(target_os = "macos", windows)))]
mod platform {
    use std::{
        env, fs,
        path::PathBuf,
        process::{Command, Stdio},
    };

    use super::*;

    pub(super) fn read() -> SystemProxy {
        let desktop = env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        if desktop
            .split(':')
            .any(|name| name.eq_ignore_ascii_case("KDE"))
        {
            let settings = env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|folder| folder.is_absolute())
                .or_else(|| Some(nw_core::home_dir()?.join(".config")))
                .and_then(|folder| fs::read_to_string(folder.join("kioslaverc")).ok());
            return kde_settings(&settings.unwrap_or_default());
        }
        // GNOME keeps its settings in a database of its own. This program comes with GLib, so it
        // is there wherever the settings are.
        let listed = Command::new("gsettings")
            .args(["list-recursively", "org.gnome.system.proxy"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        match listed {
            Ok(listed) if listed.status.success() => {
                gnome_settings(&String::from_utf8_lossy(&listed.stdout))
            }
            _ => SystemProxy::default(),
        }
    }
}

/// Translates GNOME's proxy settings, as `gsettings list-recursively` prints them: a schema, a
/// key, and a value on each line.
#[cfg(any(not(any(target_os = "macos", windows)), test))]
fn gnome_settings(listed: &str) -> SystemProxy {
    let value = |schema: &str, key: &str| {
        listed.lines().find_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let found = parts.next()?.strip_prefix("org.gnome.system.proxy")? == schema
                && parts.next()? == key;
            parts.next().filter(|_| found).map(str::trim)
        })
    };
    // Strings are in quotes, and none of these can have one inside.
    let text = |value: &str| value.trim_matches(['\'', '"']).to_owned();

    if value("", "mode").map(text).as_deref() != Some("manual") {
        return SystemProxy::default();
    }
    let proxy = |kind: &str, scheme: &str| {
        let host = text(value(kind, "host")?);
        url_of(scheme, &host, value(kind, "port")?.parse().ok()?)
    };
    let mut settings = SystemProxy {
        http: proxy(".http", "http"),
        https: proxy(".https", "http"),
        socks: proxy(".socks", "socks5h"),
        bypass: Vec::new(),
    };
    let ignored = value("", "ignore-hosts").unwrap_or_default();
    let ignored = ignored.trim_start_matches("@as ").trim_matches(['[', ']']);
    for entry in ignored.split(',') {
        settings.bypass_with_subdomains(&text(entry.trim()));
    }
    settings
}

/// Translates KDE's proxy settings, from its `kioslaverc` file.
#[cfg(any(not(any(target_os = "macos", windows)), test))]
fn kde_settings(file: &str) -> SystemProxy {
    let value = |key: &str| {
        file.lines()
            .map(str::trim)
            .skip_while(|line| *line != "[Proxy Settings]")
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| name.trim() == key)
            .map(|(_, value)| value.trim())
    };
    // 1 is a proxy set by hand. With `ReversedException`, the exceptions are the only addresses
    // that go through it, which is not supported.
    if value("ProxyType") != Some("1") || value("ReversedException") == Some("true") {
        return SystemProxy::default();
    }
    // KDE writes a space between the host and the port.
    let proxy = |key: &str, usual: &str| {
        let address = value(key)?.split_whitespace().collect::<Vec<_>>();
        url(&address.join(":"), usual, "socks5h")
    };
    let mut settings = SystemProxy {
        http: proxy("httpProxy", "http"),
        https: proxy("httpsProxy", "http"),
        socks: proxy("socksProxy", "socks5h"),
        bypass: Vec::new(),
    };
    for entry in value("NoProxyFor").unwrap_or_default().split(',') {
        settings.bypass_with_subdomains(entry);
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some(url: &str) -> Option<String> {
        Some(url.to_owned())
    }

    #[test]
    fn the_settings_of_this_computer_can_be_read() {
        // What they say is this computer's business; reading them must not fail.
        let _ = system_proxy();
    }

    #[test]
    fn addresses_become_urls() {
        assert_eq!(url("a:1", "http", "socks4"), some("http://a:1"));
        assert_eq!(url(" http://a:1/ ", "x", "x"), some("http://a:1"));
        assert_eq!(url("SOCKS://a:1", "http", "socks4"), some("socks4://a:1"));
        assert_eq!(url("socks5://a:1", "http", "socks4"), some("socks5h://a:1"));
        for nothing in ["", " ", "http://", "ftp://a:1", "quic://a:1"] {
            assert_eq!(url(nothing, "http", "socks4"), None, "{nothing}");
        }
        assert_eq!(url_of("http", "a", 1), some("http://a:1"));
        assert_eq!(url_of("http", "fd00::1", 1), some("http://[fd00::1]:1"));
        assert_eq!(url_of("http", "", 1), None);
        assert_eq!(url_of("http", "a", 0), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_settings_are_translated() {
        use core_foundation::{
            array::CFArray,
            base::{CFType, TCFType},
            dictionary::CFDictionary,
            number::CFNumber,
            string::CFString,
        };

        let number = |value: i32| CFNumber::from(value).as_CFType();
        let text = |value: &str| CFString::new(value).as_CFType();
        let translate = |pairs: Vec<(&str, CFType)>| {
            let pairs: Vec<_> = pairs
                .into_iter()
                .map(|(key, value)| (CFString::new(key), value))
                .collect();
            platform::translate(&CFDictionary::from_CFType_pairs(&pairs))
        };
        let exceptions = CFArray::from_CFTypes(&[text("*.local"), text("169.254/16"), number(7)]);
        let settings = translate(vec![
            ("HTTPEnable", number(1)),
            ("HTTPProxy", text("web.example")),
            ("HTTPPort", number(8080)),
            // Filled in and turned off, as System Settings leaves a proxy that was in use.
            ("HTTPSEnable", number(0)),
            ("HTTPSProxy", text("web.example")),
            ("HTTPSPort", number(8443)),
            ("SOCKSEnable", number(1)),
            ("SOCKSProxy", text("fd00::1")),
            ("SOCKSPort", number(1080)),
            ("ExceptionsList", exceptions.as_CFType()),
            ("ExcludeSimpleHostnames", number(1)),
        ]);
        assert_eq!(
            settings,
            SystemProxy {
                http: some("http://web.example:8080"),
                https: None,
                socks: some("socks5h://[fd00::1]:1080"),
                bypass: vec!["*.local".into(), "169.254/16".into(), "<local>".into()],
            }
        );
        // Values of the wrong type, or none.
        let odd = translate(vec![
            ("HTTPEnable", text("1")),
            ("HTTPSEnable", number(1)),
            ("HTTPSProxy", number(1)),
            ("SOCKSEnable", number(1)),
            ("SOCKSProxy", text("a")),
            ("SOCKSPort", number(70_000)),
            ("ExceptionsList", text("*.local")),
        ]);
        assert_eq!(odd, SystemProxy::default());
    }

    #[test]
    fn windows_settings_are_translated() {
        // What the Settings app writes: one proxy for everything.
        assert_eq!(
            windows_settings("127.0.0.1:8080", "*.corp.example;192.168.*;<local>"),
            SystemProxy {
                http: some("http://127.0.0.1:8080"),
                https: some("http://127.0.0.1:8080"),
                socks: None,
                bypass: vec![
                    "*.corp.example".into(),
                    "192.168.*".into(),
                    "<local>".into()
                ],
            }
        );
        // What the older Internet Options dialog writes with a proxy for each protocol.
        assert_eq!(
            windows_settings("ftp=a:1;http=b:2;https=c:3;socks=d:4", ""),
            SystemProxy {
                http: some("http://b:2"),
                https: some("http://c:3"),
                socks: some("socks4://d:4"),
                bypass: Vec::new(),
            }
        );
        // A SOCKS version can be given, in either form.
        let everything = windows_settings("socks5://a:1", "");
        assert_eq!(everything.http, some("socks5h://a:1"));
        assert_eq!(everything.https, some("socks5h://a:1"));
        let only_socks = windows_settings("socks=socks5://a:1", "");
        assert_eq!(only_socks.socks, some("socks5h://a:1"));
        assert_eq!(only_socks.https, None);
        assert_eq!(windows_settings("", ""), SystemProxy::default());
    }

    #[test]
    fn gnome_settings_are_translated() {
        let listed = |mode: &str, ignored: &str| {
            format!(
                "org.gnome.system.proxy autoconfig-url ''\n\
                 org.gnome.system.proxy ignore-hosts {ignored}\n\
                 org.gnome.system.proxy mode '{mode}'\n\
                 org.gnome.system.proxy use-same-proxy true\n\
                 org.gnome.system.proxy.ftp host ''\n\
                 org.gnome.system.proxy.ftp port 0\n\
                 org.gnome.system.proxy.http enabled false\n\
                 org.gnome.system.proxy.http host 'web.example'\n\
                 org.gnome.system.proxy.http port 8080\n\
                 org.gnome.system.proxy.https host ''\n\
                 org.gnome.system.proxy.https port 0\n\
                 org.gnome.system.proxy.socks host '127.0.0.1'\n\
                 org.gnome.system.proxy.socks port 1080\n"
            )
        };
        let settings = gnome_settings(&listed(
            "manual",
            "['localhost', '127.0.0.0/8', '::1', 'corp.example']",
        ));
        assert_eq!(
            settings,
            SystemProxy {
                http: some("http://web.example:8080"),
                https: None,
                socks: some("socks5h://127.0.0.1:1080"),
                bypass: [
                    "localhost",
                    "*.localhost",
                    "127.0.0.0/8",
                    "::1",
                    "corp.example",
                    "*.corp.example",
                ]
                .map(str::to_owned)
                .to_vec(),
            }
        );
        let ignoring_nothing = gnome_settings(&listed("manual", "@as []"));
        assert!(ignoring_nothing.bypass.is_empty());
        for not_by_hand in ["none", "auto"] {
            let settings = gnome_settings(&listed(not_by_hand, "[]"));
            assert_eq!(settings, SystemProxy::default(), "{not_by_hand}");
        }
        assert_eq!(gnome_settings(""), SystemProxy::default());
    }

    #[test]
    fn kde_settings_are_translated() {
        let file = |kind: &str, more: &str| {
            format!(
                "[$Version]\nupdate_info=x\n\n[Proxy Settings]\n\
                 NoProxyFor=localhost, .corp.example\nProxyType={kind}\n\
                 httpProxy=http://web.example 8080\nhttpsProxy=http://web.example:8443\n\
                 socksProxy=socks://127.0.0.1 1080\n{more}\n[Other]\nftpProxy=x\n"
            )
        };
        assert_eq!(
            kde_settings(&file("1", "ftpProxy=")),
            SystemProxy {
                http: some("http://web.example:8080"),
                https: some("http://web.example:8443"),
                socks: some("socks5h://127.0.0.1:1080"),
                bypass: ["localhost", "*.localhost", "corp.example", "*.corp.example"]
                    .map(str::to_owned)
                    .to_vec(),
            }
        );
        for (kind, more) in [
            ("0", ""),
            ("2", ""),
            ("4", ""),
            ("1", "ReversedException=true"),
        ] {
            let settings = kde_settings(&file(kind, more));
            assert_eq!(settings, SystemProxy::default(), "{kind} {more}");
        }
        assert_eq!(kde_settings("ProxyType=1\n"), SystemProxy::default());
    }
}
