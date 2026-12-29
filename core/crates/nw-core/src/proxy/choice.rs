//! The person's choice of proxy, and the rules for one entered by hand.
//!
//! The choice is kept apart from the other settings (see [`crate::store`]): it is needed to log
//! in, before there is a vault whose key could sign it.

use std::fmt;

use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Which proxy connections go through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// None: servers are always reached directly.
    Off,
    /// The one that environment variables or the operating system's settings name, if any.
    #[default]
    System,
    /// The one entered in NativeWarden.
    Manual,
}

/// How to speak to a proxy that was entered by hand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    /// An HTTP proxy.
    #[default]
    Http,
    /// A SOCKS 4 proxy. Host names are resolved on this computer.
    Socks4,
    /// A SOCKS 5 proxy. Host names are resolved by the proxy.
    Socks5,
}

impl ProxyKind {
    /// Whether a user name and password can be given to such a proxy. SOCKS 4 knows none.
    pub fn takes_login(self) -> bool {
        self != ProxyKind::Socks4
    }

    /// The port such a proxy usually listens on, for a form to suggest. It is used if none is
    /// entered.
    pub fn usual_port(self) -> u16 {
        match self {
            ProxyKind::Http => 8080,
            ProxyKind::Socks4 | ProxyKind::Socks5 => 1080,
        }
    }

    fn scheme(self) -> &'static str {
        match self {
            ProxyKind::Http => "http",
            ProxyKind::Socks4 => "socks4",
            ProxyKind::Socks5 => "socks5h",
        }
    }
}

/// A proxy as typed into a form.
#[derive(Clone, Copy)]
pub struct ProxyInput<'a> {
    /// How to speak to it.
    pub kind: ProxyKind,
    /// Its host name or IP address.
    pub host: &'a str,
    /// Its port, or nothing for the [usual one](ProxyKind::usual_port).
    pub port: &'a str,
    /// The user name it asks for, or empty.
    pub username: &'a str,
    /// The password it asks for. Empty stands for the saved one, which is never shown.
    pub password: &'a str,
}

/// A proxy that was entered by hand, checked by [`ManualProxy::read`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ManualProxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: Zeroizing<String>,
}

impl fmt::Debug for ManualProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither the user name nor the password belongs in a log.
        write!(f, "{:?} proxy {}:{}", self.kind, self.host, self.port)
    }
}

impl ManualProxy {
    /// Checks what was typed. `saved` is the proxy to take the password from if none was typed.
    ///
    /// The saved password only goes to the proxy and user it was typed for: otherwise somebody
    /// else at this computer could have it sent to a proxy of their own.
    pub(crate) fn read(input: ProxyInput<'_>, saved: Option<&ManualProxy>) -> Result<Self> {
        let invalid = |why: &str| Err(Error::InvalidInput(why.to_owned()));
        let host = input.host.trim();
        // An IPv6 address may be typed without the brackets that a URL has it in.
        let bracketed = format!("[{host}]");
        let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            &bracketed
        } else {
            host
        };
        let Ok(host) = Host::parse(host) else {
            return invalid(
                "enter the proxy's host name or IP address on its own, such as proxy.example.com",
            );
        };
        let port = match input.port.trim() {
            "" => input.kind.usual_port(),
            port => match port.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return invalid("enter the proxy's port, a number from 1 to 65535"),
            },
        };
        let mut proxy = Self {
            kind: input.kind,
            host: host.to_string(),
            port,
            username: String::new(),
            password: Zeroizing::default(),
        };
        if !input.kind.takes_login() {
            return Ok(proxy);
        }
        proxy.username = input.username.trim().to_owned();
        proxy.password = Zeroizing::new(input.password.to_owned());
        if proxy.username.is_empty() {
            if !proxy.password.is_empty() {
                return invalid("enter the user name that goes with the proxy's password");
            }
            return Ok(proxy);
        }
        if let Some(saved) = saved
            && proxy.password.is_empty()
            && !saved.password.is_empty()
        {
            if (&saved.host, saved.port, &saved.username)
                != (&proxy.host, proxy.port, &proxy.username)
            {
                return invalid(
                    "enter the proxy's password again: the saved one is for another proxy or user name",
                );
            }
            proxy.password = saved.password.clone();
        }
        // What the protocols have no way to say.
        if input.kind == ProxyKind::Http && proxy.username.contains(':') {
            return invalid("the user name for an HTTP proxy cannot contain a colon");
        }
        if input.kind == ProxyKind::Socks5
            && (proxy.username.len() > 255 || proxy.password.len() > 255)
        {
            return invalid("the user name or password is too long for a SOCKS 5 proxy");
        }
        Ok(proxy)
    }

    /// The proxy as a URL, with the user name and password. `None` if it cannot be one, which
    /// only a file changed by something else can bring about.
    pub(crate) fn url(&self) -> Option<Url> {
        let mut url = Url::parse(&format!(
            "{}://{}:{}",
            self.kind.scheme(),
            self.host,
            self.port
        ))
        .ok()?;
        if !self.username.is_empty() {
            // What a URL cannot have as it is gets escaped here, except for a `%`: it is taken to
            // have been escaped already, so `%40` in a password would arrive as `@`.
            let escaped = |text: &str| Zeroizing::new(text.replace('%', "%25"));
            url.set_username(&escaped(&self.username)).ok()?;
            url.set_password(Some(&escaped(&self.password))).ok()?;
        }
        Some(url)
    }
}

/// What is kept of the person's choice, in `proxy.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProxyChoice {
    #[serde(default)]
    pub mode: ProxyMode,
    /// The last proxy entered by hand, kept while another mode is chosen.
    #[serde(default)]
    pub manual: Option<ManualProxy>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPED: ProxyInput<'_> = ProxyInput {
        kind: ProxyKind::Http,
        host: "proxy.example",
        port: "8080",
        username: "alice",
        password: "s3cret",
    };

    #[test]
    fn a_proxy_is_an_address_and_a_port() {
        for (host, port, url) in [
            ("proxy.example", "8080", "http://proxy.example:8080/"),
            (" Proxy.Example ", " 81 ", "http://proxy.example:81/"),
            ("192.0.2.7", "3128", "http://192.0.2.7:3128/"),
            ("fd00::1", "3128", "http://[fd00::1]:3128/"),
            ("[fd00::1]", "3128", "http://[fd00::1]:3128/"),
            (
                "bücher.example",
                "3128",
                "http://xn--bcher-kva.example:3128/",
            ),
        ] {
            let typed = ProxyInput {
                host,
                port,
                username: "",
                password: "",
                ..TYPED
            };
            let proxy = ManualProxy::read(typed, None).unwrap();
            assert_eq!(proxy.url().unwrap().as_str(), url);
        }
        for (host, port) in [
            ("", "8080"),
            ("http://proxy.example", "8080"),
            ("proxy.example:8080", "8080"),
            ("alice@proxy.example", "8080"),
            ("proxy example", "8080"),
            ("proxy.example/", "8080"),
            ("proxy.example", "0"),
            ("proxy.example", "65536"),
            ("proxy.example", "http"),
        ] {
            let typed = ProxyInput {
                host,
                port,
                ..TYPED
            };
            assert!(
                matches!(ManualProxy::read(typed, None), Err(Error::InvalidInput(_))),
                "{host} {port}"
            );
        }
    }

    #[test]
    fn a_proxy_with_no_port_entered_is_on_the_usual_one() {
        for (kind, port) in [
            (ProxyKind::Http, 8080),
            (ProxyKind::Socks4, 1080),
            (ProxyKind::Socks5, 1080),
        ] {
            let typed = ProxyInput {
                kind,
                port: " ",
                ..TYPED
            };
            assert_eq!(ManualProxy::read(typed, None).unwrap().port, port);
        }
    }

    /// One byte more than SOCKS 5 can say.
    const LONG: &str = match std::str::from_utf8(&[b'x'; 256]) {
        Ok(text) => text,
        Err(_) => "",
    };

    #[test]
    fn each_kind_takes_the_login_it_has_a_way_to_send() {
        let read = |kind, username, password| {
            ManualProxy::read(
                ProxyInput {
                    kind,
                    username,
                    password,
                    ..TYPED
                },
                None,
            )
        };
        let http = read(ProxyKind::Http, "alice", "a:b/c@d é%").unwrap();
        assert_eq!(
            http.url().unwrap().as_str(),
            "http://alice:a%3Ab%2Fc%40d%20%C3%A9%25@proxy.example:8080/"
        );
        // SOCKS 4 has no password, so none is kept that would seem to be in use.
        let socks4 = read(ProxyKind::Socks4, "alice", "s3cret").unwrap();
        assert_eq!(
            (socks4.username.as_str(), socks4.password.as_str()),
            ("", "")
        );
        assert_eq!(
            socks4.url().unwrap().as_str(),
            "socks4://proxy.example:8080"
        );
        let socks5 = read(ProxyKind::Socks5, "alice", "s3cret").unwrap();
        assert_eq!(
            socks5.url().unwrap().as_str(),
            "socks5h://alice:s3cret@proxy.example:8080"
        );

        assert!(read(ProxyKind::Http, "", "s3cret").is_err());
        assert!(read(ProxyKind::Http, "a:b", "s3cret").is_err());
        assert!(read(ProxyKind::Socks5, "a:b", "s3cret").is_ok());
        assert!(read(ProxyKind::Socks5, "alice", LONG).is_err());
        assert!(read(ProxyKind::Http, "alice", "").is_ok());
    }

    #[test]
    fn the_saved_password_only_goes_where_it_was_typed_for() {
        let saved = ManualProxy::read(TYPED, None).unwrap();
        let untouched = ProxyInput {
            password: "",
            ..TYPED
        };
        let read = |input| ManualProxy::read(input, Some(&saved));
        assert_eq!(read(untouched).unwrap(), saved);
        // The same proxy, spoken to differently.
        let socks = read(ProxyInput {
            kind: ProxyKind::Socks5,
            ..untouched
        });
        assert_eq!(socks.unwrap().password, saved.password);

        for elsewhere in [
            ProxyInput {
                host: "evil.example",
                ..untouched
            },
            ProxyInput {
                port: "8081",
                ..untouched
            },
            ProxyInput {
                username: "bob",
                ..untouched
            },
        ] {
            assert!(matches!(read(elsewhere), Err(Error::InvalidInput(_))));
        }
        // Without a user name there is no login, and the saved password goes too.
        let open = read(ProxyInput {
            host: "evil.example",
            username: "",
            ..untouched
        });
        assert!(open.unwrap().password.is_empty());
        // Typed again, it can go anywhere.
        let moved = read(ProxyInput {
            host: "other.example",
            ..TYPED
        });
        assert_eq!(moved.unwrap().password.as_str(), "s3cret");
    }

    #[test]
    fn a_password_is_not_in_what_is_logged() {
        let proxy = ManualProxy::read(TYPED, None).unwrap();
        let logged = format!("{proxy:?}");
        assert!(logged.contains("proxy.example"), "{logged}");
        assert!(
            !logged.contains("s3cret") && !logged.contains("alice"),
            "{logged}"
        );
    }
}
