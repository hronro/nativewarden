//! Which logins are for a page or an app, so that they can be offered where a login is asked
//! for.
//!
//! A login has addresses, and each says how it is compared with the address of whatever is
//! asking. The rules are Bitwarden's, so that a login made in one client is offered in the
//! same places by this one:
//!
//! - by domain, which is how it is done when nothing else is said: the two have the same
//!   registrable domain, `example.com` for `login.example.com`, or domains the account or
//!   the server says are one another's equivalents;
//! - by host: the same host, and the same port where one is given;
//! - by what the address begins with, or by the whole of it;
//! - by a regular expression, which the address is searched for, whatever its case;
//! - never.
//!
//! In two places this is stricter than Bitwarden's rules as they are written, because what
//! is decided here is where a password is offered:
//!
//! - By domain and by host, both addresses have to be a website's. Bitwarden's Android app
//!   saves the app a login was used in as `androidapp://com.squareup.cash`, and read as a
//!   host that is a name under `squareup.cash`, which is somebody's to register.
//! - By its beginning, the two also have to be at the same host and port: as text,
//!   `https://example.com.evil.net/` begins with `https://example.com`.
//!
//! What a shell does with the answer is its own business: on a Mac, the system's AutoFill
//! asks an extension of the app, which asks here.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::model::{FillFacts, ItemKind, ItemSummary, UriMatch};

/// What wants a login.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum FillTarget {
    /// The address of a page: `https://example.com/login`.
    Url(String),
    /// A domain an app or a page belongs to: `example.com`.
    Domain(String),
}

impl FillTarget {
    /// The address that a login's addresses are compared with. A domain stands for the
    /// website at it.
    fn address(&self) -> Cow<'_, str> {
        match self {
            FillTarget::Url(address) => Cow::Borrowed(address.trim()),
            FillTarget::Domain(domain) => Cow::Owned(format!("https://{}", domain.trim())),
        }
    }
}

/// A login that can be offered. Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillCandidate {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// The username, for a login that has one.
    pub username: Option<String>,
    /// Whether it has a password.
    pub has_password: bool,
    /// Whether it has an authenticator key, and so a one-time code.
    pub has_code: bool,
    /// Whether it asks for the master password again before it gives anything.
    pub reprompt: bool,
}

/// What a system that suggests logins by itself is told about one: where it belongs and
/// whose it is, and nothing secret. See [`crate::Core::fill_identities`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillIdentity {
    /// The item's id, by which the login is asked for later.
    pub id: String,
    /// Where it belongs.
    pub service: FillTarget,
    /// The username.
    pub username: String,
    /// Whether it has an authenticator key, and so a one-time code.
    pub has_code: bool,
}

/// What a login is filled in for, as what fills it in says when it asks for the login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FillWanted {
    /// Its username and its password. Its code, if it has one, has nowhere to go just
    /// then, and is offered to the person at the machine for when it is asked for.
    Password,
    /// Its code, which went where it was asked for.
    Code,
}

/// What is filled in. It holds secrets, so it deliberately has no `Debug` implementation,
/// and writes itself over when it is let go of.
#[derive(Clone, Serialize, Deserialize)]
pub struct FillCredential {
    /// The username, which may be empty.
    pub username: String,
    /// The password, which may be empty.
    pub password: String,
    /// The authenticator's code for this moment, for a login that has an authenticator key.
    pub code: Option<String>,
}

impl Drop for FillCredential {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.username.zeroize();
        self.password.zeroize();
        self.code.zeroize();
    }
}

/// The domains that count as one another: the groups the account has made and the ones the
/// server keeps for everybody, such as a company's old and new names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Equivalents(Vec<Vec<String>>);

impl Equivalents {
    /// Reads the `domains` of a sync: `equivalentDomains` is a list of groups, and each of
    /// `globalEquivalentDomains` has a group as its `domains`, unless the account has
    /// turned that one off. Anything in another shape is left out.
    pub(crate) fn from_sync(domains: Option<&serde_json::Value>) -> Self {
        let group = |value: &serde_json::Value| -> Option<Vec<String>> {
            let names: Vec<String> = value
                .as_array()?
                .iter()
                .filter_map(|name| name.as_str())
                .map(|name| name.trim().to_lowercase())
                .filter(|name| !name.is_empty())
                .collect();
            (names.len() > 1).then_some(names)
        };
        let mut groups = Vec::new();
        let Some(domains) = domains else {
            return Self(groups);
        };
        // Servers have spelt these keys both ways.
        let field = |object: &serde_json::Value, name: &str| -> Option<serde_json::Value> {
            let mut capitalised = name.to_owned();
            capitalised[..1].make_ascii_uppercase();
            object
                .get(name)
                .or_else(|| object.get(capitalised))
                .cloned()
        };
        if let Some(own) = field(domains, "equivalentDomains") {
            groups.extend(own.as_array().into_iter().flatten().filter_map(group));
        }
        if let Some(global) = field(domains, "globalEquivalentDomains") {
            for entry in global.as_array().into_iter().flatten() {
                let excluded = field(entry, "excluded").and_then(|it| it.as_bool());
                if excluded != Some(true) {
                    groups.extend(field(entry, "domains").as_ref().and_then(group));
                }
            }
        }
        Self(groups)
    }

    /// Whether two registrable domains are the same site as far as logins go.
    fn same_site(&self, one: &str, other: &str) -> bool {
        one == other
            || self.0.iter().any(|group| {
                group.iter().any(|name| name == one) && group.iter().any(|name| name == other)
            })
    }
}

/// An address read as one: with `http://` put in front where it names no scheme, which is
/// how an address is saved by whoever types `example.com`. What then turns out to have a
/// name and an at sign before its host was not a website's address with its scheme left
/// off: `mailto:user@example.com` and `user@example.com` are for writing to somebody.
fn read(address: &str) -> Option<Url> {
    let address = address.trim();
    if address.contains("://") {
        Url::parse(address).ok()
    } else {
        Url::parse(&format!("http://{address}"))
            .ok()
            .filter(|url| url.username().is_empty() && url.password().is_none())
    }
}

/// Whether an address is a website's: `http` or `https`, which is also what one without a
/// scheme is read as. Anything else that has a host in it, an app's name as Bitwarden's
/// mobile apps save it, a `mailto:` or a `javascript:` address, is not compared as a
/// website is.
fn is_web(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

/// Whether two addresses, as they are written, are at the same scheme, host and port.
fn same_origin(address: &str, target: &str) -> bool {
    let (Ok(saved), Ok(asked)) = (Url::parse(address), Url::parse(target)) else {
        return false;
    };
    saved.host().is_some()
        && saved.scheme() == asked.scheme()
        && saved.host() == asked.host()
        && saved.port_or_known_default() == asked.port_or_known_default()
}

/// What a browser is given to open for an address a login has, or nothing if the address is
/// not a website's.
///
/// An address is data: it comes out of the vault as whatever was put there, by this account
/// or by whoever shares the item, and a system opens whatever scheme some program has
/// registered for. So only `http` and `https` addresses with a host are opened. One with no
/// scheme is read as the others here read it, as a website's with its scheme left off, if
/// what it names can be one: a name with a dot in it, `localhost`, or a number.
pub(crate) fn web_address(address: &str) -> Option<String> {
    let address = address.trim();
    let url = read(address).filter(is_web)?;
    if address.contains("://") {
        return url.host().map(|_| address.to_owned());
    }
    let names_a_site = match url.host()? {
        Host::Domain(name) => name.contains('.') || name.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(_) | Host::Ipv6(_) => true,
    };
    // A colon after the name is before a port, or the name was a scheme after all: one of
    // the kind that takes no slashes, `x-apple.systempreferences:` for one.
    let host_and_port = address.split(['/', '?', '#']).next().unwrap_or_default();
    let colon_is_a_ports =
        !host_and_port.contains(':') || url.port().is_some() || host_and_port.starts_with('[');
    (names_a_site && colon_is_a_ports).then(|| format!("https://{address}"))
}

/// The host of an address, in lower case and without a dot at its end.
fn host_of(url: &Url) -> Option<String> {
    Some(match url.host()? {
        Host::Domain(name) => name.trim_end_matches('.').to_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    })
    .filter(|host| !host.is_empty())
}

/// The domain a host is registered under, going by the public suffix list: `example.co.uk`
/// for `www.example.co.uk`. An IP address, `localhost`, and a host that is not under a
/// registrable domain, as a machine on a home network is not, are their own.
fn site_of(url: &Url) -> Option<String> {
    let host = host_of(url)?;
    if matches!(url.host(), Some(Host::Domain(_)))
        && host != "localhost"
        && let Some(domain) = psl::domain_str(&host)
    {
        return Some(domain.to_owned());
    }
    Some(host)
}

/// The one place where the same domain is not enough: scripts that anybody can publish
/// are served under `script.google.com`, and are not to be offered a Google login. Nor one
/// that counts as Google's by way of the domains that are taken for one another: a login
/// saved for YouTube is a Google login. So nothing is offered there for its domain. A login
/// that is meant for that very host says so by matching the host.
fn is_set_apart(target_host: &str) -> bool {
    target_host == "script.google.com"
}

/// Whether a login's address, matched the way it says, is for `target`.
pub(crate) fn is_for(
    address: &str,
    matching: UriMatch,
    target: &str,
    equivalents: &Equivalents,
) -> bool {
    let address = address.trim();
    let target = target.trim();
    if address.is_empty() || target.is_empty() {
        return false;
    }
    match matching {
        UriMatch::Default | UriMatch::Domain => {
            let (Some(saved), Some(asked)) = (read(address), read(target)) else {
                return false;
            };
            if !is_web(&saved) || !is_web(&asked) {
                return false;
            }
            let (Some(saved_site), Some(asked_site), Some(asked_host)) =
                (site_of(&saved), site_of(&asked), host_of(&asked))
            else {
                return false;
            };
            equivalents.same_site(&saved_site, &asked_site) && !is_set_apart(&asked_host)
        }
        UriMatch::Host => {
            let (Some(saved), Some(asked)) = (read(address), read(target)) else {
                return false;
            };
            // A port that goes without saying for the scheme is no port.
            is_web(&saved)
                && is_web(&asked)
                && host_of(&saved).is_some()
                && host_of(&saved) == host_of(&asked)
                && saved.port() == asked.port()
        }
        // The text begins the same, and it is the same place: a host that only begins the
        // same is another host.
        UriMatch::StartsWith => target.starts_with(address) && same_origin(address, target),
        // A slash at the end is neither here nor there.
        UriMatch::Exact => address.trim_end_matches('/') == target.trim_end_matches('/'),
        UriMatch::RegularExpression => regex_lite::RegexBuilder::new(address)
            .case_insensitive(true)
            .build()
            .is_ok_and(|pattern| pattern.is_match(target)),
        UriMatch::Never => false,
    }
}

/// Whether a login can be filled in at all: it is a login, not in the trash, and has a
/// username or a password to give.
pub(crate) fn can_fill(summary: &ItemSummary, facts: &FillFacts) -> bool {
    summary.kind == ItemKind::Login
        && !summary.trashed
        && (facts.has_password || summary.username.as_deref().is_some_and(|it| !it.is_empty()))
}

/// Whether a login is for one of `targets`.
pub(crate) fn offers(
    summary: &ItemSummary,
    facts: &FillFacts,
    targets: &[FillTarget],
    equivalents: &Equivalents,
) -> bool {
    can_fill(summary, facts)
        && targets.iter().any(|target| {
            let target = target.address();
            summary
                .uris
                .iter()
                .zip(&facts.matches)
                .any(|(address, matching)| is_for(address, *matching, &target, equivalents))
        })
}

/// Whether a login is found by `needle`, which is in lower case: for someone who looks
/// through the whole vault for a login that was not offered.
pub(crate) fn finds(summary: &ItemSummary, facts: &FillFacts, needle: &str) -> bool {
    can_fill(summary, facts) && summary.mentions(needle)
}

/// A login as it is offered.
pub(crate) fn candidate(summary: &ItemSummary, facts: &FillFacts) -> FillCandidate {
    FillCandidate {
        id: summary.id.clone(),
        name: summary.name.clone(),
        username: summary.username.clone().filter(|it| !it.is_empty()),
        has_password: facts.has_password,
        has_code: facts.has_code,
        reprompt: facts.reprompt,
    }
}

/// What the system is told about a login, so that it can suggest it: one entry for each
/// place the login belongs.
///
/// Only a login with a username and a password is suggested, since a suggestion is chosen
/// by its username and fills both. An address matched by domain or by host is a website's,
/// and the system is told its host. One matched as a whole, or by its beginning, is told as
/// it is. One that is a pattern, or is never matched, or is not a website's, says nothing
/// the system could go by.
pub(crate) fn identities(summary: &ItemSummary, facts: &FillFacts) -> Vec<FillIdentity> {
    let Some(username) = summary.username.clone().filter(|it| !it.is_empty()) else {
        return Vec::new();
    };
    if !can_fill(summary, facts) || !facts.has_password {
        return Vec::new();
    }
    let mut services: Vec<FillTarget> = Vec::new();
    for (address, matching) in summary.uris.iter().zip(&facts.matches) {
        let Some(url) = read(address) else { continue };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        let service = match matching {
            UriMatch::Default | UriMatch::Domain | UriMatch::Host => {
                host_of(&url).map(FillTarget::Domain)
            }
            UriMatch::StartsWith | UriMatch::Exact => Some(FillTarget::Url(url.to_string())),
            UriMatch::RegularExpression | UriMatch::Never => None,
        };
        if let Some(service) = service
            && !services.contains(&service)
        {
            services.push(service);
        }
    }
    services
        .into_iter()
        .map(|service| FillIdentity {
            id: summary.id.clone(),
            service,
            username: username.clone(),
            has_code: facts.has_code,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn none() -> Equivalents {
        Equivalents::default()
    }

    fn login(
        name: &str,
        username: Option<&str>,
        uris: &[(&str, UriMatch)],
    ) -> (ItemSummary, FillFacts) {
        let summary = ItemSummary {
            id: format!("id-{name}"),
            name: name.to_owned(),
            kind: ItemKind::Login,
            username: username.map(str::to_owned),
            folder: None,
            organization: None,
            uris: uris.iter().map(|(uri, _)| (*uri).to_owned()).collect(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        };
        let facts = FillFacts {
            matches: uris.iter().map(|(_, matching)| *matching).collect(),
            has_password: true,
            has_code: false,
            reprompt: false,
        };
        (summary, facts)
    }

    #[test]
    fn by_domain_is_the_registrable_domain_whatever_the_host_the_scheme_or_the_port() {
        for matching in [UriMatch::Default, UriMatch::Domain] {
            let is = |saved: &str, asked: &str| is_for(saved, matching, asked, &none());
            assert!(is(
                "https://example.com",
                "https://example.com/login?next=1"
            ));
            assert!(is(
                "https://www.example.com/a",
                "https://login.example.com:8443/b"
            ));
            assert!(is("http://example.com", "https://EXAMPLE.com"));
            // Saved by someone who typed no scheme.
            assert!(is("example.com", "https://accounts.example.com"));
            assert!(is("example.com/login", "https://example.com"));
            // A suffix of more than one label, and one that is a company's and not a registry's.
            assert!(is(
                "https://www.example.co.uk",
                "https://shop.example.co.uk"
            ));
            assert!(!is("https://example.co.uk", "https://other.co.uk"));
            assert!(!is("https://one.github.io", "https://two.github.io"));
            assert!(is("https://one.github.io", "https://one.github.io/page"));
            // Another domain that only ends the same, or begins the same.
            assert!(!is("https://example.com", "https://notexample.com"));
            assert!(!is("https://example.com", "https://example.com.evil.net"));
            assert!(!is("https://example.com", "https://example.org"));
        }
    }

    #[test]
    fn by_domain_an_address_or_a_machine_without_a_domain_is_its_own() {
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Default, asked, &none());
        // The port is not part of it.
        assert!(is("http://localhost:3000", "http://localhost:8080/app"));
        assert!(is("http://192.168.1.10:8080", "https://192.168.1.10"));
        assert!(!is("http://192.168.1.10", "http://192.168.1.11"));
        assert!(is("http://[::1]:8080", "http://[::1]/"));
        assert!(is("http://nas", "http://nas/login"));
        assert!(!is("http://nas", "http://printer"));
        // A name that no registry knows is taken by its last two labels, as a new suffix
        // would be.
        assert!(is("http://router.lan", "http://router.lan/status"));
        // Not an address at all.
        assert!(!is("", "https://example.com"));
        assert!(!is("https://example.com", ""));
        assert!(!is("https://", "https://example.com"));
    }

    #[test]
    fn domains_that_are_equivalent_are_one_another_by_domain_and_no_other_way() {
        let equivalents = Equivalents::from_sync(Some(&json!({
            "equivalentDomains": [["example.com", "example.net"], ["alone.example"], null],
            "globalEquivalentDomains": [
                {"type": 1, "domains": ["Youtube.com", "google.com", "gmail.com"], "excluded": false},
                {"type": 2, "domains": ["apple.com", "icloud.com"], "excluded": true},
                {"type": 3, "domains": "not a list"},
            ],
        })));
        let is = |saved: &str, matching, asked: &str| is_for(saved, matching, asked, &equivalents);
        assert!(is(
            "https://example.com",
            UriMatch::Default,
            "https://login.example.net"
        ));
        assert!(is(
            "https://accounts.google.com",
            UriMatch::Domain,
            "https://www.youtube.com"
        ));
        // A group the account has turned off is not one.
        assert!(!is(
            "https://apple.com",
            UriMatch::Default,
            "https://icloud.com"
        ));
        // Not across groups.
        assert!(!is(
            "https://example.com",
            UriMatch::Default,
            "https://gmail.com"
        ));
        // Only where the domain is what is compared.
        assert!(!is(
            "https://example.com",
            UriMatch::Host,
            "https://example.net"
        ));
        assert!(!is(
            "https://example.com",
            UriMatch::Exact,
            "https://example.net"
        ));
        // The keys have been spelt with a capital as well, and no domains at all is none.
        let capitals = Equivalents::from_sync(Some(&json!({
            "EquivalentDomains": [["a.example", "b.example"]],
            "GlobalEquivalentDomains": [{"Domains": ["c.example", "d.example"], "Excluded": false}],
        })));
        assert!(is_for(
            "http://a.example",
            UriMatch::Default,
            "http://b.example",
            &capitals
        ));
        assert!(is_for(
            "http://c.example",
            UriMatch::Default,
            "http://d.example",
            &capitals
        ));
        assert_eq!(Equivalents::from_sync(None), none());
        assert_eq!(Equivalents::from_sync(Some(&json!(null))), none());
    }

    #[test]
    fn a_google_login_is_not_for_a_script_that_anyone_can_publish_there() {
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Default, asked, &none());
        assert!(is("https://accounts.google.com", "https://mail.google.com"));
        assert!(!is(
            "https://accounts.google.com",
            "https://script.google.com/macros/x"
        ));
        // A login saved for that very host says so by host, and is offered there.
        assert!(is_for(
            "https://script.google.com",
            UriMatch::Host,
            "https://script.google.com/macros/x",
            &none()
        ));
        // A login saved for something that counts as Google's is a Google login too: with
        // the domains that are taken for one another, as the server hands them out, one
        // for YouTube is offered on Google's pages, and still not to such a script.
        let googles = Equivalents::from_sync(Some(&json!({
            "GlobalEquivalentDomains": [
                {"Domains": ["youtube.com", "google.com", "gmail.com"], "Excluded": false}
            ],
        })));
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Default, asked, &googles);
        assert!(is("https://www.youtube.com", "https://accounts.google.com"));
        assert!(!is(
            "https://www.youtube.com",
            "https://script.google.com/macros/x"
        ));
        assert!(!is(
            "https://mail.gmail.com",
            "https://script.google.com/macros/x"
        ));
    }

    #[test]
    fn by_host_is_the_host_and_the_port_and_not_the_scheme() {
        let is = |saved: &str, asked: &str| is_for(saved, UriMatch::Host, asked, &none());
        assert!(is(
            "https://login.example.com",
            "https://login.example.com/path"
        ));
        assert!(is("http://login.example.com", "https://LOGIN.example.com"));
        assert!(!is("https://login.example.com", "https://www.example.com"));
        assert!(!is("https://example.com", "https://login.example.com"));
        // A port that is given is part of it. One that goes without saying is not.
        assert!(is("https://example.com:8443", "https://example.com:8443/x"));
        assert!(!is("https://example.com:8443", "https://example.com"));
        assert!(!is("https://example.com", "https://example.com:8443"));
        assert!(is("https://example.com:443", "https://example.com"));
        assert!(is("localhost:3000", "http://localhost:3000/app"));
        assert!(!is("localhost:3000", "http://localhost:3001"));
    }

    #[test]
    fn by_its_beginning_and_as_a_whole_the_address_is_taken_as_it_is_written() {
        let begins = |saved: &str, asked: &str| is_for(saved, UriMatch::StartsWith, asked, &none());
        assert!(begins(
            "https://example.com/app",
            "https://example.com/app/login"
        ));
        assert!(!begins(
            "https://example.com/app",
            "https://example.com/other"
        ));
        assert!(!begins("https://example.com/app", "http://example.com/app"));
        assert!(!begins("example.com", "https://example.com"));
        // A host that only begins the same is another host, though the text begins the same.
        assert!(!begins(
            "https://example.com",
            "https://example.com.evil.net/login"
        ));
        assert!(!begins(
            "https://example.com",
            "https://example.com@evil.net/"
        ));
        assert!(!begins("https://example.com", "https://example.com:8443/"));
        assert!(!begins("https://exam", "https://example.com/"));
        assert!(begins("https://example.com", "https://example.com/login"));
        assert!(begins(
            "https://example.com:443/a",
            "https://example.com:443/a/b"
        ));

        let whole = |saved: &str, asked: &str| is_for(saved, UriMatch::Exact, asked, &none());
        assert!(whole(
            "https://example.com/login",
            "https://example.com/login"
        ));
        assert!(!whole(
            "https://example.com/login",
            "https://example.com/login?x=1"
        ));
        assert!(!whole(
            "https://example.com/login",
            "https://example.com/Login"
        ));
        // But for a slash at the end, which a browser adds and people leave out.
        assert!(whole("https://example.com", "https://example.com/"));
        assert!(whole("https://example.com/", "https://example.com"));
    }

    #[test]
    fn only_a_websites_address_is_something_for_a_browser_to_open() {
        let opens = |address: &str| web_address(address);
        assert_eq!(
            opens("https://example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            opens(" http://example.com ").as_deref(),
            Some("http://example.com")
        );
        assert_eq!(
            opens("HTTPS://Example.com").as_deref(),
            Some("HTTPS://Example.com")
        );
        // With no scheme it is a website's, as it is where logins are matched, and is
        // opened the safer way.
        assert_eq!(
            opens("example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            opens("localhost:3000").as_deref(),
            Some("https://localhost:3000")
        );
        assert_eq!(opens("192.168.1.1").as_deref(), Some("https://192.168.1.1"));
        assert_eq!(
            opens("[::1]:8080/x").as_deref(),
            Some("https://[::1]:8080/x")
        );
        // Whatever scheme a program on the machine has registered for is not opened because
        // an item says so.
        for other in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "javascript://example.com/%0Aalert(1)",
            "androidapp://com.example",
            "ssh://example.com",
            "mailto:someone@example.com",
            "someone@example.com",
            "x-apple.systempreferences:",
            "tel:+15551234567",
            "com.example.app:",
            "https://",
            "",
            "not an address",
            "router",
        ] {
            assert_eq!(opens(other), None, "{other:?}");
        }
    }

    #[test]
    fn an_address_that_is_not_a_websites_is_not_compared_as_one() {
        for matching in [UriMatch::Default, UriMatch::Domain, UriMatch::Host] {
            let is = |saved: &str, asked: &str| is_for(saved, matching, asked, &none());
            // The app a login was used in, as Bitwarden's Android and iOS apps save it. Read
            // as a host, each of these is a name under a domain that anybody can register.
            assert!(!is(
                "androidapp://com.squareup.cash",
                "https://squareup.cash/"
            ));
            assert!(!is(
                "androidapp://com.valvesoftware.android.steam.community",
                "https://steam.community/"
            ));
            assert!(!is(
                "androidapp://com.google.android.apps.photos",
                "https://apps.photos/"
            ));
            assert!(!is("iosapp://com.example.bank", "https://example.bank/"));
            assert!(!is(
                "androidapp://com.squareup.cash",
                "https://com.squareup.cash/"
            ));
            // Nor is an address for writing to somebody a place to log in.
            assert!(!is("mailto:user@example.com", "https://example.com/"));
            assert!(!is("user@example.com", "https://example.com/"));
            assert!(!is("ftp://example.com", "https://example.com/"));
            // And what asks has to be a website too.
            assert!(!is(
                "https://example.com",
                "javascript://example.com/%0Aalert(1)"
            ));
            assert!(!is("https://example.com", "ftp://example.com/"));
            assert!(!is("https://example.com", "file://example.com/x"));
            // A website's, with or without its scheme, still is.
            assert!(is("https://example.com", "https://example.com/"));
            assert!(is("example.com", "http://example.com/"));
        }
    }

    #[test]
    fn a_pattern_is_looked_for_anywhere_in_the_address_whatever_its_case() {
        let is =
            |saved: &str, asked: &str| is_for(saved, UriMatch::RegularExpression, asked, &none());
        assert!(is(
            r"^https://[a-z]+\.example\.com/",
            "https://shop.example.com/cart"
        ));
        assert!(is(
            r"^https://[a-z]+\.example\.com/",
            "HTTPS://SHOP.EXAMPLE.COM/cart"
        ));
        assert!(!is(
            r"^https://[a-z]+\.example\.com/",
            "https://shop1.example.com/cart"
        ));
        assert!(is(r"example\.(com|net)", "https://www.example.net/x"));
        // A pattern that cannot be read matches nothing, and is no error.
        assert!(!is(r"(unclosed", "https://example.com"));
        assert!(!is(r"(?=lookahead)", "https://example.com"));
    }

    #[test]
    fn an_address_that_is_never_matched_is_not() {
        assert!(!is_for(
            "https://example.com",
            UriMatch::Never,
            "https://example.com",
            &none()
        ));
    }

    #[test]
    fn a_login_is_offered_where_any_of_its_addresses_is_for_any_of_what_asks() {
        let (summary, facts) = login(
            "Example",
            Some("me@example.com"),
            &[
                ("https://old.example", UriMatch::Never),
                ("https://example.com", UriMatch::Default),
            ],
        );
        let url = |address: &str| FillTarget::Url(address.to_owned());
        let domain = |name: &str| FillTarget::Domain(name.to_owned());
        assert!(offers(
            &summary,
            &facts,
            &[url("https://www.example.com/login")],
            &none()
        ));
        // An app names a domain, which stands for the website there.
        assert!(offers(&summary, &facts, &[domain("example.com")], &none()));
        assert!(offers(
            &summary,
            &facts,
            &[domain("other.org"), domain("example.com")],
            &none()
        ));
        assert!(!offers(
            &summary,
            &facts,
            &[url("https://old.example")],
            &none()
        ));
        assert!(!offers(&summary, &facts, &[], &none()));

        // Not from the trash, and not something that is no login or has nothing to give.
        let mut trashed = summary.clone();
        trashed.trashed = true;
        assert!(!offers(&trashed, &facts, &[domain("example.com")], &none()));
        let mut note = summary.clone();
        note.kind = ItemKind::SecureNote;
        assert!(!offers(&note, &facts, &[domain("example.com")], &none()));
        let mut empty = summary.clone();
        empty.username = None;
        let nothing = FillFacts {
            has_password: false,
            ..facts.clone()
        };
        assert!(!offers(&empty, &nothing, &[domain("example.com")], &none()));
        // A password alone is something to give, and so is a username alone.
        assert!(offers(&empty, &facts, &[domain("example.com")], &none()));
        assert!(offers(
            &summary,
            &nothing,
            &[domain("example.com")],
            &none()
        ));

        assert_eq!(
            candidate(&summary, &facts),
            FillCandidate {
                id: "id-Example".into(),
                name: "Example".into(),
                username: Some("me@example.com".into()),
                has_password: true,
                has_code: false,
                reprompt: false,
            }
        );
        assert!(finds(&summary, &facts, "exam"));
        assert!(finds(&summary, &facts, "old.example"));
        assert!(!finds(&summary, &facts, "nothing like it"));
        assert!(!finds(&trashed, &facts, "exam"));
    }

    #[test]
    fn the_system_is_told_where_a_login_belongs_once_for_each_place() {
        let (summary, mut facts) = login(
            "Example",
            Some("me@example.com"),
            &[
                ("https://Login.Example.com/start", UriMatch::Default),
                ("login.example.com", UriMatch::Host),
                ("https://example.org:8443/app", UriMatch::StartsWith),
                ("https://example.net/exact", UriMatch::Exact),
                (r"^https://.*\.example\.io", UriMatch::RegularExpression),
                ("https://never.example", UriMatch::Never),
                ("androidapp://com.example", UriMatch::Default),
            ],
        );
        facts.has_code = true;
        let told = identities(&summary, &facts);
        assert_eq!(
            told.iter().map(|it| it.service.clone()).collect::<Vec<_>>(),
            [
                FillTarget::Domain("login.example.com".into()),
                FillTarget::Url("https://example.org:8443/app".into()),
                FillTarget::Url("https://example.net/exact".into()),
            ]
        );
        assert!(
            told.iter()
                .all(|it| it.id == "id-Example" && it.username == "me@example.com" && it.has_code)
        );

        // A suggestion is chosen by its username and fills in a password: without either
        // there is nothing to suggest, and nothing is suggested from the trash.
        let mut nameless = summary.clone();
        nameless.username = Some(String::new());
        assert!(identities(&nameless, &facts).is_empty());
        let without = FillFacts {
            has_password: false,
            ..facts.clone()
        };
        assert!(identities(&summary, &without).is_empty());
        let mut trashed = summary.clone();
        trashed.trashed = true;
        assert!(identities(&trashed, &facts).is_empty());
    }
}
