//! Typing a login into another program, where nothing fills it in: the person presses a
//! shortcut with that program's window in front, and the app types as they would have.
//!
//! What types knows nothing of forms. It sees a window, by its title and the program it
//! belongs to, and where the keyboard is in it, if the system says. So the rules here are
//! about two things: which logins are for a window, and when a login is typed without the
//! person being asked first.
//!
//! **Which logins are for a window** is Bitwarden's rule, so that a login set up in its
//! desktop app is typed into the same windows by this one. A login is for a window if one
//! of its addresses begins with `apptitle://` and the rest of that address is somewhere in
//! the window's title, whatever the case of either. In one place this is stricter:
//! `apptitle://` with nothing after it is in every title there is, and is for no window
//! here.
//!
//! **A login is typed without asking** only when it is the one login for the window, the
//! window is not a web browser's, and the keyboard is in a field that text is typed into.
//! Otherwise the person is asked which login to type:
//!
//! - A browser's window is titled by the page it shows, and a page calls itself what it
//!   likes. Which site a page is from is what a browser's own extension knows, and nothing
//!   here does. So nothing is taken to be for a browser's window by its title alone.
//! - Keys that are typed where no text goes are commands to whatever has the keyboard.
//!
//! **What is typed** is the username, the key that goes to the next field, and the
//! password, and nothing after it: sending the form is the person's to do. With the
//! keyboard in a field for a password, it is the password alone.

use zeroize::Zeroizing;

use crate::{
    autofill,
    model::{FillFacts, ItemSummary},
};

/// What an address begins with that says which windows its login is typed into.
const TITLE_SCHEME: &str = "apptitle://";

/// The window that is in front when a login is asked to be typed, as a shell found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeTarget {
    /// The window's title.
    pub title: String,
    /// The file of the program the window belongs to, where the system says.
    pub program: Option<String>,
    /// What has the keyboard in that window.
    pub focus: TypeFocus,
    /// Whether what this program types reaches the window at all. A system keeps one
    /// program's keys from another that runs with more rights than it.
    pub reachable: bool,
}

/// What has the keyboard in the window a login is to be typed into.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TypeFocus {
    /// Something that is not known to take text, or nothing the system could tell of.
    #[default]
    Unknown,
    /// A field that text is typed into.
    Text,
    /// A field that a password is typed into.
    Password,
}

/// Why the person is asked before anything is typed, beyond which login it is to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeCaution {
    /// The window is a web browser's, and what it shows is not known.
    Browser,
    /// The keyboard is not known to be in a field that text is typed into.
    NoTextField,
}

/// How much of a login is typed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TypedPart {
    /// The username and the password, each in its field: see [`keystrokes`].
    #[default]
    Login,
    /// The username alone.
    Username,
    /// The password alone.
    Password,
}

/// One thing to type. It holds secrets, so it deliberately has no `Debug` implementation,
/// and its text writes itself over when it is let go of.
#[derive(Clone, PartialEq, Eq)]
pub enum Keystroke {
    /// These characters, as they are.
    Text(Zeroizing<String>),
    /// The key that goes to the next field.
    Tab,
}

/// Whether an address says that its login is typed into a window with this title, which
/// is given in lower case.
fn is_for_title(address: &str, title: &str) -> bool {
    address.strip_prefix(TITLE_SCHEME).is_some_and(|words| {
        // Nothing, or nothing but spaces, is in every title.
        !words.trim().is_empty() && title.contains(&words.to_lowercase())
    })
}

/// Whether a login is for a window with this title, which is given in lower case.
pub(crate) fn offers(summary: &ItemSummary, facts: &FillFacts, title: &str) -> bool {
    autofill::can_fill(summary, facts)
        && summary
            .uris
            .iter()
            .any(|address| is_for_title(address, title))
}

/// The web browsers, by the name of the program's file without what it ends in.
const BROWSERS: [&str; 22] = [
    "arc",
    "brave",
    "browser",
    "chrome",
    "chromium",
    "dragon",
    "duckduckgo",
    "epiphany",
    "firefox",
    "floorp",
    "iexplore",
    "librewolf",
    "msedge",
    "opera",
    "opera_gx",
    "palemoon",
    "safari",
    "seamonkey",
    "thorium",
    "vivaldi",
    "waterfox",
    "zen",
];

/// Whether a program is a web browser, going by the name of its file.
pub fn is_browser(program: &str) -> bool {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let name = file.to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    BROWSERS.contains(&name)
}

/// Why the person is asked before anything is typed into this window, if for a reason
/// of the window's own.
pub(crate) fn caution(target: &TypeTarget) -> Option<TypeCaution> {
    if target.program.as_deref().is_some_and(is_browser) {
        Some(TypeCaution::Browser)
    } else if target.focus == TypeFocus::Unknown {
        Some(TypeCaution::NoTextField)
    } else {
        None
    }
}

/// Whether a login is typed into this window without the person being asked: it is the
/// one login there is for the window, and nothing about the window says to ask.
pub(crate) fn types_at_once(target: &TypeTarget, logins_for_it: usize) -> bool {
    logins_for_it == 1 && caution(target).is_none()
}

/// What is typed for a login.
///
/// The whole login is its username, the key that goes to the next field, and its password.
/// With the keyboard in a field for a password, that is where the person is, and the
/// password is all that is typed. A login that lacks one of the two is the other. Nothing
/// is typed after the password: sending what was typed is the person's to do.
pub(crate) fn keystrokes(
    username: &str,
    password: &str,
    part: TypedPart,
    focus: TypeFocus,
) -> Vec<Keystroke> {
    let text = |text: &str| Keystroke::Text(Zeroizing::new(text.to_owned()));
    let typed = match part {
        TypedPart::Username => vec![username],
        TypedPart::Password => vec![password],
        TypedPart::Login if focus == TypeFocus::Password => vec![password],
        TypedPart::Login => vec![username, password],
    };
    let mut keys = Vec::new();
    for part in typed.into_iter().filter(|part| !part.is_empty()) {
        if !keys.is_empty() {
            keys.push(Keystroke::Tab);
        }
        keys.push(text(part));
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ItemKind;

    fn login(uris: &[&str]) -> (ItemSummary, FillFacts) {
        let summary = ItemSummary {
            id: "a".into(),
            name: "Server".into(),
            kind: ItemKind::Login,
            username: Some("admin".into()),
            folder: None,
            organization: None,
            uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        };
        let facts = FillFacts {
            matches: vec![Default::default(); uris.len()],
            has_password: true,
            ..FillFacts::default()
        };
        (summary, facts)
    }

    fn target(program: Option<&str>, focus: TypeFocus) -> TypeTarget {
        TypeTarget {
            title: "Remote Desktop Connection".into(),
            program: program.map(str::to_owned),
            focus,
            reachable: true,
        }
    }

    fn typed(keys: &[Keystroke]) -> Vec<&str> {
        keys.iter()
            .map(|key| match key {
                Keystroke::Text(text) => text.as_str(),
                Keystroke::Tab => "<tab>",
            })
            .collect()
    }

    /// Bitwarden's rule: the address begins with `apptitle://`, and what follows is in the
    /// window's title, whatever the case of either.
    #[test]
    fn a_login_is_for_the_windows_whose_title_has_what_its_address_says() {
        let title = "remote desktop connection";
        let offered = |uris: &[&str]| {
            let (summary, facts) = login(uris);
            offers(&summary, &facts, title)
        };
        assert!(offered(&["apptitle://Remote Desktop"]));
        assert!(offered(&["apptitle://remote desktop connection"]));
        assert!(offered(&["apptitle://DESKTOP"]));
        // One address of several is enough, and the others are whatever they are.
        assert!(offered(&["https://example.com", "apptitle://desktop"]));
        // What follows is taken as it is written: a space at its end is part of it.
        assert!(offered(&["apptitle://remote "]));
        assert!(!offered(&["apptitle://connection "]));
        // Another title, and addresses that are not of this kind.
        assert!(!offered(&["apptitle://Remote Desktop Manager"]));
        assert!(!offered(&["https://remote desktop connection"]));
        assert!(!offered(&["remote desktop connection"]));
        assert!(!offered(&[]));
        // The beginning is as Bitwarden reads it: in small letters, at the very start.
        assert!(!offered(&["AppTitle://Remote Desktop"]));
        assert!(!offered(&[" apptitle://Remote Desktop"]));
        // Stricter than Bitwarden: nothing after the beginning is in every title.
        assert!(!offered(&["apptitle://"]));
        assert!(!offered(&["apptitle://  "]));

        // Only a login that has something to type, and is not in the trash.
        let (mut summary, mut facts) = login(&["apptitle://remote"]);
        summary.trashed = true;
        assert!(!offers(&summary, &facts, title));
        summary.trashed = false;
        summary.username = None;
        assert!(offers(&summary, &facts, title), "a password alone is typed");
        facts.has_password = false;
        assert!(!offers(&summary, &facts, title));
        summary.kind = ItemKind::SecureNote;
        summary.username = Some("admin".into());
        assert!(!offers(&summary, &facts, title));
    }

    #[test]
    fn a_browser_is_known_by_the_name_of_its_file() {
        for browser in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Mozilla Firefox\FIREFOX.EXE",
            "/usr/bin/firefox",
            "brave.exe",
        ] {
            assert!(is_browser(browser), "{browser}");
        }
        for other in [
            r"C:\Windows\System32\mstsc.exe",
            r"C:\Program Files\Chrome Remote Desktop\remoting_desktop.exe",
            r"C:\Tools\firefox-updater.exe",
            "",
        ] {
            assert!(!is_browser(other), "{other}");
        }
    }

    /// A login is typed without asking only where there is one for the window, the
    /// window is no browser's, and the keyboard is in a field for text.
    #[test]
    fn nothing_is_typed_unasked_into_a_browser_or_where_no_text_goes() {
        let mstsc = Some(r"C:\Windows\System32\mstsc.exe");
        assert!(types_at_once(&target(mstsc, TypeFocus::Text), 1));
        assert!(types_at_once(&target(mstsc, TypeFocus::Password), 1));
        // A program the system would not name is still a program.
        assert!(types_at_once(&target(None, TypeFocus::Text), 1));
        // None, or several, are for the person to choose from.
        assert!(!types_at_once(&target(mstsc, TypeFocus::Text), 0));
        assert!(!types_at_once(&target(mstsc, TypeFocus::Text), 2));

        let unknown = target(mstsc, TypeFocus::Unknown);
        assert_eq!(caution(&unknown), Some(TypeCaution::NoTextField));
        assert!(!types_at_once(&unknown, 1));
        let chrome = target(Some("chrome.exe"), TypeFocus::Text);
        assert_eq!(caution(&chrome), Some(TypeCaution::Browser));
        assert!(!types_at_once(&chrome, 1));
        // A browser is the stronger reason of the two.
        let chrome = target(Some("chrome.exe"), TypeFocus::Unknown);
        assert_eq!(caution(&chrome), Some(TypeCaution::Browser));
    }

    #[test]
    fn a_login_is_typed_as_its_username_the_next_field_and_its_password() {
        let keys = |username, password, part, focus| keystrokes(username, password, part, focus);
        assert_eq!(
            typed(&keys("me", "secret", TypedPart::Login, TypeFocus::Text)),
            ["me", "<tab>", "secret"]
        );
        assert_eq!(
            typed(&keys("me", "secret", TypedPart::Login, TypeFocus::Unknown)),
            ["me", "<tab>", "secret"]
        );
        // In the field for the password, that is where the person is.
        assert_eq!(
            typed(&keys("me", "secret", TypedPart::Login, TypeFocus::Password)),
            ["secret"]
        );
        // One of the two, when that is what was asked for, wherever the keyboard is.
        assert_eq!(
            typed(&keys(
                "me",
                "secret",
                TypedPart::Username,
                TypeFocus::Password
            )),
            ["me"]
        );
        assert_eq!(
            typed(&keys("me", "secret", TypedPart::Password, TypeFocus::Text)),
            ["secret"]
        );
        // A login that lacks one is the other, with no going to a next field.
        assert_eq!(
            typed(&keys("", "secret", TypedPart::Login, TypeFocus::Text)),
            ["secret"]
        );
        assert_eq!(
            typed(&keys("me", "", TypedPart::Login, TypeFocus::Text)),
            ["me"]
        );
        assert!(keys("", "secret", TypedPart::Username, TypeFocus::Text).is_empty());
        // What is typed is typed as it is: a tab in a password is a character of it.
        assert_eq!(
            typed(&keys("me", "a\tb", TypedPart::Login, TypeFocus::Text)),
            ["me", "<tab>", "a\tb"]
        );
    }
}
