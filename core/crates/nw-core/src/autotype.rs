//! Typing a login into another program, where nothing fills it in: the person presses a
//! shortcut with that program's window in front, an app shows what the login for that
//! window has to type, and types the one thing the person points at, where their cursor
//! is, as they would have typed it.
//!
//! What types knows nothing of forms. It sees a window, by its title and the program it
//! belongs to, and types where the keyboard is. So nothing is typed that the person did
//! not ask for by name: the username, the password, a one-time code, a field of the
//! item's own. Going from one field to the next is theirs to do. An earlier way typed the
//! username, the key that goes to the next field and the password in one go, and what
//! that key does is every program's own business.
//!
//! **Which logins are for a window** is Bitwarden's rule, so that a login set up in its
//! desktop app is offered for the same windows by this one. A login is for a window if one
//! of its addresses begins with `apptitle://` and the rest of that address is somewhere in
//! the window's title, whatever the case of either. In one place this is stricter:
//! `apptitle://` with nothing after it is in every title there is, and is for no window
//! here.
//!
//! **A login is offered without the person choosing it** only when it is the one login
//! for the window and the window is not a web browser's. A browser's window is titled by
//! the page it shows, and a page calls itself what it likes. Which site a page is from is
//! what a browser's own extension knows, and nothing here does. So nothing is taken to be
//! for a browser's window by its title alone: the person says which login they mean.
//!
//! **A login can be remembered for a window** where the person has said which one they
//! mean: the address that says so is added to the login, and the next time it is the login
//! for the window. What goes into that address is offered here and is theirs to change: the
//! last part of the title, which is where a window names its program. It has to be in the
//! title, or it would not be for this window, and nothing is remembered for a browser.

use zeroize::Zeroizing;

use crate::{
    autofill,
    error::{Error, Result},
    model::{FieldKind, FillFacts, Item, ItemSummary},
    totp,
};

/// What an address begins with that says which windows its login is typed into.
const TITLE_SCHEME: &str = "apptitle://";

/// The window that is in front when a login is asked to be typed, as a shell found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeTarget {
    /// The window's title. Where a system's windows are not titled after their program,
    /// a shell puts the program's name after the title, as windows elsewhere have it.
    pub title: String,
    /// The file of the program the window belongs to, where the system says.
    pub program: Option<String>,
    /// Whether what this program types reaches the window at all. A system keeps one
    /// program's keys from another that runs with more rights than it, and from every
    /// other program until its user has allowed it.
    pub reachable: bool,
}

/// Why the person is asked which login they mean, though there is one for the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeCaution {
    /// The window is a web browser's, and what it shows is not known.
    Browser,
}

/// What one of the things a login has to type is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypedFieldKind {
    /// The username.
    Username,
    /// The password.
    Password,
    /// The authenticator's code for the moment it is typed at.
    Code,
    /// A field of the item's own, which goes by the name its owner gave it.
    Custom,
}

/// One of the things a login has to type, as a shell lists it. Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedField {
    /// What it is.
    pub kind: TypedFieldKind,
    /// The name of a field of the item's own. Empty for the others, which a shell names.
    pub label: String,
    /// What it holds, where that is shown in the open: a username, and a field of the
    /// item's own that is not a hidden one. Nothing for what is concealed.
    pub shown: Option<String>,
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

/// The web browsers, by the name of the program's file without what it ends in: as it is
/// on Windows and Linux, and as it is inside an app on a Mac.
const BROWSERS: &[&str] = &[
    "arc",
    "brave",
    "brave browser",
    "browser",
    "chrome",
    "chromium",
    "dragon",
    "duckduckgo",
    "epiphany",
    "firefox",
    "floorp",
    "google chrome",
    "iexplore",
    "librewolf",
    "microsoft edge",
    "msedge",
    "opera",
    "opera_gx",
    "orion",
    "palemoon",
    "safari",
    "seamonkey",
    "thorium",
    "tor browser",
    "vivaldi",
    "waterfox",
    "yandex",
    "zen",
    "zen browser",
];

/// Whether a program is a web browser, going by the name of its file.
pub fn is_browser(program: &str) -> bool {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let name = file.to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    BROWSERS.contains(&name)
}

/// Why the person is asked which login they mean for this window, if for a reason of the
/// window's own.
pub(crate) fn caution(target: &TypeTarget) -> Option<TypeCaution> {
    target
        .program
        .as_deref()
        .is_some_and(is_browser)
        .then_some(TypeCaution::Browser)
}

/// Whether the login for this window is offered without the person choosing it: it is
/// the one login there is for the window, and nothing about the window says to ask.
pub(crate) fn opens_at_once(target: &TypeTarget, logins_for_it: usize) -> bool {
    logins_for_it == 1 && caution(target).is_none()
}

/// How long the words that are remembered for a window may be. A title is not long, and
/// an address is not the place for a text.
const REMEMBERED_AT_MOST: usize = 120;

/// What is offered to be remembered of this window, for a login to be the one for it
/// from now on: the words that will be looked for in a window's title. Nothing for a
/// browser's window, which nothing is taken to be for by its title, and for a window
/// that has no title.
///
/// A window is mostly titled by what it shows and then its program, with a dash between:
/// "notes.txt - Notepad". What it shows changes and the program does not, so the last
/// part is what is offered. A title without a dash is offered whole.
pub(crate) fn remembered_words(target: &TypeTarget) -> Option<String> {
    if caution(target).is_some() {
        return None;
    }
    let title = target.title.trim();
    let last = [" - ", " \u{2013} ", " \u{2014} "]
        .iter()
        .filter_map(|dash| title.rfind(dash).map(|at| &title[at + dash.len()..]))
        .min_by_key(|part| part.len())
        .unwrap_or(title)
        .trim();
    let words = if last.is_empty() { title } else { last };
    (!words.is_empty() && words.chars().count() <= REMEMBERED_AT_MOST).then(|| words.to_owned())
}

/// The address that remembers a login for this window by these words, which are the
/// person's to have changed from what was offered. They have to be something, and to be
/// in the window's title, whatever the case of either: an address that is not for this
/// window is not what was asked for. Nothing is remembered for a browser's window.
pub(crate) fn remembering(words: &str, target: &TypeTarget) -> Result<String> {
    let words = words.trim();
    let no = |why: &str| Err(Error::InvalidInput(why.to_owned()));
    if caution(target).is_some() {
        return no("a login is not remembered for a web browser's window");
    }
    if words.is_empty() {
        return no("there is nothing to remember the window by");
    }
    if words.chars().count() > REMEMBERED_AT_MOST {
        return no("that is too long to remember a window by");
    }
    if !target.title.to_lowercase().contains(&words.to_lowercase()) {
        return no("the window's title does not have those words in it");
    }
    Ok(format!("{TITLE_SCHEME}{words}"))
}

/// What a login has to type, with what each of those is typed as: its username, its
/// password, its authenticator's code for `now`, and the fields of its own that hold
/// text, hidden or not. What is empty is left out, and so is a field that only says yes
/// or no, or that stands for one of the others.
fn typed(item: &Item, now: u64) -> Vec<(TypedField, Zeroizing<String>)> {
    let mut fields = Vec::new();
    let mut add = |kind, label: &str, value: Option<&str>, is_shown: bool| {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            fields.push((
                TypedField {
                    kind,
                    label: label.to_owned(),
                    shown: is_shown.then(|| value.to_owned()),
                },
                Zeroizing::new(value.to_owned()),
            ));
        }
    };
    let Some(login) = item.login.as_ref().filter(|_| !item.trashed) else {
        return fields;
    };
    add(
        TypedFieldKind::Username,
        "",
        login.username.as_deref(),
        true,
    );
    add(
        TypedFieldKind::Password,
        "",
        login.password.as_deref(),
        false,
    );
    // A key that cannot be read makes no code, and the rest is still worth having.
    let code = login
        .totp
        .as_deref()
        .filter(|key| !key.is_empty())
        .and_then(|key| totp::code(key, now).ok());
    add(TypedFieldKind::Code, "", code.as_deref(), false);
    for field in &item.fields {
        let is_shown = match field.kind {
            FieldKind::Text => true,
            FieldKind::Hidden => false,
            FieldKind::Boolean | FieldKind::Linked => continue,
        };
        add(
            TypedFieldKind::Custom,
            &field.name,
            field.value.as_deref(),
            is_shown,
        );
    }
    fields
}

/// What a login has to type, as a shell lists it.
pub(crate) fn fields(item: &Item, now: u64) -> Vec<TypedField> {
    typed(item, now)
        .into_iter()
        .map(|(field, _)| field)
        .collect()
}

/// What is typed for one of the things a login has to type, by its place in the list.
pub(crate) fn text(item: &Item, index: usize, now: u64) -> Option<Zeroizing<String>> {
    typed(item, now)
        .into_iter()
        .nth(index)
        .map(|(_, text)| text)
}

/// The keys that ask for a login to be typed, wherever on the desktop they are pressed.
///
/// One key that is a letter or a digit, with at least one of the keys that make a
/// shortcut of it: without one of those it would be a key that is typed. It is written as
/// its keys with a plus between them, `ctrl+alt+b`. `alt` is the Option key on a Mac, and
/// `meta` the Command key there and the Windows key elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shortcut {
    /// With the Control key.
    pub control: bool,
    /// With the Alt key, or Option.
    pub alt: bool,
    /// With the Shift key.
    pub shift: bool,
    /// With the Windows key, or Command.
    pub meta: bool,
    /// The key: a capital letter of the Latin alphabet, or a digit.
    pub key: char,
}

impl Shortcut {
    /// The shortcut there is unless another is chosen, which is the one Bitwarden's
    /// desktop app has for this.
    pub const USUAL: Shortcut = Shortcut {
        control: true,
        alt: true,
        shift: false,
        meta: false,
        key: 'B',
    };

    /// That shortcut as it is written.
    pub const USUAL_TEXT: &'static str = "ctrl+alt+b";

    /// The shortcut that types one of the things a login has, by its place in the list,
    /// while the list is on the screen: the same keys held, with the digit of the place,
    /// one for the first. It is how the list is used from the keyboard, since the list
    /// never has the keyboard itself. Nothing past the ninth, and nothing for the place
    /// whose digit is the shortcut's own key.
    pub fn for_field(&self, index: usize) -> Option<Shortcut> {
        let digit = u32::try_from(index + 1)
            .ok()
            .filter(|place| *place <= 9)
            .and_then(|place| char::from_digit(place, 10))?;
        self.with_key(digit)
    }

    /// The shortcut with the same keys held and another key in place of its own: what
    /// something is done by while the shortcut's own business is on the screen. Nothing
    /// for the shortcut's own key, which is the shortcut.
    pub fn with_key(&self, key: char) -> Option<Shortcut> {
        (key != self.key).then_some(Shortcut { key, ..*self })
    }

    /// Whether these keys make a shortcut: see [`Shortcut`].
    pub fn is_one(&self) -> bool {
        (self.control || self.alt || self.meta)
            && (self.key.is_ascii_uppercase() || self.key.is_ascii_digit())
    }

    /// Reads a shortcut as it is written: its keys in any order and either case, with a
    /// plus between them.
    pub fn parse(text: &str) -> Result<Shortcut> {
        let no = || {
            Error::InvalidInput(format!(
                "`{text}` is not a shortcut: write a letter or a digit with at least one \
                 of ctrl, alt and meta, such as {}",
                Shortcut::USUAL_TEXT
            ))
        };
        let mut shortcut = Shortcut {
            control: false,
            alt: false,
            shift: false,
            meta: false,
            key: '\0',
        };
        for part in text.split('+').map(|part| part.trim().to_lowercase()) {
            match part.as_str() {
                "ctrl" | "control" => shortcut.control = true,
                "alt" | "option" | "opt" => shortcut.alt = true,
                "shift" => shortcut.shift = true,
                "meta" | "win" | "super" | "cmd" | "command" => shortcut.meta = true,
                key => {
                    let mut letters = key.chars();
                    match (letters.next(), letters.next(), shortcut.key) {
                        (Some(letter), None, '\0') => shortcut.key = letter.to_ascii_uppercase(),
                        _ => return Err(no()),
                    }
                }
            }
        }
        if shortcut.is_one() {
            Ok(shortcut)
        } else {
            Err(no())
        }
    }

    /// The shortcut as it is written down.
    pub fn to_text(&self) -> String {
        let mut keys = Vec::new();
        for (held, name) in [
            (self.control, "ctrl"),
            (self.alt, "alt"),
            (self.shift, "shift"),
            (self.meta, "meta"),
        ] {
            if held {
                keys.push(name.to_owned());
            }
        }
        keys.push(self.key.to_ascii_lowercase().to_string());
        keys.join("+")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FieldView, ItemKind, LoginView};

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

    fn target(program: Option<&str>) -> TypeTarget {
        TypeTarget {
            title: "Remote Desktop Connection".into(),
            program: program.map(str::to_owned),
            reachable: true,
        }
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
            "/Applications/Safari.app/Contents/MacOS/Safari",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ] {
            assert!(is_browser(browser), "{browser}");
        }
        for other in [
            r"C:\Windows\System32\mstsc.exe",
            r"C:\Program Files\Chrome Remote Desktop\remoting_desktop.exe",
            r"C:\Tools\firefox-updater.exe",
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            "",
        ] {
            assert!(!is_browser(other), "{other}");
        }
    }

    /// The login for a window is offered without being chosen only where it is the one
    /// there is, and the window is no browser's.
    #[test]
    fn nothing_is_offered_unchosen_for_a_browser_or_where_there_is_a_choice() {
        let mstsc = Some(r"C:\Windows\System32\mstsc.exe");
        assert!(opens_at_once(&target(mstsc), 1));
        // A program the system would not name is still a program.
        assert!(opens_at_once(&target(None), 1));
        // None, or several, are for the person to choose from.
        assert!(!opens_at_once(&target(mstsc), 0));
        assert!(!opens_at_once(&target(mstsc), 2));

        let chrome = target(Some("chrome.exe"));
        assert_eq!(caution(&chrome), Some(TypeCaution::Browser));
        assert!(!opens_at_once(&chrome, 1));
        assert_eq!(caution(&target(mstsc)), None);
    }

    #[test]
    fn a_window_is_remembered_by_the_part_of_its_title_that_names_its_program() {
        let titled = |title: &str, program: Option<&str>| TypeTarget {
            title: title.to_owned(),
            program: program.map(str::to_owned),
            reachable: true,
        };
        let offered = |title: &str| remembered_words(&titled(title, None));
        assert_eq!(offered("notes.txt - Notepad").as_deref(), Some("Notepad"));
        assert_eq!(
            offered("server1 - example.com - Remote Desktop Connection").as_deref(),
            Some("Remote Desktop Connection")
        );
        assert_eq!(offered("Inbox \u{2014} Mail").as_deref(), Some("Mail"));
        // A title without a dash is offered whole, and one that ends in a dash too.
        assert_eq!(offered("  Example VPN  ").as_deref(), Some("Example VPN"));
        assert_eq!(offered("Example - ").as_deref(), Some("Example -"));
        // Nothing for a window without a title, for a title that is a text, and for a
        // browser's window.
        assert_eq!(offered("   "), None);
        assert_eq!(offered(&"x".repeat(121)), None);
        assert_eq!(
            remembered_words(&titled("Sign in - Example - Chrome", Some("chrome.exe"))),
            None
        );

        // What is remembered is an address of the kind that says which windows a login
        // is for, with the words as they were given, less the space around them.
        let window = titled("notes.txt - Notepad", Some(r"C:\Windows\notepad.exe"));
        assert_eq!(
            remembering("Notepad", &window).unwrap(),
            "apptitle://Notepad"
        );
        assert_eq!(
            remembering("  NOTES.txt ", &window).unwrap(),
            "apptitle://NOTES.txt"
        );
        // And is for the window it was remembered for.
        let (summary, facts) = login(&[&remembering("notepad", &window).unwrap()]);
        assert!(offers(&summary, &facts, &window.title.to_lowercase()));
        // Not nothing, not words the title has not got, not a text, and not for a browser.
        for words in ["", "   ", "Wordpad", &"n".repeat(121)] {
            assert!(remembering(words, &window).is_err(), "{words}");
        }
        let browser = titled("notes - Notepad", Some("firefox.exe"));
        assert!(remembering("Notepad", &browser).is_err());
    }

    fn item() -> Item {
        let field = |name: &str, value: Option<&str>, kind, linked_id| FieldView {
            name: name.into(),
            value: value.map(str::to_owned),
            kind,
            linked_id,
        };
        Item {
            id: "id".into(),
            name: "GitHub".into(),
            kind: ItemKind::Login,
            folder: None,
            organization: None,
            favorite: false,
            trashed: false,
            notes: None,
            login: Some(LoginView {
                username: Some("octocat".into()),
                password: Some("hunter2".into()),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                uris: vec!["apptitle://GitHub Desktop".into()],
                uri_matches: vec![Default::default()],
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                field("Domain", Some("CORP"), FieldKind::Text, None),
                field("PIN", Some("1234"), FieldKind::Hidden, None),
                field("Remember", Some("true"), FieldKind::Boolean, None),
                field("Same as the username", None, FieldKind::Linked, Some(100)),
                field("Empty", Some(""), FieldKind::Text, None),
            ],
            attachments: Vec::new(),
            created: None,
            revised: None,
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        }
    }

    /// Each thing a login has is typed by itself: the username, the password, the code
    /// of the moment, and the fields of its own that hold text.
    #[test]
    fn a_login_has_its_username_its_password_its_code_and_its_own_fields_to_type() {
        let item = item();
        let now = 59;
        let listed = fields(&item, now);
        let kinds: Vec<_> = listed.iter().map(|field| field.kind).collect();
        assert_eq!(
            kinds,
            [
                TypedFieldKind::Username,
                TypedFieldKind::Password,
                TypedFieldKind::Code,
                TypedFieldKind::Custom,
                TypedFieldKind::Custom,
            ]
        );
        // What is shown in the open is the username and a field that is not hidden.
        // Nothing of the password, the code or a hidden field is in the list at all.
        assert_eq!(listed[0].shown.as_deref(), Some("octocat"));
        assert_eq!(listed[1].shown, None);
        assert_eq!(listed[2].shown, None);
        assert_eq!(
            (listed[3].label.as_str(), listed[3].shown.as_deref()),
            ("Domain", Some("CORP"))
        );
        assert_eq!(
            (listed[4].label.as_str(), listed[4].shown.as_deref()),
            ("PIN", None)
        );
        assert!(listed[0].label.is_empty() && listed[1].label.is_empty());

        let typed = |index| text(&item, index, now).map(|text| text.as_str().to_owned());
        assert_eq!(typed(0).as_deref(), Some("octocat"));
        assert_eq!(typed(1).as_deref(), Some("hunter2"));
        let code = typed(2).unwrap();
        assert!(
            code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()),
            "{code}"
        );
        // The code is the one for the moment it is asked at.
        assert_ne!(text(&item, 2, now + 30).unwrap().as_str(), code);
        assert_eq!(typed(3).as_deref(), Some("CORP"));
        assert_eq!(typed(4).as_deref(), Some("1234"));
        assert_eq!(typed(5), None);

        // What a login lacks is not there to type, and the rest keeps its order.
        let mut bare = item.clone();
        bare.login = Some(LoginView {
            username: None,
            password: Some("only".into()),
            totp: Some(String::new()),
            uris: Vec::new(),
            uri_matches: Vec::new(),
        });
        bare.fields.clear();
        let listed = fields(&bare, now);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kind, TypedFieldKind::Password);
        // Nothing of an item in the trash, or of one that is no login.
        let mut binned = item.clone();
        binned.trashed = true;
        assert!(fields(&binned, now).is_empty());
        let mut note = item.clone();
        note.login = None;
        assert!(fields(&note, now).is_empty());
    }

    #[test]
    fn a_shortcut_is_a_letter_or_a_digit_with_a_key_that_makes_a_shortcut_of_it() {
        assert_eq!(
            Shortcut::parse(Shortcut::USUAL_TEXT).unwrap(),
            Shortcut::USUAL
        );
        assert_eq!(Shortcut::USUAL.to_text(), Shortcut::USUAL_TEXT);
        // In any order and either case, by the names the keys go by.
        assert_eq!(Shortcut::parse(" B + Alt+CTRL ").unwrap(), Shortcut::USUAL);
        let read = Shortcut::parse("cmd+shift+7").unwrap();
        assert_eq!(
            read,
            Shortcut {
                control: false,
                alt: false,
                shift: true,
                meta: true,
                key: '7'
            }
        );
        assert_eq!(read.to_text(), "shift+meta+7");
        assert_eq!(Shortcut::parse("option+k").unwrap().to_text(), "alt+k");
        // The things a login has are typed from the keyboard with the same keys held
        // and the digit of their place: the first nine, and not the place whose digit
        // is the shortcut's own key.
        let usual = Shortcut::USUAL;
        assert_eq!(usual.for_field(0).unwrap().to_text(), "ctrl+alt+1");
        assert_eq!(usual.for_field(8).unwrap().to_text(), "ctrl+alt+9");
        assert_eq!(usual.for_field(9), None);
        let seven = Shortcut::parse("cmd+shift+7").unwrap();
        assert_eq!(seven.for_field(5).unwrap().to_text(), "shift+meta+6");
        assert_eq!(seven.for_field(6), None);
        assert!(seven.for_field(7).unwrap().is_one());
        // A key that is typed is no shortcut, with the Shift key or without.
        for not_one in [
            "b",
            "shift+b",
            "ctrl+alt",
            "ctrl+f5",
            "ctrl+b+c",
            "ctrl+",
            "",
            "ctrl+\u{e9}",
        ] {
            assert!(Shortcut::parse(not_one).is_err(), "{not_one}");
        }
    }
}
