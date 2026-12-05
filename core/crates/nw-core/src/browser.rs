//! What a browser is told about this program, and what goes into which field of a page.
//!
//! Browsers have an extension for this app, and the extension has no vault, no keys and no
//! rule of its own. When it is called at a page it says which page that is and what the
//! page has to type into, and it puts into the page what it is given. Which logins are for
//! the page is decided as it is for anything else that asks for one, in
//! [`crate::autofill`]. What is decided here is the rest: who may ask, and which field of
//! a page is the one for a username, a password or a code.
//!
//! A browser reaches this program by starting it: the command line, which then talks to
//! whoever holds the vault as it always does. A browser starts only what it has been told
//! of, in a file that names the program and the extensions that may have it started. What
//! is in that file is said here, and so is how the command line tells that it was a
//! browser that started it.

use serde::{Deserialize, Serialize};

/// The name browsers know this program by: what the extension asks for, and what the file
/// that tells a browser where the program is, is called.
pub const BROWSER_HOST: &str = "app.nativewarden";

/// The extension as browsers of the Chromium family know it: by an id that is worked out
/// from the key in the extension's manifest. A copy of the extension that a store hands
/// out has the id the store gave it, which is added here when there is one.
pub const CHROMIUM_EXTENSIONS: &[&str] = &["nmpblgficjcbknpbmeepfeicceocbkcj"];

/// The extension as Firefox knows it: by the id its manifest says.
pub const FIREFOX_EXTENSIONS: &[&str] = &["browser@nativewarden.app"];

/// What kind of browser it is, as far as it matters here: the two kinds are told where a
/// program is in files that differ, and say who is asking in different ways.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserKind {
    /// Chrome, Chromium, and the browsers made from it.
    Chromium,
    /// Firefox.
    Firefox,
}

/// What a browser of this kind is told: the file that says where `program` is, and which
/// extensions may have it started. `program` is the command line's whole path.
pub fn browser_manifest(kind: BrowserKind, program: &str) -> String {
    let mut manifest = serde_json::json!({
        "name": BROWSER_HOST,
        "description": "NativeWarden",
        "path": program,
        "type": "stdio",
    });
    match kind {
        BrowserKind::Chromium => {
            manifest["allowed_origins"] = CHROMIUM_EXTENSIONS
                .iter()
                .map(|id| format!("chrome-extension://{id}/"))
                .collect();
        }
        BrowserKind::Firefox => {
            manifest["allowed_extensions"] = FIREFOX_EXTENSIONS.iter().copied().collect();
        }
    }
    let mut text = serde_json::to_string_pretty(&manifest).unwrap_or_default();
    text.push('\n');
    text
}

/// Whether the command line was started by a browser for its extension, going by what it
/// was started with, and by which kind of browser. `arguments` are those after the
/// program's own name.
///
/// A browser of the Chromium family says who asks first: `chrome-extension://` and the
/// extension's id. Firefox says the file it was told of, and then the extension's id.
/// Either is taken for a browser only where the extension is this app's: a browser starts
/// the program for no other, and anything else that looks the part is not answered as one.
pub fn browser_caller(arguments: &[String]) -> Option<BrowserKind> {
    let first = arguments.first()?;
    if let Some(id) = first
        .strip_prefix("chrome-extension://")
        .map(|rest| rest.trim_end_matches('/'))
    {
        return CHROMIUM_EXTENSIONS
            .contains(&id)
            .then_some(BrowserKind::Chromium);
    }
    let second = arguments.get(1)?;
    (first.to_lowercase().ends_with(".json") && FIREFOX_EXTENSIONS.contains(&second.as_str()))
        .then_some(BrowserKind::Firefox)
}

/// Whether what was started with these arguments says it is a browser's extension asking,
/// whoever's extension it is: what a browser starts a program with and nobody types.
pub fn looks_like_a_browser(arguments: &[String]) -> bool {
    arguments
        .first()
        .is_some_and(|first| first.starts_with("chrome-extension://"))
}

/// Where something is on the screen, as a browser measures its screens: from the top left
/// corner of the main one, rightwards and downwards, in the units its windows are placed
/// in. The extension says it of a page's fields, so that what the app shows for a login
/// that was just filled in can be put beside them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenBox {
    /// Its left edge.
    pub x: i32,
    /// Its top edge.
    pub y: i32,
    /// How wide it is.
    pub width: u32,
    /// How high it is.
    pub height: u32,
}

impl ScreenBox {
    /// The smallest box that has all of these in it. Nothing for none.
    pub(crate) fn around(boxes: impl IntoIterator<Item = ScreenBox>) -> Option<ScreenBox> {
        let edges = |one: ScreenBox| {
            (
                i64::from(one.x),
                i64::from(one.y),
                i64::from(one.x) + i64::from(one.width),
                i64::from(one.y) + i64::from(one.height),
            )
        };
        let (left, top, right, bottom) = boxes.into_iter().map(edges).reduce(|all, one| {
            (
                all.0.min(one.0),
                all.1.min(one.1),
                all.2.max(one.2),
                all.3.max(one.3),
            )
        })?;
        Some(ScreenBox {
            x: i32::try_from(left).ok()?,
            y: i32::try_from(top).ok()?,
            width: u32::try_from(right - left).ok()?,
            height: u32::try_from(bottom - top).ok()?,
        })
    }
}

/// A field of a page, as the extension found it. Everything here is the page's to say, and
/// none of it is taken for more than that: it decides which field gets what, and never
/// whether anything is given.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PageField {
    /// What the extension knows the field by, and is told to fill it by.
    pub field: u32,
    /// The kind of input the page says it is: `text`, `email`, `password`. Nothing, for
    /// one that says nothing, which is a field for text.
    pub kind: String,
    /// What the page says belongs in it, for a browser to fill in: `username`,
    /// `current-password`, `one-time-code`.
    pub autocomplete: String,
    /// The name the page sends it under.
    pub name: String,
    /// The id the page gives it.
    pub id: String,
    /// Which of the page's forms it is in, for one that is in a form.
    pub form: Option<u32>,
    /// Whether it can be seen.
    pub shown: bool,
    /// Whether it can be typed into.
    pub editable: bool,
    /// Whether it is where the cursor is.
    pub focused: bool,
    /// Where it is on the screen, where the extension says.
    pub screen: Option<ScreenBox>,
}

/// A login that a browser's extension is told of. Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageLogin {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// The username, for a login that has one.
    pub username: Option<String>,
    /// Whether it asks for the master password again, and so is not given to a browser.
    pub reprompt: bool,
    /// Whether it is for the page the extension is at. One that is not was looked for by
    /// name, and is given there only where the person was asked and said so: see
    /// `Core::browser_fill`.
    pub here: bool,
}

/// What a browser's extension is told when it asks which logins there are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageLogins {
    /// The logins: those for the page, or those that were looked for.
    pub logins: Vec<PageLogin>,
    /// The one of them that is to be filled in at once, without being listed to be
    /// chosen, where there is such a one: see [`at_once`].
    #[serde(default)]
    pub at_once: Option<String>,
}

/// What had the extension ask for a page's logins, as it says itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalledBy {
    /// The browser's own button for the extension, or the keys for it: what the person
    /// at the browser presses, and no page can.
    Browser,
    /// Something inside the page, as the button the extension can put into a field is.
    /// It is also what an extension that does not say, or says something else, is taken
    /// to have been called by.
    #[default]
    #[serde(other)]
    Page,
}

/// The login that is filled in at once, without the person being shown a list of one to
/// choose from: the only login for the page, where the settings say so, where the
/// extension says it was called by the browser's own button or keys, and unless the page
/// was filled in at once before.
///
/// What is called from inside a page never fills anything in by itself: a page can have
/// something clicked that its user did not mean to click, so there the person chooses. An
/// extension has to say that it was the browser that called it, and one that says nothing
/// is not taken at its word. And called again at a page that was filled in at once, the
/// first login was not the right one, and the person chooses another. Nothing is filled
/// in at once that was looked for by name, that is for another page, or that asks for the
/// master password again.
pub(crate) fn at_once(
    logins: &[PageLogin],
    wanted: bool,
    called: CalledBy,
    filled_before: bool,
    looked_for: bool,
) -> Option<String> {
    match logins {
        [only]
            if wanted
                && called == CalledBy::Browser
                && !filled_before
                && !looked_for
                && only.here
                && !only.reprompt =>
        {
            Some(only.id.clone())
        }
        _ => None,
    }
}

/// How many logins the extension is told of when it looks for one by name. It shows a
/// short list to choose from, and whoever is not shown theirs looks for it more closely.
pub(crate) const MOST_FOUND: usize = 50;

/// What goes into a field of a page: the field, as the extension knows it, and the text.
/// It holds secrets, so it deliberately has no `Debug` implementation, and writes itself
/// over when it is let go of.
#[derive(Clone, Serialize, Deserialize)]
pub struct PageFill {
    /// The field, as [`PageField::field`] names it.
    pub field: u32,
    /// What is put into it.
    pub value: String,
}

impl Drop for PageFill {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

/// A part of a login that a field of a page can be for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Username,
    Password,
    Code,
}

/// What a login has to give.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Has {
    pub username: bool,
    pub password: bool,
    pub code: bool,
}

impl PageField {
    /// Whether something can be put into it at all.
    fn is_usable(&self) -> bool {
        self.shown && self.editable
    }

    /// Whether the page says this of it, among what it says belongs in the field.
    fn says(&self, purpose: &str) -> bool {
        self.autocomplete
            .split_ascii_whitespace()
            .any(|said| said.eq_ignore_ascii_case(purpose))
    }

    fn is_password(&self) -> bool {
        self.kind.eq_ignore_ascii_case("password")
    }

    /// Whether it is a field that a name, an address or a number is typed into.
    fn is_text(&self) -> bool {
        let kind = self.kind.trim().to_ascii_lowercase();
        matches!(kind.as_str(), "" | "text" | "email" | "tel")
    }

    /// Whether the page calls it something that has one of `words` in it.
    fn is_called(&self, words: &[&str]) -> bool {
        let called = format!("{} {}", self.name, self.id).to_lowercase();
        words.iter().any(|word| called.contains(word))
    }

    /// Whether the page says it is for a code that is used once.
    fn is_for_a_code(&self) -> bool {
        self.says("one-time-code")
    }

    /// Whether it could be where a username goes: a field for text that the page does not
    /// say is for something else.
    fn could_be_username(&self) -> bool {
        self.is_text() && !self.is_for_a_code() && !self.is_called(&["search", "query", "captcha"])
    }
}

/// What the page calls a field that a username goes into, where it says nothing clearer.
const USERNAME_WORDS: &[&str] = &["user", "email", "e-mail", "login", "account", "identifier"];

/// Which fields of a page get which part of a login, for a login that has these parts.
///
/// - The password goes into the field for one: the one the cursor is in, or the one the
///   page says is for the password there is, or the first. A field that the page says is
///   for a new password is never it: that is where a password is made up, not given.
/// - The username goes with the password, into the field before it in the same form: the
///   one the page says is for a username, or the nearest. On a page that asks for the
///   username alone, as many do before they ask for the password, it goes into the field
///   the cursor is in, or the one the page says or calls a username's.
/// - A code goes into a field the page says is for a code that is used once, and nowhere
///   else.
///
/// The fields are taken in the order they are given, which is the page's.
pub(crate) fn plan(fields: &[PageField], has: Has) -> Vec<(u32, Part)> {
    let usable: Vec<(usize, &PageField)> = fields
        .iter()
        .enumerate()
        .filter(|(_, field)| field.is_usable())
        .collect();
    let mut filled = Vec::new();

    let passwords: Vec<(usize, &PageField)> = usable
        .iter()
        .copied()
        .filter(|(_, field)| field.is_password() && !field.says("new-password"))
        .collect();
    let password = passwords
        .iter()
        .find(|(_, field)| field.focused)
        .or_else(|| {
            passwords
                .iter()
                .find(|(_, field)| field.says("current-password"))
        })
        .or(passwords.first())
        .copied();

    let usernames = |within: &dyn Fn(usize, &PageField) -> bool| -> Vec<(usize, &PageField)> {
        usable
            .iter()
            .copied()
            .filter(|(at, field)| field.could_be_username() && within(*at, field))
            .collect()
    };
    let username = match password {
        Some((password_at, password_field)) => {
            let before =
                usernames(&|at, field| at < password_at && field.form == password_field.form);
            before
                .iter()
                .rev()
                .find(|(_, field)| field.says("username"))
                .or_else(|| before.iter().rev().find(|(_, field)| field.says("email")))
                .or(before.last())
                .copied()
        }
        None => {
            let all = usernames(&|_, _| true);
            all.iter()
                .find(|(_, field)| field.focused)
                .or_else(|| all.iter().find(|(_, field)| field.says("username")))
                .or_else(|| {
                    all.iter().find(|(_, field)| {
                        field.says("email") || field.kind.eq_ignore_ascii_case("email")
                    })
                })
                .or_else(|| {
                    all.iter()
                        .find(|(_, field)| field.is_called(USERNAME_WORDS))
                })
                .copied()
        }
    };
    let codes: Vec<(usize, &PageField)> = usable
        .iter()
        .copied()
        .filter(|(_, field)| field.is_for_a_code())
        .collect();
    let code = codes
        .iter()
        .find(|(_, field)| field.focused)
        .or(codes.first())
        .copied();

    if let Some((_, field)) = username.filter(|_| has.username) {
        filled.push((field.field, Part::Username));
    }
    if let Some((_, field)) = password.filter(|_| has.password) {
        filled.push((field.field, Part::Password));
    }
    if let Some((_, field)) = code.filter(|_| has.code) {
        filled.push((field.field, Part::Code));
    }
    filled
}

/// The page's address, if it is a website's: `http` or `https`, with a host. A browser
/// shows other things in a tab as well, its own pages and files, and nothing is offered
/// to those.
pub(crate) fn web_page(page: &str) -> Option<&str> {
    let page = page.trim();
    let url = url::Url::parse(page).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.host().is_some()).then_some(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(field: u32, kind: &str) -> PageField {
        PageField {
            field,
            kind: kind.to_owned(),
            shown: true,
            editable: true,
            ..PageField::default()
        }
    }

    fn says(mut field: PageField, autocomplete: &str) -> PageField {
        field.autocomplete = autocomplete.to_owned();
        field
    }

    fn called(mut field: PageField, name: &str) -> PageField {
        field.name = name.to_owned();
        field
    }

    fn in_form(mut field: PageField, form: u32) -> PageField {
        field.form = Some(form);
        field
    }

    const ALL: Has = Has {
        username: true,
        password: true,
        code: true,
    };

    #[test]
    fn a_login_form_gets_the_username_and_the_password() {
        let page = [field(0, "search"), field(1, "email"), field(2, "password")];
        assert_eq!(plan(&page, ALL), [(1, Part::Username), (2, Part::Password)]);
        // A field that says nothing of its kind is one for text.
        let page = [field(4, ""), field(7, "PASSWORD")];
        assert_eq!(plan(&page, ALL), [(4, Part::Username), (7, Part::Password)]);
        // Only what the login has is given.
        let only_password = Has {
            password: true,
            ..Has::default()
        };
        assert_eq!(plan(&page, only_password), [(7, Part::Password)]);
        let only_username = Has {
            username: true,
            ..Has::default()
        };
        assert_eq!(plan(&page, only_username), [(4, Part::Username)]);
        assert_eq!(plan(&page, Has::default()), []);
    }

    #[test]
    fn the_username_is_the_nearest_field_before_the_password_in_its_form() {
        let page = [
            in_form(field(0, "text"), 0),
            in_form(field(1, "password"), 0),
            in_form(field(2, "text"), 1),
            in_form(field(3, "text"), 1),
            in_form(field(4, "password"), 1),
            in_form(field(5, "text"), 1),
        ];
        // The first password field is the one, with what is before it in its form.
        assert_eq!(plan(&page, ALL), [(0, Part::Username), (1, Part::Password)]);
        // With the cursor in the other, it is that one, and the nearest field before it:
        // not one of another form, and not one after it.
        let mut there = page.clone();
        there[4].focused = true;
        assert_eq!(
            plan(&there, ALL),
            [(3, Part::Username), (4, Part::Password)]
        );
        // What the page says is for a username is it, wherever before the password it is.
        let mut said = there.clone();
        said[2] = says(said[2].clone(), "section-login username");
        assert_eq!(plan(&said, ALL), [(2, Part::Username), (4, Part::Password)]);
        // A password with nothing before it in its form is filled in alone.
        let alone = [field(0, "text"), in_form(field(1, "password"), 0)];
        assert_eq!(plan(&alone, ALL), [(1, Part::Password)]);
    }

    #[test]
    fn nothing_goes_where_it_cannot_be_seen_or_typed() {
        let mut hidden = field(0, "text");
        hidden.shown = false;
        let mut fixed = field(1, "text");
        fixed.editable = false;
        let mut unseen = field(3, "password");
        unseen.shown = false;
        let page = [
            hidden,
            fixed,
            field(2, "text"),
            unseen,
            field(4, "password"),
        ];
        assert_eq!(plan(&page, ALL), [(2, Part::Username), (4, Part::Password)]);
        // And where nothing is left, nothing is filled in.
        let mut none = page.clone();
        none[2].shown = false;
        none[4].editable = false;
        assert_eq!(plan(&none, ALL), []);
    }

    #[test]
    fn a_field_for_a_new_password_is_never_given_the_old_one() {
        // A form for changing a password: the one there is, and the new one twice.
        let page = [
            says(field(0, "password"), "current-password"),
            says(field(1, "password"), "new-password"),
            says(field(2, "password"), "new-password"),
        ];
        assert_eq!(plan(&page, ALL), [(0, Part::Password)]);
        // One for signing up has nothing to fill in but the name.
        let page = [
            says(field(0, "email"), "email"),
            says(field(1, "password"), "new-password"),
        ];
        assert_eq!(plan(&page, ALL), [(0, Part::Username)]);
        // Even with the cursor in it.
        let mut there = page.clone();
        there[1].focused = true;
        assert_eq!(plan(&there, ALL), [(0, Part::Username)]);
        // What the page says is the password there is, is preferred to one before it.
        let page = [
            field(0, "password"),
            says(field(1, "password"), "current-password"),
        ];
        assert_eq!(plan(&page, ALL), [(1, Part::Password)]);
    }

    #[test]
    fn a_page_that_asks_for_the_username_alone_gets_it() {
        // By what the page says, by its kind, and by what it is called.
        for asked in [
            says(field(1, "text"), "username"),
            field(1, "email"),
            called(field(1, "text"), "loginId"),
            called(field(1, ""), "session[user_or_email]"),
        ] {
            let page = [called(field(0, "text"), "q"), asked];
            assert_eq!(plan(&page, ALL), [(1, Part::Username)], "{page:?}");
        }
        // Where the cursor is, is where it goes.
        let mut there = [field(0, "text"), called(field(1, "text"), "user")];
        there[0].focused = true;
        assert_eq!(plan(&there, ALL), [(0, Part::Username)]);
        // A field that nothing says is for a username is left alone: it may be for
        // anything.
        let page = [
            called(field(0, "text"), "q"),
            called(field(1, "text"), "city"),
        ];
        assert_eq!(plan(&page, ALL), []);
        // And so is one for searching, whatever else it is called.
        let page = [called(field(0, "text"), "user-search")];
        assert_eq!(plan(&page, ALL), []);
    }

    #[test]
    fn a_code_goes_only_where_the_page_says_a_code_goes() {
        let page = [says(field(0, "text"), "one-time-code")];
        assert_eq!(plan(&page, ALL), [(0, Part::Code)]);
        // A login without a code leaves it alone, and it is not taken for the username.
        let no_code = Has { code: false, ..ALL };
        assert_eq!(plan(&page, no_code), []);
        // A field that only looks like one gets no code.
        let page = [called(field(0, "tel"), "otp")];
        assert_eq!(plan(&page, ALL), []);
        // Of several, the one the cursor is in.
        let mut several = [
            says(field(0, "text"), "one-time-code"),
            says(field(1, "text"), "one-time-code"),
        ];
        several[1].focused = true;
        assert_eq!(plan(&several, ALL), [(1, Part::Code)]);
    }

    #[test]
    fn what_called_the_extension_is_the_page_unless_it_says_the_browser() {
        let read = |said: &str| serde_json::from_str::<CalledBy>(said).unwrap();
        assert_eq!(read(r#""browser""#), CalledBy::Browser);
        assert_eq!(read(r#""page""#), CalledBy::Page);
        // What this knows nothing of is not the browser, and neither is saying nothing.
        assert_eq!(read(r#""toolbar""#), CalledBy::Page);
        assert_eq!(read(r#""""#), CalledBy::Page);
        assert_eq!(CalledBy::default(), CalledBy::Page);

        let only = [PageLogin {
            id: "an id".into(),
            name: "Example".into(),
            username: None,
            reprompt: false,
            here: true,
        }];
        assert_eq!(
            at_once(&only, true, CalledBy::Browser, false, false).as_deref(),
            Some("an id")
        );
        assert_eq!(at_once(&only, true, CalledBy::Page, false, false), None);
        assert_eq!(at_once(&only, true, CalledBy::Browser, true, false), None);
        assert_eq!(at_once(&only, true, CalledBy::Browser, false, true), None);
        assert_eq!(at_once(&only, false, CalledBy::Browser, false, false), None);
    }

    #[test]
    fn the_box_around_several_fields_has_all_of_them_in_it() {
        let at = |x, y, width, height| ScreenBox {
            x,
            y,
            width,
            height,
        };
        assert_eq!(ScreenBox::around([]), None);
        assert_eq!(
            ScreenBox::around([at(700, 300, 200, 24)]),
            Some(at(700, 300, 200, 24))
        );
        // A name above a password, and a field off to the left on another screen.
        assert_eq!(
            ScreenBox::around([at(700, 300, 200, 24), at(700, 340, 220, 24)]),
            Some(at(700, 300, 220, 64))
        );
        assert_eq!(
            ScreenBox::around([at(-300, 50, 100, 20), at(10, -5, 30, 10)]),
            Some(at(-300, -5, 340, 75))
        );
        // What the page says of a field is read with the rest, and need not be said.
        let field: PageField = serde_json::from_str(
            r#"{"field":1,"kind":"password","screen":{"x":700,"y":340,"width":200,"height":24}}"#,
        )
        .unwrap();
        assert_eq!(field.screen, Some(at(700, 340, 200, 24)));
        let field: PageField = serde_json::from_str(r#"{"field":1}"#).unwrap();
        assert_eq!(field.screen, None);
    }

    #[test]
    fn only_a_website_is_a_page() {
        assert_eq!(
            web_page(" https://example.com/login?next=1 "),
            Some("https://example.com/login?next=1")
        );
        assert_eq!(
            web_page("http://localhost:8080"),
            Some("http://localhost:8080")
        );
        for other in [
            "",
            "example.com",
            "chrome://settings",
            "about:blank",
            "file:///etc/passwd",
            "chrome-extension://nmpblgficjcbknpbmeepfeicceocbkcj/popup.html",
            "javascript:alert(1)",
            "data:text/html,hello",
        ] {
            assert_eq!(web_page(other), None, "{other}");
        }
    }

    #[test]
    fn a_browser_is_told_where_the_program_is_and_who_may_start_it() {
        let chromium: serde_json::Value =
            serde_json::from_str(&browser_manifest(BrowserKind::Chromium, "/Applications/nw"))
                .unwrap();
        assert_eq!(chromium["name"], "app.nativewarden");
        assert_eq!(chromium["path"], "/Applications/nw");
        assert_eq!(chromium["type"], "stdio");
        assert_eq!(
            chromium["allowed_origins"],
            serde_json::json!(["chrome-extension://nmpblgficjcbknpbmeepfeicceocbkcj/"])
        );
        assert!(chromium.get("allowed_extensions").is_none());

        let program = r"C:\Users\somebody\AppData\Local\Programs\NativeWarden\bin\nw.exe";
        let firefox: serde_json::Value =
            serde_json::from_str(&browser_manifest(BrowserKind::Firefox, program)).unwrap();
        assert_eq!(firefox["path"], program);
        assert_eq!(
            firefox["allowed_extensions"],
            serde_json::json!(["browser@nativewarden.app"])
        );
        assert!(firefox.get("allowed_origins").is_none());
        // The name is one both kinds of browser take.
        assert!(BROWSER_HOST.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        }));
    }

    #[test]
    fn the_command_line_tells_a_browser_by_what_it_was_started_with() {
        let arguments =
            |given: &[&str]| -> Vec<String> { given.iter().map(|it| (*it).to_owned()).collect() };
        // Chromium says who asks, and on Windows which window as well.
        assert_eq!(
            browser_caller(&arguments(&[
                "chrome-extension://nmpblgficjcbknpbmeepfeicceocbkcj/"
            ])),
            Some(BrowserKind::Chromium)
        );
        assert_eq!(
            browser_caller(&arguments(&[
                "chrome-extension://nmpblgficjcbknpbmeepfeicceocbkcj/",
                "--parent-window=0"
            ])),
            Some(BrowserKind::Chromium)
        );
        // Firefox says the file it was told of, and then who asks.
        assert_eq!(
            browser_caller(&arguments(&[
                "/Users/somebody/Library/Application Support/Mozilla/NativeMessagingHosts/app.nativewarden.json",
                "browser@nativewarden.app"
            ])),
            Some(BrowserKind::Firefox)
        );
        // Another extension is not this app's, and is not answered as a browser.
        let other = arguments(&["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);
        assert_eq!(browser_caller(&other), None);
        assert!(looks_like_a_browser(&other));
        assert_eq!(
            browser_caller(&arguments(&["/some/where.json", "another@example.org"])),
            None
        );
        // And what somebody types is no browser.
        for typed in [
            &[][..],
            &["status"],
            &["get", "browser@nativewarden.app"],
            &["list", "--url", "chrome-extension://x/"],
        ] {
            assert_eq!(browser_caller(&arguments(typed)), None, "{typed:?}");
            assert!(!looks_like_a_browser(&arguments(typed)));
        }
    }
}
