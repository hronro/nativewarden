//! Browser native messaging manifests, form field matching, and typed-login detection.
//!
//! The browser extension is stateless: it holds no vault, keys, or matching rules. On demand it
//! sends the current page URL and the form fields of the page's frames, and fills whatever values
//! the core returns. Login-to-URL matching lives in [`crate::autofill`]; this module handles
//! native messaging host registration, caller validation, and mapping login parts to the frame
//! and HTML form fields that receive them.
//!
//! Browsers connect by spawning the `nw` CLI as a native messaging host, which forwards requests
//! to the running app or local agent. This module generates the browser manifest JSON and
//! verifies that `nw` was launched by an authorized NativeWarden extension.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Native messaging host name registered with browsers and requested by the extension.
pub const BROWSER_HOST: &str = "app.nativewarden";

/// Authorized Chromium extension IDs (derived from the Chrome Web Store public key; unpacked
/// dev builds carry the same public key in their manifest—see `browser/build.ts`).
pub const CHROMIUM_EXTENSIONS: &[&str] = &["fiecdogjilgghmpnbkkjfobbdhokkkim"];

/// Authorized Firefox extension IDs (matching `browser_specific_settings.gecko.id`).
pub const FIREFOX_EXTENSIONS: &[&str] = &["firefox@nativewarden.app"];

/// Browser family for native messaging manifest format and argv conventions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserKind {
    /// Chrome, Chromium, Edge, Brave, and other Chromium-based browsers.
    Chromium,
    /// Firefox.
    Firefox,
}

/// Generates the JSON native messaging host manifest for `kind`, pointing to the full path of
/// the `nw` executable in `program`.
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

/// Checks whether CLI `arguments` (excluding `argv[0]`) indicate a native messaging launch from
/// an authorized NativeWarden browser extension.
///
/// Chromium passes `chrome-extension://<id>/` as the first argument; Firefox passes the manifest
/// `.json` path followed by the extension ID. Any unrecognized extension ID returns `None`.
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

/// Returns `true` if `arguments` look like a Chromium native messaging launch (from any
/// extension ID), so `nw` can report an authorization error instead of a CLI usage error.
pub fn looks_like_a_browser(arguments: &[String]) -> bool {
    arguments
        .first()
        .is_some_and(|first| first.starts_with("chrome-extension://"))
}

/// Screen-space rectangle in browser window coordinates (origin at top-left of the primary
/// display). Reported for form fields so the desktop app can position prompts near them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenBox {
    /// Left edge X coordinate.
    pub x: i32,
    /// Top edge Y coordinate.
    pub y: i32,
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
}

impl ScreenBox {
    /// Returns the bounding box enclosing all `boxes`, or `None` if empty.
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

/// Metadata for a single input element reported by the browser extension.
///
/// Untrusted page data: used solely to choose which field receives which login part, never to
/// authorize credential access.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PageField {
    /// Opaque numeric identifier assigned by the content script for this fill cycle.
    pub field: u32,
    /// HTML `type` attribute (`text`, `email`, `password`, etc.; empty defaults to `text`).
    pub kind: String,
    /// HTML `autocomplete` attribute (e.g. `username`, `current-password`, `one-time-code`).
    pub autocomplete: String,
    /// HTML `name` attribute.
    pub name: String,
    /// HTML `id` attribute.
    pub id: String,
    /// HTML `placeholder` attribute.
    pub placeholder: String,
    /// Text that names the field: its `<label>` elements, `aria-label`, the elements its
    /// `aria-labelledby` names, and `title`.
    pub label: String,
    /// Numeric index of the enclosing `<form>`, if any.
    pub form: Option<u32>,
    /// Whether the element is visible.
    pub shown: bool,
    /// Whether the element is enabled and not read-only.
    pub editable: bool,
    /// Whether the element currently has input focus.
    pub focused: bool,
    /// Screen-space bounding box of the element, if reported.
    pub screen: Option<ScreenBox>,
}

/// One frame of a page as the browser extension read it: the tab's top frame, or a frame
/// inside it.
///
/// Untrusted page data, except `page` and `origin`, which the extension reads from the
/// frame's own document, where the page cannot change them. A login is only filled into a
/// frame whose address it matches; see `Core::browser_fill`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PageFrame {
    /// Frame ID the browser assigned; 0 is the tab's top frame. Firefox's frame IDs take more
    /// than 32 bits.
    pub frame: u64,
    /// The frame's own address.
    pub page: String,
    /// The frame's origin as its document has it: `null` for a sandboxed frame.
    pub origin: String,
    /// The frame's input fields, in document order.
    pub fields: Vec<PageField>,
}

/// A frame the browser extension could not read, because the browser has not given it access
/// to the frame's website.
///
/// Untrusted page data: `page` is the address the page that holds the frame names it by. It
/// only decides whether to ask for access to that website; the frame's real address decides
/// what is filled once it can be read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClosedFrame {
    /// The frame's address as the page that holds it names it.
    pub page: String,
    /// Whether the frame is visible.
    pub shown: bool,
}

/// Non-secret summary of a login returned to the browser extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageLogin {
    /// Vault item ID.
    pub id: String,
    /// Item name.
    pub name: String,
    /// Login username, if present.
    pub username: Option<String>,
    /// Whether the item requires master password reprompt (such items are not filled into the
    /// browser).
    pub reprompt: bool,
    /// Whether this login matches the current page URL. Non-matching logins found via search
    /// require explicit user confirmation before filling; see `Core::browser_fill`.
    pub here: bool,
}

/// Response sent to the browser extension listing matching or searched logins.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageLogins {
    /// Matching logins for the page, or search results.
    pub logins: Vec<PageLogin>,
    /// Item ID to auto-fill immediately without showing the picker, when eligible; see [`at_once`].
    #[serde(default)]
    pub at_once: Option<String>,
}

/// How the browser extension request was triggered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalledBy {
    /// Triggered by the browser toolbar button or extension keyboard shortcut (trusted browser UI).
    Browser,
    /// Triggered from an in-page element (or omitted/unrecognized value).
    #[default]
    #[serde(other)]
    Page,
}

/// Returns the single login ID eligible for immediate auto-fill without showing the picker, or
/// `None` if the picker should be shown.
///
/// Immediate auto-fill is allowed only when enabled in settings (`wanted`), triggered from the
/// browser toolbar or keyboard shortcut (`CalledBy::Browser`—never from in-page UI, which a
/// malicious page could clickjack), on the first trigger for this page (`!filled_before`), not
/// from a manual search (`!looked_for`), and when there is exactly one matching login without
/// master password reprompt.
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

/// Maximum number of search results returned to the browser extension picker.
pub(crate) const MOST_FOUND: usize = 50;

/// Single field fill instruction sent back to the browser extension. Intentionally omits `Debug`
/// and zeroizes `value` on drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct PageFill {
    /// Frame holding the field, matching [`PageFrame::frame`].
    #[serde(default)]
    pub frame: u64,
    /// Target field identifier matching [`PageField::field`].
    pub field: u32,
    /// Value to insert into the field.
    pub value: String,
}

impl Drop for PageFill {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

/// What the browser extension is given for a chosen login: the values to fill, all into one
/// frame, or why the page has nowhere to put them yet. Intentionally omits `Debug`, since the
/// fills hold secrets.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PageFilling {
    /// Values to fill.
    #[serde(default)]
    pub fills: Vec<PageFill>,
    /// Set, with nothing to fill, when the login form is in a frame the extension could not
    /// read: the origin of the frame's website, for the extension to ask the browser for access
    /// to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_access: Option<String>,
    /// Set, with nothing to fill, when the page's password field is hidden, as on a page that
    /// shows another way of signing in (a QR code or a text message) until asked for the
    /// password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub password_hidden: bool,
}

/// Login component assigned to a page input field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Username,
    Password,
    Code,
}

/// Flags indicating which credential components a login actually contains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Has {
    pub username: bool,
    pub password: bool,
    pub code: bool,
}

impl PageField {
    /// Returns `true` if the field is both visible and editable.
    fn is_usable(&self) -> bool {
        self.shown && self.editable
    }

    /// Returns `true` if `purpose` appears as a whitespace-delimited token in `autocomplete`.
    fn says(&self, purpose: &str) -> bool {
        self.autocomplete
            .split_ascii_whitespace()
            .any(|said| said.eq_ignore_ascii_case(purpose))
    }

    fn is_password(&self) -> bool {
        self.kind.eq_ignore_ascii_case("password")
    }

    /// Returns `true` for text-like input types that may accept a username, email address, or
    /// phone number.
    fn is_text(&self) -> bool {
        let kind = self.kind.trim().to_ascii_lowercase();
        matches!(kind.as_str(), "" | "text" | "email" | "tel" | "number")
    }

    /// Returns `true` if `name` or `id` contains any substring in `words` (case-insensitive).
    fn is_called(&self, words: &[&str]) -> bool {
        let called = format!("{} {}", self.name, self.id).to_lowercase();
        words.iter().any(|word| called.contains(word))
    }

    /// Returns `true` if the field's label or placeholder contains any of `words`
    /// (case-insensitive).
    fn is_labeled(&self, words: &[&str]) -> bool {
        let said = format!("{} {}", self.label, self.placeholder).to_lowercase();
        words.iter().any(|word| said.contains(word))
    }

    /// Returns `true` if `autocomplete` marks this field as `one-time-code`.
    fn is_for_a_code(&self) -> bool {
        self.says("one-time-code")
    }

    /// Returns `true` if this text field is a plausible username input (not a verification
    /// code, search box, or captcha).
    fn could_be_username(&self) -> bool {
        self.is_text()
            && !self.is_for_a_code()
            && !self.is_called(NOT_USERNAME_NAMES)
            && !self.is_labeled(NOT_USERNAME_LABELS)
    }
}

/// Substrings in `name` or `id` that mark a field for the username on username-only pages.
const USERNAME_NAMES: &[&str] = &["user", "email", "e-mail", "login", "account", "identifier"];

/// Words in a field's label or placeholder that ask for an account name or email address on
/// username-only pages. Words for a phone number are left out: a page that asks only for one
/// usually signs in with a text message.
const USERNAME_LABELS: &[&str] = &[
    // English
    "user",
    "email",
    "e-mail",
    "login",
    "account",
    // Chinese, simplified and traditional
    "账号",
    "帐号",
    "賬號",
    "帳號",
    "账户",
    "帳戶",
    "用户名",
    "用戶名",
    "登录名",
    "登入名",
    "邮箱",
    "郵箱",
    "电子邮件",
    "電子郵件",
    // Japanese
    "ユーザー",
    "ログイン",
    "メール",
    // Korean
    "아이디",
    "사용자",
    "이메일",
];

/// Substrings in `name` or `id` that mark a field as something other than a username.
const NOT_USERNAME_NAMES: &[&str] = &["search", "query", "captcha"];

/// Words in a field's label or placeholder that mark it as a search box, a captcha, or a
/// verification code rather than a username.
const NOT_USERNAME_LABELS: &[&str] = &[
    // English
    "search",
    "captcha",
    "verification code",
    // Chinese, simplified and traditional
    "搜索",
    "搜尋",
    "验证码",
    "驗證碼",
    "校验码",
    "校驗碼",
    "动态码",
    "動態碼",
    // Japanese
    "検索",
    "認証コード",
    "確認コード",
    // Korean
    "검색",
    "인증번호",
];

/// Words in a password field's label or placeholder that ask for a new password, as on a page
/// that creates an account or changes a password.
const NEW_PASSWORD_LABELS: &[&str] = &[
    // English
    "new",
    "create",
    "choose",
    "confirm",
    "repeat",
    "retype",
    "re-enter",
    "again",
    "at least",
    // Chinese, simplified and traditional
    "新",
    "设置",
    "設定",
    "设定",
    "创建",
    "建立",
    "确认",
    "確認",
    "再次",
    "重复",
    "重複",
    "至少",
    // Japanese
    "以上",
    "再入力",
    // Korean
    "새",
    "확인",
];

/// Decides which fields of one frame receive the username, password, and TOTP code.
///
/// - **Password**: focused password field, else `autocomplete="current-password"`, else first
///   usable password field. A field marked `autocomplete="new-password"` gets the password only
///   when it is the only usable password field in its form and its label and placeholder do not
///   ask for a new password: some websites mark their sign-in password that way to keep browsers
///   from filling it.
/// - **Username**: when a password field is present, searches preceding fields in the same form
///   (preferring `autocomplete="username"`, then `email`, then the nearest preceding text field).
///   On username-only pages (multi-step login flows), picks the focused text field, else one
///   marked `username`/`email`, else one whose name, id, label, or placeholder asks for a
///   username. When the frame hides a password field, as while another way of signing in is
///   showing, the focus alone does not make a field the username.
/// - **TOTP code**: filled only into fields explicitly marked `autocomplete="one-time-code"`.
///
/// Fields are evaluated in DOM order as reported by the extension.
pub(crate) fn plan(fields: &[PageField], has: Has) -> Vec<(u32, Part)> {
    let usable: Vec<(usize, &PageField)> = fields
        .iter()
        .enumerate()
        .filter(|(_, field)| field.is_usable())
        .collect();
    let mut filled = Vec::new();

    let all_passwords: Vec<(usize, &PageField)> = usable
        .iter()
        .copied()
        .filter(|(_, field)| field.is_password())
        .collect();
    let takes_the_password = |field: &PageField| {
        !field.says("new-password")
            || (all_passwords
                .iter()
                .filter(|(_, other)| other.form == field.form)
                .count()
                == 1
                && !field.is_labeled(NEW_PASSWORD_LABELS))
    };
    let passwords: Vec<(usize, &PageField)> = all_passwords
        .iter()
        .copied()
        .filter(|(_, field)| takes_the_password(field))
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
            let hides = hides_a_password(fields);
            all.iter()
                .find(|(_, field)| field.focused && !hides)
                .or_else(|| all.iter().find(|(_, field)| field.says("username")))
                .or_else(|| {
                    all.iter().find(|(_, field)| {
                        field.says("email") || field.kind.eq_ignore_ascii_case("email")
                    })
                })
                .or_else(|| {
                    all.iter().find(|(_, field)| {
                        field.is_called(USERNAME_NAMES) || field.is_labeled(USERNAME_LABELS)
                    })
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

/// Returns whether a frame has a hidden password field that would take a password, as on a
/// page that shows another way of signing in (a QR code or a text message) until asked for the
/// password.
pub(crate) fn hides_a_password(fields: &[PageField]) -> bool {
    fields.iter().any(|field| {
        field.is_password() && field.editable && !field.shown && !field.says("new-password")
    })
}

/// Decides which of the frames a login may be filled into receives it, and what goes into
/// which of its fields (see [`plan`]). Prefers a frame whose fields take the password, then
/// one where a field to fill has the focus, then the tab's top frame, then the one that takes
/// the most parts. Everything goes into the one frame. Returns `None` when no frame has
/// anywhere to put the login.
pub(crate) fn plan_frames(frames: &[&PageFrame], has: Has) -> Option<(u64, Vec<(u32, Part)>)> {
    frames
        .iter()
        .map(|frame| (frame, plan(&frame.fields, has)))
        .filter(|(_, planned)| !planned.is_empty())
        // `max_by_key` keeps the last of equals; reversed, that is the earliest frame.
        .rev()
        .max_by_key(|(frame, planned)| {
            let focused = planned.iter().any(|(field, _)| {
                frame
                    .fields
                    .iter()
                    .any(|one| one.field == *field && one.focused)
            });
            (
                planned.iter().any(|(_, part)| *part == Part::Password),
                focused,
                frame.frame == 0,
                planned.len(),
            )
        })
        .map(|(frame, planned)| (frame.frame, planned))
}

/// Returns the address a frame's logins are matched against: its own web address, or for a
/// frame without one (`about:blank`, `about:srcdoc`) its origin's. Returns `None` for a
/// sandboxed frame, whose origin is `null`, for a frame of anything but a website, and for a
/// frame whose address and origin disagree.
pub(crate) fn frame_address(frame: &PageFrame) -> Option<String> {
    let origin = url::Url::parse(web_page(&frame.origin)?).ok()?.origin();
    match web_page(&frame.page) {
        Some(page) => (url::Url::parse(page).ok()?.origin() == origin).then(|| page.to_owned()),
        None => Some(format!("{}/", origin.ascii_serialization())),
    }
}

/// Returns the origin of a web address, such as `https://example.com`, or `None` if it is not
/// one.
pub(crate) fn origin_of(page: &str) -> Option<String> {
    Some(
        url::Url::parse(web_page(page)?)
            .ok()?
            .origin()
            .ascii_serialization(),
    )
}

/// Form field together with its submitted value, reported by the extension when save-login
/// detection is enabled. Intentionally omits `Debug` and zeroizes `value` on drop.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HeldField {
    /// Field metadata.
    #[serde(flatten)]
    pub field: PageField,
    /// Submitted field value.
    #[serde(default)]
    pub value: String,
}

impl Drop for HeldField {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

/// Credentials extracted from a submitted web form.
pub(crate) struct Typed {
    /// Extracted username, if a username field was present.
    pub username: Option<String>,
    /// Submitted password (or new password on a password-change form).
    pub password: Zeroizing<String>,
    /// Previous password on a password-change form, if present.
    pub old_password: Option<Zeroizing<String>>,
    /// Combined screen-space bounding box of the extracted fields.
    pub near: Option<ScreenBox>,
}

/// Extracts credentials from submitted form fields, or returns `None` if no password was entered.
///
/// - **Password**: handles login, signup (password and confirm), and password-change forms (current,
///   new, and confirm), using `autocomplete="new-password"` when present and falling back to
///   positional heuristics. Mismatched `new-password` confirmation fields return `None`.
/// - **Username**: selects the best preceding non-empty username/email/text field in the same
///   form, preferring visible fields over hidden ones (multi-step login flows often store the
///   previous step's username in a hidden input).
pub(crate) fn typed(fields: &[HeldField]) -> Option<Typed> {
    let filled = |(_, typed): &(usize, &HeldField)| !typed.value.is_empty();
    let passwords: Vec<(usize, &HeldField)> = fields
        .iter()
        .enumerate()
        .filter(|(_, typed)| typed.field.is_password() && typed.field.editable)
        .filter(filled)
        .collect();
    let new: Vec<&(usize, &HeldField)> = passwords
        .iter()
        .filter(|(_, typed)| typed.field.says("new-password"))
        .collect();
    let (password, old) = if let Some(first) = new.first() {
        if new.iter().any(|other| other.1.value != first.1.value) {
            return None;
        }
        let old = passwords
            .iter()
            .find(|(_, typed)| !typed.field.says("new-password") && typed.value != first.1.value);
        (**first, old.copied())
    } else {
        match passwords.as_slice() {
            [] => return None,
            [only] => (*only, None),
            [one, other] if one.1.value == other.1.value => (*one, None),
            [old, new] => (*new, Some(*old)),
            [old, new, again, ..] if new.1.value == again.1.value && old.1.value != new.1.value => {
                (*new, Some(*old))
            }
            [first, ..] => (*first, None),
        }
    };

    // Locate the username before the first password field in the same form.
    let (first_at, first_field) = old.unwrap_or(password);
    let before: Vec<(usize, &HeldField)> = fields
        .iter()
        .enumerate()
        .filter(|(at, typed)| {
            *at < first_at
                && typed.field.form == first_field.field.form
                && typed.field.could_be_username()
        })
        .filter(filled)
        .collect();
    fn best<'a>(among: &[(usize, &'a HeldField)]) -> Option<(usize, &'a HeldField)> {
        among
            .iter()
            .rev()
            .find(|(_, typed)| typed.field.says("username"))
            .or_else(|| {
                among.iter().rev().find(|(_, typed)| {
                    typed.field.says("email") || typed.field.kind.eq_ignore_ascii_case("email")
                })
            })
            .or(among.last())
            .copied()
    }
    let shown: Vec<(usize, &HeldField)> = before
        .iter()
        .copied()
        .filter(|(_, typed)| typed.field.shown)
        .collect();
    let username = best(&shown).or_else(|| best(&before));

    let places = [Some(password), old, username]
        .into_iter()
        .flatten()
        .filter_map(|(_, typed)| typed.field.screen);
    Some(Typed {
        username: username.map(|(_, typed)| typed.value.trim().to_owned()),
        password: Zeroizing::new(password.1.value.clone()),
        old_password: old.map(|(_, typed)| Zeroizing::new(typed.value.clone())),
        near: ScreenBox::around(places),
    })
}

/// Existing vault login for a page, used to decide whether submitted credentials are new or an
/// update.
pub(crate) struct Kept {
    pub id: String,
    pub name: String,
    pub username: Option<String>,
    pub password: Zeroizing<String>,
    /// Whether the item requires master password reprompt.
    pub reprompt: bool,
}

/// Classification of credentials submitted in a browser compared to existing vault logins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Judged {
    /// Already stored with the same credentials; do not prompt.
    Known,
    /// Not in the vault; offer to save a new login.
    New,
    /// Matches an existing login with a different password; offer to update it.
    /// `guarded` indicates master password reprompt is enabled on the item.
    Update {
        item: String,
        name: String,
        guarded: bool,
    },
}

/// Compares submitted credentials against existing vault logins for the page.
///
/// - With a username: exact username+password match is `Known`; same username with a different
///   password is `Update`; unseen username is `New`.
/// - Without a username: matching password is `Known`; a unique match on `old_password` (or a
///   single existing login for the page) is `Update`; otherwise `New`.
///
/// Items with master password reprompt are matched normally and flagged via `guarded`.
pub(crate) fn judge(typed: &Typed, logins: &[Kept]) -> Judged {
    let update = |login: &Kept| Judged::Update {
        item: login.id.clone(),
        name: login.name.clone(),
        guarded: login.reprompt,
    };
    let same = |login: &&Kept| *login.password == *typed.password;
    match typed.username.as_deref().filter(|name| !name.is_empty()) {
        Some(name) => {
            let theirs: Vec<&Kept> = logins
                .iter()
                .filter(|login| {
                    login
                        .username
                        .as_deref()
                        .is_some_and(|kept| kept.trim().eq_ignore_ascii_case(name))
                })
                .collect();
            if theirs.iter().any(same) {
                Judged::Known
            } else {
                theirs.first().map_or(Judged::New, |login| update(login))
            }
        }
        None => {
            if logins.iter().any(|login| same(&login)) {
                return Judged::Known;
            }
            let had_old = typed.old_password.as_ref().and_then(|old| {
                let mut with_old = logins.iter().filter(|login| *login.password == **old);
                with_old.next().filter(|_| with_old.next().is_none())
            });
            match (had_old, logins) {
                (Some(login), _) => update(login),
                (None, [only]) => update(only),
                _ => Judged::New,
            }
        }
    }
}

/// Derives the default item name (hostname without leading `www.`) and stored URI (origin) for
/// a newly saved browser login.
pub(crate) fn kept_as(page: &str) -> Option<(String, String)> {
    let url = url::Url::parse(page.trim()).ok()?;
    let host = url.host_str()?;
    let name = host.strip_prefix("www.").unwrap_or(host).to_owned();
    let origin = url.origin().ascii_serialization();
    Some((name, origin))
}

/// Validates that `page` is an `http://` or `https://` URL with a host, filtering out internal
/// browser pages (`chrome://`, `about:`, `file://`, etc.).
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
        // Empty input type defaults to text.
        let page = [field(4, ""), field(7, "PASSWORD")];
        assert_eq!(plan(&page, ALL), [(4, Part::Username), (7, Part::Password)]);
        // Only fill parts that the login actually has.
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
        // Picks the first password field and the nearest preceding text field in its form.
        assert_eq!(plan(&page, ALL), [(0, Part::Username), (1, Part::Password)]);
        // Focused password field wins, paired with the nearest preceding field in its form.
        let mut there = page.clone();
        there[4].focused = true;
        assert_eq!(
            plan(&there, ALL),
            [(3, Part::Username), (4, Part::Password)]
        );
        // Explicit autocomplete="username" beats proximity within the same form.
        let mut said = there.clone();
        said[2] = says(said[2].clone(), "section-login username");
        assert_eq!(plan(&said, ALL), [(2, Part::Username), (4, Part::Password)]);
        // Password with no preceding field in the same form is filled alone.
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
        // Nothing is filled when no usable fields remain.
        let mut none = page.clone();
        none[2].shown = false;
        none[4].editable = false;
        assert_eq!(plan(&none, ALL), []);
    }

    #[test]
    fn a_field_for_a_new_password_gets_the_old_one_only_as_a_forms_one_password() {
        // Password-change form: fill only current-password, never new-password.
        let page = [
            says(field(0, "password"), "current-password"),
            says(field(1, "password"), "new-password"),
            says(field(2, "password"), "new-password"),
        ];
        assert_eq!(plan(&page, ALL), [(0, Part::Password)]);
        // Signup form with a confirmation field: fill email only, skip both new-password fields,
        // even if one is focused.
        let mut page = [
            says(field(0, "email"), "email"),
            says(field(1, "password"), "new-password"),
            says(field(2, "password"), "new-password"),
        ];
        assert_eq!(plan(&page, ALL), [(0, Part::Username)]);
        page[1].focused = true;
        assert_eq!(plan(&page, ALL), [(0, Part::Username)]);
        // A form's only password field is the sign-in password even when marked new-password,
        // as some websites mark it to keep browsers from filling it.
        let page = [
            field(0, "email"),
            says(field(1, "password"), "new-password"),
        ];
        assert_eq!(plan(&page, ALL), [(0, Part::Username), (1, Part::Password)]);
        // Unless its label or placeholder asks for a new password.
        for asked in [
            "Create a password",
            "New password",
            "设置密码",
            "請再次輸入密碼",
        ] {
            let mut there = page.clone();
            there[1].placeholder = asked.to_owned();
            assert_eq!(plan(&there, ALL), [(0, Part::Username)], "{asked}");
            let mut there = page.clone();
            there[1].label = asked.to_uppercase();
            assert_eq!(plan(&there, ALL), [(0, Part::Username)], "{asked}");
        }
        // Being the only one counts within the field's own form.
        let page = [
            in_form(says(field(0, "password"), "new-password"), 0),
            in_form(field(1, "email"), 1),
            in_form(says(field(2, "password"), "new-password"), 1),
            in_form(says(field(3, "password"), "new-password"), 1),
        ];
        assert_eq!(plan(&page, ALL), [(0, Part::Password)]);
        // Explicit current-password beats an earlier unmarked password field.
        let page = [
            field(0, "password"),
            says(field(1, "password"), "current-password"),
        ];
        assert_eq!(plan(&page, ALL), [(1, Part::Password)]);
    }

    #[test]
    fn labels_and_placeholders_name_the_username_in_any_language() {
        let labeled = |field: PageField, said: &str| PageField {
            placeholder: said.to_owned(),
            ..field
        };
        // On username-only pages, a label or placeholder asking for an account or email address
        // makes a field the username.
        for said in [
            "Email or phone",
            "邮箱账号或手机号码",
            "账号名/手机号/邮箱",
            "手机号/用户名/邮箱",
            "電子郵件地址",
            "メールアドレス",
            "아이디",
        ] {
            let page = [
                labeled(field(0, "text"), "城市"),
                labeled(field(1, "text"), said),
            ];
            assert_eq!(plan(&page, ALL), [(1, Part::Username)], "{said}");
            let mut there = page.clone();
            there[1].placeholder = String::new();
            there[1].label = said.to_owned();
            assert_eq!(plan(&there, ALL), [(1, Part::Username)], "{said}");
        }
        // A phone number alone is not a username: such a page signs in with a text message.
        let page = [labeled(field(0, "number"), "请输入手机号")];
        assert_eq!(plan(&page, ALL), []);
        // Search boxes, captchas, and verification codes never get the username, before a
        // password field or on their own.
        for said in [
            "Search",
            "搜索您的国家和地区",
            "请输入验证码",
            "Verification code",
            "検索",
        ] {
            let page = [
                labeled(field(0, "text"), "Username"),
                labeled(field(1, "text"), said),
                field(2, "password"),
            ];
            assert_eq!(
                plan(&page, ALL),
                [(0, Part::Username), (2, Part::Password)],
                "{said}"
            );
            let mut there = [labeled(field(0, "email"), said)];
            there[0].focused = true;
            assert_eq!(plan(&there, ALL), [], "{said}");
        }
        // A phone number before a password is the username, whatever the input type.
        let page = [field(0, "number"), field(1, "password")];
        assert_eq!(plan(&page, ALL), [(0, Part::Username), (1, Part::Password)]);
    }

    #[test]
    fn a_page_that_hides_its_password_field_gets_the_username_only_where_asked_for() {
        let mut hidden = field(2, "password");
        hidden.shown = false;
        // A text-message sign-in shows a phone number and a code while the password sign-in is
        // hidden behind another tab: the focus alone does not make the phone number the username.
        let mut page = [
            field(0, "number"),
            PageField {
                placeholder: "请输入验证码".into(),
                ..field(1, "text")
            },
            hidden.clone(),
        ];
        page[0].focused = true;
        assert_eq!(plan(&page, ALL), []);
        assert!(hides_a_password(&page));
        // A field that asks for the username still gets it.
        page[0] = says(page[0].clone(), "username");
        assert_eq!(plan(&page, ALL), [(0, Part::Username)]);
        // Without a hidden password field, the focused field is the username as before.
        let mut shown = [field(0, "text")];
        shown[0].focused = true;
        assert_eq!(plan(&shown, ALL), [(0, Part::Username)]);
        assert!(!hides_a_password(&shown));
        // Hidden fields for a new password, or that cannot be typed in, are not hidden sign-ins.
        let mut new = says(hidden.clone(), "new-password");
        assert!(!hides_a_password(&[new.clone()]));
        new.autocomplete = String::new();
        new.editable = false;
        assert!(!hides_a_password(&[new]));
    }

    fn framed(frame: u64, fields: Vec<PageField>) -> PageFrame {
        PageFrame {
            frame,
            page: format!("https://example.com/{frame}"),
            origin: "https://example.com".into(),
            fields,
        }
    }

    #[test]
    fn the_login_goes_into_the_one_frame_that_best_takes_it() {
        let login = || vec![field(0, "email"), field(1, "password")];
        let newsletter = || vec![says(field(0, "email"), "email")];
        // A frame whose fields take the password beats the top frame's newsletter box.
        // Firefox's frame IDs take more than 32 bits.
        let frames = [framed(0, newsletter()), framed(10_737_418_241, login())];
        let all: Vec<&PageFrame> = frames.iter().collect();
        assert_eq!(
            plan_frames(&all, ALL),
            Some((
                10_737_418_241,
                vec![(0, Part::Username), (1, Part::Password)]
            ))
        );
        // Between frames that take the password, the one with the focused field wins, then the
        // top frame.
        let mut frames = [framed(3, login()), framed(0, login()), framed(5, login())];
        let all: Vec<&PageFrame> = frames.iter().collect();
        assert_eq!(plan_frames(&all, ALL).map(|(frame, _)| frame), Some(0));
        frames[2].fields[0].focused = true;
        let all: Vec<&PageFrame> = frames.iter().collect();
        assert_eq!(plan_frames(&all, ALL).map(|(frame, _)| frame), Some(5));
        // Frames with nothing to take the login are passed over; with none, there is no plan.
        let frames = [framed(0, vec![]), framed(4, newsletter())];
        let all: Vec<&PageFrame> = frames.iter().collect();
        assert_eq!(plan_frames(&all, ALL), Some((4, vec![(0, Part::Username)])));
        assert_eq!(plan_frames(&all[..1], ALL), None);
        assert_eq!(plan_frames(&[], ALL), None);
    }

    /// The frames of a real login page, as the extension read them in Chrome in December 2026
    /// (saved in `tests/pages`, without screen positions).
    fn real_page(json: &str) -> Vec<PageFrame> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn real_login_pages_get_the_login_in_their_login_frame() {
        for (json, wanted) in [
            // jd.com's login popup is a frame from passport.jd.com, here on its password tab.
            (
                include_str!("../tests/pages/jd-password.json"),
                ("https://passport.jd.com", "loginname", "nloginpwd"),
            ),
            // mail.163.com's login form is a frame from dl.reg.163.com, which marks its sign-in
            // password `new-password` and stacks a text field showing "输入密码" over it.
            (
                include_str!("../tests/pages/mail-163.json"),
                ("https://dl.reg.163.com", "email", "password"),
            ),
            // passport.58.com has no `<form>` and also marks its sign-in password `new-password`.
            (
                include_str!("../tests/pages/passport-58.json"),
                (
                    "https://passport.58.com",
                    "mask_body_item_username",
                    "mask_body_item_newpassword",
                ),
            ),
            // account.apple.com's sign-in is a frame from idmsa.apple.com.
            (
                include_str!("../tests/pages/apple-account.json"),
                (
                    "https://idmsa.apple.com",
                    "account_name_text_field",
                    "password_text_field",
                ),
            ),
        ] {
            let frames = real_page(json);
            let open: Vec<&PageFrame> = frames
                .iter()
                .filter(|frame| frame_address(frame).is_some())
                .collect();
            let (frame, planned) = plan_frames(&open, ALL).unwrap();
            let chosen = frames.iter().find(|one| one.frame == frame).unwrap();
            let called = |field: u32| {
                let one = chosen.fields.iter().find(|one| one.field == field).unwrap();
                if one.name.is_empty() {
                    one.id.clone()
                } else {
                    one.name.clone()
                }
            };
            let got: Vec<(Part, String)> = planned
                .iter()
                .map(|(field, part)| (*part, called(*field)))
                .collect();
            assert_eq!(chosen.origin, wanted.0);
            assert_eq!(
                got,
                [
                    (Part::Username, wanted.1.to_owned()),
                    (Part::Password, wanted.2.to_owned())
                ],
                "{}",
                wanted.0
            );
        }
        // On jd.com's text-message tab, the password tab is hidden: nothing is filled, not even
        // the phone number, and the hidden password field is noticed.
        let frames = real_page(include_str!("../tests/pages/jd-text-message.json"));
        let open: Vec<&PageFrame> = frames.iter().collect();
        assert_eq!(plan_frames(&open, ALL), None);
        assert!(frames.iter().any(|frame| hides_a_password(&frame.fields)));
    }

    #[test]
    fn a_frame_is_matched_by_its_own_address_or_its_origin_and_never_when_sandboxed() {
        let at = |page: &str, origin: &str| PageFrame {
            page: page.into(),
            origin: origin.into(),
            ..PageFrame::default()
        };
        assert_eq!(
            frame_address(&at(
                "https://idmsa.apple.com/signin?x=1",
                "https://idmsa.apple.com"
            ))
            .as_deref(),
            Some("https://idmsa.apple.com/signin?x=1")
        );
        // Frames with no address of their own are matched by their origin.
        for page in ["about:blank", "about:srcdoc", ""] {
            assert_eq!(
                frame_address(&at(page, "https://example.com")).as_deref(),
                Some("https://example.com/")
            );
        }
        // Sandboxed frames, frames of anything but a website, and frames whose address and origin
        // disagree are never matched.
        for (page, origin) in [
            ("https://example.com/", "null"),
            ("https://example.com/", ""),
            ("https://example.com/", "https://example.net"),
            ("chrome://settings/", "chrome://settings"),
            ("about:blank", "null"),
        ] {
            assert_eq!(frame_address(&at(page, origin)), None, "{page} {origin}");
        }
        assert_eq!(
            origin_of("https://login.example.com:8443/a?b").as_deref(),
            Some("https://login.example.com:8443")
        );
        assert_eq!(origin_of("about:blank"), None);
    }

    #[test]
    fn a_page_that_asks_for_the_username_alone_gets_it() {
        // Match by autocomplete, input type, or field name/id heuristics.
        for asked in [
            says(field(1, "text"), "username"),
            field(1, "email"),
            called(field(1, "text"), "loginId"),
            called(field(1, ""), "session[user_or_email]"),
        ] {
            let page = [called(field(0, "text"), "q"), asked];
            assert_eq!(plan(&page, ALL), [(1, Part::Username)], "{page:?}");
        }
        // Focused field wins on username-only pages.
        let mut there = [field(0, "text"), called(field(1, "text"), "user")];
        there[0].focused = true;
        assert_eq!(plan(&there, ALL), [(0, Part::Username)]);
        // Unrelated text fields are not guessed as usernames.
        let page = [
            called(field(0, "text"), "q"),
            called(field(1, "text"), "city"),
        ];
        assert_eq!(plan(&page, ALL), []);
        // Search inputs are skipped even if their name contains "user".
        let page = [called(field(0, "text"), "user-search")];
        assert_eq!(plan(&page, ALL), []);
    }

    #[test]
    fn a_code_goes_only_where_the_page_says_a_code_goes() {
        let page = [says(field(0, "text"), "one-time-code")];
        assert_eq!(plan(&page, ALL), [(0, Part::Code)]);
        // Logins without TOTP leave one-time-code fields untouched rather than filling username.
        let no_code = Has { code: false, ..ALL };
        assert_eq!(plan(&page, no_code), []);
        // Fields without autocomplete="one-time-code" are not filled with a code.
        let page = [called(field(0, "tel"), "otp")];
        assert_eq!(plan(&page, ALL), []);
        // Among multiple OTP fields, prefer the focused one.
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
        // Unknown or missing values default safely to Page.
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

    fn held(field: PageField, value: &str) -> HeldField {
        HeldField {
            field,
            value: value.to_owned(),
        }
    }

    fn unseen(mut field: PageField) -> PageField {
        field.shown = false;
        field
    }

    /// Helper returning `(username, password, old_password)` extracted from `fields`.
    fn read(fields: &[HeldField]) -> Option<(Option<String>, String, Option<String>)> {
        typed(fields).map(|typed| {
            (
                typed.username.clone(),
                typed.password.as_str().to_owned(),
                typed
                    .old_password
                    .as_ref()
                    .map(|old| old.as_str().to_owned()),
            )
        })
    }

    #[test]
    fn a_typed_login_is_the_password_and_the_name_before_it_in_its_form() {
        let name = |value: &str| held(in_form(field(1, "email"), 0), value);
        let password = |value: &str| held(in_form(field(2, "password"), 0), value);
        // Standard login form with unrelated search inputs.
        let page = [
            held(field(0, "search"), "cats"),
            held(called(field(5, "text"), "q"), "more cats"),
            name(" me@example.com "),
            password("the password"),
        ];
        assert_eq!(
            read(&page),
            Some((Some("me@example.com".into()), "the password".into(), None))
        );
        // Forms without a non-empty password produce no login.
        assert_eq!(read(&[name("me@example.com"), password("")]), None);
        assert_eq!(read(&[name("me@example.com")]), None);
        assert_eq!(read(&[]), None);
        // Password-only forms are accepted with no username.
        assert_eq!(
            read(&[password("alone")]),
            Some((None, "alone".into(), None))
        );
        // Fields in another form or after the password are ignored.
        let page = [
            held(in_form(field(0, "text"), 1), "somebody else"),
            password("the password"),
            held(in_form(field(3, "text"), 0), "after it"),
        ];
        assert_eq!(read(&page), Some((None, "the password".into(), None)));
        // Hidden username fields (common in multi-step flows) are used if no visible one exists.
        let kept = held(unseen(in_form(field(0, "email"), 0)), "kept@example.com");
        assert_eq!(
            read(&[kept.clone(), password("the password")]),
            Some((Some("kept@example.com".into()), "the password".into(), None))
        );
        assert_eq!(
            read(&[kept, name("seen@example.com"), password("the password")]),
            Some((Some("seen@example.com".into()), "the password".into(), None))
        );
        // Explicit autocomplete="username" beats proximity.
        let page = [
            held(
                says(in_form(field(0, "text"), 0), "username"),
                "said to be the name",
            ),
            held(in_form(field(1, "text"), 0), "nearest"),
            password("the password"),
        ];
        assert_eq!(
            read(&page),
            Some((
                Some("said to be the name".into()),
                "the password".into(),
                None
            ))
        );
        // Screen box encloses only the extracted login fields.
        let mut placed = [
            held(field(0, "search"), "cats"),
            name("me@example.com"),
            password("the password"),
        ];
        let at = |x, y, width, height| {
            Some(ScreenBox {
                x,
                y,
                width,
                height,
            })
        };
        placed[0].field.screen = at(0, 0, 50, 20);
        placed[1].field.screen = at(700, 300, 200, 24);
        placed[2].field.screen = at(700, 340, 220, 24);
        assert_eq!(typed(&placed).unwrap().near, at(700, 300, 220, 64));
    }

    #[test]
    fn a_page_that_makes_or_changes_a_password_has_the_new_one_typed() {
        let password = |field_number, value: &str| held(field(field_number, "password"), value);
        let said = |field_number, what: &str, value: &str| {
            held(says(field(field_number, "password"), what), value)
        };
        // Signup form: password + matching confirmation.
        assert_eq!(
            read(&[password(0, "chosen"), password(1, "chosen")]),
            Some((None, "chosen".into(), None))
        );
        assert_eq!(
            read(&[
                held(field(0, "email"), "new@example.com"),
                said(1, "new-password", "chosen"),
                said(2, "new-password", "chosen"),
            ]),
            Some((Some("new@example.com".into()), "chosen".into(), None))
        );
        // Password change form with autocomplete attributes.
        assert_eq!(
            read(&[
                said(0, "current-password", "old"),
                said(1, "new-password", "new"),
                said(2, "new-password", "new"),
            ]),
            Some((None, "new".into(), Some("old".into())))
        );
        // Password change form without autocomplete attributes.
        assert_eq!(
            read(&[password(0, "old"), password(1, "new"), password(2, "new")]),
            Some((None, "new".into(), Some("old".into())))
        );
        assert_eq!(
            read(&[password(0, "old"), password(1, "new")]),
            Some((None, "new".into(), Some("old".into())))
        );
        // Mismatched new-password confirmation returns None.
        assert_eq!(
            read(&[
                said(0, "new-password", "chosen"),
                said(1, "new-password", "chosn")
            ]),
            None
        );
        // Non-editable password fields are ignored.
        let mut fixed = password(0, "not typed");
        fixed.field.editable = false;
        assert_eq!(read(&[fixed]), None);
    }

    #[test]
    fn a_typed_login_is_known_new_or_another_password_for_one_the_vault_has() {
        let kept = |id: &str, username: Option<&str>, password: &str| Kept {
            id: id.to_owned(),
            name: format!("Login {id}"),
            username: username.map(str::to_owned),
            password: Zeroizing::new(password.to_owned()),
            reprompt: false,
        };
        let was_typed = |username: Option<&str>, password: &str, old: Option<&str>| Typed {
            username: username.map(str::to_owned),
            password: Zeroizing::new(password.to_owned()),
            old_password: old.map(|old| Zeroizing::new(old.to_owned())),
            near: None,
        };
        let update = |id: &str| Judged::Update {
            item: id.to_owned(),
            name: format!("Login {id}"),
            guarded: false,
        };
        let vault = [
            kept("a", Some("Me@Example.com"), "first"),
            kept("b", Some("other"), "second"),
        ];
        // Existing credentials match case-insensitively on username.
        assert_eq!(
            judge(&was_typed(Some("me@example.com"), "first", None), &vault),
            Judged::Known
        );
        // Same username with a new password proposes an update.
        assert_eq!(
            judge(&was_typed(Some("me@example.com"), "changed", None), &vault),
            update("a")
        );
        // Unknown username proposes saving a new login.
        assert_eq!(
            judge(&was_typed(Some("third"), "first", None), &vault),
            Judged::New
        );
        assert_eq!(
            judge(&was_typed(Some("anybody"), "anything", None), &[]),
            Judged::New
        );
        // Without a username: match existing password, match old_password, or update sole login.
        assert_eq!(
            judge(&was_typed(None, "second", None), &vault),
            Judged::Known
        );
        assert_eq!(
            judge(&was_typed(None, "changed", Some("second")), &vault),
            update("b")
        );
        assert_eq!(
            judge(&was_typed(None, "changed", None), &vault[..1]),
            update("a")
        );
        // Multiple candidates with no disambiguating username or old password fall back to New.
        assert_eq!(
            judge(&was_typed(None, "changed", None), &vault),
            Judged::New
        );
        assert_eq!(
            judge(&was_typed(None, "changed", Some("neither")), &vault),
            Judged::New
        );
        assert_eq!(judge(&was_typed(None, "alone", None), &[]), Judged::New);
        // Reprompt-protected logins still match and flag `guarded: true` on update.
        let mut guarded = kept("g", Some("me@example.com"), "first");
        guarded.reprompt = true;
        let asks = Judged::Update {
            item: "g".into(),
            name: "Login g".into(),
            guarded: true,
        };
        assert_eq!(
            judge(
                &was_typed(Some("me@example.com"), "changed", None),
                std::slice::from_ref(&guarded)
            ),
            asks
        );
        assert_eq!(
            judge(
                &was_typed(None, "changed", None),
                std::slice::from_ref(&guarded)
            ),
            asks
        );
        assert_eq!(
            judge(
                &was_typed(Some("me@example.com"), "first", None),
                std::slice::from_ref(&guarded)
            ),
            Judged::Known
        );
    }

    #[test]
    fn a_new_login_is_named_after_its_site_and_kept_with_where_the_site_is() {
        assert_eq!(
            kept_as("https://www.example.com/login?next=%2Faccount"),
            Some(("example.com".into(), "https://www.example.com".into()))
        );
        assert_eq!(
            kept_as("http://localhost:8080/"),
            Some(("localhost".into(), "http://localhost:8080".into()))
        );
        assert_eq!(kept_as("not an address"), None);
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
        // Stacked fields and negative coordinates on a secondary monitor.
        assert_eq!(
            ScreenBox::around([at(700, 300, 200, 24), at(700, 340, 220, 24)]),
            Some(at(700, 300, 220, 64))
        );
        assert_eq!(
            ScreenBox::around([at(-300, 50, 100, 20), at(10, -5, 30, 10)]),
            Some(at(-300, -5, 340, 75))
        );
        // `screen` is optional when deserializing PageField.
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
            "chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/popup.html",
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
            serde_json::json!(["chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/"])
        );
        assert!(chromium.get("allowed_extensions").is_none());

        let program = r"C:\Users\somebody\AppData\Local\Programs\NativeWarden\bin\nw.exe";
        let firefox: serde_json::Value =
            serde_json::from_str(&browser_manifest(BrowserKind::Firefox, program)).unwrap();
        assert_eq!(firefox["path"], program);
        assert_eq!(
            firefox["allowed_extensions"],
            serde_json::json!(["firefox@nativewarden.app"])
        );
        assert!(firefox.get("allowed_origins").is_none());
        // Host name must satisfy Chromium/Firefox native messaging naming rules.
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
        // Chromium passes the extension origin (plus `--parent-window` on Windows).
        assert_eq!(
            browser_caller(&arguments(&[
                "chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/"
            ])),
            Some(BrowserKind::Chromium)
        );
        assert_eq!(
            browser_caller(&arguments(&[
                "chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/",
                "--parent-window=0"
            ])),
            Some(BrowserKind::Chromium)
        );
        // Firefox passes the manifest JSON path followed by the extension ID.
        assert_eq!(
            browser_caller(&arguments(&[
                "/Users/somebody/Library/Application Support/Mozilla/NativeMessagingHosts/app.nativewarden.json",
                "firefox@nativewarden.app"
            ])),
            Some(BrowserKind::Firefox)
        );
        // Unrecognized extensions are rejected.
        let other = arguments(&["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);
        assert_eq!(browser_caller(&other), None);
        assert!(looks_like_a_browser(&other));
        assert_eq!(
            browser_caller(&arguments(&["/some/where.json", "another@example.org"])),
            None
        );
        // Normal CLI invocations are not detected as browser launches.
        for typed in [
            &[][..],
            &["status"],
            &["get", "firefox@nativewarden.app"],
            &["list", "--url", "chrome-extension://x/"],
        ] {
            assert_eq!(browser_caller(&arguments(typed)), None, "{typed:?}");
            assert!(!looks_like_a_browser(&arguments(typed)));
        }
    }
}
