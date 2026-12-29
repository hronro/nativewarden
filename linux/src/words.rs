//! The words the app shows for what the core describes.
//!
//! The core says what each field, place, setting, and problem is; how to call it is the shell's
//! part, and all of it is here, so that a translation has one file to cover.

use gtk::glib;
use nw_core::{
    Activity, Confirm, Confirmation, ErrorCode, FieldGroup, FieldRole, ItemKind, Place,
    PlaceSection, Problem, ProxyKind, ProxyMode, Scope, SendKind, Setting, SettingKind, Shortcut,
    SshAsk, SshRequest, SshUse, TwoFactorProvider, TypedField, TypedFieldKind, UriMatch,
    linked_role,
};

/// What a field with this role is called when shown. Custom fields use their own name.
pub fn field_label(role: FieldRole) -> &'static str {
    use FieldRole::*;
    match role {
        Username | IdentityUsername => "Username",
        Password | SendPassword => "Password",
        Totp => "Verification Code",
        Uri => "Website",
        Notes => "Notes",
        CardholderName => "Cardholder Name",
        CardBrand => "Brand",
        CardNumber => "Number",
        CardExpiryMonth => "Expiration Month",
        CardExpiryYear => "Expiration Year",
        CardSecurityCode => "Security Code",
        IdentityTitle => "Title",
        IdentityFirstName => "First Name",
        IdentityMiddleName => "Middle Name",
        IdentityLastName => "Last Name",
        IdentityCompany => "Company",
        IdentitySsn => "Social Security Number",
        IdentityPassportNumber => "Passport Number",
        IdentityLicenseNumber => "License Number",
        IdentityEmail => "Email",
        IdentityPhone => "Phone",
        IdentityAddress1 => "Address 1",
        IdentityAddress2 => "Address 2",
        IdentityAddress3 => "Address 3",
        IdentityCity => "City",
        IdentityState => "State or Province",
        IdentityPostalCode => "Postal Code",
        IdentityCountry => "Country",
        SshPublicKey => "Public Key",
        SshFingerprint => "Fingerprint",
        SshPrivateKey => "Private Key",
        Custom | CustomBoolean | CustomLinked => "Custom Field",
        Passkey => "Passkey",
        SendText => "Text",
        SendFile => "File",
        SendLink => "Link",
        SendDeletion => "Deletion Date",
        SendExpiration => "Expires",
        SendAccessCount => "Times Accessed",
        SendMaxAccessCount => "Access Limit",
        SendHideEmail => "Email Address Hidden",
        SendDisabled => "Disabled",
    }
}

/// What a field with this role is called in the editor, where some are asked for differently:
/// a login shows its verification code but is given its authenticator key.
pub fn editing_label(role: FieldRole) -> &'static str {
    use FieldRole::*;
    match role {
        Totp => "Authenticator Key",
        Custom | CustomBoolean | CustomLinked => "Value",
        SendDeletion => "Delete After",
        SendExpiration => "Expires After",
        SendHideEmail => "Hide My Email Address",
        SendDisabled => "Disable Send",
        other => field_label(other),
    }
}

/// The heading of a sidebar section, or `None` for one that has none.
pub fn section_heading(section: PlaceSection) -> Option<&'static str> {
    match section {
        PlaceSection::Everything | PlaceSection::Apart => None,
        PlaceSection::Kinds => Some("Types"),
        PlaceSection::Folders => Some("Folders"),
        PlaceSection::Collections => Some("Collections"),
    }
}

/// The heading of a group of fields, or `None` for the main group.
pub fn group_title(group: FieldGroup) -> Option<&'static str> {
    match group {
        FieldGroup::Main => None,
        FieldGroup::Websites => Some("Websites"),
        FieldGroup::Identification => Some("Identification"),
        FieldGroup::Contact => Some("Contact"),
        FieldGroup::Address => Some("Address"),
        FieldGroup::Custom => Some("Custom Fields"),
        FieldGroup::Notes => Some("Notes"),
        FieldGroup::Sharing => Some("Sharing"),
    }
}

/// What the button that adds a field of this role to a group says.
pub fn add_label(role: FieldRole) -> &'static str {
    match role {
        FieldRole::Uri => "Add Website",
        FieldRole::CustomBoolean => "Add Checkbox",
        FieldRole::CustomLinked => "Add Linked Field",
        _ => "Add Field",
    }
}

/// What the empty choice of a picker says. A Send's dates stay as they are when left unset.
pub fn no_choice_label(role: FieldRole) -> &'static str {
    match role {
        FieldRole::SendDeletion | FieldRole::SendExpiration => "Leave Unchanged",
        _ => "None",
    }
}

/// What one choice of a picker for this role says.
pub fn choice_label(role: FieldRole, choice: &str) -> String {
    match role {
        FieldRole::SendDeletion | FieldRole::SendExpiration => lifetime_label(choice),
        FieldRole::CustomLinked => linked_label(choice),
        FieldRole::CardExpiryMonth => month_label(choice),
        _ => choice.to_owned(),
    }
}

/// The built-in field a linked custom field stands for, by the core's ID for it.
pub fn linked_label(id: &str) -> String {
    id.parse().ok().and_then(linked_role).map_or_else(
        || format!("Field {id}"),
        |role| field_label(role).to_owned(),
    )
}

/// The months, by name. The app's words are English for now, and so are its dates: a month
/// named by the system's language in the middle of an English sentence reads as a mistake.
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// A month of the year by its number, with its name: `3` is "03 – March".
pub fn month_label(month: &str) -> String {
    match month.parse::<usize>() {
        Ok(number @ 1..=12) => format!("{number:02} – {}", MONTHS[number - 1]),
        _ => month.to_owned(),
    }
}

/// How long a Send lasts, from seconds or `"never"`.
pub fn lifetime_label(choice: &str) -> String {
    match choice.parse::<u64>() {
        Ok(seconds) if seconds < 86_400 => counted(seconds / 3_600, "hour"),
        Ok(seconds) => counted(seconds / 86_400, "day"),
        Err(_) if choice == "never" => "Never".to_owned(),
        Err(_) => choice.to_owned(),
    }
}

/// A moment given in seconds since 1970, as a date and time where the person is.
pub fn moment_label(seconds: &str) -> String {
    seconds
        .parse::<i64>()
        .ok()
        .and_then(|seconds| glib::DateTime::from_unix_local(seconds).ok())
        .map_or_else(|| seconds.to_owned(), |moment| moment_words(&moment))
}

/// When the vault was last synced, given in seconds since 1970, the short way that the status
/// line has room for and the whole way for its tooltip: "Synced today at 17:56", and
/// "Synced 21 December 2026, 17:56".
pub fn synced_labels(seconds: u64) -> (String, String) {
    let whole = format!("Synced {}", moment_label(&seconds.to_string()));
    let short = i64::try_from(seconds)
        .ok()
        .and_then(|seconds| glib::DateTime::from_unix_local(seconds).ok())
        .zip(glib::DateTime::now_local().ok())
        .map_or_else(
            || whole.clone(),
            |(moment, now)| format!("Synced {}", recent_words(&moment, &now)),
        );
    (short, whole)
}

/// A date and time as someone says a recent one at the moment `now`: by its time alone for
/// today and yesterday, and in full for anything earlier.
fn recent_words(moment: &glib::DateTime, now: &glib::DateTime) -> String {
    let same_day = |one: &glib::DateTime, other: &glib::DateTime| {
        (one.year(), one.day_of_year()) == (other.year(), other.day_of_year())
    };
    let time = format!("{:02}:{:02}", moment.hour(), moment.minute());
    if same_day(moment, now) {
        format!("today at {time}")
    } else if now
        .add_days(-1)
        .is_ok_and(|yesterday| same_day(moment, &yesterday))
    {
        format!("yesterday at {time}")
    } else {
        moment_words(moment)
    }
}

/// A date and time in words: "21 December 2026, 17:56".
fn moment_words(moment: &glib::DateTime) -> String {
    let month = MONTHS
        .get((moment.month() as usize).wrapping_sub(1))
        .copied()
        .unwrap_or_default();
    format!(
        "{} {month} {}, {:02}:{:02}",
        moment.day_of_month(),
        moment.year(),
        moment.hour(),
        moment.minute()
    )
}

/// "Yes" or "No" for the core's `"true"` or `"false"`.
pub fn yes_or_no(value: &str) -> &'static str {
    if value == "true" { "Yes" } else { "No" }
}

/// What a rule for matching a login's website to a page is called.
pub fn uri_match_label(matching: UriMatch) -> &'static str {
    match matching {
        UriMatch::Default => "Default Match",
        UriMatch::Domain => "Base Domain",
        UriMatch::Host => "Host",
        UriMatch::StartsWith => "Starts With",
        UriMatch::Exact => "Exact",
        UriMatch::RegularExpression => "Regular Expression",
        UriMatch::Never => "Never",
    }
}

/// Every rule for matching a website, in the order a picker lists them.
pub const URI_MATCHES: [UriMatch; 7] = [
    UriMatch::Default,
    UriMatch::Domain,
    UriMatch::Host,
    UriMatch::StartsWith,
    UriMatch::Exact,
    UriMatch::RegularExpression,
    UriMatch::Never,
];

/// What one item of this kind is called; a Send by the kind of Send it is.
pub fn kind_label(kind: ItemKind, send: Option<SendKind>) -> &'static str {
    match send {
        Some(SendKind::Text) => "Text Send",
        Some(SendKind::File) => "File Send",
        Some(SendKind::Other) => "Send",
        None => match kind {
            ItemKind::Login => "Login",
            ItemKind::SecureNote => "Secure Note",
            ItemKind::Card => "Card",
            ItemKind::Identity => "Identity",
            ItemKind::SshKey => "SSH Key",
            ItemKind::Other => "Item",
        },
    }
}

/// What several items of this kind are called.
pub fn kind_plural(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "Logins",
        ItemKind::SecureNote => "Secure Notes",
        ItemKind::Card => "Cards",
        ItemKind::Identity => "Identities",
        ItemKind::SshKey => "SSH Keys",
        ItemKind::Other => "Other Items",
    }
}

/// What a place in the sidebar is called. A collection goes by the name its organization gave
/// it, which the core passes along with the place.
pub fn place_label(place: &Place) -> String {
    match &place.scope {
        Scope::Collection(_) if !place.name.is_empty() => place.name.clone(),
        scope => scope_label(scope),
    }
}

/// What a scope is called when the core gave no name for it.
pub fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::All => "All Items".to_owned(),
        Scope::Favorites => "Favorites".to_owned(),
        Scope::Trash => "Trash".to_owned(),
        Scope::Kind(kind) => kind_plural(*kind).to_owned(),
        Scope::Folder(name) => name.clone(),
        Scope::NoFolder => "No Folder".to_owned(),
        Scope::Sends => "Sends".to_owned(),
        Scope::Collection(_) => "Collection".to_owned(),
    }
}

/// What the list says when the scope has nothing in it.
pub fn empty_label(scope: &Scope) -> String {
    match scope {
        Scope::All | Scope::Folder(_) | Scope::NoFolder | Scope::Collection(_) => {
            "No Items".to_owned()
        }
        Scope::Favorites => "No Favorites".to_owned(),
        Scope::Trash => "Trash Is Empty".to_owned(),
        Scope::Kind(kind) => format!("No {}", kind_plural(*kind)),
        Scope::Sends => "No Sends".to_owned(),
    }
}

/// What the app says it is doing, or `None` when it is doing nothing.
pub fn activity_label(activity: Activity) -> Option<&'static str> {
    match activity {
        Activity::Idle => None,
        Activity::LoggingIn => Some("Logging In…"),
        Activity::Unlocking => Some("Unlocking…"),
        Activity::Syncing => Some("Syncing…"),
        Activity::Saving => Some("Saving…"),
        Activity::Downloading => Some("Downloading…"),
        Activity::Verifying => Some("Verifying…"),
    }
}

/// What a setting is called in Preferences.
pub fn setting_label(setting: Setting) -> &'static str {
    match setting {
        Setting::LockTimeout => "Lock Vault After",
        Setting::LockWhenAway => "Lock When the Computer Sleeps or the Screen Locks",
        Setting::SyncInterval => "Sync Vault Every",
        Setting::ClearClipboard => "Clear Copied Secrets After",
        Setting::WebsiteIcons => "Show Website Icons",
        Setting::SshAgent => "Use Vault SSH Keys with ssh and git",
        Setting::SshAgentAsk => "Ask Before Using a Key",
        Setting::GeneratorLength => "Length",
        Setting::GeneratorLowercase => "Lowercase Letters",
        Setting::GeneratorUppercase => "Uppercase Letters",
        Setting::GeneratorDigits => "Digits",
        Setting::GeneratorSymbols => "Symbols",
        Setting::GeneratorAvoidAmbiguous => "Avoid Ambiguous Characters",
        Setting::StatusIcon => "Keep Running in the System Tray",
        Setting::Autotype => "Type Logins into Other Apps",
        Setting::AutotypeByShortcut => "Keyboard Shortcut",
        Setting::Browser => "Allow the Browser Extension to Fill Logins",
        Setting::BrowserFillsAtOnce => "Fill a Single Match Immediately",
        Setting::UpdateChecks => "Check for Updates Automatically",
    }
}

/// A line under a setting's name that says what it does, for those that need one.
pub fn setting_note(setting: Setting) -> Option<&'static str> {
    match setting {
        Setting::WebsiteIcons => {
            Some("Fetches each login's icon from its website's address through your server.")
        }
        Setting::GeneratorAvoidAmbiguous => Some("Leaves out l, I, O, 1, and 0."),
        Setting::StatusIcon => Some(
            "Closing the window then leaves NativeWarden running, for nw, the browser extension, and ssh.",
        ),
        Setting::Browser => {
            Some("The extension asks NativeWarden for the logins of the page it is on.")
        }
        Setting::BrowserFillsAtOnce => {
            Some("Only when you ask with the extension's toolbar button or its shortcut.")
        }
        _ => None,
    }
}

/// What one value of a setting says.
pub fn setting_value_label(setting: Setting, value: u64) -> String {
    match setting.kind() {
        SettingKind::SshAsk => SshAsk::from_number(value)
            .map_or_else(|| value.to_string(), |ask| ssh_ask_label(ask).to_owned()),
        SettingKind::YesOrNo => if value != 0 { "Yes" } else { "No" }.to_owned(),
        SettingKind::Count => counted(value, "character"),
        SettingKind::Duration if value == 0 => if setting == Setting::SyncInterval {
            "Manually"
        } else {
            "Never"
        }
        .to_owned(),
        SettingKind::Duration => duration_label(value),
    }
}

/// A duration in the largest unit that divides it evenly: 90 seconds, not 2 minutes.
pub fn duration_label(seconds: u64) -> String {
    for (size, unit) in [(86_400, "day"), (3_600, "hour"), (60, "minute")] {
        if seconds.is_multiple_of(size) {
            return counted(seconds / size, unit);
        }
    }
    counted(seconds, "second")
}

/// A count with its unit, in the plural unless it is one.
fn counted(count: u64, unit: &str) -> String {
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

/// What a rule for asking before an SSH key is used is called.
pub fn ssh_ask_label(ask: SshAsk) -> &'static str {
    match ask {
        SshAsk::Always => "Every Time",
        SshAsk::UntilLocked => "Once per Unlock",
        SshAsk::Never => "Never",
    }
}

/// What a method of two-step login is called.
pub fn two_factor_label(provider: TwoFactorProvider) -> &'static str {
    match provider {
        TwoFactorProvider::Authenticator => "Authenticator App",
        TwoFactorProvider::Email => "Email",
        TwoFactorProvider::Duo | TwoFactorProvider::OrganizationDuo => "Duo",
        TwoFactorProvider::Yubikey => "YubiKey",
        TwoFactorProvider::WebAuthn => "Passkey or Security Key",
        TwoFactorProvider::Other(_) => "Other Method",
    }
}

/// What to do to answer a method of two-step login.
pub fn two_factor_instructions(provider: TwoFactorProvider) -> &'static str {
    match provider {
        TwoFactorProvider::Authenticator => "Enter the 6-digit code from your authenticator app.",
        TwoFactorProvider::Email => "Enter the verification code sent to your email address.",
        TwoFactorProvider::Yubikey => "Click the code field, then touch your YubiKey.",
        TwoFactorProvider::Duo
        | TwoFactorProvider::OrganizationDuo
        | TwoFactorProvider::WebAuthn
        | TwoFactorProvider::Other(_) => "This method is not supported yet.",
    }
}

/// What went wrong, in a sentence, by the kind of problem it is.
pub fn problem_summary(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::NotLoggedIn => "You are not logged in.",
        ErrorCode::Locked => "Your vault is locked.",
        ErrorCode::InvalidCredentials => "Incorrect email address or master password.",
        ErrorCode::WrongPassword => "Incorrect master password.",
        ErrorCode::PasswordRequired => "Your master password is required.",
        ErrorCode::TwoFactorRequired => "Two-step login code required.",
        ErrorCode::DeviceVerificationRequired => "Device verification required.",
        ErrorCode::InvalidCode => "The verification code was not accepted.",
        ErrorCode::SessionExpired => "Your session has expired. Please log in again.",
        ErrorCode::NotFound => "This item is no longer in your vault.",
        ErrorCode::Ambiguous => "Multiple items match.",
        ErrorCode::NoSuchField => "This item does not have that field.",
        ErrorCode::Network => "Could not reach the server.",
        ErrorCode::SystemProxy => "Could not connect through the system proxy.",
        ErrorCode::ManualProxy => "Could not connect through your proxy.",
        ErrorCode::Server => "The server rejected the request.",
        ErrorCode::Unsupported => "This feature is not supported yet.",
        ErrorCode::InvalidInput => "Please check the information you entered.",
        ErrorCode::Internal => "An internal error occurred in NativeWarden.",
    }
}

/// What to do about a problem, where that takes more than its summary says.
pub fn problem_advice(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::SystemProxy => Some(
            "The proxy may be down, or it may need a user name and password, which NativeWarden cannot take from the system settings. In that case, choose a manual proxy instead.",
        ),
        ErrorCode::ManualProxy => Some(
            "Check that the proxy is running, and that its address, user name, and password are correct.",
        ),
        _ => None,
    }
}

/// A problem in full: what went wrong, what to do about it, and what the core adds to that,
/// if anything.
pub fn problem_text(problem: &Problem) -> String {
    let summary = Some(problem_summary(problem.code));
    // What the core adds about a proxy is its error, which reads best on a line of its own.
    let advice = problem_advice(problem.code);
    let text: Vec<&str> = summary.into_iter().chain(advice).collect();
    let text = text.join(" ");
    match problem.detail() {
        Some(detail) if advice.is_some() => format!("{text}\n{detail}"),
        Some(detail) => format!("{text} {detail}"),
        None => text,
    }
}

/// A problem on one line, for where there is no room for more.
pub fn problem_line(problem: &Problem) -> String {
    if problem_advice(problem.code).is_some() {
        problem_summary(problem.code).to_owned()
    } else {
        problem_text(problem)
    }
}

/// What a choice of proxy is called, and what it means where that takes saying.
pub fn proxy_mode(mode: ProxyMode) -> (&'static str, &'static str) {
    match mode {
        ProxyMode::Off => ("No Proxy", ""),
        ProxyMode::System => (
            "System Proxy",
            "The one in the system’s network settings, if there is one",
        ),
        ProxyMode::Manual => (
            "Manual Proxy",
            "Also for a proxy that needs a user name and password",
        ),
    }
}

/// What a kind of proxy is called.
pub fn proxy_kind(kind: ProxyKind) -> &'static str {
    match kind {
        ProxyKind::Http => "HTTP",
        ProxyKind::Socks4 => "SOCKS 4",
        ProxyKind::Socks5 => "SOCKS 5",
    }
}

/// The words of a question the core wants answered before it does something that cannot be
/// undone.
pub struct Question {
    /// The question itself.
    pub heading: String,
    /// What saying yes leads to.
    pub body: &'static str,
    /// What the button that says yes says.
    pub confirm: &'static str,
    /// What the button that says no says.
    pub cancel: &'static str,
}

/// The words for a confirmation the core asks for.
pub fn question(confirmation: &Confirmation) -> Question {
    let subject = &confirmation.subject;
    let (heading, body, confirm, cancel) = match confirmation.what {
        Confirm::LogOut => (
            if subject.is_empty() {
                "Log out?".to_owned()
            } else {
                format!("Log out of {subject}?")
            },
            "Your vault will be removed from this computer. It stays on the server, and you can log in again at any time.",
            "Log Out",
            "Cancel",
        ),
        Confirm::DeleteItem => (
            format!("Delete “{subject}” permanently?"),
            "This item will be permanently deleted from your vault on all devices. This cannot be undone.",
            "Delete",
            "Cancel",
        ),
        Confirm::DeleteSend => (
            format!("Delete Send “{subject}”?"),
            "Its link will stop working immediately. This cannot be undone.",
            "Delete",
            "Cancel",
        ),
        Confirm::RemoveAttachment => (
            format!("Remove “{subject}” from this item?"),
            "The file will be deleted from your vault. This cannot be undone.",
            "Remove",
            "Cancel",
        ),
        Confirm::DeleteFolder => (
            format!("Delete folder “{subject}”?"),
            "Items in this folder will remain in your vault without a folder.",
            "Delete",
            "Cancel",
        ),
        Confirm::DiscardEdits => (
            "Discard unsaved changes?".to_owned(),
            "Your changes have not been saved.",
            "Discard",
            "Keep Editing",
        ),
    };
    Question {
        heading,
        body,
        confirm,
        cancel,
    }
}

/// Who asks to use an SSH key: the program, and the one that started it when the core knows.
fn ssh_asker(request: &SshRequest) -> String {
    match (request.peer.process.as_deref(), request.peer.starter()) {
        (Some(process), Some(parent)) => format!("“{process}” (started by “{parent}”)"),
        (Some(process), None) => format!("“{process}”"),
        (None, _) => "An application on this computer".to_owned(),
    }
}

/// Who asks to use an SSH key and what for, as a sentence.
pub fn ssh_purpose(request: &SshRequest) -> String {
    let asker = ssh_asker(request);
    match &request.purpose {
        SshUse::Login { user } if !user.is_empty() => {
            format!("{asker} wants to log in to a server as “{user}”.")
        }
        SshUse::Login { .. } => format!("{asker} wants to log in to a server."),
        SshUse::Git => format!("{asker} wants to sign a Git commit or tag."),
        SshUse::Signature { namespace } if !namespace.is_empty() => {
            format!("{asker} wants to sign data in the “{namespace}” namespace.")
        }
        SshUse::Signature { .. } | SshUse::Unknown => {
            format!("{asker} wants to create a signature for an unspecified purpose.")
        }
    }
}

/// The warning for a request that came from another computer, or `None` for one made here.
pub fn ssh_forwarded_warning(request: &SshRequest) -> Option<&'static str> {
    request.peer.forwarded.then_some(
        "This request comes from another computer over SSH agent forwarding. Anyone with access to that computer can make this request.",
    )
}

/// What a field of a login is called where the fields that can be typed are listed.
pub fn typed_field_label(field: &TypedField) -> String {
    match field.kind {
        TypedFieldKind::Username => "Username".to_owned(),
        TypedFieldKind::Password => "Password".to_owned(),
        TypedFieldKind::Code => "Verification Code".to_owned(),
        TypedFieldKind::Custom => field.label.clone(),
    }
}

/// A keyboard shortcut the way keys are named on a keyboard, such as `Ctrl+Alt+B`.
pub fn shortcut_label(shortcut: &Shortcut) -> String {
    let mut keys: Vec<String> = [
        (shortcut.control, "Ctrl"),
        (shortcut.alt, "Alt"),
        (shortcut.shift, "Shift"),
        (shortcut.meta, "Super"),
    ]
    .into_iter()
    .filter(|(held, _)| *held)
    .map(|(_, key)| key.to_owned())
    .collect();
    keys.push(shortcut.key.to_ascii_uppercase().to_string());
    keys.join("+")
}

/// What the lock screen says while a request to use an SSH key waits for the vault to unlock.
pub fn ssh_waiting_note(request: &SshRequest, device_unlock: bool) -> String {
    let purpose = ssh_purpose(request);
    let name = &request.key_name;
    if request.asks_after_unlock(device_unlock) {
        let mut note = format!(
            "{purpose} Unlock the vault to review and approve using the SSH key “{name}”, or leave it locked to deny."
        );
        if let Some(warning) = ssh_forwarded_warning(request) {
            note.push(' ');
            note.push_str(warning);
        }
        note
    } else {
        format!(
            "{purpose} Unlock the vault to allow using the SSH key “{name}”, or leave it locked to deny."
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_is_said_in_the_largest_unit_that_divides_it() {
        assert_eq!(duration_label(30), "30 seconds");
        assert_eq!(duration_label(60), "1 minute");
        assert_eq!(duration_label(90), "90 seconds");
        assert_eq!(duration_label(900), "15 minutes");
        assert_eq!(duration_label(3_600), "1 hour");
        assert_eq!(duration_label(5_400), "90 minutes");
        assert_eq!(duration_label(172_800), "2 days");
    }

    #[test]
    fn a_moment_is_said_as_a_date_and_a_time() {
        let moment = glib::DateTime::from_utc(2026, 12, 21, 17, 6, 30.0).unwrap();
        assert_eq!(moment_words(&moment), "21 December 2026, 17:06");
        let moment = glib::DateTime::from_utc(2027, 1, 2, 3, 4, 0.0).unwrap();
        assert_eq!(moment_words(&moment), "2 January 2027, 03:04");
        assert_eq!(moment_label("not a number"), "not a number");
    }

    #[test]
    fn a_recent_moment_is_said_by_its_time() {
        let at =
            |day, hour, minute| glib::DateTime::from_utc(2026, 12, day, hour, minute, 0.0).unwrap();
        let now = at(23, 16, 30);
        assert_eq!(recent_words(&at(23, 16, 1), &now), "today at 16:01");
        assert_eq!(recent_words(&at(23, 0, 0), &now), "today at 00:00");
        assert_eq!(recent_words(&at(22, 23, 59), &now), "yesterday at 23:59");
        assert_eq!(
            recent_words(&at(21, 16, 30), &now),
            "21 December 2026, 16:30"
        );
        // The day before the first of a year is in the year before.
        let new_year = glib::DateTime::from_utc(2027, 1, 1, 0, 10, 0.0).unwrap();
        assert_eq!(
            recent_words(&at(31, 23, 50), &new_year),
            "yesterday at 23:50"
        );
        // What is yet to come is not today's either, a clock having been wrong somewhere.
        assert_eq!(recent_words(&at(24, 8, 0), &now), "24 December 2026, 08:00");
    }

    #[test]
    fn a_setting_that_is_off_says_so_in_its_own_words() {
        assert_eq!(setting_value_label(Setting::LockTimeout, 0), "Never");
        assert_eq!(setting_value_label(Setting::SyncInterval, 0), "Manually");
        assert_eq!(setting_value_label(Setting::SyncInterval, 300), "5 minutes");
        assert_eq!(
            setting_value_label(Setting::GeneratorLength, 20),
            "20 characters"
        );
        assert_eq!(
            setting_value_label(Setting::SshAgentAsk, 1),
            "Once per Unlock"
        );
        assert_eq!(setting_value_label(Setting::WebsiteIcons, 1), "Yes");
    }

    #[test]
    fn a_choice_is_said_the_way_its_field_means_it() {
        assert_eq!(choice_label(FieldRole::CardExpiryMonth, "3"), "03 – March");
        assert_eq!(choice_label(FieldRole::CardExpiryMonth, "13"), "13");
        assert_eq!(choice_label(FieldRole::SendDeletion, "3600"), "1 hour");
        assert_eq!(choice_label(FieldRole::SendDeletion, "604800"), "7 days");
        assert_eq!(choice_label(FieldRole::SendExpiration, "never"), "Never");
        assert_eq!(choice_label(FieldRole::CustomLinked, "101"), "Password");
        assert_eq!(choice_label(FieldRole::CustomLinked, "9"), "Field 9");
        assert_eq!(choice_label(FieldRole::CardBrand, "Visa"), "Visa");
    }

    #[test]
    fn a_collection_goes_by_the_name_the_core_gives_it() {
        let place = |scope, name: &str| Place {
            scope,
            count: 0,
            name: name.to_owned(),
        };
        assert_eq!(
            place_label(&place(Scope::Collection("an id".into()), "Engineering")),
            "Engineering"
        );
        assert_eq!(
            place_label(&place(Scope::Folder("Work".into()), "")),
            "Work"
        );
        assert_eq!(
            place_label(&place(Scope::Kind(ItemKind::SshKey), "")),
            "SSH Keys"
        );
        assert_eq!(empty_label(&Scope::Kind(ItemKind::Card)), "No Cards");
    }
}
