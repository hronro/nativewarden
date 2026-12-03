//! What crosses the boundary, turned from one side's form into the other's: C's strings and
//! bytes into text and back, and the numbers a shell names things by into what the core
//! calls them and back.

use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

use nw_core::{
    Command, ErrorCode, FieldGroup, FieldRole, ItemKind, Scope, SendKind, Setting, UriMatch,
};
use zeroize::Zeroize;

use super::{
    NwCommand, NwFieldGroup, NwFieldRole, NwItemKind, NwProblem, NwScope, NwSetting, NwUriMatch,
};

/// The command a shell named by its number, if there is one with that number.
pub(crate) fn command_of(command: u32) -> Option<Command> {
    [
        (NwCommand::Sync, Command::Sync),
        (NwCommand::Lock, Command::Lock),
        (NwCommand::LogOut, Command::LogOut),
        (NwCommand::Find, Command::Find),
        (NwCommand::ChoosePlace, Command::ChoosePlace),
        (NwCommand::NewItem, Command::NewItem),
        (NwCommand::NewFolder, Command::NewFolder),
        (NwCommand::NewSend, Command::NewSend),
        (NwCommand::RenameFolder, Command::RenameFolder),
        (NwCommand::DeleteFolder, Command::DeleteFolder),
        (NwCommand::Edit, Command::Edit),
        (NwCommand::Save, Command::Save),
        (NwCommand::ToggleFavorite, Command::ToggleFavorite),
        (NwCommand::AttachFile, Command::AttachFile),
        (NwCommand::MoveToTrash, Command::MoveToTrash),
        (NwCommand::Restore, Command::Restore),
        (NwCommand::Delete, Command::Delete),
        (NwCommand::CopySendLink, Command::CopySendLink),
        (NwCommand::RemoveSendPassword, Command::RemoveSendPassword),
        (NwCommand::CopyUsername, Command::CopyUsername),
        (NwCommand::CopyPassword, Command::CopyPassword),
        (NwCommand::CopyCode, Command::CopyCode),
        (NwCommand::SaveAttachment, Command::SaveAttachment),
        (NwCommand::RemoveAttachment, Command::RemoveAttachment),
        (NwCommand::SetUpSsh, Command::SetUpSsh),
        (NwCommand::ChangeSettings, Command::ChangeSettings),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == command).then_some(named))
}

/// The scope a shell named by its number, if it is one that needs nothing said next to it.
pub(crate) fn scope_of(scope: u32) -> Option<Scope> {
    [
        (NwScope::All, Scope::All),
        (NwScope::Favorites, Scope::Favorites),
        (NwScope::Trash, Scope::Trash),
        (NwScope::NoFolder, Scope::NoFolder),
        (NwScope::Sends, Scope::Sends),
    ]
    .into_iter()
    .find_map(|(number, scope_named)| (number as u32 == scope).then_some(scope_named))
}

pub(crate) fn scope_number(scope: &Scope) -> NwScope {
    match scope {
        Scope::All => NwScope::All,
        Scope::Favorites => NwScope::Favorites,
        Scope::Trash => NwScope::Trash,
        Scope::Kind(_) => NwScope::Kind,
        Scope::Folder(_) => NwScope::Folder,
        Scope::NoFolder => NwScope::NoFolder,
        Scope::Sends => NwScope::Sends,
        Scope::Collection(_) => NwScope::Collection,
    }
}

/// The kind of item a scope shows, if it shows one kind.
pub(crate) fn scope_kind(scope: &Scope) -> NwItemKind {
    match scope {
        Scope::Kind(kind) => item_kind(*kind),
        _ => NwItemKind::Other,
    }
}

/// The folder a scope shows, if it shows one.
pub(crate) fn folder_of(scope: &Scope) -> Option<CString> {
    match scope {
        Scope::Folder(name) => Some(text(name)),
        _ => None,
    }
}

/// The collection a scope shows, if it shows one, by its id.
pub(crate) fn collection_of(scope: &Scope) -> Option<CString> {
    match scope {
        Scope::Collection(id) => Some(text(id)),
        _ => None,
    }
}

/// The setting a shell named by its number, if there is one with that number.
pub(crate) fn setting_of(setting: u32) -> Option<Setting> {
    [
        (NwSetting::LockTimeout, Setting::LockTimeout),
        (NwSetting::SyncInterval, Setting::SyncInterval),
        (NwSetting::ClearClipboard, Setting::ClearClipboard),
        (NwSetting::WebsiteIcons, Setting::WebsiteIcons),
        (NwSetting::SshAgent, Setting::SshAgent),
        (NwSetting::SshAgentAsk, Setting::SshAgentAsk),
        (NwSetting::GeneratorLength, Setting::GeneratorLength),
        (NwSetting::GeneratorLowercase, Setting::GeneratorLowercase),
        (NwSetting::GeneratorUppercase, Setting::GeneratorUppercase),
        (NwSetting::GeneratorDigits, Setting::GeneratorDigits),
        (NwSetting::GeneratorSymbols, Setting::GeneratorSymbols),
        (
            NwSetting::GeneratorAvoidAmbiguous,
            Setting::GeneratorAvoidAmbiguous,
        ),
        (NwSetting::StatusIcon, Setting::StatusIcon),
        (NwSetting::LockWhenAway, Setting::LockWhenAway),
        (NwSetting::Autotype, Setting::Autotype),
        (NwSetting::Browser, Setting::Browser),
        (NwSetting::BrowserFillsAtOnce, Setting::BrowserFillsAtOnce),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == setting).then_some(named))
}

/// The kind of item a shell named by its number, if it is one this client makes.
pub(crate) fn kind_of(kind: u32) -> Option<ItemKind> {
    [
        ItemKind::Login,
        ItemKind::SecureNote,
        ItemKind::Card,
        ItemKind::Identity,
        ItemKind::SshKey,
    ]
    .into_iter()
    .find(|named| item_kind(*named) as u32 == kind)
}

const MATCHINGS: [(NwUriMatch, UriMatch); 7] = [
    (NwUriMatch::Default, UriMatch::Default),
    (NwUriMatch::Domain, UriMatch::Domain),
    (NwUriMatch::Host, UriMatch::Host),
    (NwUriMatch::StartsWith, UriMatch::StartsWith),
    (NwUriMatch::Exact, UriMatch::Exact),
    (NwUriMatch::RegularExpression, UriMatch::RegularExpression),
    (NwUriMatch::Never, UriMatch::Never),
];

/// The way of matching a shell named by its number, if there is one with that number.
pub(crate) fn matching_of(matching: u32) -> Option<UriMatch> {
    MATCHINGS
        .into_iter()
        .find_map(|(number, named)| (number as u32 == matching).then_some(named))
}

pub(crate) fn matching_number(matching: UriMatch) -> NwUriMatch {
    MATCHINGS
        .into_iter()
        .find_map(|(number, named)| (named == matching).then_some(number))
        .unwrap_or(NwUriMatch::Default)
}

/// A count or a moment as C is given one: the number, or -1 for none.
pub(crate) fn moment(value: Option<u64>) -> i64 {
    value
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or(-1)
}

/// The kind of field a shell named by its number, if it is a kind there can be more of.
pub(crate) fn addable_role(role: u32) -> Option<FieldRole> {
    [
        (NwFieldRole::Uri, FieldRole::Uri),
        (NwFieldRole::Custom, FieldRole::Custom),
        (NwFieldRole::CustomBoolean, FieldRole::CustomBoolean),
        (NwFieldRole::CustomLinked, FieldRole::CustomLinked),
    ]
    .into_iter()
    .find_map(|(number, role_named)| (number as u32 == role).then_some(role_named))
}

/// Bytes a shell handed over, as a slice. Null is no bytes at all, which is not the same as
/// none: a length of zero with a pointer is an empty slice.
///
/// # Safety
///
/// `bytes` must be null or point to `length` readable bytes that stay valid for `'a`.
pub(crate) unsafe fn bytes_from<'a>(bytes: *const u8, length: usize) -> Option<&'a [u8]> {
    if bytes.is_null() {
        return None;
    }
    // SAFETY: the caller promises `bytes` points to `length` readable bytes.
    Some(unsafe { std::slice::from_raw_parts(bytes, length) })
}

/// Borrows a C string as text. Null, and text that is not UTF-8, give `None`.
///
/// # Safety
///
/// `pointer` must be null or point to a NUL-terminated string that outlives the result.
pub(crate) unsafe fn str_from<'a>(pointer: *const c_char) -> Option<&'a str> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller promises a NUL-terminated string.
    unsafe { CStr::from_ptr(pointer) }.to_str().ok()
}

/// Text as a C string. A NUL inside it cannot be represented and is dropped.
pub(crate) fn text(text: &str) -> CString {
    CString::new(text.replace('\0', "")).unwrap_or_default()
}

/// The text of a secret as a C string, which is wiped when it is let go of: here, if it
/// never leaves, or by `nw_string_free` once it has been handed to a shell.
///
/// Wiping is for what happens to memory after it was freed: it may be handed out again
/// without being cleared, written to a swap file, or read out of a process that crashed.
/// What is wiped is this copy. A shell that turns it into a string of its own has made
/// another, which is the shell's to look after.
pub(crate) struct SecretText(CString);

impl SecretText {
    /// Takes `secret` over: it is copied once, into a buffer that will not have to grow,
    /// and what it was copied from is wiped.
    pub(crate) fn from(mut secret: String) -> Self {
        let mut bytes = Vec::with_capacity(secret.len() + 1);
        // A NUL inside it cannot be represented and is dropped.
        bytes.extend(secret.bytes().filter(|byte| *byte != 0));
        secret.zeroize();
        Self(CString::new(bytes).unwrap_or_default())
    }

    pub(crate) fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr()
    }

    /// Hands the text to the caller, who frees it with `nw_string_free`.
    pub(crate) fn into_raw(mut self) -> *mut c_char {
        std::mem::take(&mut self.0).into_raw()
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.zeroize();
    }
}

pub(crate) fn optional(text: &Option<CString>) -> *const c_char {
    text.as_ref().map_or(ptr::null(), |text| text.as_ptr())
}

pub(crate) fn problem_code(code: ErrorCode) -> NwProblem {
    match code {
        ErrorCode::NotLoggedIn => NwProblem::NotLoggedIn,
        ErrorCode::Locked => NwProblem::Locked,
        ErrorCode::InvalidCredentials => NwProblem::InvalidCredentials,
        ErrorCode::WrongPassword => NwProblem::WrongPassword,
        ErrorCode::TwoFactorRequired => NwProblem::TwoFactorRequired,
        ErrorCode::DeviceVerificationRequired => NwProblem::DeviceVerificationRequired,
        ErrorCode::InvalidCode => NwProblem::InvalidCode,
        ErrorCode::SessionExpired => NwProblem::SessionExpired,
        ErrorCode::PasswordRequired => NwProblem::PasswordRequired,
        ErrorCode::NotFound => NwProblem::NotFound,
        ErrorCode::Ambiguous => NwProblem::Ambiguous,
        ErrorCode::NoSuchField => NwProblem::NoSuchField,
        ErrorCode::Network => NwProblem::Network,
        ErrorCode::Server => NwProblem::Server,
        ErrorCode::Unsupported => NwProblem::Unsupported,
        ErrorCode::InvalidInput => NwProblem::InvalidInput,
        ErrorCode::Internal => NwProblem::Internal,
    }
}

/// What something in the list, on show or being edited is: a kind of item, or a kind of
/// Send.
pub(crate) fn kind_number(kind: ItemKind, send: Option<SendKind>) -> NwItemKind {
    match send {
        None => item_kind(kind),
        Some(SendKind::Text) => NwItemKind::TextSend,
        Some(SendKind::File) => NwItemKind::FileSend,
        Some(SendKind::Other) => NwItemKind::OtherSend,
    }
}

pub(crate) fn item_kind(kind: ItemKind) -> NwItemKind {
    match kind {
        ItemKind::Login => NwItemKind::Login,
        ItemKind::SecureNote => NwItemKind::SecureNote,
        ItemKind::Card => NwItemKind::Card,
        ItemKind::Identity => NwItemKind::Identity,
        ItemKind::SshKey => NwItemKind::SshKey,
        ItemKind::Other => NwItemKind::Other,
    }
}

pub(crate) fn field_group(group: FieldGroup) -> NwFieldGroup {
    match group {
        FieldGroup::Main => NwFieldGroup::Main,
        FieldGroup::Websites => NwFieldGroup::Websites,
        FieldGroup::Identification => NwFieldGroup::Identification,
        FieldGroup::Contact => NwFieldGroup::Contact,
        FieldGroup::Address => NwFieldGroup::Address,
        FieldGroup::Custom => NwFieldGroup::Custom,
        FieldGroup::Notes => NwFieldGroup::Notes,
        FieldGroup::Sharing => NwFieldGroup::Sharing,
    }
}

pub(crate) fn field_role(role: FieldRole) -> NwFieldRole {
    match role {
        FieldRole::Username => NwFieldRole::Username,
        FieldRole::Password => NwFieldRole::Password,
        FieldRole::Totp => NwFieldRole::Totp,
        FieldRole::Uri => NwFieldRole::Uri,
        FieldRole::Notes => NwFieldRole::Notes,
        FieldRole::CardholderName => NwFieldRole::CardholderName,
        FieldRole::CardBrand => NwFieldRole::CardBrand,
        FieldRole::CardNumber => NwFieldRole::CardNumber,
        FieldRole::CardExpiryMonth => NwFieldRole::CardExpiryMonth,
        FieldRole::CardExpiryYear => NwFieldRole::CardExpiryYear,
        FieldRole::CardSecurityCode => NwFieldRole::CardSecurityCode,
        FieldRole::IdentityTitle => NwFieldRole::IdentityTitle,
        FieldRole::IdentityFirstName => NwFieldRole::IdentityFirstName,
        FieldRole::IdentityMiddleName => NwFieldRole::IdentityMiddleName,
        FieldRole::IdentityLastName => NwFieldRole::IdentityLastName,
        FieldRole::IdentityUsername => NwFieldRole::IdentityUsername,
        FieldRole::IdentityCompany => NwFieldRole::IdentityCompany,
        FieldRole::IdentitySsn => NwFieldRole::IdentitySsn,
        FieldRole::IdentityPassportNumber => NwFieldRole::IdentityPassportNumber,
        FieldRole::IdentityLicenseNumber => NwFieldRole::IdentityLicenseNumber,
        FieldRole::IdentityEmail => NwFieldRole::IdentityEmail,
        FieldRole::IdentityPhone => NwFieldRole::IdentityPhone,
        FieldRole::IdentityAddress1 => NwFieldRole::IdentityAddress1,
        FieldRole::IdentityAddress2 => NwFieldRole::IdentityAddress2,
        FieldRole::IdentityAddress3 => NwFieldRole::IdentityAddress3,
        FieldRole::IdentityCity => NwFieldRole::IdentityCity,
        FieldRole::IdentityState => NwFieldRole::IdentityState,
        FieldRole::IdentityPostalCode => NwFieldRole::IdentityPostalCode,
        FieldRole::IdentityCountry => NwFieldRole::IdentityCountry,
        FieldRole::SshPublicKey => NwFieldRole::SshPublicKey,
        FieldRole::SshFingerprint => NwFieldRole::SshFingerprint,
        FieldRole::SshPrivateKey => NwFieldRole::SshPrivateKey,
        FieldRole::Custom => NwFieldRole::Custom,
        FieldRole::CustomBoolean => NwFieldRole::CustomBoolean,
        FieldRole::SendText => NwFieldRole::SendText,
        FieldRole::SendFile => NwFieldRole::SendFile,
        FieldRole::SendLink => NwFieldRole::SendLink,
        FieldRole::SendDeletion => NwFieldRole::SendDeletion,
        FieldRole::SendExpiration => NwFieldRole::SendExpiration,
        FieldRole::SendAccessCount => NwFieldRole::SendAccessCount,
        FieldRole::SendMaxAccessCount => NwFieldRole::SendMaxAccessCount,
        FieldRole::SendPassword => NwFieldRole::SendPassword,
        FieldRole::SendHideEmail => NwFieldRole::SendHideEmail,
        FieldRole::SendDisabled => NwFieldRole::SendDisabled,
        FieldRole::CustomLinked => NwFieldRole::CustomLinked,
    }
}
