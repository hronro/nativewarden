//! Stateless lookup tables and formatting helpers shared by all shells.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{CharacterKind, Setting, SettingKind};

use super::{
    NwCharacterKind, NwItemKind, NwSettingKind, SecretText, guard, item_kind, setting_of, str_from,
    text,
};

/// Formats a verification code for display by inserting a space between halves (for example,
/// `"123 456"`), when applicable. Use the unformatted code for copying or auto-typing.
///
/// Returns null if `code` is null. The caller must free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `code` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_code_grouped(code: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `code` is null or NUL-terminated.
        match unsafe { str_from(code) } {
            Some(code) => SecretText::from(nw_core::grouped_code(code)).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Returns the value kind for a `NwSetting` discriminant, indicating how the setting should be
/// formatted and edited. Unknown setting numbers return `NW_SETTING_KIND_YES_OR_NO`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_setting_kind(setting: u32) -> NwSettingKind {
    match setting_of(setting).map(Setting::kind) {
        Some(SettingKind::Duration) => NwSettingKind::Duration,
        Some(SettingKind::Count) => NwSettingKind::Count,
        Some(SettingKind::SshAsk) => NwSettingKind::SshAsk,
        Some(SettingKind::YesOrNo) | None => NwSettingKind::YesOrNo,
    }
}

/// Returns the number of standard item kinds supported for filtering and creation. See
/// `nw_item_kind`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_item_kind_count() -> usize {
    nw_core::item_kinds().len()
}

/// Returns the item kind at `index`, in canonical UI display order (for "New Item" menus and
/// navigation filters). Returns `NW_ITEM_KIND_OTHER` if `index` is out of range.
#[unsafe(no_mangle)]
pub extern "C" fn nw_item_kind(index: usize) -> NwItemKind {
    nw_core::item_kinds()
        .get(index)
        .map_or(NwItemKind::Other, |kind| item_kind(*kind))
}

/// Returns the symbol set used by the password generator, for display in generator settings.
///
/// The string is owned by the library and must not be freed.
#[unsafe(no_mangle)]
pub extern "C" fn nw_generator_symbols() -> *const c_char {
    static SYMBOLS: std::sync::OnceLock<CString> = std::sync::OnceLock::new();
    SYMBOLS
        .get_or_init(|| text(nw_core::generator_symbols()))
        .as_ptr()
}

/// Classifies a Unicode scalar value for password syntax highlighting (letters, digits, or
/// symbols). Returns `NW_CHARACTER_KIND_OTHER` for invalid scalar values.
#[unsafe(no_mangle)]
pub extern "C" fn nw_character_kind(character: u32) -> NwCharacterKind {
    match char::from_u32(character).map(nw_core::character_kind) {
        Some(CharacterKind::Letter) => NwCharacterKind::Letter,
        Some(CharacterKind::Digit) => NwCharacterKind::Digit,
        Some(CharacterKind::Other) | None => NwCharacterKind::Other,
    }
}
