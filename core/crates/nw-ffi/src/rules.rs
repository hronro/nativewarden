//! What a shell asks instead of working it out, and needs no app to ask: small tables and
//! rules of display, which are the same for every shell.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{CharacterKind, Setting, SettingKind};

use super::{
    NwCharacterKind, NwItemKind, NwSettingKind, SecretText, guard, item_kind, setting_of, str_from,
    text,
};

/// A verification code as it is shown, which is not as it is typed or copied: in two halves
/// with a space between, where it has halves to speak of. Null for null. The caller frees
/// the result with `nw_string_free`.
///
/// # Safety
///
/// `code` must be null or a NUL-terminated string.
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

/// What the number of a setting, one of `NwSetting`, stands for, which says how a shell
/// words it and what it is chosen with. A number that is no setting is a yes or a no.
#[unsafe(no_mangle)]
pub extern "C" fn nw_setting_kind(setting: u32) -> NwSettingKind {
    match setting_of(setting).map(Setting::kind) {
        Some(SettingKind::Duration) => NwSettingKind::Duration,
        Some(SettingKind::Count) => NwSettingKind::Count,
        Some(SettingKind::SshAsk) => NwSettingKind::SshAsk,
        Some(SettingKind::YesOrNo) | None => NwSettingKind::YesOrNo,
    }
}

/// How many kinds of item there are to look among and to make: see `nw_item_kind`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_item_kind_count() -> usize {
    nw_core::item_kinds().len()
}

/// One of the kinds of item there are to look among and to make, in the order a shell
/// offers them: in a menu of new items, and in one of places to go to. A position past the
/// last is `NW_ITEM_KIND_OTHER`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_item_kind(index: usize) -> NwItemKind {
    nw_core::item_kinds()
        .get(index)
        .map_or(NwItemKind::Other, |kind| item_kind(*kind))
}

/// The symbols a generated password is made with, for a shell to show where that is chosen.
/// The text belongs to the library and is not freed.
#[unsafe(no_mangle)]
pub extern "C" fn nw_generator_symbols() -> *const c_char {
    static SYMBOLS: std::sync::OnceLock<CString> = std::sync::OnceLock::new();
    SYMBOLS
        .get_or_init(|| text(nw_core::generator_symbols()))
        .as_ptr()
}

/// Which kind of character a Unicode scalar value is, for showing a password with its
/// digits and its punctuation set apart. Every shell asks here, so that what is a digit in
/// one is a digit in the next. A number that is no scalar value is `NW_CHARACTER_KIND_OTHER`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_character_kind(character: u32) -> NwCharacterKind {
    match char::from_u32(character).map(nw_core::character_kind) {
        Some(CharacterKind::Letter) => NwCharacterKind::Letter,
        Some(CharacterKind::Digit) => NwCharacterKind::Digit,
        Some(CharacterKind::Other) | None => NwCharacterKind::Other,
    }
}
