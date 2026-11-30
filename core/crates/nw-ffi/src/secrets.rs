//! Secrets, on request. A snapshot holds none: each of these hands one over as a string the
//! caller frees with `nw_string_free`.

use std::{ffi::c_char, ptr};

use super::{NwApp, SecretText, app_of, guard, str_from};

/// Returns the value of one field of an item, by the field's position in the item's detail.
/// This is how a concealed value is shown or copied. For an authenticator field the result is
/// the current code.
///
/// Returns null if there is no such item or field, or the vault is locked. The caller frees the
/// result with `nw_string_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_reveal(
    app: *const NwApp,
    item_id: *const c_char,
    field: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.reveal(item_id, field) {
            Ok(value) => SecretText::from(value).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Returns the current authenticator code of a login, and stores in `seconds_left`, if it is not
/// null, how many seconds the code stays valid, and in `period`, if it is not null, how many
/// seconds a code lasts in all. A shell calls this again when the time is up.
/// Unlike `nw_app_reveal`, it does not count as use of the vault, so showing a code does not
/// keep an unattended vault from locking itself.
///
/// Returns null if the item has no authenticator key or the vault is locked. The caller frees
/// the result with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated; `seconds_left` and
/// `period` must each be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_totp(
    app: *const NwApp,
    item_id: *const c_char,
    seconds_left: *mut u32,
    period: *mut u32,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.totp(item_id) {
            Ok(code) => {
                if !seconds_left.is_null() {
                    // SAFETY: the caller promises `seconds_left` is writable.
                    unsafe { *seconds_left = u32::try_from(code.seconds_left).unwrap_or(u32::MAX) };
                }
                if !period.is_null() {
                    // SAFETY: the caller promises `period` is writable.
                    unsafe { *period = u32::try_from(code.period).unwrap_or(u32::MAX) };
                }
                SecretText::from(code.code).into_raw()
            }
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Makes a password as the settings say one is made: the `NW_SETTING_GENERATOR_` ones. For a
/// shell to show and to copy. It is kept nowhere, and the next call makes another.
///
/// Returns null only if something is badly wrong. The caller frees the result with
/// `nw_string_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_generate_password(app: *const NwApp) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        match app.generate_password() {
            Ok(password) => SecretText::from(password).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}
