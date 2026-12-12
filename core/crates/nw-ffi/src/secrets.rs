//! On-demand secret accessors. Snapshots never contain secrets; these functions return newly
//! allocated strings that the caller must free with `nw_string_free`.

use std::{ffi::c_char, ptr};

use super::{NwApp, SecretText, app_of, guard, str_from};

/// Returns the value of a field on an item, identified by `item_id` and its detail `field` index.
/// Used to reveal or copy concealed fields. For a TOTP field, returns the current verification
/// code.
///
/// Returns null if the item or field does not exist, the vault is locked, or the item requires a
/// master password reprompt that has not been satisfied. The caller must free the returned string
/// promptly with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or a NUL-terminated UTF-8 string.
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

/// Returns the current TOTP verification code for a login item.
///
/// If non-null, `seconds_left` receives the remaining validity in seconds and `period` receives
/// the total rotation period in seconds. Shells should call this again once `seconds_left`
/// expires. Unlike `nw_app_reveal`, this does not reset the idle auto-lock timer.
///
/// Returns null if the item has no authenticator key, the vault is locked, or the item requires
/// a master password reprompt. The caller must free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or a NUL-terminated UTF-8 string;
/// `seconds_left` and `period` must each be null or point to writable storage.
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

/// Generates a new password using the current `NW_SETTING_GENERATOR_*` settings. The password is
/// not stored anywhere; each call generates a fresh one.
///
/// Returns null on failure. The caller must free the returned string promptly with
/// `nw_string_free`.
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
