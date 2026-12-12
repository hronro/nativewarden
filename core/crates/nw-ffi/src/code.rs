//! TOTP verification code offers shown after filling a login into a page or app that did not
//! have a code field.
//!
//! Many websites prompt for a two-factor code on a second page after submitting the username and
//! password. When a login with a TOTP key is filled without consuming its code, the core creates
//! a temporary code offer. The shell displays it in a non-activating floating panel with actions
//! to type, copy, or dismiss the code. Offer lifecycle, timeout, and allowed actions are managed
//! by the core. See `nw_snapshot_code_offer`.

use std::{ffi::c_char, ptr};

use nw_core::CodeUse;

use super::{NwApp, NwCodeUse, NwSnapshot, SecretText, app_of, guard, optional, read, with_app};

fn use_of(to: NwCodeUse) -> CodeUse {
    match to {
        NwCodeUse::Type => CodeUse::Type,
        NwCodeUse::Copy => CodeUse::Copy,
    }
}

/// Returns the ID of the active TOTP code offer, or 0 if none is active.
///
/// While non-zero, the shell displays a non-activating floating panel showing the code (from
/// `nw_app_offered_code`), the login name (from `nw_snapshot_code_login`), and available actions.
/// Position the panel near the filled fields using `nw_snapshot_code_near` when available.
///
/// An offer is created when a login with a TOTP key is filled by the browser extension (on a
/// page without a code field) or by system AutoFill (username/password only). It ends when
/// consumed via `nw_app_take_code`, replaced by a newer offer or an auto-type session, satisfied
/// by a TOTP fill, when the vault locks or the login is deleted, or after an idle timeout.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_offer(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.code.as_ref().map_or(0, |code| code.offer)
        })
    }
}

/// Returns the name of the login whose verification code is currently offered, or null if no
/// offer is active. The returned string is owned by the snapshot.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_login(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.code_login)
        })
    }
}

/// Returns whether the offered code can be auto-typed (true when `NW_SETTING_AUTOTYPE` is
/// enabled). Shells should show the Type action only when this is true, and always show Copy.
/// Returns false if no offer is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_types(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.code.as_ref().is_some_and(|code| code.types)
        })
    }
}

/// Retrieves the screen rectangle of the filled login fields, so the shell can anchor the code
/// offer panel nearby. Coordinates are measured from the top-left corner of the primary display
/// (rightward and downward) in logical screen coordinates. Writes to `x`, `y`, `width`, and
/// `height` if non-null.
///
/// Returns true if a location was provided (for example, by the browser extension). Returns
/// false without writing to the output pointers when no location is available (such as system
/// AutoFill) or no offer is active; the shell should fall back to positioning near the text
/// cursor or mouse pointer.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`; `x`, `y`, `width`, and `height`
/// must each be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_near(
    snapshot: *const NwSnapshot,
    x: *mut i32,
    y: *mut i32,
    width: *mut u32,
    height: *mut u32,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    let near = unsafe {
        read(snapshot, None, |snapshot| {
            snapshot.view.code.as_ref().and_then(|code| code.near)
        })
    };
    let Some(near) = near else {
        return false;
    };
    // SAFETY: the caller promises each is null or writable.
    unsafe {
        if !x.is_null() {
            *x = near.x;
        }
        if !y.is_null() {
            *y = near.y;
        }
        if !width.is_null() {
            *width = near.width;
        }
        if !height.is_null() {
            *height = near.height;
        }
    }
    true
}

/// Returns the current TOTP code for the active `offer` ID.
///
/// If non-null, `seconds_left` receives the remaining validity in seconds and `period` receives
/// the total rotation period in seconds. Call again when `seconds_left` expires while the offer
/// remains active. Like `nw_app_totp`, this does not reset the idle auto-lock timer.
///
/// Returns null if `offer` does not match the active offer or has expired. The caller must free
/// the returned string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `seconds_left` and `period` must each be null or point to
/// writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_offered_code(
    app: *const NwApp,
    offer: u64,
    seconds_left: *mut u32,
    period: *mut u32,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(Ok(code)) = (unsafe { app_of(app) }).map(|app| app.offered_code(offer)) else {
            return ptr::null_mut();
        };
        if !seconds_left.is_null() {
            // SAFETY: the caller promises `seconds_left` is writable.
            unsafe { *seconds_left = u32::try_from(code.seconds_left).unwrap_or(u32::MAX) };
        }
        if !period.is_null() {
            // SAFETY: the caller promises `period` is writable.
            unsafe { *period = u32::try_from(code.period).unwrap_or(u32::MAX) };
        }
        SecretText::from(code.code).into_raw()
    })
}

/// Returns the global keyboard shortcut for acting on an offered code, encoded in the same
/// bitfield format as `nw_app_typing_shortcut`: the auto-type modifiers combined with `V` for
/// typing or `C` for copying (defaulting to Ctrl+Alt+V and Ctrl+Alt+C).
///
/// Shells register these shortcuts only while the code offer panel is visible, since the panel
/// does not take keyboard focus. Returns 0 if the key conflicts with the main auto-type shortcut.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_code_shortcut(app: *const NwApp, to: NwCodeUse) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.code_shortcut(use_of(to)))
            .map_or(0, super::typing::number_of)
    })
}

/// Consumes the active code `offer` for typing or copying, returns the current TOTP code, and
/// ends the offer. Returns null if `offer` is no longer active or if `to` is `NW_CODE_USE_TYPE`
/// while auto-type is disabled.
///
/// For `NW_CODE_USE_TYPE`, type the code into the frontmost application after verifying it is
/// not NativeWarden itself. For `NW_CODE_USE_COPY`, place it on the clipboard as a concealed,
/// local-only secret and clear it after the clipboard timeout. Free the returned string promptly
/// with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_code(
    app: *const NwApp,
    offer: u64,
    to: NwCodeUse,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.take_code(offer, use_of(to)))
            .map_or(ptr::null_mut(), |code| {
                SecretText::from(code.as_str().to_owned()).into_raw()
            })
    })
}

/// Dismisses the active code offer without using the code.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_dismiss_code(app: *const NwApp) {
    with_app(app, |app| app.dismiss_code());
}
