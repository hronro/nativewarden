//! A login's code, offered once the login has been filled in somewhere that had no place
//! for the code: what a snapshot says of the offer, and what a shell does with it.
//!
//! A website asks for the code on the page after the one that took the name and the
//! password, as often as not, and what filled those in is gone by then. So the library
//! has the code offered to the person at the machine, where a shell shows it: in
//! something that floats over what they are doing and never takes the keyboard from it,
//! with the code, a way to have it typed where the cursor is, a way to copy it, and a way
//! to put it away. When a code is offered, for how long, and what may be done with it are
//! the library's to say. See `nw_snapshot_code_offer`.

use std::{ffi::c_char, ptr};

use nw_core::CodeUse;

use super::{NwApp, NwCodeUse, NwSnapshot, SecretText, app_of, guard, optional, read, with_app};

fn use_of(to: NwCodeUse) -> CodeUse {
    match to {
        NwCodeUse::Type => CodeUse::Type,
        NwCodeUse::Copy => CodeUse::Copy,
    }
}

/// The number of the offer of a login's code that stands, or zero when none does. While
/// there is one, a shell shows the code in something that floats over the other programs'
/// windows and does not take the keyboard from them: the code, which it asks for with
/// `nw_app_offered_code`, the name of the login from `nw_snapshot_code_login`, and what
/// can be done with it. It shows it beside the fields the login went into, where
/// `nw_snapshot_code_near` says where those are.
///
/// An offer is made when a login that has a code was filled in and nothing took the code:
/// by the browser extension, at a page that had no field for one, and by what fills
/// logins in for the system, which is asked for the name and the password alone. It ends
/// once the code was taken with `nw_app_take_code`. It also ends by itself: when another
/// is made, when the code went where it was asked for after all, when a login is to be
/// typed into another program, which takes its place, when the vault is locked, when the
/// login is gone, and when nothing was done with it for a while. A shell then takes what
/// it showed off the screen.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_offer(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.code.as_ref().map_or(0, |code| code.offer)
        })
    }
}

/// The name of the login whose code is offered. Null when none is. It belongs to the
/// snapshot.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_login(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.code_login)
        })
    }
}

/// Whether the code that is offered can be typed: logins are typed into other programs,
/// which is `NW_SETTING_AUTOTYPE`. A shell offers to type it only where this is so, and
/// offers to copy it either way. False when no code is offered.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_code_types(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.code.as_ref().is_some_and(|code| code.types)
        })
    }
}

/// Where on the screen the login was filled in, for the code to be shown beside: the
/// fields it went into, as what filled it in measured them, which is from the top left
/// corner of the main screen, rightwards and downwards, in the units a browser's windows
/// are placed in. Stored in `x`, `y`, `width` and `height`, each if it is not null.
///
/// Returns whether that is known. The browser extension says it where it can. What fills
/// logins in for the system does not, and then, and when no code is offered, this is
/// false and nothing is stored: a shell finds a place of its own, where the keyboard is
/// if the system says, or where the pointer is.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed; `x`, `y`, `width` and
/// `height` must each be null or point to writable storage.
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

/// Returns the code that is offered, for this moment, for the offer with this number, and
/// stores in `seconds_left`, if it is not null, how many seconds the code stays valid, and
/// in `period`, if it is not null, how many seconds a code lasts in all. A shell that
/// shows the code calls this again when the time is up, for as long as the offer stands.
/// Like `nw_app_totp`, it does not count as use of the vault.
///
/// Returns null for any other offer and for one that is over. The caller frees the result
/// with `nw_string_free`.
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

/// The shortcut for what is done with a code while it is offered: the keys of
/// `nw_app_typing_shortcut`, with the letter V for typing the code and with the letter C
/// for copying it, as a number of the same kind. As that shortcut starts out, they are
/// Ctrl+Alt+V and Ctrl+Alt+C. A shell listens for these while it shows the code, and only then, and shows
/// each beside what it does: what the code floats in never has the keyboard, and this is
/// how it is used from it. Zero for the one whose key is that shortcut's own.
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

/// Hands over the code that is offered, for this moment, for the offer with this number,
/// to be typed or to be copied, and ends the offer: the code has been used. Null for any
/// other offer, for one that is over, and for `NW_CODE_USE_TYPE` where logins are not
/// typed, which `nw_snapshot_code_types` says.
///
/// What is returned is a secret. For `NW_CODE_USE_TYPE` a shell types it where the cursor
/// is, in the program that is in front, having made sure that this is not the app itself.
/// For `NW_CODE_USE_COPY` it puts it on the clipboard as it puts its own secrets there:
/// marked as one, taken off again after a while, and kept to this machine. Either way it
/// frees it with `nw_string_free`, which writes over it.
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

/// Puts the offered code away, when the user says they are done with it. Nothing more is
/// shown of it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_dismiss_code(app: *const NwApp) {
    with_app(app, |app| app.dismiss_code());
}
