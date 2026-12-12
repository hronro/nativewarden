//! Save-login offers triggered when the user submits new or updated credentials in a browser.
//!
//! When the browser extension reports a submitted login that isn't in the vault (or has a
//! different password), the core creates a save offer. The shell displays it in a non-activating
//! floating panel with the site name, username, and actions to save, edit, never save for this
//! site, or dismiss. The core manages offer state, updates vs. new logins, and expiration; the
//! submitted password is never exposed to the shell. See `nw_snapshot_save_offer`.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::SaveKind;

use super::{
    NwApp, NwProblem, NwSaveKind, NwSnapshot, app_of, guard, optional, problem_code, read,
    str_from, with_app,
};

/// Returns the ID of the active save-login offer, or 0 if none is active.
///
/// While non-zero, the shell displays a floating panel (non-activating unless asking for a
/// master password) showing the site (`nw_snapshot_save_site`), username
/// (`nw_snapshot_save_username`), action kind (`nw_snapshot_save_kind`), and buttons to save
/// (`nw_app_save_typed`) or dismiss (`nw_app_dismiss_save`). Anchor the panel near the form
/// fields using `nw_snapshot_save_near` when available.
///
/// The offer ends once saved, replaced by a newer offer, when the vault locks, or after an idle
/// timeout.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_offer(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.save.as_ref().map_or(0, |save| save.offer)
        })
    }
}

/// Returns whether the active save offer would create a new login or update an existing login's
/// password. Returns `NW_SAVE_KIND_NONE` when no offer is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_kind(snapshot: *const NwSnapshot) -> NwSaveKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwSaveKind::None, |snapshot| {
            match snapshot.view.save.as_ref().map(|save| save.kind) {
                None => NwSaveKind::None,
                Some(SaveKind::New) => NwSaveKind::New,
                Some(SaveKind::Update) => NwSaveKind::Update,
            }
        })
    }
}

/// Returns the site name for the active save offer (used as the default name for a new login),
/// or null if no offer is active. Owned by the snapshot.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_site(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.save_site)
        })
    }
}

/// Returns the submitted username for the active save offer, or null if none was entered or no
/// offer is active. Owned by the snapshot.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_username(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.save_username)
        })
    }
}

/// Returns the name of the existing vault login to update when `nw_snapshot_save_kind` is
/// `NW_SAVE_KIND_UPDATE`, or null otherwise. Owned by the snapshot.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_login(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.save_login)
        })
    }
}

/// Returns whether accepting the active save offer requires the master password (because the
/// existing login being updated has master password reprompt enabled).
///
/// When true, the shell shows a master password input in the offer panel (allowing keyboard
/// focus), calls `nw_app_attend_save` while the user is typing so the offer does not expire, and
/// passes the password to `nw_app_save_typed`. Returns false if no offer is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_asks_password(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .save
                .as_ref()
                .is_some_and(|save| save.asks_password)
        })
    }
}

/// Returns whether the offered login can be opened in the full item editor (`nw_app_edit_typed`)
/// before saving. True for new logins when the editor is not already open; false otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_can_edit(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .save
                .as_ref()
                .is_some_and(|save| save.can_edit)
        })
    }
}

/// Returns whether the user can exclude this site from future save prompts
/// (`nw_app_never_save_typed`). True for new logins; false for updates or when no offer is
/// active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_can_never(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .save
                .as_ref()
                .is_some_and(|save| save.can_never)
        })
    }
}

/// Returns whether the offered login is currently being saved to the server. Shells should show
/// a busy state and disable actions while this is true. Returns false if no offer is active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_saving(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.save.as_ref().is_some_and(|save| save.saving)
        })
    }
}

/// Returns the error code if saving the active offer failed, or `NW_PROBLEM_NONE` otherwise.
/// The offer remains open so the user can retry or dismiss it. This error is scoped to the save
/// offer and is separate from `nw_snapshot_problem`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_problem(snapshot: *const NwSnapshot) -> NwProblem {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwProblem::None, |snapshot| {
            snapshot
                .view
                .save
                .as_ref()
                .and_then(|save| save.problem.as_ref())
                .map_or(NwProblem::None, |problem| problem_code(problem.code))
        })
    }
}

/// Returns an error message explaining why saving the active offer failed, or null if there is
/// no error. Owned by the snapshot.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_problem_message(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.save_problem)
        })
    }
}

/// Retrieves the screen rectangle of the submitted login fields so the shell can anchor the save
/// offer panel nearby, using the same coordinate convention as `nw_snapshot_code_near`. Writes
/// to `x`, `y`, `width`, and `height` if non-null.
///
/// Returns false without modifying output pointers if the location is unknown or no offer is
/// active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`; `x`, `y`, `width`, and `height`
/// must each be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_save_near(
    snapshot: *const NwSnapshot,
    x: *mut i32,
    y: *mut i32,
    width: *mut u32,
    height: *mut u32,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    let near = unsafe {
        read(snapshot, None, |snapshot| {
            snapshot.view.save.as_ref().and_then(|save| save.near)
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

/// Saves the active login `offer` to the server (creating a new login or updating an existing
/// one, per `nw_snapshot_save_kind`). While in progress, `nw_snapshot_save_saving` is true. On
/// success, the offer closes; on failure, the offer stays open with `nw_snapshot_save_problem`
/// set. Ignored if `offer` does not match the active offer.
///
/// If `nw_snapshot_save_asks_password` is true, `password` must be the master password; omitting
/// it sets `NW_PROBLEM_PASSWORD_REQUIRED` and an incorrect password sets
/// `NW_PROBLEM_WRONG_PASSWORD`. Otherwise `password` is ignored and may be null.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save_typed(app: *const NwApp, offer: u64, password: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or a NUL-terminated string.
        app.save_typed(offer, unsafe { str_from(password) });
    });
}

/// Opens the full item editor pre-filled with the offered login's site name, username, password,
/// and URL, and closes the offer. Nothing is saved until the user saves in the editor. Only
/// succeeds when `nw_snapshot_save_can_edit` is true.
///
/// Returns true if the editor was opened (the shell should bring its window to the front);
/// returns false if the offer could not be opened in the editor.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_edit_typed(app: *const NwApp, offer: u64) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.edit_typed(offer))
    })
}

/// Permanently excludes the offered site's registrable domain from future new-login save prompts
/// (until re-enabled with `nw_app_allow_saving`) and dismisses the offer. Password updates for
/// existing vault logins on that domain are still offered. Only applies when
/// `nw_snapshot_save_can_never` is true.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_never_save_typed(app: *const NwApp, offer: u64) {
    with_app(app, |app| app.never_save_typed(offer));
}

/// Returns the number of sites excluded from browser save-login prompts via
/// `nw_app_never_save_typed`. Re-read this list when `nw_snapshot_settings_revision` increments.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_never_saved_count(app: *const NwApp) -> usize {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.map_or(0, |app| app.never_saved_sites().len())
    })
}

/// Returns the excluded site domain at `index` (sorted alphabetically, e.g., `"example.com"`),
/// or null if out of range. The caller must free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_never_saved_site(app: *const NwApp, index: usize) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.never_saved_sites().into_iter().nth(index))
            .and_then(|site| CString::new(site).ok())
            .map_or(ptr::null_mut(), CString::into_raw)
    })
}

/// Re-enables browser save-login prompts for `site` (a domain returned by
/// `nw_app_never_saved_site`). Ignored if `site` is not excluded. Persisted with settings; if
/// settings cannot be written (for example, while locked), sets a snapshot problem.
///
/// # Safety
///
/// `app` must be null or valid; `site` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_allow_saving(app: *const NwApp, site: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or a NUL-terminated string.
        if let Some(site) = unsafe { str_from(site) } {
            app.allow_saving(site);
        }
    });
}

/// Resets the idle expiration timer for `offer` while the user is interacting with it (for
/// example, typing the master password). Safe to call on every keystroke.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_attend_save(app: *const NwApp, offer: u64) {
    with_app(app, |app| app.attend_save(offer));
}

/// Dismisses the active save-login offer without saving.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_dismiss_save(app: *const NwApp) {
    with_app(app, |app| app.dismiss_save());
}
