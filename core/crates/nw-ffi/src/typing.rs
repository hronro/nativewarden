//! Typing a login into another program's window: what a shell says when its shortcut is
//! pressed, what a snapshot says of the request from then on, and what there is to type.
//!
//! A shell has the mechanism: the shortcut, which window was in front and where the
//! keyboard was in it, and the typing. Which logins are for a window, when the user is
//! asked first, and what is typed are the library's to say. See `nw_app_type_into`.

use std::{ffi::c_char, ptr};

use nw_core::{Keystroke, TypeCaution, TypeFocus, TypeTarget, TypedPart, TypingStage};

use super::{
    NwApp, NwKeystroke, NwSnapshot, NwTypedPart, NwTypingCaution, NwTypingFocus, NwTypingStage,
    SecretText, app_of, guard, optional, read, str_from, with_app,
};
use std::ffi::CString;

/// The texts of a request to type a login.
pub(crate) struct TypingText {
    pub(crate) window: CString,
    pub(crate) search: CString,
    pub(crate) asked_for: Option<CString>,
    /// For each login to choose from: its id, its name and its username.
    pub(crate) logins: Vec<(CString, CString, CString)>,
}

/// Says that the shortcut for typing a login was pressed with a window of another program
/// in front, and returns the number of the request that makes, or zero if it makes none:
/// where logins are not typed, which is a setting (`NW_SETTING_AUTOTYPE`), and where nobody
/// is logged in.
///
/// `title` is the window's title. `program` is the file of the program the window belongs
/// to, or null where the system does not say. `focus` is an `NwTypingFocus`: what has the
/// keyboard in that window. `reachable` is whether what the shell types would reach the
/// window at all. A shell does not call this for a window of its own.
///
/// What happens to the request is in the snapshot from then on: see
/// `nw_snapshot_typing_stage`. A shell keeps what it knows of the window, such as the
/// system's handle for it, under the number that is returned. A request that was being
/// seen through is over, and this one takes its place.
///
/// # Safety
///
/// `app` must be null or valid; `title` and `program` must be null or NUL-terminated
/// UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_type_into(
    app: *const NwApp,
    title: *const c_char,
    program: *const c_char,
    focus: u32,
    reachable: bool,
) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return 0;
        };
        let focus = if focus == NwTypingFocus::Text as u32 {
            TypeFocus::Text
        } else if focus == NwTypingFocus::Password as u32 {
            TypeFocus::Password
        } else {
            TypeFocus::Unknown
        };
        app.type_into(TypeTarget {
            // SAFETY: the caller promises null or NUL-terminated strings.
            title: unsafe { str_from(title) }.unwrap_or_default().to_owned(),
            // SAFETY: as above.
            program: unsafe { str_from(program) }
                .filter(|program| !program.is_empty())
                .map(str::to_owned),
            focus,
            reachable,
        })
    })
}

/// Looks for logins to type among all there are, by what is in their name, their username
/// or their addresses, while the user is choosing one. With nothing to look for, the
/// logins are again the ones for the window.
///
/// # Safety
///
/// `app` must be null or valid; `text` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_search(app: *const NwApp, text: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or a NUL-terminated string.
        app.typing_search(unsafe { str_from(text) }.unwrap_or_default());
    });
}

/// Chooses the login to type, by its id, and how much of it: `part` is an `NwTypedPart`.
/// It has to be one of the logins the snapshot offers just now. Anything else is a
/// problem, and nothing is chosen. A login that asks for the master password is not typed
/// before that has been given: the request then goes to `NW_TYPING_STAGE_PASSWORD`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_choose(
    app: *const NwApp,
    item_id: *const c_char,
    part: u32,
) {
    with_app(app, |app| {
        let part = if part == NwTypedPart::Username as u32 {
            TypedPart::Username
        } else if part == NwTypedPart::Password as u32 {
            TypedPart::Password
        } else {
            TypedPart::Login
        };
        // SAFETY: the caller promises null or a NUL-terminated string.
        app.typing_choose(unsafe { str_from(item_id) }.unwrap_or_default(), part);
    });
}

/// Gives the master password for the login that asks for it before it is typed. While it
/// is checked the activity is `NW_ACTIVITY_VERIFYING`. If it is right the request goes to
/// `NW_TYPING_STAGE_READY`. If it is wrong it is asked for again, and
/// `nw_snapshot_typing_wrong` says so.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_password(app: *const NwApp, password: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or a NUL-terminated string.
        app.typing_password(unsafe { str_from(password) }.unwrap_or_default());
    });
}

/// Ends the request to type a login, at whatever stage it is. Nothing is typed.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_cancel(app: *const NwApp) {
    with_app(app, |app| app.typing_cancel());
}

/// What there is to type: see `nw_app_take_typing`. It holds secrets.
pub struct NwTypedKeys {
    /// For each thing to type, its text, or nothing for the key that goes to the next
    /// field.
    keys: Vec<Option<SecretText>>,
}

/// Hands over what to type for the request with this number, once it has got to
/// `NW_TYPING_STAGE_READY`, and ends the request: it is handed over once. Null for any
/// other request, at any other stage, and when there is nothing to type after all. The
/// caller frees it with `nw_typed_keys_free`.
///
/// A shell types it into the window the request was made in and nowhere else. Before it
/// takes this, it has put that window back in front and made sure that it is.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_typing(app: *const NwApp, request: u64) -> *mut NwTypedKeys {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(keys) = unsafe { app_of(app) }.and_then(|app| app.take_typing(request)) else {
            return ptr::null_mut();
        };
        let keys = keys
            .into_iter()
            .map(|key| match key {
                Keystroke::Text(text) => Some(SecretText::from(text.as_str().to_owned())),
                Keystroke::Tab => None,
            })
            .collect();
        Box::into_raw(Box::new(NwTypedKeys { keys }))
    })
}

/// How many things there are to type, one after the other. Zero for null.
///
/// # Safety
///
/// `keys` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_typed_keys_count(keys: *const NwTypedKeys) -> usize {
    // SAFETY: the caller promises `keys` is null or valid.
    unsafe { keys.as_ref() }.map_or(0, |keys| keys.keys.len())
}

/// What one of the things to type is. `NW_KEYSTROKE_TEXT` if out of range.
///
/// # Safety
///
/// `keys` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_typed_keys_kind(keys: *const NwTypedKeys, index: usize) -> NwKeystroke {
    // SAFETY: the caller promises `keys` is null or valid.
    match unsafe { keys.as_ref() }.and_then(|keys| keys.keys.get(index)) {
        Some(None) => NwKeystroke::Tab,
        _ => NwKeystroke::Text,
    }
}

/// The characters to type for one of the things that is text, as they are: every one of
/// them is typed as a character, a tab or a line's end among them. Null for one that is
/// not text, and if out of range. The text lives as long as the keys.
///
/// # Safety
///
/// `keys` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_typed_keys_text(
    keys: *const NwTypedKeys,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `keys` is null or valid.
    unsafe { keys.as_ref() }
        .and_then(|keys| keys.keys.get(index))
        .and_then(Option::as_ref)
        .map_or(ptr::null(), SecretText::as_ptr)
}

/// Frees what `nw_app_take_typing` returned, after writing over the secrets in it. Null is
/// ignored.
///
/// # Safety
///
/// `keys` must be null or a pointer from `nw_app_take_typing` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_typed_keys_free(keys: *mut NwTypedKeys) {
    if keys.is_null() {
        return;
    }
    // SAFETY: the caller promises it came from `nw_app_take_typing`. Each of its texts
    // writes itself over as it goes.
    drop(unsafe { Box::from_raw(keys) });
}

/// Where a request to type a login into another program's window has got to, or
/// `NW_TYPING_STAGE_NONE` when there is none. A shell shows what the stage calls for:
///
/// - `NW_TYPING_STAGE_UNLOCK`: the vault is locked. The shell shows where the vault is
///   unlocked, says what is waiting, and the request waits there.
/// - `NW_TYPING_STAGE_CHOOSE`: the user chooses which login to type, from
///   `nw_snapshot_typing_login_count` and its companions, and may look for another with
///   `nw_app_typing_search`. The shell passes the choice on with `nw_app_typing_choose`.
/// - `NW_TYPING_STAGE_PASSWORD`: the login that was chosen asks for the master password
///   first. The shell asks for it and passes it to `nw_app_typing_password`.
/// - `NW_TYPING_STAGE_READY`: there is something to type. The shell puts the window the
///   request was made in back in front, takes what to type with `nw_app_take_typing`,
///   and types it.
/// - `NW_TYPING_STAGE_UNREACHABLE`: nothing typed would reach that window. The shell
///   says so, and ends the request with `nw_app_typing_cancel` when that has been read.
///
/// A request goes away by itself as well: when another is made, when the vault is locked
/// under it, and when it has waited too long. A shell then takes what it showed for it
/// off the screen.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_stage(snapshot: *const NwSnapshot) -> NwTypingStage {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTypingStage::None, |snapshot| {
            match snapshot.view.typing.as_ref().map(|typing| typing.stage) {
                None => NwTypingStage::None,
                Some(TypingStage::Unlock) => NwTypingStage::Unlock,
                Some(TypingStage::Choose) => NwTypingStage::Choose,
                Some(TypingStage::Password) => NwTypingStage::Password,
                Some(TypingStage::Ready) => NwTypingStage::Ready,
                Some(TypingStage::Unreachable) => NwTypingStage::Unreachable,
            }
        })
    }
}

/// The number of the request to type a login, as `nw_app_type_into` returned it. Zero
/// when there is none.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_request(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .typing
                .as_ref()
                .map_or(0, |typing| typing.request)
        })
    }
}

/// The title of the window a login is to be typed into, for a shell to say what is being
/// asked for. Null when there is no request.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_window(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| typing.window.as_ptr())
        })
    }
}

/// Why the user is asked before anything is typed, if for a reason of the window's own:
/// it is a web browser's, whose title says nothing sure of the page it shows, or the
/// keyboard is not known to be in a field that text is typed into. A shell says so where
/// it asks which login to type.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_caution(
    snapshot: *const NwSnapshot,
) -> NwTypingCaution {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTypingCaution::None, |snapshot| {
            match snapshot
                .view
                .typing
                .as_ref()
                .and_then(|typing| typing.caution)
            {
                None => NwTypingCaution::None,
                Some(TypeCaution::Browser) => NwTypingCaution::Browser,
                Some(TypeCaution::NoTextField) => NwTypingCaution::NoTextField,
            }
        })
    }
}

/// What is being looked for among the logins, as `nw_app_typing_search` was last given
/// it. Null when there is no request.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_search(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| typing.search.as_ptr())
        })
    }
}

/// How many logins there are to choose from, at `NW_TYPING_STAGE_CHOOSE`: the ones for the
/// window while nothing is looked for, and otherwise the ones that were found. None of
/// either is none: a shell then says that there is no login for the window, or that
/// nothing was found.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(0, |typing| typing.logins.len())
        })
    }
}

/// The id of one of the logins to choose from, which is what `nw_app_typing_choose`
/// takes. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_id(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.logins.get(index))
                .map_or(ptr::null(), |(id, _, _)| id.as_ptr())
        })
    }
}

/// The name of one of the logins to choose from. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.logins.get(index))
                .map_or(ptr::null(), |(_, name, _)| name.as_ptr())
        })
    }
}

/// The username of one of the logins to choose from, or an empty string for a login that
/// has none. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login_username(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.logins.get(index))
                .map_or(ptr::null(), |(_, _, username)| username.as_ptr())
        })
    }
}

/// The name of the login the master password is asked for, at
/// `NW_TYPING_STAGE_PASSWORD`. Null at any other stage.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_asked_for(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.asked_for))
        })
    }
}

/// Whether the master password that was given for the login was not the one, and is
/// asked for again.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_wrong(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .typing
                .as_ref()
                .is_some_and(|typing| typing.wrong)
        })
    }
}
