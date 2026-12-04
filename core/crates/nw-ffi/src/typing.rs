//! Typing a login into another program's window: what a shell says when its shortcut is
//! pressed, what a snapshot says of the request from then on, and what there is to type.
//!
//! A shell has the mechanism: the shortcut, which window was in front, something to list
//! what a login has that does not take the keyboard from that window, and the typing.
//! Which logins are for a window, when the user is asked which they mean, and what a login
//! has to type are the library's to say. See `nw_app_type_into`.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{Shortcut, TypeCaution, TypeTarget, TypedFieldKind, TypingStage};

use super::{
    NwApp, NwProblem, NwSnapshot, NwTypedField, NwTypingCaution, NwTypingStage, SecretText, app_of,
    guard, optional, problem_code, read, str_from, with_app,
};

/// The texts of a request to type a login.
pub(crate) struct TypingText {
    pub(crate) window: CString,
    pub(crate) search: CString,
    pub(crate) login: Option<CString>,
    /// For each login to choose from: its id, its name and its username.
    pub(crate) logins: Vec<(CString, CString, CString)>,
    /// For each thing the login has to type: the name of a field of the item's own, and
    /// what it holds where that is shown in the open.
    pub(crate) fields: Vec<(CString, Option<CString>)>,
    /// What the window can be remembered by, the words it has been remembered by, and
    /// what there is to add to why it could not be.
    pub(crate) remember: Option<CString>,
    pub(crate) remembered: Option<CString>,
    pub(crate) remember_problem: Option<CString>,
}

/// In a shortcut as a number, the bit that says the Control key is held with the key.
pub const NW_SHORTCUT_CONTROL: u32 = 1 << 8;
/// The bit for the Alt key, which is the Option key on a Mac.
pub const NW_SHORTCUT_ALT: u32 = 1 << 9;
/// The bit for the Shift key.
pub const NW_SHORTCUT_SHIFT: u32 = 1 << 10;
/// The bit for the Windows key, which is the Command key on a Mac.
pub const NW_SHORTCUT_META: u32 = 1 << 11;

/// The shortcut that asks for a login to be typed into the window in front, which a shell
/// listens for while `NW_SETTING_AUTOTYPE` is on. It is a number: the key in its lowest
/// eight bits, as the ASCII code of a capital letter or of a digit, and above them one bit
/// for each key that is held with it, `NW_SHORTCUT_CONTROL` and the rest. Zero for no app.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_shortcut(app: *const NwApp) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return 0;
        };
        number_of(app.typing_shortcut())
    })
}

/// A shortcut as the number it is handed over as.
pub(crate) fn number_of(shortcut: Shortcut) -> u32 {
    let mut number = u32::from(shortcut.key);
    for (held, bit) in [
        (shortcut.control, NW_SHORTCUT_CONTROL),
        (shortcut.alt, NW_SHORTCUT_ALT),
        (shortcut.shift, NW_SHORTCUT_SHIFT),
        (shortcut.meta, NW_SHORTCUT_META),
    ] {
        if held {
            number |= bit;
        }
    }
    number
}

/// Changes that shortcut, at once and for good, like any setting: only while the vault is
/// open. `shortcut` is a number as `nw_app_typing_shortcut` gives one. Keys that make no
/// shortcut are a problem, and nothing changes: a letter or a digit, with at least one of
/// the Control, Alt and Windows or Command keys. The number that has a shell read its
/// settings again goes up either way.
///
/// Whether the system lets a shell have the shortcut is another matter, which a shell
/// finds out when it listens for it: another program may have it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_typing_shortcut(app: *const NwApp, shortcut: u32) {
    with_app(app, |app| {
        app.set_typing_shortcut(Shortcut {
            control: shortcut & NW_SHORTCUT_CONTROL != 0,
            alt: shortcut & NW_SHORTCUT_ALT != 0,
            shift: shortcut & NW_SHORTCUT_SHIFT != 0,
            meta: shortcut & NW_SHORTCUT_META != 0,
            // A key that is no letter and no digit is none, and is refused as that.
            key: char::from_u32(shortcut & 0xFF).unwrap_or('\0'),
        });
    });
}

/// Says that the shortcut for typing a login was pressed with a window of another program
/// in front, and returns the number of the request that makes, or zero if it makes none:
/// where logins are not typed, which is a setting (`NW_SETTING_AUTOTYPE`), and where nobody
/// is logged in.
///
/// `title` is the window's title. Where a system's windows are not titled after their
/// program, as a Mac's are not, a shell puts the program's name after the title.
/// `program` is the file of the program the window belongs to, or null where the system
/// does not say. `reachable` is whether what the shell types would reach the window at
/// all. A shell does not call this for a window of its own.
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
    reachable: bool,
) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return 0;
        };
        app.type_into(TypeTarget {
            // SAFETY: the caller promises null or NUL-terminated strings.
            title: unsafe { str_from(title) }.unwrap_or_default().to_owned(),
            // SAFETY: as above.
            program: unsafe { str_from(program) }
                .filter(|program| !program.is_empty())
                .map(str::to_owned),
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

/// Chooses the login that is meant, by its id. It has to be one of the logins the snapshot
/// offers just now. Anything else is a problem, and nothing is chosen. The request then
/// goes to `NW_TYPING_STAGE_FIELDS`, or, for a login that asks for the master password,
/// to `NW_TYPING_STAGE_PASSWORD` first.
///
/// `remember` is null, or the words the login is to be remembered for the window by:
/// what `nw_snapshot_typing_remember` offered, or what the user made of it. An address
/// that says so is then added to the login, as any change to an item is made, once the
/// login is there to be typed, and `nw_snapshot_typing_remembered` or
/// `nw_snapshot_typing_remember_problem` says how that went. Words that are not in the
/// window's title are refused, and nothing is chosen: the request stays where it was, and
/// `nw_snapshot_typing_remember_problem` says why, not `nw_snapshot_problem`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` and `remember` must be null or NUL-terminated
/// UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_choose(
    app: *const NwApp,
    item_id: *const c_char,
    remember: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises null or NUL-terminated strings.
        let (item, remember) = unsafe { (str_from(item_id), str_from(remember)) };
        app.typing_choose(item.unwrap_or_default(), remember);
    });
}

/// The shortcut that types one of the things the login has, by its place among
/// `nw_snapshot_typing_field_count`: the keys of `nw_app_typing_shortcut` with the digit of
/// the place, as a number of the same kind. A shell listens for these while it lists what
/// the login has, and types the one whose shortcut is pressed as it does for the pointer:
/// it is how the list is used from the keyboard, which the list itself never has. Zero
/// where a place has none: past the ninth, and the place whose digit is the shortcut's
/// own key.
///
/// The shortcut itself, pressed again in the window whose login is listed, puts the list
/// away: `nw_app_type_into` then ends that request and returns zero.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_field_shortcut(app: *const NwApp, field: usize) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.typing_field_shortcut(field))
            .map_or(0, number_of)
    })
}

/// Gives the master password for the login that asks for it before it is typed. While it
/// is checked the activity is `NW_ACTIVITY_VERIFYING`. If it is right the request goes to
/// `NW_TYPING_STAGE_FIELDS`. If it is wrong it is asked for again, and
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

/// Ends the request to type a login, at whatever stage it is. Nothing more is typed. A
/// shell says this when the user is done, and when the window the request was made in
/// has gone.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_typing_cancel(app: *const NwApp) {
    with_app(app, |app| app.typing_cancel());
}

/// Hands over what to type for one of the things the login has, by its place among
/// `nw_snapshot_typing_field_count`, for the request with this number, once it has got to
/// `NW_TYPING_STAGE_FIELDS`. A code is the one for this moment. Null for any other request,
/// at any other stage, and for a place there is nothing at. The request goes on, for the
/// next thing to be typed.
///
/// What is returned is a secret. The caller types it and frees it with `nw_string_free`,
/// which writes over it.
///
/// A shell types it into the window the request was made in, where the cursor is, and
/// nowhere else: before it takes this, it has made sure that window is the one in front.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_typing(
    app: *const NwApp,
    request: u64,
    field: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }
            .and_then(|app| app.take_typing(request, field))
            .map_or(ptr::null_mut(), |text| {
                SecretText::from(text.as_str().to_owned()).into_raw()
            })
    })
}

/// Where a request to type a login into another program's window has got to, or
/// `NW_TYPING_STAGE_NONE` when there is none. A shell shows what the stage calls for:
///
/// - `NW_TYPING_STAGE_UNLOCK`: the vault is locked. The shell shows where the vault is
///   unlocked, says what is waiting, and the request waits there.
/// - `NW_TYPING_STAGE_CHOOSE`: the user says which login they mean, from
///   `nw_snapshot_typing_login_count` and its companions, and may look for another with
///   `nw_app_typing_search`. The shell passes the choice on with `nw_app_typing_choose`.
/// - `NW_TYPING_STAGE_PASSWORD`: the login that was chosen asks for the master password
///   first. The shell asks for it and passes it to `nw_app_typing_password`.
/// - `NW_TYPING_STAGE_FIELDS`: the login is there to be typed, one thing at a time. The
///   shell lists what `nw_snapshot_typing_field_count` and its companions say it has, in
///   something that does not take the keyboard from the window the user is typing into.
///   For the one they point at, it takes what to type with `nw_app_take_typing` and
///   types it where their cursor is. This goes on until the request ends.
/// - `NW_TYPING_STAGE_UNREACHABLE`: nothing typed would reach that window. The shell
///   says so, and ends the request with `nw_app_typing_cancel` when that has been read.
///
/// A request goes away by itself as well: when another is made, when the vault is locked
/// under it, when its login is gone, and when nothing has been done with it for a while.
/// A shell then takes what it showed for it off the screen.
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
                Some(TypingStage::Fields) => NwTypingStage::Fields,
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

/// Why the user is asked which login they mean though there is one for the window, if for
/// a reason of the window's own: it is a web browser's, whose title says nothing sure of
/// the page it shows. A shell says so where it asks.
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

/// The name of the login: the one the master password is asked for, at
/// `NW_TYPING_STAGE_PASSWORD`, and the one that is there to be typed, at
/// `NW_TYPING_STAGE_FIELDS`. Null at any other stage.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_login(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.login))
        })
    }
}

/// How many things the login has to type, at `NW_TYPING_STAGE_FIELDS`, in the order a
/// shell lists them: its username, its password, its authenticator's code, and the fields
/// of its own that hold text, as far as it has them.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(0, |typing| typing.fields.len())
        })
    }
}

/// What one of the things the login has to type is. `NW_TYPED_FIELD_CUSTOM` if out of
/// range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwTypedField {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTypedField::Custom, |snapshot| {
            match snapshot
                .view
                .typing
                .as_ref()
                .and_then(|typing| typing.fields.get(index))
                .map(|field| field.kind)
            {
                Some(TypedFieldKind::Username) => NwTypedField::Username,
                Some(TypedFieldKind::Password) => NwTypedField::Password,
                Some(TypedFieldKind::Code) => NwTypedField::Code,
                Some(TypedFieldKind::Custom) | None => NwTypedField::Custom,
            }
        })
    }
}

/// The name of one of the things the login has to type, where it is a field of the item's
/// own: the name its owner gave it. An empty string for the others, which a shell names in
/// its own words. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_label(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.fields.get(index))
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// What one of the things the login has to type holds, where that is shown in the open: a
/// username, and a field of the item's own that is not a hidden one. Null for what is
/// concealed, which a shell shows as that, and if out of range. Nothing secret is in a
/// snapshot: what is typed is had from `nw_app_take_typing`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_field_shown(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .and_then(|typing| typing.fields.get(index))
                .map_or(ptr::null(), |(_, shown)| optional(shown))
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

/// At `NW_TYPING_STAGE_CHOOSE`, what the window can be remembered by, for the login that
/// is chosen to be the one for it from now on: words to look for in a window's title. A
/// shell offers to remember, shows the words for the user to change, and passes what they
/// made of them to `nw_app_typing_choose`. Null where nothing is remembered: at any other
/// stage, for a browser's window, and in a vault this library does not change.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remember(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.remember))
        })
    }
}

/// The words the login has been remembered for the window by, once it has been. Null
/// until then, and where that was not asked for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remembered(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.remembered))
        })
    }
}

/// Why the login is not remembered for the window, or `NW_PROBLEM_NONE`. Where a login is
/// still being chosen, the words it was to be remembered by were refused, and a shell
/// says so where they were entered. Where the login is there to be typed, the address
/// could not be added to it: it is typed all the same, and a shell says this beside it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remember_problem(
    snapshot: *const NwSnapshot,
) -> NwProblem {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwProblem::None, |snapshot| {
            snapshot
                .view
                .typing
                .as_ref()
                .and_then(|typing| typing.remember_problem.as_ref())
                .map_or(NwProblem::None, |problem| problem_code(problem.code))
        })
    }
}

/// A sentence that says why the login is not remembered. Null where there is no such
/// problem.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_typing_remember_problem_message(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .typing
                .as_ref()
                .map_or(ptr::null(), |typing| optional(&typing.remember_problem))
        })
    }
}
