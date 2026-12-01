//! Commands. None of these block; each leads to a change of state.

use std::{ffi::c_char, ptr};

use nw_core::{DeviceAnswer, Scope, TwoFactorProvider, Wanted, linked_role};

use super::{
    NwApp, NwDeviceAnswer, NwFieldRole, NwWanted, SecretText, app_of, bytes_from, field_role,
    guard, kind_of, scope_of, setting_of, str_from, with_app,
};

/// Whether a login can be completed with a two-step method: one of `NwTwoFactorProvider`.
/// It can with the ones where a code is typed. The others need a browser or a hardware
/// protocol, and are among what `nw_snapshot_two_factor_provider` lists only for an account
/// that has no method this client can use, so that a shell can say why the login goes no
/// further.
#[unsafe(no_mangle)]
pub extern "C" fn nw_two_factor_can_complete(provider: u32) -> bool {
    TwoFactorProvider::from_wire_id(provider).is_supported()
}

/// Says where a login is to go: the server's address, as far as it has been typed. A shell
/// calls this whenever what is in its field for the address changes, and reads the rest
/// from the snapshot: `nw_snapshot_login_warns_unencrypted` for whether to warn about the
/// address, and `nw_snapshot_login_allows_unencrypted` for its tick.
///
/// # Safety
///
/// `app` must be null or valid; `server` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_login_server(app: *const NwApp, server: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(server)) = (unsafe { app_of(app) }, unsafe { str_from(server) }) {
            app.set_login_server(server);
        }
    });
}

/// Says whether logging in to the address in the form, unencrypted, is meant: the user has
/// been told that the login would cross the network in the clear, and has ticked the box.
/// It is taken only where `nw_snapshot_login_warns_unencrypted` asks for it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_login_allows_unencrypted(app: *const NwApp, allows: bool) {
    with_app(app, |app| app.set_login_allows_unencrypted(allows));
}

/// Starts logging in to the server in the form. The outcome is `NW_SCREEN_UNLOCKED`, a
/// challenge, or a problem.
///
/// A server whose address is plain HTTP and is not this machine is logged in to only if the
/// form holds a yes to that: see `nw_app_set_login_allows_unencrypted`. Otherwise the
/// outcome is a problem.
///
/// # Safety
///
/// `app` must be null or valid; the strings must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_login(
    app: *const NwApp,
    email: *const c_char,
    password: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), email, password) =
            (unsafe { app_of(app) }, unsafe { str_from(email) }, unsafe {
                str_from(password)
            })
        else {
            return;
        };
        app.submit_login(email.unwrap_or_default(), password.unwrap_or_default());
    });
}

/// Chooses the method the code of a two-step login is to come from, by its position among
/// the methods `nw_snapshot_two_factor_provider` lists. What follows from the choice is in
/// the snapshot: `nw_snapshot_login_offers_email_code` and `nw_snapshot_login_takes_code`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_choose_two_factor(app: *const NwApp, method: usize) {
    with_app(app, |app| app.choose_two_factor(method));
}

/// Answers what the login is waiting for with a code: a two-step login, by the method that
/// is chosen, or the verification of a device the server has not seen before.
///
/// # Safety
///
/// `app` must be null or valid; `code` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_code(app: *const NwApp, code: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(code)) = (unsafe { app_of(app) }, unsafe { str_from(code) }) {
            app.answer_code(code);
        }
    });
}

/// Asks the server to email a two-step login code, once the user has chosen email as the method.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_request_email_code(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.request_email_code());
}

/// Abandons a login that is waiting for a code.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_cancel_login(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.cancel_login());
}

/// Starts unlocking the vault with the master password.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_unlock(app: *const NwApp, password: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let (Some(app), Some(password)) = (unsafe { app_of(app) }, unsafe { str_from(password) })
        {
            app.unlock(password);
        }
    });
}

/// Sets the vault up to be unlocked with this device instead of the master password, as
/// with Touch ID on a Mac.
///
/// `secret` is `secret_length` bytes, at least thirty-two, that only the device can
/// produce and only once its owner has proved to be there. The user key is kept on disk,
/// wrapped under a key made from them; the secret itself is kept nowhere, and the shell
/// forgets it once this returns. `handle` is `handle_length` bytes of whatever the shell
/// needs in order to have the same secret made again, kept as they are and handed back by
/// `nw_app_device_unlock_handle`. The vault has to be open, and `password` has to be the
/// master password, which the shell asks for there and then: this decides who can open the
/// vault from now on, and its being open is not proof of who is sitting at it. Checking the
/// password takes as long as unlocking does and is done in the background. Afterwards
/// `nw_snapshot_device_unlock` says that it is set up, or there is a problem:
/// `NW_PROBLEM_WRONG_PASSWORD` if that is what it was.
///
/// # Safety
///
/// `app` must be null or valid; `secret` and `handle` must each be null or point to as many
/// readable bytes as the length next to it says; `password` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_enable_device_unlock(
    app: *const NwApp,
    secret: *const u8,
    secret_length: usize,
    handle: *const u8,
    handle_length: usize,
    password: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), secret, handle, password) = (
            unsafe { app_of(app) },
            unsafe { bytes_from(secret, secret_length) },
            unsafe { bytes_from(handle, handle_length) },
            unsafe { str_from(password) },
        ) else {
            return;
        };
        if let (Some(secret), Some(handle), Some(password)) = (secret, handle, password) {
            app.enable_device_unlock(secret, handle, password);
        }
    });
}

/// Stops the vault from being unlocked with this device, and removes what was kept for it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_disable_device_unlock(app: *const NwApp) {
    with_app(app, |app| app.disable_device_unlock());
}

/// Returns what the shell gave to be kept when unlocking with this device was set up, and
/// stores how many bytes that is in `length`. Null if it is not set up. The caller frees the
/// result with `nw_bytes_free`, passing the same length.
///
/// # Safety
///
/// `app` must be null or valid; `length` must be null or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_device_unlock_handle(
    app: *const NwApp,
    length: *mut usize,
) -> *mut u8 {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        if length.is_null() {
            return ptr::null_mut();
        }
        let Some(handle) = app.device_unlock_handle() else {
            return ptr::null_mut();
        };
        let bytes: Box<[u8]> = handle.into_boxed_slice();
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { *length = bytes.len() };
        Box::into_raw(bytes).cast()
    })
}

/// Unlocks the vault with the secret the device has produced again: the same bytes that
/// were given to `nw_app_enable_device_unlock`. Unlike `nw_app_unlock` there is no key to
/// derive, so this is done when it returns: the screen is the open vault, or there is a
/// problem. A secret that is not the right one opens nothing.
///
/// # Safety
///
/// `app` must be null or valid; `secret` must be null or point to `secret_length` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_unlock_with_device(
    app: *const NwApp,
    secret: *const u8,
    secret_length: usize,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises `secret` is null or points to that many bytes.
        if let Some(secret) = unsafe { bytes_from(secret, secret_length) } {
            app.unlock_with_device(secret);
        }
    });
}

/// Says how it went when the device was asked to vouch for the user, because
/// `nw_snapshot_ssh_question` or `nw_snapshot_asks_device` said to, or because the user
/// asked for it on the lock screen. `answer` is one of `NwDeviceAnswer`. `request` is the
/// request to use an SSH key that the asking was for, the one the user was told the proof
/// is for, or 0 if it was for none. `secret` is what the device gave with a proof, and is
/// not looked at for the other answers. It is what opens a locked vault, and a proof that
/// comes with none opens nothing. With the vault open the device's word is all that was
/// asked for, and a shell whose device vouches for the user without giving a secret may
/// pass null there.
///
/// What the answer comes to is the core's to say, and a shell does nothing more about it. A
/// proof opens the vault if it is locked, as `nw_app_unlock_with_device` does, and is the
/// yes to the request where a proof will do for one. Calling it off is the no to a request
/// it was asked for alone, with the vault open. Where no proof came of it, the question is
/// put in words once the vault is open, which `nw_snapshot_ssh_question` then says.
///
/// # Safety
///
/// `app` must be null or valid; `secret` must be null or point to `secret_length` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_device_answered(
    app: *const NwApp,
    request: u64,
    answer: u32,
    secret: *const u8,
    secret_length: usize,
) {
    with_app(app, |app| {
        let about = (request != 0).then_some(request);
        let answer = if answer == NwDeviceAnswer::Proved as u32 {
            // SAFETY: the caller promises `secret` is null or points to that many bytes.
            // A proof with nothing to show for it opens nothing, which the core sees to.
            DeviceAnswer::Proved(unsafe { bytes_from(secret, secret_length) }.unwrap_or_default())
        } else if answer == NwDeviceAnswer::Declined as u32 {
            DeviceAnswer::Declined
        } else if answer == NwDeviceAnswer::Failed as u32 {
            DeviceAnswer::Failed
        } else if answer == NwDeviceAnswer::Unavailable as u32 {
            DeviceAnswer::Unavailable
        } else {
            return;
        };
        app.device_answered(about, answer);
    });
}

/// Returns what was handed over for the clipboard since `nw_snapshot_clipboard_asked` last
/// went up, which the core then keeps no longer. A shell puts it on the clipboard as it puts
/// its own secrets there: marked as one, taken off again after a while, and kept to this
/// machine. Null if nothing is waiting. The caller frees the result with `nw_string_free`,
/// promptly.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_for_clipboard(app: *const NwApp) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        match unsafe { app_of(app) }.and_then(|app| app.take_for_clipboard()) {
            Some(secret) => SecretText::from(String::clone(&secret)).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Locks the vault.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_lock(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.lock());
}

/// Says that the machine has been left: it is going to sleep, its screen was locked, or the
/// person's session was switched away from. A shell calls this whenever it sees one of
/// those, and decides nothing itself: the core locks the vault if
/// `NW_SETTING_LOCK_WHEN_AWAY` says to.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_note_away(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.note_away());
}

/// Says that the user has come to the app: its window came to the front, or was in front
/// when it was first shown. A shell calls this whenever it sees that, and decides nothing
/// itself. Whether it is a reason to ask the device to open the vault is the core's to
/// say, and it says so with `nw_snapshot_asks_device`. Locking the vault is not coming to
/// the app: whoever locked it is still there and meant to.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_note_present(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.note_present());
}

/// Asks whether to log out, which removes the account's data from this machine. Nothing is
/// done yet: `nw_snapshot_confirm` becomes `NW_CONFIRM_LOG_OUT`, and a yes to that with
/// `nw_app_answer_confirm` is what logs out.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_logout(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.logout());
}

/// Answers what `nw_snapshot_confirm` says the core is asking about. Yes does it; no leaves
/// everything as it is. Either way the question is over. This is the only way any of those
/// things is done, so a shell that does not ask cannot lose anything. A yes when nothing is
/// being asked about is a problem; a no then is nothing, since a question can go away by
/// itself while a shell is still showing it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_confirm(app: *const NwApp, yes: bool) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.answer_confirm(yes));
}

/// Says that the user has been told what `nw_snapshot_notice` had for them. It then goes
/// back to `NW_NOTICE_NONE`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_dismiss_notice(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.dismiss_notice());
}

/// Starts downloading the vault again.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_sync(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    with_app(app, |app| app.sync());
}

/// Filters the item list to what contains `text` in its name, username or address. Null or an
/// empty string shows everything.
///
/// # Safety
///
/// `app` must be null or valid; `text` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_search(app: *const NwApp, text: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_search(unsafe { str_from(text) }.unwrap_or_default());
        }
    });
}

/// Selects the item to show in detail, by id. Null selects none.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_select(app: *const NwApp, item_id: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.select(unsafe { str_from(item_id) });
        }
    });
}

/// Chooses which of the vault's items the list shows. `scope` is one of the `NwScope`
/// values that need nothing said next to them: everything, the favourites, the trash, or
/// what is in no folder. Anything else is ignored, and so is the call while the editor is
/// open. Nothing stays selected that is not in the scope.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope(app: *const NwApp, scope: u32) {
    with_app(app, |app| {
        if let Some(scope) = scope_of(scope) {
            app.set_scope(scope);
        }
    });
}

/// Makes the list show the items of one kind. `kind` is an `NwItemKind` value other than
/// `NW_ITEM_KIND_OTHER`; anything else is ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_kind(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if let Some(kind) = kind_of(kind) {
            app.set_scope(Scope::Kind(kind));
        }
    });
}

/// Makes the list show the items in the folder with this name. If there is no such folder
/// the list goes back to showing everything.
///
/// # Safety
///
/// `app` must be null or valid; `folder` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_folder(app: *const NwApp, folder: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `folder` is null or NUL-terminated.
        if let Some(folder) = unsafe { str_from(folder) } {
            app.set_scope(Scope::Folder(folder.to_owned()));
        }
    });
}

/// Makes the list show the items in the collection with this id, which is what
/// `nw_snapshot_place_collection` gives. If there is no such collection the list goes back
/// to showing everything.
///
/// # Safety
///
/// `app` must be null or valid; `collection` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_scope_collection(app: *const NwApp, collection: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `collection` is null or NUL-terminated.
        if let Some(collection) = unsafe { str_from(collection) } {
            app.set_scope(Scope::Collection(collection.to_owned()));
        }
    });
}

/// Looks in one of the places the snapshot lists, by its position among them: what choosing
/// one in a sidebar does. Ignored while the editor is open.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_choose_place(app: *const NwApp, place: usize) {
    with_app(app, |app| app.choose_place(place));
}

/// Whether the app keeps its window to itself as it starts, to be found by its icon.
///
/// A shell asks this once, as it starts, and says whether it was its user who started it:
/// `false` when the system did as the user logged in to the machine, or when a part of the
/// app that runs elsewhere did. An app that nobody asked for shows no window, if it keeps
/// an icon to be found by (`NW_SETTING_STATUS_ICON`). `false` for no app.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_starts_quietly(app: *const NwApp, by_the_user: bool) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.starts_quietly(by_the_user))
    })
}

/// What a setting is. `setting` is an `NwSetting` value; anything else gives zero.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting(app: *const NwApp, setting: u32) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .map_or(0, |(app, setting)| app.setting(setting).0)
    })
}

/// How many values a shell offers for a setting: the usual ones, in the order to offer
/// them, and whatever it is set to if that is none of them.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting_choice_count(app: *const NwApp, setting: u32) -> usize {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .map_or(0, |(app, setting)| app.setting(setting).1.len())
    })
}

/// One of the values a shell offers for a setting. Zero if out of range, which is also a
/// value: ask `nw_app_setting_choice_count` first.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_setting_choice(
    app: *const NwApp,
    setting: u32,
    index: usize,
) -> u64 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        let app = unsafe { app_of(app) };
        app.zip(setting_of(setting))
            .and_then(|(app, setting)| app.setting(setting).1.get(index).copied())
            .unwrap_or(0)
    })
}

/// Changes a setting, at once and for good: it is written to `settings.json`, and
/// `nw_snapshot_settings_revision` goes up. `setting` is an `NwSetting` value; anything else
/// is ignored. If it cannot be written, that is a problem.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_setting(app: *const NwApp, setting: u32, value: u64) {
    with_app(app, |app| {
        if let Some(setting) = setting_of(setting) {
            app.set_setting(setting, value);
        }
    });
}

/// What a shell says is wanted, as the core has it. Nothing for a number that stands for
/// nothing a shell can want.
fn wanted_of(wanted: u32, index: usize) -> Option<Wanted> {
    Some(match wanted {
        wanted if wanted == NwWanted::ShowField as u32 => Wanted::ShowField(index),
        wanted if wanted == NwWanted::CopyField as u32 => Wanted::CopyField(index),
        wanted if wanted == NwWanted::ShowPastPassword as u32 => Wanted::ShowPastPassword(index),
        wanted if wanted == NwWanted::CopyPastPassword as u32 => Wanted::CopyPastPassword(index),
        wanted if wanted == NwWanted::SaveAttachment as u32 => Wanted::SaveAttachment(index),
        wanted if wanted == NwWanted::RemoveAttachment as u32 => Wanted::RemoveAttachment(index),
        wanted if wanted == NwWanted::Editor as u32 => Wanted::Editor,
        wanted if wanted == NwWanted::Trash as u32 => Wanted::Trash,
        wanted if wanted == NwWanted::Delete as u32 => Wanted::Delete,
        _ => return None,
    })
}

/// Says that something is wanted of the selected item, one of `NwWanted`, and returns
/// whether it can be had now. `index` is the position of the field, the past password or
/// the file among the item's, where one of those is what is wanted, and is not looked at
/// otherwise.
///
/// A shell says this before it shows, copies or saves anything of an item, whatever it is,
/// and before it edits the item, moves it to the trash or deletes it: which of those an
/// item keeps back, the core says. True means the shell does it now. False means that the
/// item asks for the master password first. The core then asks for it, which the snapshot
/// shows with `nw_snapshot_password_ask`, and remembers what was wanted: once the password
/// has been given, `nw_app_take_granted` hands it back for the shell to do. If the ask ends
/// any other way, what was wanted is forgotten. A shell keeps nothing of it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ready_for(app: *const NwApp, wanted: u32, index: usize) -> bool {
    guard(false, || {
        let Some(wanted) = wanted_of(wanted, index) else {
            return false;
        };
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.is_some_and(|app| app.ready_for(wanted))
    })
}

/// Hands back what was wanted of the selected item when the master password was asked for,
/// now that it has been given: what it was in `wanted`, and in `index` the position that
/// went with it, or zero. Returns false, and stores nothing, when there is nothing to do.
///
/// A shell calls this after every change it is told of, and does what it is handed. It is
/// handed back once, and only while the item it was wanted of is still the one selected.
///
/// # Safety
///
/// `app` must be null or valid; `wanted` and `index` must each be null or point to
/// somewhere that can be written to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_take_granted(
    app: *const NwApp,
    wanted: *mut NwWanted,
    index: *mut usize,
) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(granted) = unsafe { app_of(app) }.and_then(|app| app.take_granted()) else {
            return false;
        };
        let (what, position) = match granted {
            Wanted::ShowField(position) => (NwWanted::ShowField, position),
            Wanted::CopyField(position) => (NwWanted::CopyField, position),
            Wanted::ShowPastPassword(position) => (NwWanted::ShowPastPassword, position),
            Wanted::CopyPastPassword(position) => (NwWanted::CopyPastPassword, position),
            Wanted::SaveAttachment(position) => (NwWanted::SaveAttachment, position),
            Wanted::RemoveAttachment(position) => (NwWanted::RemoveAttachment, position),
            Wanted::Editor => (NwWanted::Editor, 0),
            Wanted::Trash => (NwWanted::Trash, 0),
            Wanted::Delete => (NwWanted::Delete, 0),
        };
        // SAFETY: the caller promises each is null or writable.
        unsafe {
            if let Some(wanted) = wanted.as_mut() {
                *wanted = what;
            }
            if let Some(index) = index.as_mut() {
                *index = position;
            }
        }
        true
    })
}

/// Checks the master password that the user gave when `nw_snapshot_password_ask` said to ask
/// for it. The activity is `NW_ACTIVITY_VERIFYING` while it is checked, which takes as long
/// as unlocking, and the ask is `NW_PASSWORD_ASK_CHECKING`. Right, the ask is over and the
/// item no longer needs the password, until another is selected or the vault is locked.
/// Wrong, the ask is `NW_PASSWORD_ASK_WRONG`, and that is not a problem.
///
/// # Safety
///
/// `app` must be null or valid; `password` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_confirm_password(app: *const NwApp, password: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `password` is null or NUL-terminated.
        if let Some(password) = unsafe { str_from(password) } {
            app.confirm_password(password);
        }
    });
}

/// Ends the asking for the master password without one: the user would not give it. What
/// was wanted of the item is not had.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_decline_password(app: *const NwApp) {
    with_app(app, |app| app.decline_password());
}

/// Returns one of the passwords an item had before, by its position among them. Null if
/// there is no such item or password, the vault is locked, or the item still needs the
/// master password. The caller frees the result with `nw_string_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_past_password(
    app: *const NwApp,
    item_id: *const c_char,
    index: usize,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        match app.past_password(item_id, index) {
            Ok(password) => SecretText::from(password).into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Which of an item's own fields a custom field stands for, when its role is
/// `NW_FIELD_ROLE_CUSTOM_LINKED`: its value, and each of its choices where it is edited, is
/// a number, and this is the field with that number. `NW_FIELD_ROLE_CUSTOM` for a number
/// this library has no field for.
#[unsafe(no_mangle)]
pub extern "C" fn nw_linked_field_role(linked_id: u32) -> NwFieldRole {
    guard(NwFieldRole::Custom, || {
        linked_role(linked_id).map_or(NwFieldRole::Custom, field_role)
    })
}

/// Makes a folder with this name. A name that another folder has is refused, with a problem.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_create_folder(app: *const NwApp, name: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `name` is null or NUL-terminated.
        if let Some(name) = unsafe { str_from(name) } {
            app.create_folder(name);
        }
    });
}

/// Gives the folder called `name` another name. A list that was showing the folder goes on
/// showing it.
///
/// # Safety
///
/// `app` must be null or valid; `name` and `new_name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_rename_folder(
    app: *const NwApp,
    name: *const c_char,
    new_name: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises both are null or NUL-terminated.
        if let (Some(name), Some(new_name)) =
            (unsafe { str_from(name) }, unsafe { str_from(new_name) })
        {
            app.rename_folder(name, new_name);
        }
    });
}

/// Asks whether to delete the folder called `name`. Nothing is done yet:
/// `nw_snapshot_confirm` becomes `NW_CONFIRM_DELETE_FOLDER`, and a yes to that with
/// `nw_app_answer_confirm` deletes it. What was in it stays in the vault, in no folder.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_delete_folder(app: *const NwApp, name: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `name` is null or NUL-terminated.
        if let Some(name) = unsafe { str_from(name) } {
            app.delete_folder(name);
        }
    });
}

/// Fetches one of the selected item's attached files, by its position among them, decrypts
/// it and writes it to the file at `path`, replacing what is there: the shell has asked the
/// user where to put it. While it is being fetched the activity is
/// `NW_ACTIVITY_DOWNLOADING`; a failure is a problem.
///
/// # Safety
///
/// `app` must be null or valid; `path` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save_attachment(
    app: *const NwApp,
    attachment: usize,
    path: *const c_char,
) {
    with_app(app, |app| {
        // SAFETY: the caller promises `path` is null or NUL-terminated.
        if let Some(path) = unsafe { str_from(path) } {
            app.save_attachment(attachment, std::path::Path::new(path));
        }
    });
}

/// Attaches the file at `path`, which has to be its full path, to the selected item, under
/// the file's own name. The file is encrypted before any of it leaves. While it is on its
/// way the activity is `NW_ACTIVITY_SAVING`; afterwards the item's detail lists it, or there
/// is a problem.
///
/// # Safety
///
/// `app` must be null or valid; `path` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_attach_file(app: *const NwApp, path: *const c_char) {
    with_app(app, |app| {
        // SAFETY: the caller promises `path` is null or NUL-terminated.
        if let Some(path) = unsafe { str_from(path) } {
            app.attach_file(std::path::Path::new(path));
        }
    });
}

/// Asks whether to take one of the selected item's attached files off it, for good, by its
/// position among them. Nothing is done yet: `nw_snapshot_confirm` becomes
/// `NW_CONFIRM_REMOVE_ATTACHMENT`, and a yes to that with `nw_app_answer_confirm` takes the
/// file off; the activity is `NW_ACTIVITY_SAVING` meanwhile, and a failure is a problem.
/// Before this a shell says `nw_app_ready_for` with `NW_WANTED_REMOVE_ATTACHMENT`: nothing
/// is taken off an item that asks for the master password again until it has been given,
/// and without it this is a problem and no question.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_remove_attachment(app: *const NwApp, attachment: usize) {
    with_app(app, |app| app.remove_attachment(attachment));
}

/// Returns the icon of a website, by the host that `nw_snapshot_item_icon` or
/// `nw_snapshot_detail_icon` named, as the bytes of an image file: a PNG, an ICO, or another
/// format a toolkit reads. Stores how many bytes there are in `length`.
///
/// This never waits. Null means there is no icon, or none yet: what is not known is found
/// out in the background, and if an icon turns up, `nw_snapshot_icons_revision` goes up and
/// the shell asks again for the ones it is showing. The caller frees the result with
/// `nw_bytes_free`, passing the same length.
///
/// # Safety
///
/// `app` must be null or valid; `host` must be null or NUL-terminated; `length` must be null
/// or point to writable storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_icon(
    app: *const NwApp,
    host: *const c_char,
    length: *mut usize,
) -> *mut u8 {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(host)) = (unsafe { app_of(app) }, unsafe { str_from(host) }) else {
            return ptr::null_mut();
        };
        if length.is_null() {
            return ptr::null_mut();
        }
        let Some(icon) = app.icon(host).filter(|icon| !icon.is_empty()) else {
            return ptr::null_mut();
        };
        let bytes: Box<[u8]> = icon.as_slice().into();
        // SAFETY: the caller promises `length` is writable, and it is not null.
        unsafe { *length = bytes.len() };
        Box::into_raw(bytes).cast()
    })
}

/// Frees bytes that this library returned, such as an icon. `length` is the length that was
/// returned with them. Null is ignored.
///
/// # Safety
///
/// `bytes` must be null or a pointer from this library that has not been freed, and `length`
/// the length it came with.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_bytes_free(bytes: *mut u8, length: usize) {
    guard((), || {
        if !bytes.is_null() {
            // SAFETY: the caller promises the pointer and the length came from here.
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(bytes, length)) });
        }
    });
}
