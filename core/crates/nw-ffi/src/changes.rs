//! Changing the vault: what is done to the selected item, and what the editor is told.

use std::ffi::c_char;

use nw_core::SendKind;

use super::{
    NwApp, NwItemKind, addable_role, app_of, guard, kind_of, matching_of, str_from, with_app,
};

/// Marks the selected item as a favourite, or as no longer one.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_set_favorite(app: *const NwApp, favorite: bool) {
    with_app(app, |app| app.set_favorite(favorite));
}

/// Moves the selected item to the trash. An item that asks for the master password again
/// is not moved until it has been given: a shell asks `nw_app_ready_for` with
/// `NW_WANTED_TRASH` first, and one that does not gets a problem and no change.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_trash_selected(app: *const NwApp) {
    with_app(app, |app| app.trash_selected());
}

/// Takes the selected item, which has to be in the trash, back out of it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_restore_selected(app: *const NwApp) {
    with_app(app, |app| app.restore_selected());
}

/// Asks whether to delete the selected item for good: there is no way back. Nothing is done
/// yet: `nw_snapshot_confirm` becomes `NW_CONFIRM_DELETE_ITEM`, or `NW_CONFIRM_DELETE_SEND`
/// for a Send, and a yes to that with `nw_app_answer_confirm` deletes it. Only an item in
/// the trash can be deleted, and a Send; for anything else this is a problem and no
/// question. An item that asks for the master password again is not deleted until it has
/// been given: a shell says `nw_app_ready_for` with `NW_WANTED_DELETE` first, and one that
/// does not gets a problem, no question and no change.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_delete_selected(app: *const NwApp) {
    with_app(app, |app| app.delete_selected());
}

/// Opens the editor on an item that does not exist yet. `kind` is an `NwItemKind` value
/// other than `NW_ITEM_KIND_OTHER`; anything else is ignored.
///
/// The item starts out where the list is looking: in the folder it shows, or as a favourite
/// among the favourites. From the trash, or from among the items of another kind, the list
/// goes back to showing everything. An SSH key item starts with a newly made key.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new_item(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if let Some(kind) = kind_of(kind) {
            app.new_item(kind);
        }
    });
}

/// Opens the editor on the selected item.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_edit_selected(app: *const NwApp) {
    with_app(app, |app| app.edit_selected());
}

/// Starts saving the item being edited. When it has been saved, the editor closes and the
/// item is the selected one. If it cannot be saved, the editor stays open and the snapshot
/// has the problem.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save(app: *const NwApp) {
    with_app(app, |app| app.save());
}

/// Closes the editor. If something was changed in it and not saved, that would be lost, and
/// nothing is done yet: `nw_snapshot_confirm` becomes `NW_CONFIRM_DISCARD_EDITS`, and a yes
/// to that with `nw_app_answer_confirm` closes it. With nothing to lose it closes at once.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_cancel_edit(app: *const NwApp) {
    with_app(app, |app| app.cancel_edit());
}

/// Sets the name of the item being edited.
///
/// # Safety
///
/// `app` must be null or valid; `name` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_name(app: *const NwApp, name: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_name(unsafe { str_from(name) }.unwrap_or_default());
        }
    });
}

/// Sets the value of a field of the item being edited, by the field's position in the draft.
///
/// # Safety
///
/// `app` must be null or valid; `value` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_value(
    app: *const NwApp,
    field: usize,
    value: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_value(field, unsafe { str_from(value) }.unwrap_or_default());
        }
    });
}

/// Sets the name of a custom field of the item being edited. Other fields have no name of
/// their own, and are left alone.
///
/// # Safety
///
/// `app` must be null or valid; `label` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_label(
    app: *const NwApp,
    field: usize,
    label: *const c_char,
) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_label(field, unsafe { str_from(label) }.unwrap_or_default());
        }
    });
}

/// Says whether the value of a custom field of the item being edited is to be concealed.
/// This changes how the field is to be drawn, so the draft's revision goes up.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_concealed(
    app: *const NwApp,
    field: usize,
    concealed: bool,
) {
    with_app(app, |app| app.set_draft_concealed(field, concealed));
}

/// Opens the editor on a Send that does not exist yet. `kind` is `NW_ITEM_KIND_TEXT_SEND`
/// or `NW_ITEM_KIND_FILE_SEND`; anything else is ignored. The list goes to the Sends.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new_send(app: *const NwApp, kind: u32) {
    with_app(app, |app| {
        if kind == NwItemKind::TextSend as u32 {
            app.new_send(SendKind::Text);
        } else if kind == NwItemKind::FileSend as u32 {
            app.new_send(SendKind::File);
        }
    });
}

/// Takes the password off the selected Send, so that its link alone opens it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_remove_send_password(app: *const NwApp) {
    with_app(app, |app| app.remove_send_password());
}

/// Says whether the item being edited is to ask for the master password again before its
/// secrets are shown.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_reprompt(app: *const NwApp, reprompt: bool) {
    with_app(app, |app| app.set_draft_reprompt(reprompt));
}

/// Says how an address of the login being edited is matched. `matching` is an `NwUriMatch`
/// value; anything else is ignored, and so is a field that is not an address.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_matching(app: *const NwApp, field: usize, matching: u32) {
    with_app(app, |app| {
        if let Some(matching) = matching_of(matching) {
            app.set_draft_matching(field, matching);
        }
    });
}

/// Replaces the key of the SSH key item being edited with a newly made one. The draft has to
/// be fetched again afterwards, which `nw_snapshot_draft_revision` says.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_generate_ssh_key(app: *const NwApp) {
    with_app(app, |app| app.generate_draft_ssh_key());
}

/// Adds an empty field to the item being edited, after the last one of its kind. `role` is an
/// `NwFieldRole` value for which `nw_draft_can_add` says yes; anything else is ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_add_field(app: *const NwApp, role: u32) {
    with_app(app, |app| {
        if let Some(role) = addable_role(role) {
            app.add_draft_field(role);
        }
    });
}

/// Takes a field of the item being edited away, if `nw_draft_field_can_remove` says it can
/// go. The fields after it move up by one.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_remove_field(app: *const NwApp, field: usize) {
    with_app(app, |app| app.remove_draft_field(field));
}

/// Puts the item being edited into the folder with this name, which has to be one the draft
/// lists, or into none if `folder` is null.
///
/// # Safety
///
/// `app` must be null or valid; `folder` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_folder(app: *const NwApp, folder: *const c_char) {
    guard((), || {
        // SAFETY: the caller's promises, as stated above.
        if let Some(app) = unsafe { app_of(app) } {
            // SAFETY: as above.
            app.set_draft_folder(unsafe { str_from(folder) });
        }
    });
}

/// Says whether the item being edited is a favourite.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_set_favorite(app: *const NwApp, favorite: bool) {
    with_app(app, |app| app.set_draft_favorite(favorite));
}

/// Replaces the password of the login being edited with a newly generated one. The draft's
/// revision goes up, since the shell did not type it.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft_generate_password(app: *const NwApp) {
    with_app(app, |app| app.generate_draft_password());
}

/// How many seconds a secret may stay on the clipboard after a shell copied it there, or
/// zero if it is to be left. A shell that copies a secret takes it off again after this long,
/// if it is still what is on the clipboard. The number is the user's setting and does not
/// change while the app runs.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_clear_clipboard_seconds(app: *const NwApp) -> u32 {
    guard(0, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.map_or(0, |app| {
            u32::try_from(app.clear_clipboard_secs()).unwrap_or(u32::MAX)
        })
    })
}
