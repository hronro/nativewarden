//! What a snapshot says of the selected item: its detail.

use std::{ffi::c_char, ptr};

use nw_core::ValueKind;

use super::{
    NwFieldGroup, NwFieldRole, NwItemKind, NwSnapshot, NwUriMatch, NwValueKind, field_group,
    field_role, kind_number, matching_number, moment, optional, read,
};

/// Whether the selected item asks for the master password before anything concealed in it
/// is shown, copied or edited, and has not been given it yet. Until it has,
/// `nw_app_reveal`, `nw_app_totp` and `nw_app_past_password` return null for it and
/// `nw_app_edit_selected` is refused. A shell does not work out from this when to ask for
/// the password: it asks `nw_app_ready_for` before it does any of those.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_needs_password(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .is_some_and(|detail| detail.needs_password)
        })
    }
}

/// How many collections the selected item is in.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_collection_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(0, |detail| detail.collections.len())
        })
    }
}

/// The name of one of the collections the selected item is in. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_collection_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.collections.get(index))
                .map_or(ptr::null(), |name| name.as_ptr())
        })
    }
}

/// How many passwords the selected item had before the one it has now. Each is fetched
/// with `nw_app_past_password`, newest first.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_past_password_count(
    snapshot: *const NwSnapshot,
) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .map_or(0, |detail| detail.password_history.len())
        })
    }
}

/// When one of the selected item's earlier passwords was replaced, in seconds since 1970,
/// or -1 if that was not recorded, or out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_past_password_date(
    snapshot: *const NwSnapshot,
    index: usize,
) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.password_history.get(index).copied())
                    .flatten(),
            )
        })
    }
}

/// A number that goes up whenever the selected item or its contents change.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.detail_revision) }
}

/// Whether an item is selected. The accessors below describe it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_has_detail(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.detail.is_some()) }
}

/// The selected item's id, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_id(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| detail.id.as_ptr())
        })
    }
}

/// The selected item's name, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_name(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| detail.name.as_ptr())
        })
    }
}

/// What kind of item is selected.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_kind(snapshot: *const NwSnapshot) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .map_or(NwItemKind::Other, |detail| {
                    kind_number(detail.kind, detail.send)
                })
        })
    }
}

/// Whether the selected item is marked as a favourite.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_favorite(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .is_some_and(|detail| detail.favorite)
        })
    }
}

/// Whether the selected item is in the trash, where it can be restored or deleted and nothing
/// else.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_trashed(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .is_some_and(|detail| detail.trashed)
        })
    }
}

/// The name of the folder the selected item is in, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_folder(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| optional(&detail.folder))
        })
    }
}

/// The name of the organisation that owns the selected item, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_organization(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| optional(&detail.organization))
        })
    }
}

/// How many fields the selected item has. Only fields with a value are counted.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(0, |detail| detail.fields.len())
        })
    }
}

/// What a field of the selected item is.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_role(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwFieldRole {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwFieldRole::Custom, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwFieldRole::Custom, |field| field_role(field.role))
        })
    }
}

/// A custom field's own name. An empty string for the other fields; null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_label(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// A field's value, or null if it is concealed or out of range. A concealed value is
/// fetched with `nw_app_reveal` when the user asks for it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_value(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(ptr::null(), |(_, value)| optional(value))
        })
    }
}

/// What a field's value is: text, a yes or a no, a moment, and so on. A shell goes by this
/// to say the value in its own words, and not by which field it is.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwValueKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwValueKind::Text, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwValueKind::Text, |field| match field.kind {
                    ValueKind::Text => NwValueKind::Text,
                    ValueKind::YesOrNo => NwValueKind::YesOrNo,
                    ValueKind::Moment => NwValueKind::Moment,
                    ValueKind::Count => NwValueKind::Count,
                    ValueKind::Month => NwValueKind::Month,
                    ValueKind::StandsFor => NwValueKind::StandsFor,
                })
        })
    }
}

/// Whether a field is something to copy: a click on it copies its value, which for a
/// concealed one is fetched with `nw_app_reveal` and for a code with `nw_app_totp`. A
/// checkbox is not, nor a field that only stands for another, nor what a Send says about
/// itself.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_copies(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .is_some_and(|field| field.copies)
        })
    }
}

/// What a browser is to open for a field: for an address that is a website's, that address,
/// with `https://` in front if it names no scheme. Null for every other field, and for an
/// address that is not a website's. What an item says its address is, is data, and a
/// system opens whatever some program has registered for: a shell opens what is given
/// here and nothing else.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_opens(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.opens.get(index))
                .map_or(ptr::null(), optional)
        })
    }
}

/// The heading a field of the selected item goes under.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_group(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwFieldGroup {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwFieldGroup::Main, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwFieldGroup::Main, |field| field_group(field.role.group()))
        })
    }
}

/// Whether a field's value reads better with every character as wide as the next: one of a
/// kind that is typed or compared character by character, and any that is concealed. A
/// shell goes by this alone to choose how the value is set.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_fixed_width(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .is_some_and(|field| field.fixed_width())
        })
    }
}

/// Whether a field's value is a secret that stays hidden until the user asks to see it.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_concealed(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .is_some_and(|field| field.concealed)
        })
    }
}

/// How an address is matched: for a field whose role is `NW_FIELD_ROLE_URI`. The default
/// for every other field.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_field_matching(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwUriMatch {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwUriMatch::Default, |snapshot| {
            snapshot
                .view
                .detail
                .as_ref()
                .and_then(|detail| detail.fields.get(index))
                .map_or(NwUriMatch::Default, |field| matching_number(field.matching))
        })
    }
}

/// The host whose icon stands for the selected item, as `nw_snapshot_item_icon` gives for
/// an item in the list. Null if it has none.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_icon(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(ptr::null(), |detail| optional(&detail.icon))
        })
    }
}

/// When the selected item was made, in seconds since 1970, or -1 if that is not known.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_created(snapshot: *const NwSnapshot) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.created),
            )
        })
    }
}

/// When the selected item was last changed, in seconds since 1970, or -1 if that is not
/// known.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_revised(snapshot: *const NwSnapshot) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.revised),
            )
        })
    }
}

/// How many files are attached to the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .detail
                .as_ref()
                .map_or(0, |detail| detail.attachments.len())
        })
    }
}

/// The name to suggest for saving a file attached to the selected item. The name it was
/// attached under was chosen by whoever attached it, and could be a path: this is the part
/// of it that is a file's name and nothing more. Null if out of range or if no such part
/// is left, and a shell then suggests a name of its own.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_save_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.save_names.get(index))
                .map_or(ptr::null(), optional)
        })
    }
}

/// The name of a file attached to the selected item, as it is shown. Null if out of range.
/// The name was chosen by whoever attached the file: to save the file under, a shell
/// suggests `nw_snapshot_detail_attachment_save_name`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .detail
                .as_ref()
                .and_then(|detail| detail.attachments.get(index))
                .map_or(ptr::null(), |name| name.as_ptr())
        })
    }
}

/// The size in bytes of a file attached to the selected item, as it is stored, which is a
/// little more than the file itself. -1 if the server did not say, or out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_attachment_size(
    snapshot: *const NwSnapshot,
    index: usize,
) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            moment(
                snapshot
                    .view
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.attachments.get(index))
                    .and_then(|attachment| attachment.size),
            )
        })
    }
}
