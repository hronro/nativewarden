//! Snapshot accessors for the currently selected item's detail view.

use std::{ffi::c_char, ptr};

use nw_core::ValueKind;

use super::{
    NwFieldGroup, NwFieldRole, NwItemKind, NwSnapshot, NwUriMatch, NwValueKind, field_group,
    field_role, kind_number, matching_number, moment, optional, read,
};

/// Returns whether the selected item requires a master password reprompt that has not yet been
/// satisfied. Until confirmed, `nw_app_reveal`, `nw_app_totp`, and `nw_app_past_password` return
/// null, and `nw_app_edit_selected` is refused. Shells should call `nw_app_ready_for` before
/// protected actions rather than deciding from this flag alone.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the number of collections containing the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the name of the collection at `index` for the selected item, or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the number of historical passwords stored for the selected item. Retrieve them
/// (newest first) with `nw_app_past_password`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the Unix timestamp (seconds since 1970) when the historical password at `index` was
/// last used, or -1 if unknown or out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Monotonic revision counter that increments whenever the selected item or its fields change.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.detail_revision) }
}

/// Returns whether an item is currently selected.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_has_detail(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.detail.is_some()) }
}

/// Returns the selected item's ID, or null if no item is selected.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the selected item's name, or null if no item is selected.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the selected item's kind.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether the selected item is marked as a favorite.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether the selected item is in the trash (where it can only be restored or
/// permanently deleted).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the folder name of the selected item, or null if unfiled or nothing is selected.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the owning organization's name for the selected item, or null if personal or nothing
/// is selected.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the number of populated fields on the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the semantic role of the field at `index` on the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the user-defined label for a custom field at `index`, an empty string for built-in
/// fields, or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the display value of the field at `index`, or null if concealed or out of range.
/// Concealed values must be fetched on demand with `nw_app_reveal`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the value kind (text, boolean, timestamp, etc.) of the field at `index`, indicating
/// how the shell should format it for display.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether the field at `index` should offer a copy action (fetched via `nw_app_reveal`
/// for concealed fields or `nw_app_totp` for verification codes). False for checkboxes, linked
/// field references, and Send metadata.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns a safe HTTP/HTTPS URL to open in a web browser for the field at `index` (prepending
/// `https://` when no scheme is specified), or null for non-website fields and non-HTTP schemes.
/// Shells should open only URLs returned here, not arbitrary raw URI field values.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the section group heading for the field at `index`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether the field at `index` should be rendered in a monospace font (for example,
/// passwords, keys, card numbers, and concealed fields).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether the field at `index` is concealed until revealed by the user.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the URI match rule for a `NW_FIELD_ROLE_URI` field, or `NW_URI_MATCH_DEFAULT` for
/// other fields.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the website hostname used to fetch an icon for the selected item via `nw_app_icon`,
/// or null if none applies.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the Unix timestamp (seconds since 1970) when the selected item was created, or -1 if
/// unknown.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the Unix timestamp (seconds since 1970) when the selected item was last modified, or
/// -1 if unknown.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the number of files attached to the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns a sanitized default filename for saving the attachment at `index` (stripping any
/// path components from the uploaded name), or null if out of range or no safe filename remains.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the display filename of the attachment at `index`, or null if out of range. For save
/// dialogs, use `nw_snapshot_detail_attachment_save_name` instead.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the encrypted size in bytes of the attachment at `index` (slightly larger than the
/// plaintext file), or -1 if unknown or out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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
