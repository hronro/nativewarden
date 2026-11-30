//! The item being edited: taking a copy of the draft, freeing it, and what a copy says.

use std::{ffi::c_char, ptr};

use nw_core::{Control, DraftField, DraftPart, Makes};
use zeroize::Zeroize;

use super::{
    NwApp, NwControl, NwDraft, NwDraftPart, NwFieldGroup, NwFieldRole, NwItemKind, NwMakes,
    NwUriMatch, SecretText, addable_role, app_of, field_group, field_role, guard, kind_number,
    matching_number, optional, read_draft, text,
};

/// Returns a copy of the item being edited, as it stands, or null if the editor is not open.
/// It holds the item's secrets: the caller reads what it needs and frees it with
/// `nw_draft_free`, promptly.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_draft(app: *const NwApp) -> *mut NwDraft {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(draft) = unsafe { app_of(app) }.and_then(|app| app.draft()) else {
            return ptr::null_mut();
        };
        Box::into_raw(Box::new(NwDraft {
            name: text(&draft.name),
            folder: draft.folder.as_deref().map(text),
            fields: draft
                .fields
                .iter()
                .map(|field| (text(&field.label), SecretText::from(field.value.clone())))
                .collect(),
            choices: draft
                .fields
                .iter()
                .map(|field| field.choices.iter().map(|choice| text(choice)).collect())
                .collect(),
            folders: draft.folders.iter().map(|folder| text(folder)).collect(),
            groups: draft.groups(),
            draft,
        }))
    })
}

/// Frees a draft, and with it every string its accessors returned. Null is ignored. The
/// values in it, which include the item's secrets, are written over first.
///
/// # Safety
///
/// `draft` must be null or a pointer from `nw_app_draft` that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_free(draft: *mut NwDraft) {
    guard((), || {
        if !draft.is_null() {
            // SAFETY: the caller promises the pointer came from `nw_app_draft`.
            let mut draft = unsafe { Box::from_raw(draft) };
            for field in &mut draft.draft.fields {
                field.value.zeroize();
            }
        }
    });
}

/// What kind of item is being edited.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_kind(draft: *const NwDraft) -> NwItemKind {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwItemKind::Other, |draft| {
            kind_number(draft.draft.kind, draft.draft.send)
        })
    }
}

/// The name of the item being edited. Null only if `draft` is null.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_name(draft: *const NwDraft) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, ptr::null(), |draft| draft.name.as_ptr()) }
}

/// The name of the folder the item being edited is in, or null if it is in none.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder(draft: *const NwDraft) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, ptr::null(), |draft| optional(&draft.folder)) }
}

/// Whether the item being edited is a favourite.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_favorite(draft: *const NwDraft) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.favorite) }
}

/// Whether the item being edited asks for the master password again before its secrets are
/// shown.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_reprompt(draft: *const NwDraft) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.reprompt) }
}

/// How many folders there are to choose from.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.folders.len()) }
}

/// The name of one of the folders there are to choose from, or null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_folder_name(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .folders
                .get(index)
                .map_or(ptr::null(), |folder| folder.as_ptr())
        })
    }
}

/// Whether a field of this kind can be added to the item being edited: an address to a
/// login, a custom field to anything. `role` is an `NwFieldRole` value.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_can_add(draft: *const NwDraft, role: u32) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            addable_role(role).is_some_and(|role| draft.draft.can_add(role))
        })
    }
}

/// How many fields the item being edited has. They are in the order to show them, and a
/// field with no value is among them all the same, to be given one.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.fields.len()) }
}

/// What a field of the item being edited is. For `NW_FIELD_ROLE_TOTP` the value is the key
/// that codes are made from, not a code.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_role(draft: *const NwDraft, index: usize) -> NwFieldRole {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldRole::Custom, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwFieldRole::Custom, |field| field_role(field.role))
        })
    }
}

/// A custom field's own name. An empty string for the other fields; null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_label(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .fields
                .get(index)
                .map_or(ptr::null(), |(label, _)| label.as_ptr())
        })
    }
}

/// A field's value as it stands, secret or not. Null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_value(
    draft: *const NwDraft,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .fields
                .get(index)
                .map_or(ptr::null(), |(_, value)| value.as_ptr())
        })
    }
}

/// Whether a field's value is one to conceal while it is typed.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_concealed(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.concealed)
        })
    }
}

/// Whether a field can be taken away again with `nw_app_draft_remove_field`: an address or a
/// custom field. The others can only be emptied.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_can_remove(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, false, |draft| draft.draft.can_remove(index)) }
}

/// How an address of the item being edited is matched: for a field whose role is
/// `NW_FIELD_ROLE_URI`.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_matching(
    draft: *const NwDraft,
    index: usize,
) -> NwUriMatch {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwUriMatch::Default, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwUriMatch::Default, |field| matching_number(field.matching))
        })
    }
}

/// How many things a field of the item being edited can be, for a field that is one of a
/// few: a card's brand, the month it expires in, a person's title. Zero for a field that
/// takes any text. A shell offers these and nothing, and passes the one chosen to
/// `nw_app_draft_set_value`, which ignores anything else.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_choice_count(draft: *const NwDraft, index: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft.choices.get(index).map_or(0, Vec::len)
        })
    }
}

/// One of the things a field of the item being edited can be. Null if out of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_choice(
    draft: *const NwDraft,
    index: usize,
    choice: usize,
) -> *const c_char {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, ptr::null(), |draft| {
            draft
                .choices
                .get(index)
                .and_then(|choices| choices.get(choice))
                .map_or(ptr::null(), |choice| choice.as_ptr())
        })
    }
}

/// Whether a field of the item being edited follows from another and is only shown: the
/// public key and the fingerprint of an SSH key, which follow from the private key.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_fixed(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.fixed)
        })
    }
}

/// How many groups the fields of the item being edited are edited in. A shell shows them in
/// order, each under its heading, and does not work out for itself what goes with what: a
/// group may be there with no field in it yet, for the first one to be added to.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_count(draft: *const NwDraft) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe { read_draft(draft, 0, |draft| draft.groups.len()) }
}

/// The heading of one of those groups.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group(draft: *const NwDraft, group: usize) -> NwFieldGroup {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldGroup::Main, |draft| {
            draft
                .groups
                .get(group)
                .map_or(NwFieldGroup::Main, |found| field_group(found.group))
        })
    }
}

/// How many fields one of those groups has.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_field_count(draft: *const NwDraft, group: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft
                .groups
                .get(group)
                .map_or(0, |found| found.fields.len())
        })
    }
}

/// Where one of the fields of a group is among the fields of the item being edited: the
/// position that the `nw_draft_field_*` functions take. `SIZE_MAX` if there is no such
/// field.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_field(
    draft: *const NwDraft,
    group: usize,
    index: usize,
) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, usize::MAX, |draft| {
            draft
                .groups
                .get(group)
                .and_then(|found| found.fields.get(index))
                .copied()
                .unwrap_or(usize::MAX)
        })
    }
}

/// Whether another field can be added to one of those groups, and its fields taken away
/// again: an address to the websites, a field of the user's own to the custom fields.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_adds(draft: *const NwDraft, group: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .groups
                .get(group)
                .is_some_and(|found| !found.adds.is_empty())
        })
    }
}

/// How many kinds of field can be added to one of those groups.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_add_count(draft: *const NwDraft, group: usize) -> usize {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, 0, |draft| {
            draft.groups.get(group).map_or(0, |found| found.adds.len())
        })
    }
}

/// One of the kinds of field that can be added to one of those groups, in the order to
/// offer them: what `nw_app_draft_add_field` takes. An address for the websites; for the
/// custom fields one of text, one that is a checkbox, and one that stands for another where
/// the item has fields to stand for. A shell offers each of these and nothing else, and
/// does not work out for itself what goes into which group. `NW_FIELD_ROLE_CUSTOM` if out
/// of range.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_group_add(
    draft: *const NwDraft,
    group: usize,
    index: usize,
) -> NwFieldRole {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldRole::Custom, |draft| {
            draft
                .groups
                .get(group)
                .and_then(|found| found.adds.get(index))
                .map_or(NwFieldRole::Custom, |role| field_role(*role))
        })
    }
}

/// What the core can make in place of the value of a field of the item being edited, if
/// anything: a login's password, the key of an SSH key item. A shell offers that beside
/// the field, and goes by this and not by what the field is.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_makes(draft: *const NwDraft, index: usize) -> NwMakes {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwMakes::Nothing, |draft| {
            match draft.draft.fields.get(index).and_then(DraftField::makes) {
                Some(Makes::Password) => NwMakes::Password,
                Some(Makes::SshKey) => NwMakes::SshKey,
                None => NwMakes::Nothing,
            }
        })
    }
}

/// Whether how a field of the item being edited is matched is chosen along with its value,
/// with `nw_app_draft_set_matching`: an address of a login.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_chooses_matching(
    draft: *const NwDraft,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(DraftField::chooses_matching)
        })
    }
}

/// What a field of the item being edited is edited with. A shell makes the control this
/// says, and does not work one out from what the field is.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_control(draft: *const NwDraft, index: usize) -> NwControl {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwControl::Text, |draft| {
            match draft.draft.fields.get(index).map(DraftField::control) {
                Some(Control::Secret) => NwControl::Secret,
                Some(Control::Lines) => NwControl::Lines,
                Some(Control::SecretLines) => NwControl::SecretLines,
                Some(Control::Choice) => NwControl::Choice,
                Some(Control::YesOrNo) => NwControl::YesOrNo,
                Some(Control::File) => NwControl::File,
                Some(Control::Shown) => NwControl::Shown,
                Some(Control::Text) | None => NwControl::Text,
            }
        })
    }
}

/// The heading a field of the item being edited goes under.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_group(draft: *const NwDraft, index: usize) -> NwFieldGroup {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, NwFieldGroup::Main, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .map_or(NwFieldGroup::Main, |field| field_group(field.role.group()))
        })
    }
}

/// Whether a field of the item being edited that is one of a few things has to be one of
/// them. Where it does not, a shell offers nothing as a choice too.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_required(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.required)
        })
    }
}

/// Whether a field of the item being edited has a name of its own, which is edited along
/// with its value: the fields the user added.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_named(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft.draft.fields.get(index).is_some_and(DraftField::named)
        })
    }
}

/// Whether it is for the user to say if a field's value is concealed, with
/// `nw_app_draft_set_concealed`: a custom field that is text, and the text a Send shares.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_conceals(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(DraftField::conceals)
        })
    }
}

/// Whether values like a field's are typed or compared character by character, and so read
/// better with every character as wide as the next.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_field_fixed_width(draft: *const NwDraft, index: usize) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            draft
                .draft
                .fields
                .get(index)
                .is_some_and(|field| field.role.fixed_width())
        })
    }
}

/// Whether what is being edited has something besides its fields: `part` is one of
/// `NwDraftPart`. An item of the vault has all of them, and a Send none. A shell shows a
/// control for each one there is.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_draft_has(draft: *const NwDraft, part: u32) -> bool {
    // SAFETY: the caller promises `draft` is null or valid.
    unsafe {
        read_draft(draft, false, |draft| {
            let part = if part == NwDraftPart::Folder as u32 {
                DraftPart::Folder
            } else if part == NwDraftPart::Favorite as u32 {
                DraftPart::Favorite
            } else if part == NwDraftPart::Reprompt as u32 {
                DraftPart::Reprompt
            } else {
                return false;
            };
            draft.draft.has(part)
        })
    }
}
