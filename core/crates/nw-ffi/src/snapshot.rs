//! Snapshots: taking one, freeing it, and what one says of the state as a whole, of the
//! places and of the list. What it says of the selected item is in `detail`, and of a
//! request to use an SSH key in `ssh`.

use std::{ffi::c_char, ptr};

use nw_core::{
    Activity, Challenge, Confirm, Editing, Emptiness, Notice, PlaceSection, Screen, StatusLine,
    TwoFactorProvider,
};

use super::{
    DetailText, NwActivity, NwApp, NwChallenge, NwConfirm, NwEditing, NwEmptiness, NwItemKind,
    NwNotice, NwPasswordAsk, NwPlaceSection, NwProblem, NwScope, NwScreen, NwSnapshot,
    NwStatusLine, NwTwoFactorProvider, PlaceText, RowText, SshRequestText, app_of, collection_of,
    command_of, folder_of, guard, kind_number, optional, problem_code, read, scope_kind,
    scope_number, text, typing::TypingText,
};

/// Takes a snapshot of the current state. The caller frees it with `nw_snapshot_free`.
/// Returns null only if `app` is null.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_snapshot(app: *const NwApp) -> *mut NwSnapshot {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        let view = app.view();
        let snapshot = NwSnapshot {
            email: view.account.as_ref().map(|account| text(&account.email)),
            server: view.account.as_ref().map(|account| text(&account.server)),
            problem: view.problem.as_ref().map(|problem| text(&problem.message)),
            login_server: text(&view.login.server),
            search: text(&view.search),
            scope_folder: folder_of(&view.scope),
            scope_collection: collection_of(&view.scope),
            places: view
                .places
                .iter()
                .map(|place| PlaceText {
                    folder: folder_of(&place.scope),
                    collection: collection_of(&place.scope),
                    name: collection_of(&place.scope).map(|_| text(&place.name)),
                })
                .collect(),
            items: view
                .items
                .iter()
                .map(|row| RowText {
                    id: text(&row.id),
                    name: text(&row.name),
                    subtitle: text(&row.subtitle),
                    icon: row.icon.as_deref().map(text),
                })
                .collect(),
            detail: view.detail.as_ref().map(|detail| DetailText {
                id: text(&detail.id),
                name: text(&detail.name),
                folder: detail.folder.as_deref().map(text),
                organization: detail.organization.as_deref().map(text),
                icon: detail.icon.as_deref().map(text),
                fields: detail
                    .fields
                    .iter()
                    .map(|field| (text(&field.label), field.value.as_deref().map(text)))
                    .collect(),
                opens: detail
                    .fields
                    .iter()
                    .map(|field| field.opens.as_deref().map(text))
                    .collect(),
                attachments: detail
                    .attachments
                    .iter()
                    .map(|attachment| text(&attachment.file_name))
                    .collect(),
                save_names: detail
                    .attachments
                    .iter()
                    .map(|attachment| nw_core::save_name(&attachment.file_name).map(text))
                    .collect(),
                collections: detail.collections.iter().map(|name| text(name)).collect(),
            }),
            ssh_request: view.ssh_request.as_ref().map(|request| SshRequestText {
                item_id: text(&request.item_id),
                key_name: text(&request.key_name),
                fingerprint: text(&request.fingerprint),
                use_detail: request.purpose_detail().map(text),
                process: request.peer.process.as_deref().map(text),
                parent: request.peer.starter().map(text),
            }),
            typing: view.typing.as_ref().map(|typing| TypingText {
                window: text(&typing.window),
                search: text(&typing.search),
                login: typing.login.as_deref().map(text),
                remember: typing.remember.as_deref().map(text),
                remembered: typing.remembered.as_deref().map(text),
                remember_problem: typing
                    .remember_problem
                    .as_ref()
                    .map(|problem| text(&problem.message)),
                fields: typing
                    .fields
                    .iter()
                    .map(|field| (text(&field.label), field.shown.as_deref().map(text)))
                    .collect(),
                logins: typing
                    .logins
                    .iter()
                    .map(|login| {
                        (
                            text(&login.id),
                            text(&login.name),
                            text(login.username.as_deref().unwrap_or_default()),
                        )
                    })
                    .collect(),
            }),
            password_ask_item: view.password_ask.as_ref().map(|ask| text(&ask.item_name)),
            confirm_subject: view.confirm.as_ref().map(|asked| text(&asked.subject)),
            view,
        };
        Box::into_raw(Box::new(snapshot))
    })
}

/// Frees a snapshot, and with it every string its accessors returned. Null is ignored.
///
/// # Safety
///
/// `snapshot` must be null or a pointer from `nw_app_snapshot` that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_free(snapshot: *mut NwSnapshot) {
    guard((), || {
        if !snapshot.is_null() {
            // SAFETY: the caller promises the pointer came from `nw_app_snapshot`.
            drop(unsafe { Box::from_raw(snapshot) });
        }
    });
}

/// A number that goes up whenever anything in the state changes.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.revision) }
}

/// Which screen to show.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_screen(snapshot: *const NwSnapshot) -> NwScreen {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScreen::LoggedOut, |snapshot| {
            match snapshot.view.screen {
                Screen::LoggedOut => NwScreen::LoggedOut,
                Screen::Locked => NwScreen::Locked,
                Screen::Unlocked => NwScreen::Unlocked,
            }
        })
    }
}

/// What the app is busy with.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_activity(snapshot: *const NwSnapshot) -> NwActivity {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwActivity::Idle, |snapshot| {
            match snapshot.view.activity {
                Activity::Idle => NwActivity::Idle,
                Activity::LoggingIn => NwActivity::LoggingIn,
                Activity::Unlocking => NwActivity::Unlocking,
                Activity::Syncing => NwActivity::Syncing,
                Activity::Saving => NwActivity::Saving,
                Activity::Downloading => NwActivity::Downloading,
                Activity::Verifying => NwActivity::Verifying,
            }
        })
    }
}

/// Why the last command failed, or `NW_PROBLEM_NONE`. It lasts until the next command.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem(snapshot: *const NwSnapshot) -> NwProblem {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwProblem::None, |snapshot| {
            snapshot
                .view
                .problem
                .as_ref()
                .map_or(NwProblem::None, |problem| problem_code(problem.code))
        })
    }
}

/// A sentence describing the problem, or null if there is none.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem_message(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.problem)
        })
    }
}

/// What the core has to add to the kind of problem, where it says more than the kind does:
/// what the server answered, which address made no sense. A shell has its own sentence for
/// each kind and shows this under it. Null if there is no problem, or it is of a kind that
/// is its own explanation.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem_detail(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            let says_more = snapshot
                .view
                .problem
                .as_ref()
                .is_some_and(|problem| problem.detail().is_some());
            if says_more {
                optional(&snapshot.problem)
            } else {
                ptr::null()
            }
        })
    }
}

/// Which of the things there are to say about the vault as a whole goes in the one line a
/// shell has for that. The shell has the words; which it is to say, it reads here.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_status(snapshot: *const NwSnapshot) -> NwStatusLine {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwStatusLine::Nothing, |snapshot| {
            match snapshot.view.status {
                StatusLine::Nothing => NwStatusLine::Nothing,
                StatusLine::Busy => NwStatusLine::Busy,
                StatusLine::Problem => NwStatusLine::Problem,
                StatusLine::Synced => NwStatusLine::Synced,
            }
        })
    }
}

/// What the server wants before it completes the login under way.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_challenge(snapshot: *const NwSnapshot) -> NwChallenge {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwChallenge::None, |snapshot| {
            match &snapshot.view.challenge {
                None => NwChallenge::None,
                Some(Challenge::TwoFactor(_)) => NwChallenge::TwoFactor,
                Some(Challenge::DeviceVerification) => NwChallenge::DeviceVerification,
            }
        })
    }
}

/// How many two-step login methods the account offers, when that is the challenge.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| providers(snapshot).len()) }
}

/// One of the two-step login methods the account offers.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_provider(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwTwoFactorProvider {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwTwoFactorProvider::Other, |snapshot| {
            providers(snapshot)
                .get(index)
                .map_or(NwTwoFactorProvider::Other, |provider| match provider {
                    TwoFactorProvider::Authenticator => NwTwoFactorProvider::Authenticator,
                    TwoFactorProvider::Email => NwTwoFactorProvider::Email,
                    TwoFactorProvider::Duo => NwTwoFactorProvider::Duo,
                    TwoFactorProvider::Yubikey => NwTwoFactorProvider::Yubikey,
                    TwoFactorProvider::OrganizationDuo => NwTwoFactorProvider::OrganizationDuo,
                    TwoFactorProvider::WebAuthn => NwTwoFactorProvider::WebAuthn,
                    TwoFactorProvider::Other(_) => NwTwoFactorProvider::Other,
                })
        })
    }
}

/// The method the code of a two-step login is to come from, as its position among the
/// methods `nw_snapshot_two_factor_provider` lists. It is the first until
/// `nw_app_choose_two_factor` chooses another. Zero where no such login is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_chosen(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.login.chosen_method.unwrap_or(0)
        })
    }
}

/// Whether there is more than one two-step method, and so something to choose. A shell
/// shows its list of the methods only then.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_offers_methods(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.offers_methods
        })
    }
}

/// Whether to offer to have a code sent by email, which `nw_app_request_email_code` does:
/// the method that is chosen is that one.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_offers_email_code(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.offers_email_code
        })
    }
}

/// Whether a code can be entered and sent with `nw_app_answer_code`: a login is waiting for
/// one, and by a method this client can finish a login with. Where a login waits and this
/// is false, the method that is chosen is one to say of that it is not supported.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_takes_code(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.login.takes_code) }
}

/// The server's address as the login form holds it: what `nw_app_set_login_server` last
/// said, and before anything was said the address of Bitwarden's own service. A shell puts
/// it in its field for the address when it makes the form.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_server(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot.login_server.as_ptr()
        })
    }
}

/// Whether to warn that a login to the address in the form would cross the network
/// unencrypted, and to offer to have it done all the same: the address is plain HTTP and
/// names another machine. Not while a login waits for a code.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_warns_unencrypted(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.warns_unencrypted
        })
    }
}

/// Whether the user has said that the unencrypted login is meant, with
/// `nw_app_set_login_allows_unencrypted`. A shell shows its tick as this says, and does not
/// keep it itself: the yes is taken back when the address changes and when a login comes
/// to wait for its code.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_allows_unencrypted(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.allows_unencrypted
        })
    }
}

/// The email address of the account that is logged in, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_email(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| optional(&snapshot.email)) }
}

/// The server of the account that is logged in, or null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_server(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| optional(&snapshot.server)) }
}

/// When the vault was last downloaded, in seconds since 1970, or -1 if never.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_last_sync(snapshot: *const NwSnapshot) -> i64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, -1, |snapshot| {
            snapshot
                .view
                .last_sync
                .and_then(|when| i64::try_from(when).ok())
                .unwrap_or(-1)
        })
    }
}

/// The text the item list is filtered by. Never null.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_search(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| snapshot.search.as_ptr()) }
}

/// Which of the vault's items the list shows. For `NW_SCOPE_KIND` the kind is
/// `nw_snapshot_scope_kind`, and for `NW_SCOPE_FOLDER` the folder is
/// `nw_snapshot_scope_folder`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope(snapshot: *const NwSnapshot) -> NwScope {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScope::All, |snapshot| {
            scope_number(&snapshot.view.scope)
        })
    }
}

/// The kind of item the list shows, when the scope is `NW_SCOPE_KIND`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_kind(snapshot: *const NwSnapshot) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            scope_kind(&snapshot.view.scope)
        })
    }
}

/// The name of the folder the list shows, when the scope is `NW_SCOPE_FOLDER`. Null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_folder(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.scope_folder)
        })
    }
}

/// A number that goes up whenever the places change: which there are, or how many items one
/// has. A shell can leave its sidebar alone while this stays the same.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_places_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.places_revision) }
}

/// How many places there are to look in, for a sidebar: everything and the favourites, each
/// kind of item, each folder and what is in none, and the trash, in that order. None while
/// the vault is not open.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.places.len()) }
}

/// Which of the places the list is showing, by its position among them: the one a sidebar
/// marks. `nw_snapshot_place_count` if it is none of them.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_current(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.place.unwrap_or(snapshot.view.places.len())
        })
    }
}

/// What choosing a place shows, for a shell that has a word or a picture for it. Which
/// place is the one being shown is `nw_snapshot_place_current`, and a place is chosen with
/// `nw_app_choose_place`: a shell compares nothing itself.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_scope(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwScope {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScope::All, |snapshot| {
            snapshot
                .view
                .places
                .get(index)
                .map_or(NwScope::All, |place| scope_number(&place.scope))
        })
    }
}

/// The part of the list of places that a place is in. Places of one part follow one
/// another, and a shell puts a heading of its own over each part that wants one.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_section(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwPlaceSection {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(
            snapshot,
            NwPlaceSection::Everything,
            |snapshot| match snapshot
                .view
                .places
                .get(index)
                .map(|place| place.scope.section())
            {
                Some(PlaceSection::Kinds) => NwPlaceSection::Kinds,
                Some(PlaceSection::Folders) => NwPlaceSection::Folders,
                Some(PlaceSection::Collections) => NwPlaceSection::Collections,
                Some(PlaceSection::Apart) => NwPlaceSection::Apart,
                Some(PlaceSection::Everything) | None => NwPlaceSection::Everything,
            },
        )
    }
}

/// The kind of item a place shows, if its scope is `NW_SCOPE_KIND`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            snapshot
                .view
                .places
                .get(index)
                .map_or(NwItemKind::Other, |place| scope_kind(&place.scope))
        })
    }
}

/// The name of the folder a place is, if its scope is `NW_SCOPE_FOLDER`. Null otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_folder(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .places
                .get(index)
                .map_or(ptr::null(), |place| optional(&place.folder))
        })
    }
}

/// The id of the collection a place is, if its scope is `NW_SCOPE_COLLECTION`: what
/// `nw_app_set_scope_collection` takes. Null otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_collection(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .places
                .get(index)
                .map_or(ptr::null(), |place| optional(&place.collection))
        })
    }
}

/// The name of the collection a place is. Null for any other place, which a shell names
/// itself. Two organisations can each have a collection of the same name, which is why one
/// is chosen by its id. A `/` in a name nests the collection under another, by convention.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .places
                .get(index)
                .map_or(ptr::null(), |place| optional(&place.name))
        })
    }
}

/// The id of the collection the list shows, when the scope is `NW_SCOPE_COLLECTION`. Null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_collection(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.scope_collection)
        })
    }
}

/// Whether the account's vault can be unlocked with this device instead of the master
/// password. A shell that finds this set offers it where it asks for the master password,
/// if the device is able to just now: the shell knows that, and this library does not.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_device_unlock(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.device_unlock) }
}

/// Whether a shell that can have the device vouch for the user is to ask it now, without
/// the user having said so: they have come to the app, which the shell said with
/// `nw_app_note_present`, the vault is locked and can be unlocked with the device, and the
/// device has not been asked since the vault was locked. The shell asks as it does when
/// its own button for that is pressed, and says how it went with `nw_app_device_answered`
/// whichever way it went, which ends this. Where the device cannot be asked at all just
/// now, the shell says that, and this comes again when the user next comes to the app.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_asks_device(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.asks_device) }
}

/// How often something that cannot do it itself has asked for the vault to be unlocked with
/// the device: what fills logins in, which is a client of this app and holds no keys. A
/// shell that sees this go up while the vault is locked, and that can have the device prove
/// its owner is there, does so as it does on its own lock screen, and unlocks the vault
/// with `nw_app_unlock_with_device`. It need not show a window for it.
///
/// # Safety
///
/// `snapshot` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_device_unlock_asked(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.device_unlock_asked) }
}

/// How often something has handed over a secret for the clipboard: what fills logins in,
/// with the code that goes with a password it filled. A shell that sees this go up takes
/// what there is with `nw_app_take_for_clipboard`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_clipboard_asked(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.clipboard_asked) }
}

/// A number that goes up whenever a setting has been changed with `nw_app_set_setting`. A
/// shell that keeps a setting to act on, such as how long a secret stays on the clipboard,
/// reads it again.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_settings_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.settings_revision) }
}

/// Whether the master password is being asked for again, for the selected item: after
/// `nw_app_ready_for` said that something of the item cannot be had before. While it is
/// `NW_PASSWORD_ASK_WANTED` or `NW_PASSWORD_ASK_WRONG`, a shell asks the user for the master
/// password and passes it to `nw_app_confirm_password`, or calls `nw_app_decline_password`
/// if none is given.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_password_ask(snapshot: *const NwSnapshot) -> NwPasswordAsk {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwPasswordAsk::None, |snapshot| {
            match &snapshot.view.password_ask {
                None => NwPasswordAsk::None,
                Some(ask) if ask.checking => NwPasswordAsk::Checking,
                Some(ask) if ask.wrong => NwPasswordAsk::Wrong,
                Some(_) => NwPasswordAsk::Wanted,
            }
        })
    }
}

/// The name of the item the master password is being asked for again. Null if it is not
/// being asked for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_password_ask_item(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.password_ask_item)
        })
    }
}

/// Something the user is to be told, or `NW_NOTICE_NONE`. A shell tells them, in its own
/// words, and then says that it has with `nw_app_dismiss_notice`, which is when this goes
/// back to `NW_NOTICE_NONE`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_notice(snapshot: *const NwSnapshot) -> NwNotice {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwNotice::None, |snapshot| {
            match snapshot.view.notice {
                None => NwNotice::None,
                Some(Notice::SettingsReset) => NwNotice::SettingsReset,
            }
        })
    }
}

/// What the core is asking the user about before it does it, or `NW_CONFIRM_NONE`. The
/// commands that lose something that cannot be had back do not lose it: they put their
/// question here. A shell asks the user, in its own words and with
/// `nw_snapshot_confirm_subject` for what it is about, and passes the answer to
/// `nw_app_answer_confirm`, which is what does the thing. When this goes back to
/// `NW_CONFIRM_NONE` without an answer, what it was about has gone, and the shell takes its
/// question off the screen.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_confirm(snapshot: *const NwSnapshot) -> NwConfirm {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwConfirm::None, |snapshot| {
            match snapshot.view.confirm.as_ref().map(|asked| asked.what) {
                None => NwConfirm::None,
                Some(Confirm::LogOut) => NwConfirm::LogOut,
                Some(Confirm::DeleteItem) => NwConfirm::DeleteItem,
                Some(Confirm::DeleteSend) => NwConfirm::DeleteSend,
                Some(Confirm::RemoveAttachment) => NwConfirm::RemoveAttachment,
                Some(Confirm::DeleteFolder) => NwConfirm::DeleteFolder,
                Some(Confirm::DiscardEdits) => NwConfirm::DiscardEdits,
            }
        })
    }
}

/// What the thing the core is asking about would be done to, by its name: the item, the
/// Send, the file, the folder, or the account's email address. Empty where there is nothing
/// to name, and null if nothing is being asked about.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_confirm_subject(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.confirm_subject)
        })
    }
}

/// How many items a place has, whatever is being searched for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_items(
    snapshot: *const NwSnapshot,
    index: usize,
) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .places
                .get(index)
                .map_or(0, |place| place.count)
        })
    }
}

/// A number that goes up whenever an icon has arrived that `nw_app_icon` did not have when
/// it was asked. A shell then asks again for the icons it is showing.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_icons_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.icons_revision) }
}

/// Whether the vault that is open is one this client changes. It is not for an account on
/// Bitwarden's newer encryption, which is read and not written: there a shell offers nothing
/// that would add an item or edit one. Moving an item to the trash and back, and deleting
/// one, are possible all the same.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_can_change(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.can_change) }
}

/// What the editor is open on, or `NW_EDITING_NONE`. While it is open the selection and the
/// scope stay as they are, and a shell shows the editor in place of the selected item.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_editing(snapshot: *const NwSnapshot) -> NwEditing {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwEditing::None, |snapshot| {
            match snapshot.view.editing {
                None => NwEditing::None,
                Some(Editing::Item) => NwEditing::Item,
                Some(Editing::NewItem) => NwEditing::NewItem,
            }
        })
    }
}

/// A number that goes up whenever the draft has to be fetched again with `nw_app_draft`:
/// when the editor opens, when a field is added or removed, and when the core itself sets a
/// value, as it does with a generated password. What a shell passes on of the user's typing
/// does not count, so that typing never rebuilds the editor under the user's hands.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.draft_revision) }
}

/// Whether the item being edited differs from what it was when the editor opened, which is
/// to say whether closing the editor would lose something.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_changed(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.draft_changed) }
}

/// Whether the item being edited can be saved: it has changed, and nothing in it is missing.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_can_save(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.draft_can_save) }
}

/// Whether the list has nothing in it, and why: the place has nothing, or nothing in it
/// matches the search. A shell says the one or the other in the list's place, and does not
/// look at the search to tell which.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_items_empty(snapshot: *const NwSnapshot) -> NwEmptiness {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwEmptiness::No, |snapshot| {
            match snapshot.view.empty {
                None => NwEmptiness::No,
                Some(Emptiness::NothingThere) => NwEmptiness::NothingThere,
                Some(Emptiness::NothingFound) => NwEmptiness::NothingFound,
            }
        })
    }
}

/// A number that goes up whenever the item list changes, so that a shell can leave its list
/// alone when it has not.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_items_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.items_revision) }
}

/// How many items match the search.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.items.len()) }
}

/// The id of an item in the list, which is what `nw_app_select` takes. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_id(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| row.id.as_ptr())
        })
    }
}

/// The name of an item in the list. Null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_name(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| row.name.as_ptr())
        })
    }
}

/// A second line for an item in the list: its username, or an empty string. Null if out of
/// range.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_subtitle(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| row.subtitle.as_ptr())
        })
    }
}

/// The host whose icon stands for an item in the list, which is what `nw_app_icon` takes:
/// the website a login is for. Null for an item that has none, which a shell shows with a
/// picture of its kind, and for every item when the user has switched icons off.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_icon(
    snapshot: *const NwSnapshot,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot
                .items
                .get(index)
                .map_or(ptr::null(), |row| optional(&row.icon))
        })
    }
}

/// What kind of item this is, for an icon.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_kind(
    snapshot: *const NwSnapshot,
    index: usize,
) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            snapshot
                .view
                .items
                .get(index)
                .map_or(NwItemKind::Other, |row| kind_number(row.kind, row.send))
        })
    }
}

/// Whether an item in the list is marked as a favourite.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_favorite(
    snapshot: *const NwSnapshot,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .items
                .get(index)
                .is_some_and(|row| row.favorite)
        })
    }
}

/// Whether a command can be done now, which is what a menu item or a button for it is
/// enabled by. `command` is one of `NwCommand`; for anything else the answer is no.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_can(snapshot: *const NwSnapshot, command: u32) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            command_of(command).is_some_and(|command| snapshot.view.can.has(command))
        })
    }
}

/// Whether what is selected has a command to do at all, whether or not it can be done just
/// now: an item in the trash offers to be restored and not to be edited. A shell makes the
/// buttons beside an item from this. `command` is one of `NwCommand`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_offers(snapshot: *const NwSnapshot, command: u32) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            command_of(command).is_some_and(|command| snapshot.view.offers.has(command))
        })
    }
}

/// Where the field is that a command copies, among the selected item's fields: for
/// `NW_COMMAND_COPY_USERNAME`, `NW_COMMAND_COPY_PASSWORD`, `NW_COMMAND_COPY_CODE` and
/// `NW_COMMAND_COPY_SEND_LINK`. A shell that has such a command, in a menu or on a key, asks
/// here which field it is about, says with `nw_app_ready_for` that the field is wanted
/// copied, and copies it like any other. `SIZE_MAX` for any other command, and for an item
/// without the field.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_detail_command_field(
    snapshot: *const NwSnapshot,
    command: u32,
) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, usize::MAX, |snapshot| {
            command_of(command)
                .zip(snapshot.view.detail.as_ref())
                .and_then(|(command, detail)| detail.field_of(command))
                .unwrap_or(usize::MAX)
        })
    }
}

fn providers(snapshot: &NwSnapshot) -> &[TwoFactorProvider] {
    match &snapshot.view.challenge {
        Some(Challenge::TwoFactor(providers)) => providers,
        _ => &[],
    }
}
