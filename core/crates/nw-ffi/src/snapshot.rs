//! Snapshot lifecycle and top-level accessors for global state, sidebar places, and the item
//! list. Detail view accessors live in `detail.rs`, and SSH request accessors live in `ssh.rs`.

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

/// Captures an immutable snapshot of the current UI state. Free the returned pointer with
/// `nw_snapshot_free`. Returns null only if `app` is null.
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
            code_login: view.code.as_ref().map(|code| text(&code.login)),
            save_site: view.save.as_ref().map(|save| text(&save.site)),
            save_username: view
                .save
                .as_ref()
                .and_then(|save| save.username.as_deref())
                .map(text),
            save_login: view
                .save
                .as_ref()
                .and_then(|save| save.login.as_deref())
                .map(text),
            save_problem: view
                .save
                .as_ref()
                .and_then(|save| save.problem.as_ref())
                .map(|problem| text(&problem.message)),
            password_ask_item: view.password_ask.as_ref().map(|ask| text(&ask.item_name)),
            confirm_subject: view.confirm.as_ref().map(|asked| text(&asked.subject)),
            view,
        };
        Box::into_raw(Box::new(snapshot))
    })
}

/// Frees a snapshot returned by `nw_app_snapshot`, invalidating all strings borrowed from it.
/// Null is ignored.
///
/// # Safety
///
/// `snapshot` must be null or an unfreed pointer returned by `nw_app_snapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_free(snapshot: *mut NwSnapshot) {
    guard((), || {
        if !snapshot.is_null() {
            // SAFETY: the caller promises the pointer came from `nw_app_snapshot`.
            drop(unsafe { Box::from_raw(snapshot) });
        }
    });
}

/// Monotonic revision counter that increments on every state change.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.revision) }
}

/// Returns the active top-level screen (`LoggedOut`, `Locked`, or `Unlocked`).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the current background activity, or `NW_ACTIVITY_IDLE`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the error code from the last failed command, or `NW_PROBLEM_NONE`. Cleared by the
/// next command.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns a human-readable error message for the current problem, or null if none.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_problem_message(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.problem)
        })
    }
}

/// Returns extra diagnostic context for the current problem (such as a server error message or
/// invalid URL) when the error code alone isn't self-explanatory, or null otherwise. Shells
/// typically display their own localized message for `nw_snapshot_problem` and show this
/// underneath when non-null.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns which status indicator should be displayed in the vault status bar (`Nothing`,
/// `Busy`, `Problem`, or `Synced`).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the active login challenge requested by the server, or `NW_CHALLENGE_NONE`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the number of two-step login methods available for the current two-factor challenge.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| providers(snapshot).len()) }
}

/// Returns the two-step login provider at `index` for the current two-factor challenge.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the index of the currently selected two-step login method (defaulting to 0 until
/// changed with `nw_app_choose_two_factor`).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_two_factor_chosen(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.login.chosen_method.unwrap_or(0)
        })
    }
}

/// Returns whether more than one two-step login method is available and a method picker should
/// be shown.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_offers_methods(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.offers_methods
        })
    }
}

/// Returns whether to show the "Send code by email" action (`nw_app_request_email_code`), true
/// when email is the selected two-step login method.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_offers_email_code(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.offers_email_code
        })
    }
}

/// Returns whether the active login challenge accepts a verification code via
/// `nw_app_answer_code`. If a challenge is active and this returns false, the selected two-step
/// method is unsupported and the UI should explain that.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_takes_code(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.login.takes_code) }
}

/// Returns the server URL currently stored in the login form (defaults to Bitwarden's hosted
/// service until updated via `nw_app_set_login_server`).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_server(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            snapshot.login_server.as_ptr()
        })
    }
}

/// Returns whether to display an unencrypted HTTP warning and opt-in checkbox on the login form
/// (true for plain HTTP URLs on non-local hosts when not waiting for a challenge code).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_warns_unencrypted(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.warns_unencrypted
        })
    }
}

/// Returns whether the user has opted in to unencrypted HTTP login via
/// `nw_app_set_login_allows_unencrypted`. Resets automatically when the server URL changes or a
/// login challenge begins.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_login_allows_unencrypted(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot.view.login.allows_unencrypted
        })
    }
}

/// Returns the logged-in account's email address, or null if logged out.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_email(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| optional(&snapshot.email)) }
}

/// Returns the logged-in account's server URL, or null if logged out.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_server(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| optional(&snapshot.server)) }
}

/// Returns the Unix timestamp (seconds since 1970) of the last successful sync, or -1 if never
/// synced.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the current item search query (empty string when unfiltered, null only if `snapshot`
/// is null).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_search(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, ptr::null(), |snapshot| snapshot.search.as_ptr()) }
}

/// Returns the active list scope. For `NW_SCOPE_KIND`, `NW_SCOPE_FOLDER`, and
/// `NW_SCOPE_COLLECTION`, read the companion parameter via `nw_snapshot_scope_kind`,
/// `nw_snapshot_scope_folder`, or `nw_snapshot_scope_collection`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope(snapshot: *const NwSnapshot) -> NwScope {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwScope::All, |snapshot| {
            scope_number(&snapshot.view.scope)
        })
    }
}

/// Returns the filtered `NwItemKind` when `nw_snapshot_scope` is `NW_SCOPE_KIND`, or
/// `NW_ITEM_KIND_OTHER` otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_kind(snapshot: *const NwSnapshot) -> NwItemKind {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwItemKind::Other, |snapshot| {
            scope_kind(&snapshot.view.scope)
        })
    }
}

/// Returns the filtered folder name when `nw_snapshot_scope` is `NW_SCOPE_FOLDER`, or null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_scope_folder(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.scope_folder)
        })
    }
}

/// Monotonic revision counter that increments whenever the sidebar places list or its item
/// counts change.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_places_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.places_revision) }
}

/// Returns the number of sidebar navigation entries (All, Favorites, item kinds, folders,
/// No Folder, collections, Sends, and Trash in canonical order), or 0 when the vault is locked.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.places.len()) }
}

/// Returns the index of the currently active sidebar place, or `nw_snapshot_place_count` if none
/// matches.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_place_current(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.place.unwrap_or(snapshot.view.places.len())
        })
    }
}

/// Returns the `NwScope` represented by the sidebar place at `index` (used to choose its label
/// and icon). Select places via `nw_app_choose_place` and highlight `nw_snapshot_place_current`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the sidebar section (`NwPlaceSection`) that the place at `index` belongs to. Places
/// in the same section are contiguous; insert section headings wherever this value changes.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the `NwItemKind` for the sidebar place at `index` when its scope is `NW_SCOPE_KIND`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the folder name for the sidebar place at `index` when its scope is `NW_SCOPE_FOLDER`,
/// or null otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the collection ID for the sidebar place at `index` when its scope is
/// `NW_SCOPE_COLLECTION` (for `nw_app_set_scope_collection`), or null otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the display name of the collection for the sidebar place at `index`, or null for
/// non-collection places (which shells label themselves). Collections are selected by ID because
/// different organizations can share collection names; `/` indicates nested collections by
/// convention.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the filtered collection ID when `nw_snapshot_scope` is `NW_SCOPE_COLLECTION`, or null
/// otherwise.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether device unlock (such as Touch ID or Windows Hello) is configured for the
/// current account. Shells should offer it on the lock screen if the device hardware is
/// currently available.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_device_unlock(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.device_unlock) }
}

/// Returns whether the shell should automatically present a device unlock prompt right now
/// (triggered after `nw_app_note_present` while the vault is locked with device unlock enabled).
///
/// Report the outcome with `nw_app_device_answered` (including `NW_DEVICE_ANSWER_UNAVAILABLE`
/// if biometrics are temporarily unavailable), which clears this flag.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_asks_device(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.asks_device) }
}

/// Monotonic counter that increments whenever an external client (such as an AutoFill extension)
/// requests a device unlock while the vault is locked. When this increments, the shell should
/// present a biometric prompt (without needing to open the main window) and unlock via
/// `nw_app_unlock_with_device`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_device_unlock_asked(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.device_unlock_asked) }
}

/// While the vault is locked, the ID of the browser extension's latest request to unlock it, or 0
/// if none waits: the person chose to open NativeWarden from the extension's popup. An app that
/// declared `nw_app_set_unlocks_for_browser` shows a compact unlock prompt where the person is,
/// without its main window and without taking the person to another desktop, and brings the
/// prompt there again whenever the ID changes. It offers device unlock but never prompts for it
/// automatically, since any local process can make this request. The ID returns to 0 once the
/// vault unlocks or logs out, or after `nw_app_dismiss_browser_unlock`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_browser_unlock(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot.view.browser_unlock.unwrap_or(0)
        })
    }
}

/// Monotonic revision counter that increments whenever settings change via `nw_app_set_setting`
/// or are reset. Shells caching settings (such as clipboard timeout or shortcuts) should re-read
/// them when this changes.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_settings_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.settings_revision) }
}

/// Returns the state of a pending master password reprompt for the selected item (triggered by
/// `nw_app_ready_for`). While `NW_PASSWORD_ASK_WANTED` or `NW_PASSWORD_ASK_WRONG`, prompt the
/// user and call `nw_app_confirm_password` or `nw_app_decline_password`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the name of the item requesting a master password reprompt, or null if no reprompt is
/// active.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns an active informational notice to display to the user, or `NW_NOTICE_NONE`. After
/// acknowledging it, call `nw_app_dismiss_notice` to clear it.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the pending destructive action awaiting user confirmation, or `NW_CONFIRM_NONE`.
///
/// Destructive commands set this field instead of executing immediately. Display a confirmation
/// dialog (using `nw_snapshot_confirm_subject` for the target name) and respond via
/// `nw_app_answer_confirm`. If this returns to `NW_CONFIRM_NONE` spontaneously, dismiss the
/// dialog.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the target name for the pending confirmation dialog (item, Send, attachment, folder,
/// or account email), an empty string if unnamed, or null if no confirmation is pending.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_confirm_subject(snapshot: *const NwSnapshot) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            optional(&snapshot.confirm_subject)
        })
    }
}

/// Returns the total item count for the sidebar place at `index` (ignoring the search filter).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Monotonic revision counter that increments whenever a background website icon fetch
/// completes, signaling the shell to re-query `nw_app_icon` for visible items.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_icons_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.icons_revision) }
}

/// Returns whether items in the unlocked vault can be created or edited. False for read-only
/// accounts using newer encryption formats this client reads without writing (trashing,
/// restoring, and deleting remain available).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_can_change(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.can_change) }
}

/// Returns whether the editor is open (and on an existing or new item), or `NW_EDITING_NONE`.
/// While open, display the editor in place of the item detail view.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Monotonic revision counter that increments whenever the shell must re-fetch the draft with
/// `nw_app_draft` (when opening the editor, adding/removing fields, or generating values). Plain
/// text edits from `nw_app_draft_set_*` do not increment this counter so typing isn't disrupted.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.draft_revision) }
}

/// Returns whether the active draft has unsaved changes.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_changed(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.draft_changed) }
}

/// Returns whether the active draft has valid unsaved changes and can be saved.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_draft_can_save(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, false, |snapshot| snapshot.view.draft_can_save) }
}

/// Returns why the item list is empty (`NothingThere` for an empty scope, `NothingFound` for a
/// search with no matches), or `NW_EMPTINESS_NO` if items are present or the vault is closed.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Monotonic revision counter that increments whenever the item list changes.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_items_revision(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.view.items_revision) }
}

/// Returns the number of items in the current filtered list.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_item_count(snapshot: *const NwSnapshot) -> usize {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe { read(snapshot, 0, |snapshot| snapshot.items.len()) }
}

/// Returns the ID of the list item at `index` (for `nw_app_select`), or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the display name of the list item at `index`, or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the subtitle (such as username or filename) of the list item at `index`, an empty
/// string if none, or null if out of range.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the website hostname used to fetch an icon via `nw_app_icon` for the list item at
/// `index`, or null if the item has no website icon or website icons are disabled.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns the `NwItemKind` of the list item at `index`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether the list item at `index` is marked as a favorite.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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

/// Returns whether `command` (`NwCommand` discriminant) is currently enabled. Use this to set
/// menu item and button enabled states. Unknown commands return false.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_can(snapshot: *const NwSnapshot, command: u32) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            command_of(command).is_some_and(|command| snapshot.view.can.has(command))
        })
    }
}

/// Returns whether `command` (`NwCommand` discriminant) is applicable to the selected item and
/// should be shown in its toolbar/context menu (even if temporarily disabled).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_offers(snapshot: *const NwSnapshot, command: u32) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            command_of(command).is_some_and(|command| snapshot.view.offers.has(command))
        })
    }
}

/// Returns the detail field index targeted by a copy command (`NW_COMMAND_COPY_USERNAME`,
/// `NW_COMMAND_COPY_PASSWORD`, `NW_COMMAND_COPY_CODE`, or `NW_COMMAND_COPY_SEND_LINK`), or
/// `SIZE_MAX` for other commands or when the selected item lacks that field. Pass the returned
/// index to `nw_app_ready_for` with `NW_WANTED_COPY_FIELD` before copying.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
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
