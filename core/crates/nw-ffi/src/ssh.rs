//! SSH agent integration: inspecting pending signing requests, approving or denying them, and
//! generating SSH client setup snippets.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{SshQuestion, SshUse};

use super::{
    NwApp, NwSnapshot, NwSshHostSetup, NwSshQuestion, NwSshSetup, NwSshUse, SshRequestText, app_of,
    guard, read, str_from, text, with_app,
};

/// Returns the ID of the oldest pending SSH key signing request, or 0 if none is pending.
///
/// While the vault is locked, the request waits for unlock (shells should note this on the lock
/// screen). Once unlocked, if `nw_snapshot_ssh_request_needs_approval` is true, prompt according
/// to `nw_snapshot_ssh_question` and answer with `nw_app_answer_ssh_request` or
/// `nw_app_device_answered`. Requests also expire automatically if the client disconnects or
/// after two minutes without a response.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request(snapshot: *const NwSnapshot) -> u64 {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, 0, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .map_or(0, |request| request.id)
        })
    }
}

/// Returns how the shell should currently prompt the user for the pending SSH request
/// (`None`, `Device`, or `Words`). Prompting policy, retries, and fallback are decided by the
/// core.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_question(snapshot: *const NwSnapshot) -> NwSshQuestion {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwSshQuestion::None, |snapshot| {
            match snapshot.view.ssh_question {
                SshQuestion::None => NwSshQuestion::None,
                SshQuestion::Device => NwSshQuestion::Device,
                SshQuestion::Words => NwSshQuestion::Words,
            }
        })
    }
}

/// Returns whether the pending SSH request requires explicit user approval. If false, the
/// request only waits for the vault to be unlocked and proceeds automatically afterward.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_needs_approval(
    snapshot: *const NwSnapshot,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.needs_approval)
        })
    }
}

/// Returns whether the pending SSH request must be approved via a full text confirmation dialog
/// rather than biometric/device verification (for example, forwarded agent requests that carry a
/// remote-machine warning).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_in_words(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.in_words)
        })
    }
}

/// Returns whether unlocking the vault will still require a separate approval prompt for the
/// pending SSH request (used to tailor lock-screen copy). False when unlocking itself completes
/// the request (such as auto-approved requests or biometric unlocks that satisfy approval).
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_asks_after_unlock(
    snapshot: *const NwSnapshot,
) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.asks_after_unlock(snapshot.view.device_unlock))
        })
    }
}

/// Returns the vault item ID of the SSH key requested, or null if no request is pending.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_item_id(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| Some(&request.item_id))
        })
    }
}

/// Returns the vault item name of the SSH key requested, or null if no request is pending.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_key_name(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| Some(&request.key_name))
        })
    }
}

/// Returns the SHA-256 fingerprint of the requested SSH key (as printed by `ssh-keygen -l`), or
/// null if no request is pending.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_fingerprint(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| Some(&request.fingerprint))
        })
    }
}

/// Returns the inferred purpose of the pending SSH signing request.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_use(snapshot: *const NwSnapshot) -> NwSshUse {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, NwSshUse::Unknown, |snapshot| {
            match snapshot
                .view
                .ssh_request
                .as_ref()
                .map(|request| &request.purpose)
            {
                Some(SshUse::Login { .. }) => NwSshUse::Login,
                Some(SshUse::Git) => NwSshUse::Git,
                Some(SshUse::Signature { .. }) => NwSshUse::Signature,
                Some(SshUse::Unknown) | None => NwSshUse::Unknown,
            }
        })
    }
}

/// Returns additional sanitized context for `nw_snapshot_ssh_request_use`: the remote username
/// for `NW_SSH_USE_LOGIN`, or the signature namespace for `NW_SSH_USE_SIGNATURE`. Returns null
/// if unavailable or not applicable.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_use_detail(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| request.use_detail.as_ref())
        })
    }
}

/// Returns the name of the client process that made the pending SSH request (typically `ssh`),
/// or null if unknown. Treat as an informational hint only.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_process(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| request.process.as_ref())
        })
    }
}

/// Returns the name of the parent process that launched the requesting client (such as `git`, a
/// shell, or an editor), or null if unknown or identical to `nw_snapshot_ssh_request_process`.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_parent(
    snapshot: *const NwSnapshot,
) -> *const c_char {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, ptr::null(), |snapshot| {
            ssh_text(snapshot, |request| request.parent.as_ref())
        })
    }
}

/// Returns whether the pending SSH request arrived over a forwarded SSH agent connection from a
/// remote machine. Shells should warn the user before allowing forwarded requests.
///
/// # Safety
///
/// `snapshot` must be null or a valid, unfreed `NwSnapshot`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_snapshot_ssh_request_forwarded(snapshot: *const NwSnapshot) -> bool {
    // SAFETY: the caller promises `snapshot` is null or valid.
    unsafe {
        read(snapshot, false, |snapshot| {
            snapshot
                .view
                .ssh_request
                .as_ref()
                .is_some_and(|request| request.peer.forwarded)
        })
    }
}

/// Approves or denies the pending SSH request identified by `request`. Approval only takes
/// effect while the vault is unlocked; stale request IDs are ignored.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_ssh_request(app: *const NwApp, request: u64, allow: bool) {
    with_app(app, |app| app.answer_ssh_request(request, allow));
}

/// Returns a platform-formatted SSH agent configuration snippet (`NwSshSetup` discriminant),
/// properly quoted for paths containing spaces.
///
/// Returns null for invalid `part` values or a null app. The caller must free the returned
/// string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ssh_setup(app: *const NwApp, part: u32) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app_of(app) }) else {
            return ptr::null_mut();
        };
        let setup = app.ssh_setup();
        let part = if part == NwSshSetup::Address as u32 {
            setup.address
        } else if part == NwSshSetup::Shell as u32 {
            setup.shell
        } else if part == NwSshSetup::Config as u32 {
            setup.config
        } else {
            return ptr::null_mut();
        };
        text(&part).into_raw()
    })
}

/// Returns a per-host SSH configuration snippet or public-key file detail (`NwSshHostSetup`
/// discriminant) for the SSH key item `item_id`. The public key file tells `ssh` which key to
/// request while the private key stays in the agent.
///
/// Returns null if the item does not exist, has no public key, the vault is locked, `part` is
/// invalid, or `NW_SSH_HOST_SETUP_FOLDER` is requested when the home directory cannot be
/// determined. Free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_ssh_host_setup(
    app: *const NwApp,
    item_id: *const c_char,
    part: u32,
) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller's promises, as stated above.
        let (Some(app), Some(item_id)) = (unsafe { app_of(app) }, unsafe { str_from(item_id) })
        else {
            return ptr::null_mut();
        };
        let Ok(setup) = app.ssh_host_setup(item_id) else {
            return ptr::null_mut();
        };
        let part = if part == NwSshHostSetup::FileName as u32 {
            setup.file_name
        } else if part == NwSshHostSetup::PublicKey as u32 {
            setup.public_key
        } else if part == NwSshHostSetup::Config as u32 {
            setup.config
        } else if part == NwSshHostSetup::Folder as u32 {
            match setup.folder {
                Some(folder) => folder,
                None => return ptr::null_mut(),
            }
        } else {
            return ptr::null_mut();
        };
        text(&part).into_raw()
    })
}

/// Extracts an optional C string from the pending SSH request, or returns null.
fn ssh_text(
    snapshot: &NwSnapshot,
    of: impl FnOnce(&SshRequestText) -> Option<&CString>,
) -> *const c_char {
    snapshot
        .ssh_request
        .as_ref()
        .and_then(of)
        .map_or(ptr::null(), |text| text.as_ptr())
}
