//! The SSH agent: the request that waits for the user, as a snapshot has it, the answer to
//! it, and what sets `ssh` up.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{SshQuestion, SshUse};

use super::{
    NwApp, NwSnapshot, NwSshHostSetup, NwSshQuestion, NwSshSetup, NwSshUse, SshRequestText, app_of,
    guard, read, str_from, text, with_app,
};

/// The request to use one of the vault's SSH keys that is waiting for the user, by the
/// number it is answered with, or zero if none is waiting. If several are, this is the
/// oldest, and the next takes its place when it is answered.
///
/// While the vault is locked the request waits for that to change, and a shell says so where
/// it asks for the master password. Once the vault is open, and if
/// `nw_snapshot_ssh_request_needs_approval` says so, the shell asks whether the key may be
/// used and answers with `nw_app_answer_ssh_request`. A request also goes away by itself:
/// when the program that made it gives up, or when nobody has answered for two minutes.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// How the waiting request is to be put to the user just now, if at all. A shell asks the
/// way this says and no other: whether the device will do, how often it is asked and what
/// follows when no proof comes of it are all settled in the core.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// Whether the user is to say yes or no to the waiting request. If not, it waits only for
/// the vault to be unlocked and goes ahead when it is, and there is nothing to ask.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// Whether the yes to the waiting request has to be a yes to the question as the shell puts
/// it in words: who asks, what for, and the warning that goes with a request from another
/// machine. Where this is false, a shell that can have the device vouch for the person,
/// with a fingerprint for one, may take that for the yes, and so may unlocking the vault
/// that way while the request waits. Where it is true, neither is a yes: the shell asks,
/// and answers with what was said.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// Whether unlocking the vault only leads to being asked about the waiting request, and is
/// not the yes to it: what a shell says where it asks for the master password while the
/// request waits. It is the yes for a request that wants nothing but an open vault, and
/// for one the user is to say yes or no to where the vault can be unlocked with the device
/// and the device's word will do. Everywhere else the user is asked once the vault is open.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// The id of the item whose key the waiting request is for. Null if none is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// The name of the item whose key the waiting request is for. Null if none is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// The fingerprint of the key the waiting request is for, as `ssh-keygen -l` prints it. Null
/// if none is waiting.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// What the signature the waiting request asks for is wanted for.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// What goes with `nw_snapshot_ssh_request_use`: for a login, the name of the account on
/// the server; for a signature, what kind of thing is signed. Null otherwise, and where
/// the request gave it as nothing: a shell then says what the request is for without it.
/// It is text out of the request, with nothing in it that is not for showing.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// The name of the program that made the waiting request: `ssh`, as a rule. Null if the
/// system did not say. It is a hint: a program can call itself what it likes.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// The name of the program that started the one that made the waiting request: `git`, a
/// shell, an editor. Null if the system did not say, and where it would say no more than
/// `nw_snapshot_ssh_request_process` does: the program is not known, or the two are called
/// the same. A shell names it wherever it is given.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// Whether the waiting request comes from another machine, over a connection on which this
/// machine's `ssh` forwards the agent. Whoever is at the far end of such a connection can
/// ask for signatures, which is worth saying to the user before they allow one.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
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

/// Answers the waiting request that `nw_snapshot_ssh_request` gave this number for: the
/// key may be used, or may not. Yes is taken only while the vault is open, since before
/// that there is nothing to sign with. An answer to a request that is gone changes nothing.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_answer_ssh_request(app: *const NwApp, request: u64, allow: bool) {
    with_app(app, |app| app.answer_ssh_request(request, allow));
}

/// One part of what points `ssh` at the SSH agent, for a shell to show and to copy from.
/// `part` is an `NwSshSetup` value. The lines are written for the platform the library was
/// built for, with a path that has a space in it quoted as each reader wants it.
///
/// Returns null for anything that is not a part. The caller frees the result with
/// `nw_string_free`.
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

/// One part of what makes `ssh` use the key of one SSH key item, and no other, for one
/// server. `part` is an `NwSshHostSetup` value. `ssh` is told which key by a file that holds
/// the public half, which is no secret; the agent holds the private half.
///
/// Returns null if there is no such item, it has no public key, the vault is locked,
/// `part` is not a part, or the part is the folder and the system does not say where the
/// person's own folder is. The caller frees the result with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid; `item_id` must be null or NUL-terminated.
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

/// A text of the waiting request to use an SSH key, or null if there is no request or it
/// has no such text.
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
