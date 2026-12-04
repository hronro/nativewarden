//! The C ABI of the nativewarden core.
//!
//! This is the only crate that contains `extern "C"` items. It builds the static library that
//! every GUI shell links. Its public surface is mirrored in the committed header
//! `core/include/nativewarden.h`, which `tests/header.rs` keeps current.
//!
//! It adds no behaviour of its own: every function here is a translation of the presentation
//! layer in `nw_core::App` into types C can express.
//!
//! # The contract
//!
//! - **One app per process.** `nw_app_new` opens the core and starts its background threads;
//!   `nw_app_free` stops them, and after it returns the shell is not called again.
//! - **Commands never block.** A function such as `nw_app_login` returns at once. What it
//!   leads to arrives later, as a change to the state.
//! - **State is read from snapshots.** `nw_app_snapshot` returns an immutable picture of
//!   everything a shell draws. Its accessors are cheap and can be called from any thread. Every
//!   string an accessor returns belongs to the snapshot and is valid until
//!   `nw_snapshot_free`.
//! - **Changes are announced, not delivered.** When the state changes, `on_change` is called,
//!   through `dispatch` if one was given, so that it runs on the shell's own thread. The shell
//!   then takes a new snapshot. Several changes may be announced by one call.
//! - **Snapshots hold no secrets.** A concealed field has no value in a snapshot.
//!   `nw_app_reveal` returns one when the user asks, as a string the shell frees with
//!   `nw_string_free`.
//! - **Who frees what is said by the kind of thing it is.** A text read out of a snapshot,
//!   a draft or a list belongs to that and goes with it. A text a function makes and
//!   returns is the shell's to free with `nw_string_free`, which wipes it first, since it
//!   may be a secret. A few texts belong to the library and are never freed, and the
//!   function that returns one says so.
//! - **What a shell is to do is said, and not left to it.** The snapshot says which commands
//!   can be done, what each field is and is edited with, which heading it goes under, when
//!   the master password is to be asked for again, how a request to use an SSH key is to be
//!   put, how the login form stands, and what the status line shows. A shell that works one of these out for itself
//!   will sooner or later work it out differently from the next shell.
//! - **An item is edited in the core.** `nw_app_edit_selected` and `nw_app_new_item` open an
//!   editor, and the snapshot says that it is open. What is in it, the draft, holds the item's
//!   secrets and so is not in the snapshot: `nw_app_draft` returns a copy, to build the
//!   editor's controls from, and to build them again whenever `nw_snapshot_draft_revision`
//!   has gone up. What the user types is passed on with the `nw_app_draft_set_*` functions,
//!   and the snapshot says whether there is anything to save.
//! - **Nothing here unwinds into C.** A null pointer, an index out of range or text that is not
//!   UTF-8 gets a null or zero answer, never a crash.
//! - **Strings are UTF-8 and NUL-terminated**, in both directions.
//! - **An enum a shell passes in is passed as a number.** A value that is none of the enum's
//!   would be undefined behaviour in Rust if it were taken as the enum, so such parameters
//!   are `uint32_t`, and a number that stands for nothing is refused like any other bad
//!   input.

use std::{
    ffi::{CString, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread::{self, ThreadId},
};

use nw_core::{App, Core, Draft, DraftGroup, View};

// The functions a shell calls, a module for each part of them. The header declares them in
// the order cbindgen comes to them, which is the order of these lines, so each line stands
// by itself: rustfmt sorts the ones that stand together.

mod lifetime;

mod commands;

mod changes;

mod draft;

mod secrets;

mod snapshot;

mod detail;

mod ssh;

mod rules;

mod code;
mod fill;
mod typing;

// What the functions are written with.
mod convert;
mod types;

#[cfg(test)]
mod tests;

pub use changes::*;
pub use code::*;
pub use commands::*;
pub(crate) use convert::*;
pub use detail::*;
pub use draft::*;
pub use fill::*;
pub use lifetime::*;
pub use rules::*;
pub use secrets::*;
pub use snapshot::*;
pub use ssh::*;
pub use types::*;
pub use typing::*;

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// The app: the core, its background threads, and the state a shell draws.
pub struct NwApp {
    app: Arc<App>,
    /// The core under the app, for what is asked of it directly.
    core: Arc<Core>,
    /// What listens for whatever fills logins in, once the shell has said where.
    fills: Mutex<Option<tokio::task::JoinHandle<()>>>,
    hooks: Arc<Hooks>,
    /// Dropped last, which is what stops the background work.
    runtime: Option<tokio::runtime::Runtime>,
}

/// An immutable picture of the state. See the accessors named `nw_snapshot_*`.
pub struct NwSnapshot {
    view: Arc<View>,
    email: Option<CString>,
    server: Option<CString>,
    problem: Option<CString>,
    /// The server's address as the login form holds it.
    login_server: CString,
    search: CString,
    /// The folder the list shows, when it shows one.
    scope_folder: Option<CString>,
    /// The collection the list shows, when it shows one, by its id.
    scope_collection: Option<CString>,
    places: Vec<PlaceText>,
    items: Vec<RowText>,
    detail: Option<DetailText>,
    ssh_request: Option<SshRequestText>,
    typing: Option<typing::TypingText>,
    /// The name of the login whose code is offered.
    code_login: Option<CString>,
    /// The name of the item the master password is being asked for again.
    password_ask_item: Option<CString>,
    confirm_subject: Option<CString>,
}

/// The texts of a request to use an SSH key.
struct SshRequestText {
    item_id: CString,
    key_name: CString,
    fingerprint: CString,
    /// The name of the account to log in to, or of what kind of thing is signed.
    use_detail: Option<CString>,
    process: Option<CString>,
    parent: Option<CString>,
}

struct PlaceText {
    /// The folder the place is, if it is one.
    folder: Option<CString>,
    /// The id of the collection the place is, if it is one, and the collection's name.
    collection: Option<CString>,
    name: Option<CString>,
}

struct RowText {
    id: CString,
    name: CString,
    subtitle: CString,
    icon: Option<CString>,
}

struct DetailText {
    id: CString,
    name: CString,
    folder: Option<CString>,
    organization: Option<CString>,
    icon: Option<CString>,
    /// For each field, its label and its value.
    fields: Vec<(CString, Option<CString>)>,
    /// For each field, what a browser is to open for it, if anything.
    opens: Vec<Option<CString>>,
    /// The names of the attached files.
    attachments: Vec<CString>,
    /// For each attached file, the name to save it under, if its name gives one.
    save_names: Vec<Option<CString>>,
    /// The names of the collections the item is in.
    collections: Vec<CString>,
}

/// A copy of the item being edited, secrets included. See the accessors named `nw_draft_*`.
pub struct NwDraft {
    draft: Draft,
    name: CString,
    folder: Option<CString>,
    /// For each field, its label and its value. A value may be a secret.
    fields: Vec<(CString, SecretText)>,
    /// For each field, what it can be, if it is one of a few things.
    choices: Vec<Vec<CString>>,
    folders: Vec<CString>,
    /// The groups the fields are edited in.
    groups: Vec<DraftGroup>,
}

// ---------------------------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------------------------

/// How changes are announced to the shell.
struct Hooks {
    on_change: Option<extern "C" fn(*mut c_void)>,
    dispatch: Option<extern "C" fn(*mut c_void, extern "C" fn(*mut c_void), *mut c_void)>,
    context: *mut c_void,
    calls: Mutex<Calls>,
    /// Signalled whenever a thread comes back from the shell's functions.
    returned: Condvar,
}

/// The calls into the shell that are under way.
#[derive(Default)]
struct Calls {
    /// Set when the app is freed: nothing is announced any more.
    closed: bool,
    /// The threads that are inside the shell's functions right now.
    inside: Vec<ThreadId>,
}

// SAFETY: the context pointer is never dereferenced here, only handed back to the shell's own
// functions, and the shell agreed in `NwAppOptions` to be called from the core's threads.
unsafe impl Send for Hooks {}
// SAFETY: as above; the pointers are never changed, and the rest is behind a lock.
unsafe impl Sync for Hooks {}

impl Hooks {
    fn changed(&self) {
        let Some(on_change) = self.on_change else {
            return;
        };
        let me = thread::current().id();
        {
            let mut calls = self.calls();
            if calls.closed {
                return;
            }
            calls.inside.push(me);
        }
        // The lock is not held here: the shell may well call back into the library, and that
        // may announce another change on this very thread.
        match self.dispatch {
            Some(dispatch) => dispatch(self.context, on_change, self.context),
            None => on_change(self.context),
        }
        let mut calls = self.calls();
        if let Some(at) = calls.inside.iter().position(|thread| *thread == me) {
            calls.inside.swap_remove(at);
        }
        drop(calls);
        self.returned.notify_all();
    }

    /// Stops announcing changes, and returns once no other thread is inside the shell's
    /// functions. The calling thread may be: a shell is free to close from its own callback.
    fn close(&self) {
        let me = thread::current().id();
        let mut calls = self.calls();
        calls.closed = true;
        while calls.inside.iter().any(|thread| *thread != me) {
            calls = self
                .returned
                .wait(calls)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn calls(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs `body`, turning a panic into `fallback`: nothing may unwind into C.
fn guard<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

/// Reads one thing from a snapshot. A null snapshot, or a panic, gives `fallback`.
///
/// # Safety
///
/// `snapshot` must be null or a snapshot that has not been freed.
unsafe fn read<T: Copy>(
    snapshot: *const NwSnapshot,
    fallback: T,
    get: impl FnOnce(&NwSnapshot) -> T,
) -> T {
    guard(fallback, || {
        // SAFETY: the caller promises `snapshot` is null or valid.
        unsafe { snapshot.as_ref() }.map_or(fallback, get)
    })
}

/// Reads one thing from a draft. A null draft, or a panic, gives `fallback`.
///
/// # Safety
///
/// `draft` must be null or a draft that has not been freed.
unsafe fn read_draft<T: Copy>(
    draft: *const NwDraft,
    fallback: T,
    get: impl FnOnce(&NwDraft) -> T,
) -> T {
    guard(fallback, || {
        // SAFETY: the caller promises `draft` is null or valid.
        unsafe { draft.as_ref() }.map_or(fallback, get)
    })
}

/// Runs a command that takes only the app.
fn with_app(app: *const NwApp, command: impl FnOnce(&Arc<App>)) {
    guard((), || {
        // SAFETY: every caller's contract is that `app` is null or valid.
        if let Some(app) = unsafe { app_of(app) } {
            command(&app);
        }
    });
}

/// The app behind a pointer from a shell, held by a reference of its own. A command may
/// announce a change before it returns, and a shell is allowed to free the app right there.
///
/// # Safety
///
/// `app` must be null or valid.
unsafe fn app_of(app: *const NwApp) -> Option<Arc<App>> {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { app.as_ref() }.map(|app| app.app.clone())
}
