//! Filling logins in where they are asked for.
//!
//! Two sides meet here. The app that holds the vault says what the system may suggest
//! (`nw_app_fill_identities`) and listens for whatever does the filling in
//! (`nw_app_serve_fills`). That other thing is a process of its own, and on a Mac one the
//! system keeps in a sandbox: an extension of the app that the system's AutoFill asks. It
//! links this same library and is a client of the app, through an `NwFiller`.
//!
//! The functions of a filler talk to the app and wait for its answer. Unlocking takes as
//! long as it does anywhere, so none of them is for a thread that draws.

use std::{
    ffi::{CString, c_char, c_void},
    io,
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use nw_agent::{
    Client, FillPeer, FillPeerCheck,
    protocol::{Reply, Request},
};
use nw_core::{ErrorCode, FillCandidate, FillIdentity, FillTarget, Status, VaultState};

use super::{NwApp, NwProblem, SecretText, guard, problem_code, str_from, text};

// ---------------------------------------------------------------------------------------------
// Who is at the other end
// ---------------------------------------------------------------------------------------------

/// Says whether the process at the other end of the socket for filling logins in is to be
/// talked to. Both ends ask it of the other: the app before it answers anything, and what
/// fills logins in before it sends anything, the master password included.
///
/// That the other process runs as the same user is checked before this is called, and is
/// not all there is to know: anything the user runs is the same user. What the shell is
/// asked is whether the process is its own, which is the platform's to tell. On a Mac it
/// is given the process's audit token, `length` bytes at `audit_token`, which the system's
/// frameworks take to say whose code a process runs; the shell answers whether that code
/// was signed by whoever signed its own. Where the system has no such thing, `audit_token`
/// is null and `length` zero.
///
/// It is called on a thread of the core's, may be called at any time until the app or the
/// filler it was given to is freed, and by more than one thread at once. `context` is
/// whatever was passed along with it.
pub type NwFillPeerCheck =
    Option<extern "C" fn(context: *mut c_void, audit_token: *const u8, length: usize) -> bool>;

/// A shell's check, with what it is called with.
struct ShellPeerCheck {
    check: extern "C" fn(context: *mut c_void, audit_token: *const u8, length: usize) -> bool,
    context: *mut c_void,
}

// SAFETY: the context is the shell's and is never looked into here, only handed back to the
// shell's own function, which the shell promises may be called from any thread.
unsafe impl Send for ShellPeerCheck {}
// SAFETY: as above.
unsafe impl Sync for ShellPeerCheck {}

impl ShellPeerCheck {
    /// The check as the agent takes one, or nothing if the shell brought none.
    fn from(check: NwFillPeerCheck, context: *mut c_void) -> Option<FillPeerCheck> {
        let check = Self {
            check: check?,
            context,
        };
        Some(Arc::new(move |peer: &FillPeer| check.allows(peer)))
    }

    fn allows(&self, peer: &FillPeer) -> bool {
        match &peer.audit_token {
            Some(token) => (self.check)(self.context, token.as_ptr(), token.len()),
            None => (self.check)(self.context, ptr::null(), 0),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The app's side
// ---------------------------------------------------------------------------------------------

/// Starts answering whatever fills logins in, on a socket at `socket`: a path the app and
/// that other process can both reach, which on a Mac is in the directory the system gives
/// the two of them. Only the app that hosts the agent does this, since it is the one that
/// holds the vault. Called again, it listens at the new path and no longer at the old.
///
/// Whatever is at the path already makes way, a file that was left there or something that
/// answers in the app's place: the place is the app's.
///
/// The socket is the user's alone and answers only what filling in takes: how the vault
/// stands, unlocking it, which logins there are to offer, and the one that was chosen.
/// With `peers`, a process that it refuses is answered nothing at all; see
/// `NwFillPeerCheck`. A shell that can tell its own code from other code passes one.
/// `context` goes to it as it is, and has to stay good until the app is freed.
///
/// Returns whether the app is now listening there. It is not if `socket` is null or not
/// text, if the path cannot be listened at, and where there are no socket files.
///
/// # Safety
///
/// `app` must be null or valid, and `socket` null or a NUL-terminated string. `peers`, if
/// there is one, must be callable from any thread until the app is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_serve_fills(
    app: *const NwApp,
    socket: *const c_char,
    peers: NwFillPeerCheck,
    context: *mut c_void,
) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app.as_ref() }) else {
            return false;
        };
        // SAFETY: the caller promises `socket` is null or a NUL-terminated string.
        let Some(socket) = (unsafe { str_from(socket) }).map(PathBuf::from) else {
            return false;
        };
        let Some(runtime) = &app.runtime else {
            return false;
        };
        // Listening begins here, so that whether it did is an answer the shell gets.
        let listener = match nw_agent::listen_for_fills(&socket) {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("cannot listen for what fills logins in: {error}");
                return false;
            }
        };
        let core = app.core.clone();
        let peers = ShellPeerCheck::from(peers, context);
        let serving = runtime.spawn(async move {
            if let Err(error) = nw_agent::serve_fills(core, listener, peers).await {
                eprintln!("cannot answer what fills logins in: {error}");
            }
        });
        let mut fills = app.fills.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(before) = fills.replace(serving) {
            before.abort();
        }
        true
    })
}

/// What a system that suggests logins by itself may be told. See `nw_app_fill_identities`.
pub struct NwFillIdentities {
    rows: Vec<IdentityRow>,
}

struct IdentityRow {
    id: CString,
    username: CString,
    service: CString,
    is_url: bool,
    has_code: bool,
}

/// What a system that suggests logins by itself may be told about the vault that is open:
/// for every login with a username and a password, and for each place it belongs, the
/// place, the username, and the id to ask for the login by. Nothing in it is secret, and
/// taking it does not count as use of the vault.
///
/// Null while no vault is open. The caller frees the result with
/// `nw_fill_identities_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_fill_identities(app: *const NwApp) -> *mut NwFillIdentities {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `app` is null or valid.
        let Some(app) = (unsafe { app.as_ref() }) else {
            return ptr::null_mut();
        };
        let Ok(identities) = app.core.fill_identities() else {
            return ptr::null_mut();
        };
        let rows = identities.into_iter().map(identity_row).collect();
        Box::into_raw(Box::new(NwFillIdentities { rows }))
    })
}

fn identity_row(identity: FillIdentity) -> IdentityRow {
    let (service, is_url) = match &identity.service {
        FillTarget::Url(address) => (address, true),
        FillTarget::Domain(domain) => (domain, false),
    };
    IdentityRow {
        id: text(&identity.id),
        username: text(&identity.username),
        service: text(service),
        is_url,
        has_code: identity.has_code,
    }
}

/// Reads one row of identities. Null, an index past the end, or a panic give `fallback`.
///
/// # Safety
///
/// `identities` must be null or valid.
unsafe fn identity<T>(
    identities: *const NwFillIdentities,
    index: usize,
    fallback: T,
    of: impl FnOnce(&IdentityRow) -> T,
) -> T {
    // SAFETY: the caller promises `identities` is null or valid.
    let row = unsafe { identities.as_ref() }.and_then(|identities| identities.rows.get(index));
    match row {
        Some(row) => of(row),
        None => fallback,
    }
}

/// How many there are.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_count(identities: *const NwFillIdentities) -> usize {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identities.as_ref() }.map_or(0, |identities| identities.rows.len())
}

/// The id of the item, by which the login is asked for. The text lives as long as the list.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_id(
    identities: *const NwFillIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null(), |row| row.id.as_ptr()) }
}

/// The username. The text lives as long as the list.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_username(
    identities: *const NwFillIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null(), |row| row.username.as_ptr()) }
}

/// Where the login belongs: a domain, `login.example.com`, or, if
/// `nw_fill_identities_service_is_url` says so, an address. The text lives as long as the
/// list.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_service(
    identities: *const NwFillIdentities,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, ptr::null(), |row| row.service.as_ptr()) }
}

/// Whether where the login belongs is an address and not a domain.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_service_is_url(
    identities: *const NwFillIdentities,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, false, |row| row.is_url) }
}

/// Whether the login has an authenticator key, and so a one-time code to give as well.
///
/// # Safety
///
/// `identities` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_has_code(
    identities: *const NwFillIdentities,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `identities` is null or valid.
    unsafe { identity(identities, index, false, |row| row.has_code) }
}

/// Frees what `nw_app_fill_identities` returned. Null is ignored.
///
/// # Safety
///
/// `identities` must be null or a pointer from `nw_app_fill_identities` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_identities_free(identities: *mut NwFillIdentities) {
    if !identities.is_null() {
        // SAFETY: the caller promises it came from `nw_app_fill_identities`.
        drop(unsafe { Box::from_raw(identities) });
    }
}

// ---------------------------------------------------------------------------------------------
// The side of what fills in
// ---------------------------------------------------------------------------------------------

/// How things stand between what fills logins in and the app that holds the vault.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwFillerState {
    /// Nothing answers: the app is not running, or cannot be reached.
    Unreachable = 0,
    /// The app answers, and is another version than this: one of the two is still the one
    /// from before an update.
    Incompatible = 1,
    /// Nobody is logged in.
    LoggedOut = 2,
    /// The vault is locked.
    Locked = 3,
    /// The vault is open.
    Unlocked = 4,
    /// Something answers, and it is not the app: the check that was given to
    /// `nw_filler_new` refused it. Nothing was said to it. The app, started, takes its
    /// place.
    Untrusted = 5,
}

/// A client of the app that holds the vault, for what fills logins in. See the top of this
/// file, and the functions named `nw_filler_*`.
pub struct NwFiller {
    socket: PathBuf,
    /// Says whether what answers at the socket is the app, where a shell can tell.
    peers: Option<FillPeerCheck>,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    client: Option<Client>,
    targets: Vec<FillTarget>,
    /// What the last failure said, for the user.
    message: Option<String>,
    /// The account the app has open, as it last said.
    account: Option<String>,
    /// Whether the vault can be unlocked with the device, as the app last said.
    device_unlock: bool,
}

impl NwFiller {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why a request to the app came to nothing.
enum Unanswered {
    Unreachable,
    Incompatible,
    /// What answers is not the app, and was told nothing.
    Untrusted,
    Failed(ErrorCode),
}

impl Inner {
    /// Sends one request and reads the answer, over a connection that is made if there is
    /// none. A connection that has gone, as it has when the app was started again, is made
    /// anew once.
    fn ask(
        &mut self,
        socket: &Path,
        peers: Option<&FillPeerCheck>,
        request: impl Fn() -> Request,
    ) -> Result<Reply, Unanswered> {
        self.message = None;
        for attempt in 0..2 {
            if self.client.is_none() {
                match Client::connect_for_fills(socket, peers.map(|check| check.as_ref())) {
                    Ok(client) if client.is_compatible() => self.client = Some(client),
                    Ok(_) => return Err(Unanswered::Incompatible),
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(Unanswered::Untrusted);
                    }
                    Err(_) => return Err(Unanswered::Unreachable),
                }
            }
            let Some(client) = &mut self.client else {
                return Err(Unanswered::Unreachable);
            };
            match client.call(request()) {
                Ok(Reply::Failure(failure)) => {
                    self.message = Some(failure.message);
                    return Err(Unanswered::Failed(failure.code));
                }
                Ok(reply) => return Ok(reply),
                Err(_) if attempt == 0 => self.client = None,
                Err(_) => {
                    self.client = None;
                    return Err(Unanswered::Unreachable);
                }
            }
        }
        Err(Unanswered::Unreachable)
    }

    fn note(&mut self, status: &Status) -> NwFillerState {
        self.account = status.email.clone();
        self.device_unlock = status.device_unlock;
        match status.state {
            VaultState::LoggedOut => NwFillerState::LoggedOut,
            VaultState::Locked => NwFillerState::Locked,
            VaultState::Unlocked => NwFillerState::Unlocked,
        }
    }
}

impl Unanswered {
    fn problem(&self) -> NwProblem {
        match self {
            Unanswered::Unreachable | Unanswered::Incompatible | Unanswered::Untrusted => {
                NwProblem::Network
            }
            Unanswered::Failed(code) => problem_code(*code),
        }
    }
}

/// A client of the app that listens at `socket`: the path the app gave
/// `nw_app_serve_fills`. Nothing is connected yet, and the app need not be running.
///
/// With `peers`, whatever answers at the socket is asked about before a word is sent to it,
/// and one that is refused is `NW_FILLER_STATE_UNTRUSTED` and is told nothing: the master
/// password is among what is sent there. See `NwFillPeerCheck`. `context` goes to it as it
/// is, and has to stay good until the filler is freed.
///
/// Returns null if `socket` is null or not text. The caller frees the result with
/// `nw_filler_free`.
///
/// # Safety
///
/// `socket` must be null or a NUL-terminated string. `peers`, if there is one, must be
/// callable from any thread until the filler is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_new(
    socket: *const c_char,
    peers: NwFillPeerCheck,
    context: *mut c_void,
) -> *mut NwFiller {
    guard(ptr::null_mut(), || {
        // What fills logins in is handed passwords. A crash is not to leave one in a core
        // file.
        nw_agent::keep_memory_out_of_core_files();
        // SAFETY: the caller promises `socket` is null or a NUL-terminated string.
        match unsafe { str_from(socket) } {
            Some(socket) => Box::into_raw(Box::new(NwFiller {
                socket: PathBuf::from(socket),
                peers: ShellPeerCheck::from(peers, context),
                inner: Mutex::default(),
            })),
            None => ptr::null_mut(),
        }
    })
}

/// Frees a filler. Null is ignored.
///
/// # Safety
///
/// `filler` must be null or a pointer from `nw_filler_new` not yet freed, and no other
/// thread may be using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_free(filler: *mut NwFiller) {
    if !filler.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_new`.
        drop(unsafe { Box::from_raw(filler) });
    }
}

/// Says what asks for a login: a page's address if `is_url`, and otherwise a domain that
/// an app or a page belongs to. Said more than once, a login for any of them is offered.
///
/// # Safety
///
/// `filler` must be null or valid, and `value` null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_add_target(
    filler: *const NwFiller,
    value: *const c_char,
    is_url: bool,
) {
    guard((), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(value)) = (unsafe { filler.as_ref() }, unsafe { str_from(value) })
        else {
            return;
        };
        let target = if is_url {
            FillTarget::Url(value.to_owned())
        } else {
            FillTarget::Domain(value.to_owned())
        };
        filler.inner().targets.push(target);
    });
}

/// Asks the app how things stand.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_state(filler: *const NwFiller) -> NwFillerState {
    guard(NwFillerState::Unreachable, || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return NwFillerState::Unreachable;
        };
        let mut inner = filler.inner();
        match inner.ask(&filler.socket, filler.peers.as_ref(), || Request::Status) {
            Ok(Reply::Status(status)) => inner.note(&status),
            Err(Unanswered::Incompatible) => NwFillerState::Incompatible,
            Err(Unanswered::Untrusted) => NwFillerState::Untrusted,
            Ok(_) | Err(_) => NwFillerState::Unreachable,
        }
    })
}

/// How long an app that was asked to start is waited for, and how often it is looked for
/// meanwhile.
const APP_AWAITED_FOR: std::time::Duration = std::time::Duration::from_secs(10);
const APP_LOOKED_FOR_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// Waits for the app to be there after it was asked to start, and says how things stand
/// once it is, or `NW_FILLER_STATE_UNREACHABLE` if it does not come. What answers in the
/// app's place, if something does, is there until the app has taken the place, so that is
/// waited out as well: if it is still what answers at the end, the state is
/// `NW_FILLER_STATE_UNTRUSTED`. How long is waited is decided here. This blocks, and is
/// called off the main thread.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_wait_for_app(filler: *const NwFiller) -> NwFillerState {
    let started = std::time::Instant::now();
    loop {
        // SAFETY: the caller promises `filler` is null or valid.
        let state = unsafe { nw_filler_state(filler) };
        let waiting = matches!(state, NwFillerState::Unreachable | NwFillerState::Untrusted);
        if !waiting || filler.is_null() || started.elapsed() >= APP_AWAITED_FOR {
            return state;
        }
        std::thread::sleep(APP_LOOKED_FOR_EVERY);
    }
}

/// The email address of the account the app has open, as it said the last time it was
/// asked how things stand or was unlocked. Null if it said none. The caller frees the
/// result with `nw_string_free`.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_account(filler: *const NwFiller) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return ptr::null_mut();
        };
        match &filler.inner().account {
            Some(account) => text(account).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Whether the vault can be unlocked with the device instead of the master password, with
/// Touch ID for one, as the app said the last time it was asked how things stand. Where it
/// can, `nw_filler_ask_device_unlock` asks for that.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_device_unlock(filler: *const NwFiller) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `filler` is null or valid.
        unsafe { filler.as_ref() }.is_some_and(|filler| filler.inner().device_unlock)
    })
}

/// Asks the app to unlock the vault with the device. It is the app that has the device
/// prove its owner is there, and that holds what comes of it: nothing of that passes
/// through here. This returns once the app has been asked, not once the vault is open,
/// which `nw_filler_state` says when it is so. The owner may say no, and the master
/// password goes on working.
///
/// `NW_PROBLEM_NONE` if the app was asked, or the vault is open already.
/// `NW_PROBLEM_UNSUPPORTED` if unlocking with the device is not set up or the app has no
/// way to do it, and `NW_PROBLEM_NETWORK` if the app did not answer.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_ask_device_unlock(filler: *const NwFiller) -> NwProblem {
    guard(NwProblem::Internal, || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return NwProblem::InvalidInput;
        };
        let mut inner = filler.inner();
        match inner.ask(&filler.socket, filler.peers.as_ref(), || {
            Request::AskDeviceUnlock
        }) {
            Ok(Reply::Status(status)) => {
                inner.note(&status);
                NwProblem::None
            }
            Ok(_) => NwProblem::Internal,
            Err(unanswered) => unanswered.problem(),
        }
    })
}

/// What the last thing that failed said about it, in a sentence for the user. Null if the
/// last thing asked did not fail, or failed without a word, as it does when nothing
/// answers. The caller frees the result with `nw_string_free`.
///
/// # Safety
///
/// `filler` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_message(filler: *const NwFiller) -> *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return ptr::null_mut();
        };
        match &filler.inner().message {
            Some(message) => text(message).into_raw(),
            None => ptr::null_mut(),
        }
    })
}

/// Unlocks the vault with the master password: the app's vault, which is then open for
/// the app and the command line as well. It takes as long as unlocking does.
///
/// `NW_PROBLEM_NONE` if the vault is open now, `NW_PROBLEM_WRONG_PASSWORD` if that was
/// not the password, and `NW_PROBLEM_NETWORK` if the app did not answer.
///
/// # Safety
///
/// `filler` must be null or valid, and `password` null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_unlock(
    filler: *const NwFiller,
    password: *const c_char,
) -> NwProblem {
    guard(NwProblem::Internal, || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(password)) =
            (unsafe { filler.as_ref() }, unsafe { str_from(password) })
        else {
            return NwProblem::InvalidInput;
        };
        let mut inner = filler.inner();
        let asked = inner.ask(&filler.socket, filler.peers.as_ref(), || Request::Unlock {
            password: password.to_owned().into(),
        });
        match asked {
            Ok(Reply::Status(status)) => {
                inner.note(&status);
                NwProblem::None
            }
            Ok(_) => NwProblem::Internal,
            Err(unanswered) => unanswered.problem(),
        }
    })
}

/// The logins to offer. See `nw_filler_candidates`.
pub struct NwFillCandidates {
    rows: Vec<CandidateRow>,
}

struct CandidateRow {
    id: CString,
    name: CString,
    username: Option<CString>,
    has_password: bool,
    has_code: bool,
    reprompt: bool,
}

impl From<FillCandidate> for CandidateRow {
    fn from(candidate: FillCandidate) -> Self {
        Self {
            id: text(&candidate.id),
            name: text(&candidate.name),
            username: candidate.username.as_deref().map(text),
            has_password: candidate.has_password,
            has_code: candidate.has_code,
            reprompt: candidate.reprompt,
        }
    }
}

/// The logins to offer, by name: those for what `nw_filler_add_target` said asks, or, if
/// `search` is not empty, those anywhere in the vault that have it in their name, their
/// username or one of their addresses.
///
/// With `with_code`, only those that have a verification code: what is offered where a
/// code is what was asked for.
///
/// Null if the app did not give any, which it does not while the vault is locked. The
/// caller frees the result with `nw_fill_candidates_free`.
///
/// # Safety
///
/// `filler` must be null or valid, and `search` null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_candidates(
    filler: *const NwFiller,
    search: *const c_char,
    with_code: bool,
) -> *mut NwFillCandidates {
    guard(ptr::null_mut(), || {
        // SAFETY: the caller promises `filler` is null or valid.
        let Some(filler) = (unsafe { filler.as_ref() }) else {
            return ptr::null_mut();
        };
        // SAFETY: the caller promises `search` is null or a NUL-terminated string.
        let search = unsafe { str_from(search) }.unwrap_or_default();
        let mut inner = filler.inner();
        let targets = inner.targets.clone();
        let asked = inner.ask(&filler.socket, filler.peers.as_ref(), || {
            Request::FillCandidates {
                targets: targets.clone(),
                search: search.to_owned(),
            }
        });
        match asked {
            Ok(Reply::Candidates(candidates)) => Box::into_raw(Box::new(NwFillCandidates {
                rows: candidates
                    .into_iter()
                    // Where a code is what is wanted, a login without one is no candidate.
                    .filter(|candidate| candidate.has_code || !with_code)
                    .map(CandidateRow::from)
                    .collect(),
            })),
            _ => ptr::null_mut(),
        }
    })
}

/// Reads one candidate. Null, an index past the end, or a panic give `fallback`.
///
/// # Safety
///
/// `candidates` must be null or valid.
unsafe fn candidate<T>(
    candidates: *const NwFillCandidates,
    index: usize,
    fallback: T,
    of: impl FnOnce(&CandidateRow) -> T,
) -> T {
    // SAFETY: the caller promises `candidates` is null or valid.
    let row = unsafe { candidates.as_ref() }.and_then(|candidates| candidates.rows.get(index));
    match row {
        Some(row) => of(row),
        None => fallback,
    }
}

/// How many there are.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_count(candidates: *const NwFillCandidates) -> usize {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidates.as_ref() }.map_or(0, |candidates| candidates.rows.len())
}

/// The id of the item, by which the login is asked for. The text lives as long as the list.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_id(
    candidates: *const NwFillCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, ptr::null(), |row| row.id.as_ptr()) }
}

/// The item's name. The text lives as long as the list.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_name(
    candidates: *const NwFillCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, ptr::null(), |row| row.name.as_ptr()) }
}

/// The username, or null for a login that has none. The text lives as long as the list.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_username(
    candidates: *const NwFillCandidates,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe {
        candidate(candidates, index, ptr::null(), |row| {
            row.username.as_ref().map_or(ptr::null(), |it| it.as_ptr())
        })
    }
}

/// Whether the login has a password.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_has_password(
    candidates: *const NwFillCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, false, |row| row.has_password) }
}

/// Whether the login has an authenticator key, and so a one-time code.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_has_code(
    candidates: *const NwFillCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, false, |row| row.has_code) }
}

/// Whether the item asks for the master password again before it gives anything.
///
/// # Safety
///
/// `candidates` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_reprompt(
    candidates: *const NwFillCandidates,
    index: usize,
) -> bool {
    // SAFETY: the caller promises `candidates` is null or valid.
    unsafe { candidate(candidates, index, false, |row| row.reprompt) }
}

/// Frees what `nw_filler_candidates` returned. Null is ignored.
///
/// # Safety
///
/// `candidates` must be null or a pointer from `nw_filler_candidates` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_candidates_free(candidates: *mut NwFillCandidates) {
    if !candidates.is_null() {
        // SAFETY: the caller promises it came from `nw_filler_candidates`.
        drop(unsafe { Box::from_raw(candidates) });
    }
}

/// A login to fill in. It holds secrets: see `nw_fill_credential_free`.
pub struct NwFillCredential {
    username: SecretText,
    password: SecretText,
    code: Option<SecretText>,
}

/// The login with this id, to be filled in: its username, its password, and its
/// authenticator's code for now if it has one.
///
/// An item that asks for the master password again gives nothing without it: with a null
/// `password`, `problem` is set to `NW_PROBLEM_PASSWORD_REQUIRED`, and with the wrong one
/// to `NW_PROBLEM_WRONG_PASSWORD`. Checking takes as long as unlocking does. A locked
/// vault says `NW_PROBLEM_LOCKED`, an item that is gone `NW_PROBLEM_NOT_FOUND`, and an app
/// that does not answer `NW_PROBLEM_NETWORK`.
///
/// With `copy_code`, the app is also asked to put the login's code on the clipboard, if it
/// has one, for pasting where nothing asks for it. It is the app that does that, as it does
/// with its own secrets: what fills logins in has no business with the clipboard.
///
/// Returns null if there is nothing to give, with `problem` saying why. The caller frees
/// the result with `nw_fill_credential_free`, promptly.
///
/// # Safety
///
/// `filler` must be null or valid, `id` and `password` null or NUL-terminated strings, and
/// `problem` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_filler_credential(
    filler: *const NwFiller,
    id: *const c_char,
    password: *const c_char,
    copy_code: bool,
    problem: *mut NwProblem,
) -> *mut NwFillCredential {
    let (credential, why) = guard((ptr::null_mut(), NwProblem::Internal), || {
        // SAFETY: the caller promises both are null or valid.
        let (Some(filler), Some(id)) = (unsafe { filler.as_ref() }, unsafe { str_from(id) }) else {
            return (ptr::null_mut(), NwProblem::InvalidInput);
        };
        // SAFETY: the caller promises `password` is null or a NUL-terminated string.
        let password = unsafe { str_from(password) };
        let mut inner = filler.inner();
        let asked = inner.ask(&filler.socket, filler.peers.as_ref(), || {
            Request::FillCredential {
                id: id.to_owned(),
                password: password.map(|password| password.to_owned().into()),
                copy_code,
            }
        });
        match asked {
            Ok(Reply::Credential(mut credential)) => {
                // Each is taken over, and wiped where it was: what is left of the answer
                // wipes itself when it goes.
                let credential = NwFillCredential {
                    username: SecretText::from(std::mem::take(&mut credential.username)),
                    password: SecretText::from(std::mem::take(&mut credential.password)),
                    code: credential.code.take().map(SecretText::from),
                };
                (Box::into_raw(Box::new(credential)), NwProblem::None)
            }
            Ok(_) => (ptr::null_mut(), NwProblem::Internal),
            Err(unanswered) => (ptr::null_mut(), unanswered.problem()),
        }
    });
    if !problem.is_null() {
        // SAFETY: the caller promises `problem` is null or writable.
        unsafe { problem.write(why) };
    }
    credential
}

/// The username, which may be empty. The text lives as long as the credential.
///
/// # Safety
///
/// `credential` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_username(
    credential: *const NwFillCredential,
) -> *const c_char {
    // SAFETY: the caller promises `credential` is null or valid.
    unsafe { credential.as_ref() }.map_or(ptr::null(), |it| it.username.as_ptr())
}

/// The password, which may be empty. The text lives as long as the credential.
///
/// # Safety
///
/// `credential` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_password(
    credential: *const NwFillCredential,
) -> *const c_char {
    // SAFETY: the caller promises `credential` is null or valid.
    unsafe { credential.as_ref() }.map_or(ptr::null(), |it| it.password.as_ptr())
}

/// The authenticator's code for now, or null for a login that has no authenticator key.
/// The text lives as long as the credential.
///
/// # Safety
///
/// `credential` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_code(
    credential: *const NwFillCredential,
) -> *const c_char {
    // SAFETY: the caller promises `credential` is null or valid.
    unsafe { credential.as_ref() }
        .and_then(|it| it.code.as_ref())
        .map_or(ptr::null(), |code| code.as_ptr())
}

/// Frees what `nw_filler_credential` returned, after writing over the secrets in it. Null
/// is ignored.
///
/// # Safety
///
/// `credential` must be null or a pointer from `nw_filler_credential` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_fill_credential_free(credential: *mut NwFillCredential) {
    if credential.is_null() {
        return;
    }
    // SAFETY: the caller promises it came from `nw_filler_credential`. Each of its texts
    // writes itself over as it goes.
    drop(unsafe { Box::from_raw(credential) });
}
