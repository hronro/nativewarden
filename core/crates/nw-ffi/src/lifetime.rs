//! Lifetime: making the app and freeing it, freeing a string, and what a shell may ask
//! before there is an app.

use std::{
    ffi::{CString, c_char},
    ptr,
    sync::{Arc, Condvar, LazyLock, Mutex},
    time::Duration,
};

use nw_agent::ServeError;
use nw_core::{App, Core, Paths, ServerUrls, keep_house};
use zeroize::Zeroize;

use super::{Hooks, NwApp, NwAppOptions, guard, str_from, text};

/// Returns the version of the core as a NUL-terminated UTF-8 string.
///
/// The string is owned by the library and stays valid for the lifetime of the process. The caller
/// must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_version() -> *const c_char {
    static VERSION: LazyLock<CString> = LazyLock::new(|| text(nw_core::VERSION));
    VERSION.as_ptr()
}

/// Returns the address of Bitwarden's own hosted service, which is where a login goes unless
/// the user names another server. A shell offers it as the default.
///
/// The string is owned by the library and stays valid for the lifetime of the process. The caller
/// must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn nw_default_server() -> *const c_char {
    static SERVER: LazyLock<CString> = LazyLock::new(|| text(ServerUrls::DEFAULT));
    SERVER.as_ptr()
}

/// Whether logging in to `server` would send the login across a network unencrypted: the
/// address is plain HTTP and names another machine. A shell warns before it lets that happen.
///
/// Null, and an address that makes no sense, give false; logging in to one fails by itself.
///
/// # Safety
///
/// `server` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_server_is_unencrypted(server: *const c_char) -> bool {
    guard(false, || {
        // SAFETY: the caller promises `server` is null or a NUL-terminated string.
        unsafe { str_from(server) }
            .and_then(|server| ServerUrls::from_base(server).ok())
            .is_some_and(|urls| urls.is_unencrypted())
    })
}

/// Creates the app.
///
/// Returns null on failure, and then, if `error` is not null, stores a message there that the
/// caller frees with `nw_string_free`. `options` may be null for the defaults: the usual data
/// directory, no agent, and no notifications.
///
/// # Safety
///
/// `options`, if not null, must point to a valid `NwAppOptions` whose `data_dir` is null or a
/// NUL-terminated string. `error`, if not null, must point to writable storage for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_new(
    options: *const NwAppOptions,
    error: *mut *mut c_char,
) -> *mut NwApp {
    let created = guard(Err("the core panicked while starting".to_owned()), || {
        // SAFETY: the caller promises `options` is null or valid.
        let options = unsafe { options.as_ref() };
        // SAFETY: the caller promises `data_dir` is null or a NUL-terminated string.
        let data_dir = options.and_then(|options| unsafe { str_from(options.data_dir) });
        let paths = match data_dir {
            Some(dir) => Paths::in_dir(dir),
            None => nw_agent::default_paths().map_err(|error| error.to_string())?,
        };
        // The app holds the vault's keys while it is open. A crash is not to write them
        // to a core file.
        nw_agent::keep_memory_out_of_core_files();
        let core = Arc::new(Core::open(paths).map_err(|error| error.to_string())?);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nativewarden")
            .enable_all()
            .build()
            .map_err(|error| format!("cannot start the core's threads: {error}"))?;

        let hooks = Arc::new(Hooks {
            on_change: options.and_then(|options| options.on_change),
            dispatch: options.and_then(|options| options.dispatch),
            context: options.map_or(ptr::null_mut(), |options| options.context),
            calls: Mutex::default(),
            returned: Condvar::new(),
        });
        let app = App::new(core.clone(), runtime.handle().clone(), {
            let hooks = hooks.clone();
            move || hooks.changed()
        });
        if options.is_some_and(|options| options.host_agent) {
            runtime.spawn(host_agent(core.clone()));
        } else {
            runtime.spawn(keep_house(core.clone()));
        }
        Ok(NwApp {
            app,
            core,
            fills: Mutex::default(),
            hooks,
            runtime: Some(runtime),
        })
    });
    match created {
        Ok(app) => Box::into_raw(Box::new(app)),
        Err(message) => {
            if !error.is_null() {
                // SAFETY: the caller promises `error` points to writable storage.
                unsafe { *error = text(&message).into_raw() };
            }
            ptr::null_mut()
        }
    }
}

/// Stops the app and frees it. Null is ignored.
///
/// Once this returns, neither `on_change` nor `dispatch` is called again, so the shell may then
/// let go of what `context` points to. It does not wait for work in progress, only for a call
/// to one of those two that another thread is in the middle of. It may be called from any
/// thread, and from inside `on_change`. Snapshots taken earlier stay valid.
///
/// # Safety
///
/// `app` must be null or a pointer from `nw_app_new` that has not been freed, and must not be
/// used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_free(app: *mut NwApp) {
    guard((), || {
        if app.is_null() {
            return;
        }
        // SAFETY: the caller promises `app` came from `nw_app_new` and is not used again.
        let mut app = unsafe { Box::from_raw(app) };
        app.hooks.close();
        if let Some(runtime) = app.runtime.take() {
            // Dropping a runtime waits for its threads, and this may be the shell's own thread.
            runtime.shutdown_background();
        }
    });
}

/// Frees a string that one of this library's functions returned for the caller to free:
/// each such function says so. Null is ignored.
///
/// Some of those strings are secrets: a field that was revealed, a password that was
/// generated, a code. So the string is written over before it is freed. A shell frees it as
/// soon as it has what it needs from it, and looks after its own copy.
///
/// # Safety
///
/// `string` must be null or a pointer returned by such a function, not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_string_free(string: *mut c_char) {
    guard((), || {
        if !string.is_null() {
            // SAFETY: the caller promises the pointer came from `CString::into_raw` here.
            let mut bytes = unsafe { CString::from_raw(string) }.into_bytes();
            bytes.zeroize();
        }
    });
}

/// Answers the command line from this process, and keeps the core's house.
///
/// If a background agent is already serving the profile, it is made to stop: two processes
/// each holding their own unlocked copy of one vault would only disagree with each other.
/// How that is done is `nw_agent::stop_serving`'s to say, the same as for the command
/// line's `agent stop`. One thing is not made to stop: another app, of another version.
/// Then this one goes without answering the command line, and says why where an app's
/// complaints go.
async fn host_agent(core: Arc<Core>) {
    // The agent that was asked to stop may take a moment to let go of the profile.
    for _ in 0..50 {
        match nw_agent::serve(core.clone()).await {
            Err(ServeError::AlreadyRunning) => {
                let paths = core.paths().clone();
                let stopped = tokio::task::spawn_blocking(move || {
                    nw_agent::stop_serving(&paths, |agent| !agent.in_app)
                })
                .await;
                if let Ok(Err(error)) = stopped {
                    eprintln!("cannot answer the command line from this app: {error}");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => {
                eprintln!("cannot answer the command line from this app: {error}");
                break;
            }
            // Someone ran `nw agent stop`. The app carries on without serving.
            Ok(()) => break,
        }
    }
    keep_house(core).await;
}
