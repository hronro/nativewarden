//! The choice of proxy, for a settings screen.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use nw_core::{ProxyForm, ProxyInput, ProxyKind, ProxyMode};

use super::{NwApp, NwProxyKind, NwProxyMode, app_of, guard, str_from, with_app};

fn kind_from(kind: u32) -> Option<ProxyKind> {
    [
        (NwProxyKind::Http, ProxyKind::Http),
        (NwProxyKind::Socks4, ProxyKind::Socks4),
        (NwProxyKind::Socks5, ProxyKind::Socks5),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == kind).then_some(named))
}

/// Reads a value of the proxy form, or `fallback` if `app` is null.
///
/// # Safety
///
/// `app` must be null or valid.
unsafe fn read_form<T>(app: *const NwApp, fallback: T, get: impl FnOnce(ProxyForm) -> T) -> T {
    // A panic is told from a null `app` by nothing the shell could act on.
    guard(None, || {
        // SAFETY: the caller promises `app` is null or valid.
        unsafe { app_of(app) }.map(|app| get(app.proxy()))
    })
    .unwrap_or(fallback)
}

fn owned(text: String) -> *mut c_char {
    CString::new(text).map_or(ptr::null_mut(), CString::into_raw)
}

/// Returns the choice of proxy to show as made. Read this and the values below again when
/// `nw_snapshot_settings_revision` increments.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_mode(app: *const NwApp) -> NwProxyMode {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe {
        read_form(app, NwProxyMode::System, |form| match form.mode {
            ProxyMode::Off => NwProxyMode::Off,
            ProxyMode::System => NwProxyMode::System,
            ProxyMode::Manual => NwProxyMode::Manual,
        })
    }
}

/// Returns whether connections follow `nw_app_proxy_mode`. They do not yet while a first proxy is
/// being entered, until `nw_app_save_proxy`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_in_use(app: *const NwApp) -> bool {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { read_form(app, false, |form| form.in_use) }
}

/// Returns a revision that increments whenever the shell is to fill in the fields anew from the
/// functions below, leaving the password field empty. It stays when `nw_app_save_proxy` refuses
/// what was typed, so that it can be corrected.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_revision(app: *const NwApp) -> u64 {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { read_form(app, 0, |form| form.revision) }
}

/// Returns the kind of the proxy last saved with `nw_app_save_proxy`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_kind(app: *const NwApp) -> NwProxyKind {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe {
        read_form(app, NwProxyKind::Http, |form| match form.kind {
            ProxyKind::Http => NwProxyKind::Http,
            ProxyKind::Socks4 => NwProxyKind::Socks4,
            ProxyKind::Socks5 => NwProxyKind::Socks5,
        })
    }
}

/// Returns the host name or IP address of the proxy last saved, empty if none was. The caller must
/// free the returned string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_host(app: *const NwApp) -> *mut c_char {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { read_form(app, ptr::null_mut(), |form| owned(form.host)) }
}

/// Returns the port of the proxy last saved, empty if none was. The caller must free the returned
/// string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_port(app: *const NwApp) -> *mut c_char {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { read_form(app, ptr::null_mut(), |form| owned(form.port)) }
}

/// Returns the user name for the proxy last saved, empty if there is none. The caller must free
/// the returned string with `nw_string_free`.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_username(app: *const NwApp) -> *mut c_char {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { read_form(app, ptr::null_mut(), |form| owned(form.username)) }
}

/// Returns whether a password is saved for the proxy. The password itself is never returned: show
/// that there is one, and pass an empty password to `nw_app_save_proxy` to leave it as it is.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_proxy_has_password(app: *const NwApp) -> bool {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { read_form(app, false, |form| form.has_password) }
}

/// Returns whether a user name and password can be given to a proxy of the given `NwProxyKind`.
#[unsafe(no_mangle)]
pub extern "C" fn nw_proxy_kind_takes_login(kind: u32) -> bool {
    kind_from(kind).is_some_and(ProxyKind::takes_login)
}

/// Returns the port that proxies of the given `NwProxyKind` usually listen on, to suggest in an
/// empty field. Returns 0 for an unknown kind.
#[unsafe(no_mangle)]
pub extern "C" fn nw_proxy_kind_usual_port(kind: u32) -> u16 {
    kind_from(kind).map_or(0, ProxyKind::usual_port)
}

/// Chooses which proxy to connect through (a `NwProxyMode`), from the next connection on.
/// `NW_PROXY_MODE_MANUAL` goes back to the proxy last saved, or if there is none only changes
/// `nw_app_proxy_mode` so that the shell shows the fields for one. Unknown modes are ignored.
///
/// Available while `NW_COMMAND_CHANGE_PROXY` is. Increments `nw_snapshot_settings_revision`, and
/// sets a snapshot problem if the choice is refused.
///
/// # Safety
///
/// `app` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_choose_proxy(app: *const NwApp, mode: u32) {
    let mode = [
        (NwProxyMode::Off, ProxyMode::Off),
        (NwProxyMode::System, ProxyMode::System),
        (NwProxyMode::Manual, ProxyMode::Manual),
    ]
    .into_iter()
    .find_map(|(number, named)| (number as u32 == mode).then_some(named));
    with_app(app, |app| {
        if let Some(mode) = mode {
            app.choose_proxy(mode);
        }
    });
}

/// Saves a proxy entered by hand and connects through it from now on. All values are as typed:
/// the core checks them, and sets a snapshot problem if they make no proxy. An empty `password`
/// leaves the saved one as it is; for another address or user name it has to be typed again.
/// Null strings count as empty, and an unknown `NwProxyKind` is ignored.
///
/// # Safety
///
/// `app` must be null or valid; the strings must each be null or NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nw_app_save_proxy(
    app: *const NwApp,
    kind: u32,
    host: *const c_char,
    port: *const c_char,
    username: *const c_char,
    password: *const c_char,
) {
    with_app(app, |app| {
        let Some(kind) = kind_from(kind) else {
            return;
        };
        // SAFETY: the caller promises null or NUL-terminated strings.
        let [host, port, username, password] =
            [host, port, username, password].map(|text| unsafe { str_from(text) }.unwrap_or(""));
        app.save_proxy(ProxyInput {
            kind,
            host,
            port,
            username,
            password,
        });
    });
}
