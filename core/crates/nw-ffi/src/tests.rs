//! Tests that call the exported functions the way a shell written in C would: through raw
//! pointers, with a callback, and sometimes with arguments a careful caller would never pass.

use std::{
    ffi::{CStr, c_char},
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use nw_agent::protocol::Reply;
use nw_core::{Paths, VaultState};

use nw_agent::{Client, protocol::Request};

use super::*;

/// What a shell would keep behind its `context` pointer.
#[derive(Default)]
struct Context {
    changes: Mutex<u64>,
    changed: Condvar,
    dispatched: AtomicUsize,
}

extern "C" fn on_change(context: *mut c_void) {
    // SAFETY: `context` is the `Context` that the test, or the queued call this runs in, holds.
    let context = unsafe { &*context.cast::<Context>() };
    *context.changes.lock().unwrap() += 1;
    context.changed.notify_all();
}

/// Stands in for "post this to the main thread": it runs the function on another thread, a
/// little later, which is all the core may assume about a real one.
///
/// The queued call holds the context by a reference of its own, as a shell's has to: it may
/// well run after the app has been freed and the shell has let go of everything else.
extern "C" fn dispatch(
    context: *mut c_void,
    function: extern "C" fn(*mut c_void),
    argument: *mut c_void,
) {
    // SAFETY: `context` came from `Arc::as_ptr`, and the core calls this only before
    // `nw_app_free` returns, which is while the test still holds the `Arc`.
    let context = unsafe {
        Arc::increment_strong_count(context.cast::<Context>());
        Arc::from_raw(context.cast::<Context>())
    };
    context.dispatched.fetch_add(1, Ordering::SeqCst);
    let argument = argument as usize;
    thread::spawn(move || {
        function(argument as *mut c_void);
        drop(context);
    });
}

/// An app with a data directory of its own, as a shell would hold it.
struct Shell {
    app: *mut NwApp,
    context: Arc<Context>,
    dir: tempfile::TempDir,
}

impl Shell {
    fn new(host_agent: bool) -> Self {
        Self::in_dir(tempfile::tempdir().unwrap(), host_agent)
    }

    /// An app whose vault is open, with no server anywhere: the account of one of
    /// Bitwarden's vectors, on disk as a login and a sync would have left it, and unlocked.
    /// What takes an open vault and nothing of a server is tested on this, wherever the
    /// tests are run: changing the settings, for one.
    fn open(host_agent: bool) -> Self {
        Self::opened(host_agent).0
    }

    /// The same, with the master password that opens the vault again.
    fn opened(host_agent: bool) -> (Self, CString) {
        let dir = tempfile::tempdir().unwrap();
        let paths = nw_core::Paths::in_dir(dir.path());
        let password = nw_core::testing::account_on_disk(nw_core::testing::CLASSIC, &paths);
        let shell = Self::in_dir(dir, host_agent);
        let password = c(&password);
        shell.unlock(&password);
        (shell, password)
    }

    /// Unlocks the vault with the master password, and waits until it is open.
    fn unlock(&self, password: &CStr) {
        // SAFETY: the app is valid, and the password is NUL-terminated.
        unsafe { nw_app_unlock(self.app, password.as_ptr()) };
        self.until("the open vault", |snapshot| unsafe {
            nw_snapshot_screen(snapshot) == NwScreen::Unlocked
                && nw_snapshot_activity(snapshot) == NwActivity::Idle
        });
    }

    fn in_dir(dir: tempfile::TempDir, host_agent: bool) -> Self {
        let context = Arc::<Context>::default();
        let data_dir = text(dir.path().to_str().unwrap());
        let options = NwAppOptions {
            data_dir: data_dir.as_ptr(),
            host_agent,
            on_change: Some(on_change),
            dispatch: Some(dispatch),
            context: Arc::as_ptr(&context).cast_mut().cast(),
        };
        let mut error = ptr::null_mut();
        // SAFETY: the options are valid for the call, and `error` is writable.
        let app = unsafe { nw_app_new(&options, &mut error) };
        assert!(!app.is_null(), "{:?}", unsafe { str_from(error) });
        Self { app, context, dir }
    }

    /// Takes a snapshot, hands it to `read`, and frees it.
    fn read<T>(&self, read: impl FnOnce(*const NwSnapshot) -> T) -> T {
        // SAFETY: the app is valid; the snapshot is freed before returning.
        unsafe {
            let snapshot = nw_app_snapshot(self.app);
            assert!(!snapshot.is_null());
            let result = read(snapshot);
            nw_snapshot_free(snapshot);
            result
        }
    }

    /// Takes a copy of the item being edited, hands it to `read`, and frees it.
    fn draft<T>(&self, read: impl FnOnce(*const NwDraft) -> T) -> T {
        // SAFETY: the app is valid; the draft is freed before returning.
        unsafe {
            let draft = nw_app_draft(self.app);
            assert!(!draft.is_null(), "the editor is not open");
            let result = read(draft);
            nw_draft_free(draft);
            result
        }
    }

    /// The roles of the fields of the item being edited, in order.
    fn draft_roles(&self) -> Vec<NwFieldRole> {
        self.draft(|draft| unsafe {
            (0..nw_draft_field_count(draft))
                .map(|index| nw_draft_field_role(draft, index))
                .collect()
        })
    }

    /// The position of the last field of a kind in the item being edited.
    fn last_field(&self, role: NwFieldRole) -> usize {
        self.draft_roles()
            .iter()
            .rposition(|&found| found == role)
            .expect("the draft has a field of that kind")
    }

    /// The names in the list, in order.
    fn names(&self) -> Vec<String> {
        self.read(|snapshot| unsafe {
            (0..nw_snapshot_item_count(snapshot))
                .map(|index| string(nw_snapshot_item_name(snapshot, index)).unwrap())
                .collect()
        })
    }

    /// Selects the item with this name, which has to be in the list.
    fn select(&self, name: &str) {
        let id = self.read(|snapshot| unsafe {
            (0..nw_snapshot_item_count(snapshot))
                .find(|&index| {
                    string(nw_snapshot_item_name(snapshot, index)).as_deref() == Some(name)
                })
                .map(|index| c(&string(nw_snapshot_item_id(snapshot, index)).unwrap()))
        });
        let id = id.unwrap_or_else(|| panic!("{name} is not in the list"));
        // SAFETY: the app is valid and the id is a NUL-terminated string.
        unsafe { nw_app_select(self.app, id.as_ptr()) };
    }

    /// Waits until whatever was started has finished, and returns the problem it left.
    fn settled(&self, what: &str) -> NwProblem {
        self.until(what, |snapshot| unsafe {
            nw_snapshot_activity(snapshot) == NwActivity::Idle
        });
        self.read(|snapshot| unsafe { nw_snapshot_problem(snapshot) })
    }

    /// Waits, by being called back, until a snapshot satisfies `wanted`.
    fn until(&self, what: &str, wanted: impl Fn(*const NwSnapshot) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut changes = self.context.changes.lock().unwrap();
        loop {
            if self.read(&wanted) {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "the state never showed {what}");
            changes = self.context.changed.wait_timeout(changes, left).unwrap().0;
        }
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        // SAFETY: the app is valid and not used again. Once this returns the core calls the
        // shell no more, so the context can go as soon as the calls already queued have run.
        unsafe { nw_app_free(self.app) };
    }
}

/// Reads a string an accessor returned. Null becomes `None`.
fn string(pointer: *const c_char) -> Option<String> {
    // SAFETY: accessors return null or a NUL-terminated string that outlives this call.
    unsafe { str_from(pointer) }.map(str::to_owned)
}

fn c(text_: &str) -> CString {
    text(text_)
}

/// Logs in as a shell does: says where to, says that plain HTTP is meant in case that is
/// what the address is, and sends who it is.
///
/// # Safety
///
/// `app` must be null or valid.
unsafe fn log_in(app: *const NwApp, server: &CString, email: &CString, password: &CString) {
    // SAFETY: the caller promises `app` is null or valid; the strings are NUL-terminated.
    unsafe {
        nw_app_set_login_server(app, server.as_ptr());
        nw_app_set_login_allows_unencrypted(app, true);
        nw_app_login(app, email.as_ptr(), password.as_ptr());
    }
}

#[test]
fn the_version_is_the_cores() {
    // SAFETY: `nw_version` returns a NUL-terminated string that lives for the whole process.
    let version = unsafe { CStr::from_ptr(nw_version()) };
    assert_eq!(version.to_str(), Ok(nw_core::VERSION));
}

#[test]
fn a_shell_can_ask_where_a_login_goes_by_default_and_whether_it_would_be_in_the_clear() {
    let unencrypted = |server: &str| {
        let server = c(server);
        // SAFETY: the argument is a NUL-terminated string that outlives the call.
        unsafe { nw_server_is_unencrypted(server.as_ptr()) }
    };
    // SAFETY: `nw_default_server` returns a NUL-terminated string that lives for the process.
    let default = unsafe { CStr::from_ptr(nw_default_server()) };
    assert_eq!(default.to_str(), Ok("https://vault.bitwarden.com"));
    assert!(!unencrypted(default.to_str().unwrap()));

    assert!(unencrypted("http://vault.example.com"));
    assert!(!unencrypted("https://vault.example.com"));
    // This machine is not a network to cross.
    assert!(!unencrypted("http://127.0.0.1:8181"));
    // Nonsense is not warned about; logging in to it fails by itself.
    assert!(!unencrypted(""));
    assert!(!unencrypted("ftp://example.com"));
    // SAFETY: null is allowed.
    assert!(!unsafe { nw_server_is_unencrypted(ptr::null()) });
}

#[test]
fn a_new_app_is_logged_out_and_its_snapshot_can_be_read_in_full() {
    let shell = Shell::new(false);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Idle);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert!(nw_snapshot_problem_message(snapshot).is_null());
        assert!(nw_snapshot_problem_detail(snapshot).is_null());
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Nothing);
        assert_eq!(nw_snapshot_challenge(snapshot), NwChallenge::None);
        assert_eq!(nw_snapshot_two_factor_count(snapshot), 0);
        assert!(nw_snapshot_email(snapshot).is_null());
        assert!(nw_snapshot_server(snapshot).is_null());
        assert_eq!(nw_snapshot_last_sync(snapshot), -1);
        assert_eq!(string(nw_snapshot_search(snapshot)).as_deref(), Some(""));
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        // With no vault open there is no list to call empty.
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::No);
        assert!(!nw_snapshot_has_detail(snapshot));
        assert!(nw_snapshot_detail_id(snapshot).is_null());
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 0);
        assert!(!nw_snapshot_detail_trashed(snapshot));
        // There is nothing to change and no editor.
        assert!(!nw_snapshot_can_change(snapshot));
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_draft_revision(snapshot), 0);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_draft_can_save(snapshot));
        // Asking past the end of a list is answered, not punished.
        assert!(nw_snapshot_item_id(snapshot, 0).is_null());
        assert!(nw_snapshot_item_name(snapshot, 7).is_null());
        assert_eq!(nw_snapshot_item_kind(snapshot, 7), NwItemKind::Other);
        assert!(!nw_snapshot_item_favorite(snapshot, 7));
        assert!(nw_snapshot_detail_field_value(snapshot, 3).is_null());
        assert_eq!(
            nw_snapshot_two_factor_provider(snapshot, 0),
            NwTwoFactorProvider::Other
        );
    });
    // Nothing can be revealed while nobody is logged in.
    let id = c("some-id");
    unsafe {
        assert!(nw_app_reveal(shell.app, id.as_ptr(), 0).is_null());
        assert!(nw_app_totp(shell.app, id.as_ptr(), ptr::null_mut(), ptr::null_mut()).is_null());
        assert!(nw_app_draft(shell.app).is_null());
        // A setting, which is there whoever is logged in.
        assert_eq!(nw_app_clear_clipboard_seconds(shell.app), 90);
    }
}

/// Opens the editor on a new login, as a command that takes only the app.
unsafe extern "C" fn new_login(app: *const NwApp) {
    // SAFETY: the caller promises `app` is null or valid.
    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
}

#[test]
fn with_no_vault_open_there_is_nothing_to_edit_and_asking_says_so() {
    let shell = Shell::new(false);
    let problem = |command: unsafe extern "C" fn(*const NwApp)| {
        // SAFETY: the app is valid.
        unsafe { command(shell.app) };
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
            assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Idle);
            nw_snapshot_problem(snapshot)
        })
    };
    assert_eq!(problem(new_login), NwProblem::NotLoggedIn);
    assert_eq!(problem(nw_app_edit_selected), NwProblem::NotLoggedIn);
    assert_eq!(problem(nw_app_save), NwProblem::InvalidInput);
    assert_eq!(problem(nw_app_trash_selected), NwProblem::InvalidInput);
    assert_eq!(problem(nw_app_restore_selected), NwProblem::InvalidInput);
    assert_eq!(problem(nw_app_delete_selected), NwProblem::InvalidInput);

    // With no editor open, what would go into one goes nowhere.
    let text = c("text");
    unsafe {
        nw_app_draft_set_name(shell.app, text.as_ptr());
        nw_app_draft_set_value(shell.app, 0, text.as_ptr());
        nw_app_draft_set_label(shell.app, 0, text.as_ptr());
        nw_app_draft_set_concealed(shell.app, 0, true);
        nw_app_draft_add_field(shell.app, NwFieldRole::Uri as u32);
        nw_app_draft_remove_field(shell.app, 0);
        nw_app_draft_set_folder(shell.app, text.as_ptr());
        nw_app_draft_set_favorite(shell.app, true);
        nw_app_draft_generate_password(shell.app);
        nw_app_cancel_edit(shell.app);
        assert!(nw_app_draft(shell.app).is_null());
        // A scope can be asked for, and a number that is no scope is ignored.
        nw_app_set_scope(shell.app, NwScope::Trash as u32);
        nw_app_set_scope(shell.app, 99);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_draft_revision(snapshot), 0);
        // A vault that is not open has only the one scope to come back to.
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
}

#[test]
fn null_arguments_are_answered_with_nulls_and_zeros() {
    let nothing: *const NwApp = ptr::null();
    let no_snapshot: *const NwSnapshot = ptr::null();
    unsafe {
        nw_app_free(ptr::null_mut());
        nw_snapshot_free(ptr::null_mut());
        nw_string_free(ptr::null_mut());
        assert!(nw_app_snapshot(nothing).is_null());
        nw_app_set_login_server(nothing, ptr::null());
        nw_app_set_login_allows_unencrypted(nothing, true);
        nw_app_login(nothing, ptr::null(), ptr::null());
        nw_app_choose_two_factor(nothing, 0);
        nw_app_request_email_code(nothing);
        nw_app_answer_code(nothing, ptr::null());
        nw_app_cancel_login(nothing);
        nw_app_unlock(nothing, ptr::null());
        nw_app_lock(nothing);
        nw_app_logout(nothing);
        nw_app_answer_confirm(nothing, true);
        nw_app_sync(nothing);
        nw_app_set_search(nothing, ptr::null());
        nw_app_select(nothing, ptr::null());
        assert!(nw_app_reveal(nothing, ptr::null(), 0).is_null());
        assert!(nw_app_totp(nothing, ptr::null(), ptr::null_mut(), ptr::null_mut()).is_null());
        nw_app_set_scope(nothing, 0);
        nw_app_set_favorite(nothing, true);
        nw_app_trash_selected(nothing);
        nw_app_restore_selected(nothing);
        nw_app_delete_selected(nothing);
        nw_app_new_item(nothing, NwItemKind::Login as u32);
        nw_app_edit_selected(nothing);
        nw_app_save(nothing);
        nw_app_cancel_edit(nothing);
        nw_app_draft_set_name(nothing, ptr::null());
        nw_app_draft_set_value(nothing, 0, ptr::null());
        nw_app_draft_set_label(nothing, 0, ptr::null());
        nw_app_draft_set_concealed(nothing, 0, true);
        nw_app_draft_add_field(nothing, 0);
        nw_app_draft_remove_field(nothing, 0);
        nw_app_draft_set_folder(nothing, ptr::null());
        nw_app_draft_set_favorite(nothing, true);
        nw_app_draft_generate_password(nothing);
        assert_eq!(nw_app_clear_clipboard_seconds(nothing), 0);
        assert!(nw_app_draft(nothing).is_null());

        let no_draft: *const NwDraft = ptr::null();
        nw_draft_free(ptr::null_mut());
        assert_eq!(nw_draft_kind(no_draft), NwItemKind::Other);
        assert!(nw_draft_name(no_draft).is_null());
        assert!(nw_draft_folder(no_draft).is_null());
        assert!(!nw_draft_favorite(no_draft));
        assert_eq!(nw_draft_folder_count(no_draft), 0);
        assert!(nw_draft_folder_name(no_draft, 0).is_null());
        assert!(!nw_draft_can_add(no_draft, NwFieldRole::Custom as u32));
        assert_eq!(nw_draft_field_count(no_draft), 0);
        assert_eq!(nw_draft_field_role(no_draft, 0), NwFieldRole::Custom);
        assert!(nw_draft_field_label(no_draft, 0).is_null());
        assert!(nw_draft_field_value(no_draft, 0).is_null());
        assert!(!nw_draft_field_concealed(no_draft, 0));
        assert!(!nw_draft_field_can_remove(no_draft, 0));

        assert_eq!(nw_snapshot_scope(no_snapshot), NwScope::All);
        assert!(!nw_snapshot_can_change(no_snapshot));
        assert_eq!(nw_snapshot_editing(no_snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_draft_revision(no_snapshot), 0);
        assert!(!nw_snapshot_draft_changed(no_snapshot));
        assert!(!nw_snapshot_draft_can_save(no_snapshot));
        assert!(!nw_snapshot_detail_trashed(no_snapshot));

        assert_eq!(nw_snapshot_revision(no_snapshot), 0);
        assert_eq!(nw_snapshot_screen(no_snapshot), NwScreen::LoggedOut);
        assert_eq!(nw_snapshot_item_count(no_snapshot), 0);
        assert!(nw_snapshot_search(no_snapshot).is_null());
        assert!(nw_snapshot_item_id(no_snapshot, 0).is_null());
        assert!(!nw_snapshot_has_detail(no_snapshot));
        assert!(!nw_snapshot_detail_field_concealed(no_snapshot, 0));
    }

    // A live app shrugs off null strings too, and text that is not UTF-8.
    let shell = Shell::new(false);
    let not_utf8: [u8; 3] = [0xff, 0xfe, 0];
    unsafe {
        nw_app_unlock(shell.app, ptr::null());
        nw_app_answer_code(shell.app, ptr::null());
        nw_app_set_login_server(shell.app, ptr::null());
        nw_app_set_login_server(shell.app, not_utf8.as_ptr().cast());
        nw_app_set_search(shell.app, ptr::null());
        nw_app_set_search(shell.app, not_utf8.as_ptr().cast());
        nw_app_select(shell.app, ptr::null());
        assert!(nw_app_reveal(shell.app, ptr::null(), 0).is_null());
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert_eq!(string(nw_snapshot_search(snapshot)).as_deref(), Some(""));
    });
}

#[test]
fn a_command_returns_at_once_and_its_failure_arrives_as_an_announced_change() {
    let shell = Shell::new(false);
    // The form a login is entered in is the core's: where the login goes, and whether
    // going there unencrypted was said to be meant. It starts at Bitwarden's own service.
    let form = || {
        shell.read(|snapshot| unsafe {
            (
                string(nw_snapshot_login_server(snapshot)).unwrap(),
                nw_snapshot_login_warns_unencrypted(snapshot),
                nw_snapshot_login_allows_unencrypted(snapshot),
            )
        })
    };
    let default = string(nw_default_server()).unwrap();
    assert_eq!(form(), (default, false, false));
    let (plain, other) = (c("http://vault.example"), c("https://vault.example"));
    unsafe {
        // A yes where nothing is warned about is a yes to nothing.
        nw_app_set_login_allows_unencrypted(shell.app, true);
        nw_app_set_login_server(shell.app, plain.as_ptr());
    }
    assert_eq!(form(), ("http://vault.example".to_owned(), true, false));
    unsafe { nw_app_set_login_allows_unencrypted(shell.app, true) };
    assert_eq!(form(), ("http://vault.example".to_owned(), true, true));
    // It was a yes to that address, and is not one to the next.
    unsafe { nw_app_set_login_server(shell.app, other.as_ptr()) };
    assert_eq!(form(), ("https://vault.example".to_owned(), false, false));
    unsafe { nw_app_set_login_server(shell.app, plain.as_ptr()) };
    assert_eq!(form(), ("http://vault.example".to_owned(), true, false));
    // With no login waiting for a code there is no method, and no code to take.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_two_factor_chosen(snapshot), 0);
        assert!(!nw_snapshot_login_offers_methods(snapshot));
        assert!(!nw_snapshot_login_offers_email_code(snapshot));
        assert!(!nw_snapshot_login_takes_code(snapshot));
    });
    let nobody: *const NwSnapshot = ptr::null();
    unsafe {
        assert!(nw_snapshot_login_server(nobody).is_null());
        assert!(!nw_snapshot_login_warns_unencrypted(nobody));
        assert!(!nw_snapshot_login_allows_unencrypted(nobody));
        assert_eq!(nw_snapshot_two_factor_chosen(nobody), 0);
        assert!(!nw_snapshot_login_offers_methods(nobody));
        assert!(!nw_snapshot_login_offers_email_code(nobody));
        assert!(!nw_snapshot_login_takes_code(nobody));
    }

    let before = shell.read(|snapshot| unsafe { nw_snapshot_revision(snapshot) });
    // Nothing listens on port 9, so this fails without needing a server.
    let (server, email, password) = (c("http://127.0.0.1:9"), c("nobody@example.com"), c("x"));
    let started = Instant::now();
    unsafe { log_in(shell.app, &server, &email, &password) };
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "a command must not block"
    );

    shell.until("the network problem", |snapshot| unsafe {
        nw_snapshot_problem(snapshot) == NwProblem::Network
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert!(nw_snapshot_revision(snapshot) > before);
        let message = string(nw_snapshot_problem_message(snapshot)).unwrap();
        assert!(message.contains("could not reach the server"), "{message}");
        // Which server, and how it failed, says more than that it could not be reached.
        assert_eq!(
            string(nw_snapshot_problem_detail(snapshot)).as_deref(),
            Some(message.as_str())
        );
        // With nothing under way, the problem is what the one line for the vault says.
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Problem);
    });
    // The changes came through the shell's dispatcher, not straight from a core thread.
    assert!(shell.context.dispatched.load(Ordering::SeqCst) > 0);
    assert!(*shell.context.changes.lock().unwrap() > 0);

    // An empty email address is refused by the core, and that is a problem to show as well.
    let empty = c("");
    unsafe { log_in(shell.app, &server, &empty, &password) };
    shell.until("the bad-input problem", |snapshot| unsafe {
        nw_snapshot_problem(snapshot) == NwProblem::InvalidInput
    });
}

#[test]
fn an_app_that_cannot_open_its_directory_says_why() {
    // A file where the data directory should be.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-directory");
    std::fs::write(&file, "x").unwrap();
    let data_dir = c(file.join("inside").to_str().unwrap());
    let options = NwAppOptions {
        data_dir: data_dir.as_ptr(),
        host_agent: false,
        on_change: None,
        dispatch: None,
        context: ptr::null_mut(),
    };
    let mut error = ptr::null_mut();
    unsafe {
        assert!(nw_app_new(&options, &mut error).is_null());
        let message = string(error).expect("an explanation");
        // It names what it could not use, whatever the system's own words for why.
        assert!(message.contains("not-a-directory"), "{message}");
        nw_string_free(error);
        // Not wanting the explanation is fine too.
        assert!(nw_app_new(&options, ptr::null_mut()).is_null());
    }
}

/// A shell function that stays inside until the test lets it out.
struct Slow {
    calls: AtomicUsize,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

extern "C" fn slow_on_change(context: *mut c_void) {
    // SAFETY: `context` is the `Slow` the test below owns until it ends.
    let slow = unsafe { &*context.cast::<Slow>() };
    slow.calls.fetch_add(1, Ordering::SeqCst);
    let _ = slow.entered.lock().unwrap().send(());
    // Returns at once when the test has dropped its end, so a call that should never have
    // been made shows up as a wrong count and not as a test that hangs.
    let _ = slow.release.lock().unwrap().recv();
}

#[test]
fn freeing_waits_for_a_call_under_way_and_nothing_is_announced_afterwards() {
    let (entered, has_entered) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let slow = Slow {
        calls: AtomicUsize::new(0),
        entered: Mutex::new(entered),
        release: Mutex::new(released),
    };
    let hooks = Arc::new(Hooks {
        on_change: Some(slow_on_change),
        dispatch: None,
        context: (&raw const slow).cast_mut().cast(),
        calls: Mutex::default(),
        returned: Condvar::new(),
    });

    // One of the core's threads is in the middle of telling the shell about a change...
    let announcer = thread::spawn({
        let hooks = hooks.clone();
        move || hooks.changed()
    });
    has_entered.recv_timeout(Duration::from_secs(10)).unwrap();

    // ...when the shell frees the app. That must not return while the call is still running:
    // the shell lets go of its context as soon as it does.
    let closed = Arc::new(AtomicBool::new(false));
    let closer = thread::spawn({
        let (hooks, closed) = (hooks.clone(), closed.clone());
        move || {
            hooks.close();
            closed.store(true, Ordering::SeqCst);
        }
    });
    thread::sleep(Duration::from_millis(100));
    assert!(
        !closed.load(Ordering::SeqCst),
        "closing did not wait for the call under way"
    );

    release.send(()).unwrap();
    drop(release);
    closer.join().unwrap();
    announcer.join().unwrap();
    assert!(closed.load(Ordering::SeqCst));

    // And from then on the shell hears nothing more.
    hooks.changed();
    assert_eq!(slow.calls.load(Ordering::SeqCst), 1);
}

/// A shell that frees its app from inside the callback that tells it about a change.
struct Impatient {
    app: AtomicPtr<NwApp>,
    calls: AtomicUsize,
    /// Free only when called on a thread other than this one, if any.
    not_on: Option<thread::ThreadId>,
}

extern "C" fn impatient_on_change(context: *mut c_void) {
    // SAFETY: `context` is the `Impatient` the test below owns until it ends.
    let impatient = unsafe { &*context.cast::<Impatient>() };
    impatient.calls.fetch_add(1, Ordering::SeqCst);
    if impatient.not_on == Some(thread::current().id()) {
        return;
    }
    let app = impatient.app.swap(ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: the pointer is the app's, taken out so that it is freed once.
    unsafe { nw_app_free(app) };
}

/// Creates an app that announces changes to `impatient` directly, with no dispatcher.
fn impatient_app(impatient: &Impatient, dir: &tempfile::TempDir) -> *mut NwApp {
    let data_dir = c(dir.path().to_str().unwrap());
    let options = NwAppOptions {
        data_dir: data_dir.as_ptr(),
        host_agent: false,
        on_change: Some(impatient_on_change),
        dispatch: None,
        context: (&raw const *impatient).cast_mut().cast(),
    };
    // SAFETY: the options are valid for the call.
    let app = unsafe { nw_app_new(&options, ptr::null_mut()) };
    assert!(!app.is_null());
    impatient.app.store(app, Ordering::SeqCst);
    app
}

#[test]
fn an_app_can_be_freed_from_inside_the_callback_a_command_runs() {
    let dir = tempfile::tempdir().unwrap();
    let impatient = Impatient {
        app: AtomicPtr::new(ptr::null_mut()),
        calls: AtomicUsize::new(0),
        not_on: None,
    };
    let app = impatient_app(&impatient, &dir);

    // With no dispatcher the change is announced before the command returns, on this thread,
    // and the callback frees the app the command is still running in.
    let search = c("anything");
    unsafe { nw_app_set_search(app, search.as_ptr()) };

    assert!(impatient.app.load(Ordering::SeqCst).is_null());
    assert_eq!(impatient.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn an_app_can_be_freed_from_inside_a_callback_on_one_of_the_cores_threads() {
    let dir = tempfile::tempdir().unwrap();
    let impatient = Impatient {
        app: AtomicPtr::new(ptr::null_mut()),
        calls: AtomicUsize::new(0),
        not_on: Some(thread::current().id()),
    };
    let app = impatient_app(&impatient, &dir);

    // The login is announced as under way on this thread, which the callback lets pass. Its
    // failure is announced from one of the core's own threads, and there the app is freed.
    let (server, email, password) = (c("http://127.0.0.1:9"), c("nobody@example.com"), c("x"));
    unsafe { log_in(app, &server, &email, &password) };

    let deadline = Instant::now() + Duration::from_secs(30);
    while !impatient.app.load(Ordering::SeqCst).is_null() {
        assert!(Instant::now() < deadline, "the failure was never announced");
        thread::sleep(Duration::from_millis(10));
    }
    let calls = impatient.calls.load(Ordering::SeqCst);
    assert!(calls >= 2, "{calls}");
    // Nothing follows the call that freed it.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(impatient.calls.load(Ordering::SeqCst), calls);
}

#[test]
fn an_app_that_hosts_the_agent_answers_the_command_line() {
    let shell = Shell::new(true);
    let mut client = command_line(&shell);
    assert_eq!(state_seen_by(&mut client), VaultState::LoggedOut);
}

/// Connects to the app the way `nw` does, once the app has started answering.
fn command_line(shell: &Shell) -> Client {
    let paths = Paths::in_dir(shell.dir.path());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::connect(&paths) {
            Ok(client) => {
                assert!(client.is_compatible());
                return client;
            }
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the app never started answering: {error}"
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn state_seen_by(client: &mut Client) -> VaultState {
    let Reply::Status(status) = client.call(Request::Status).unwrap() else {
        panic!("expected the status");
    };
    status.state
}

/// An app has to end when it is told to. The agent, run as a process of its own, takes
/// `SIGTERM` and `SIGINT` over so that it can tidy up first, and a signal once taken over that
/// way is never handed back; inside an app that would leave `kill`, and the end of a login
/// session, with nothing to act on.
#[cfg(unix)]
#[test]
fn an_app_that_hosts_the_agent_leaves_the_signals_of_its_process_alone() {
    let shell = Shell::new(true);
    // Whatever serving sets up has been set up by the time a client is answered.
    drop(command_line(&shell));
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: with no new action given, `sigaction` only reports the current one.
        let current = unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(signal, ptr::null(), &mut current), 0);
            current
        };
        assert_eq!(
            current.sa_sigaction,
            libc::SIG_DFL,
            "signal {signal} was taken over"
        );
    }
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn the_whole_first_slice_through_the_c_abi() {
    use nw_testkit::{LoginSpec, TestAccount, TestKdf};

    let server = nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server");
    let setup = tokio::runtime::Runtime::new().unwrap();
    let account = setup.block_on(async {
        let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
        account
            .create_login(&LoginSpec {
                name: "GitHub",
                username: Some("octocat"),
                password: Some("hunter2"),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                uris: &["https://github.com/login"],
                fields: &[("PIN", "1234", true)],
                ..LoginSpec::default()
            })
            .await;
        account
            .create_login(&LoginSpec {
                name: "Bank",
                username: Some("me"),
                ..LoginSpec::default()
            })
            .await;
        account
    });

    let shell = Shell::new(true);
    let (address, email, password) = (c(&account.server), c(&account.email), c(&account.password));
    unsafe { log_in(shell.app, &address, &email, &password) };
    shell.until("the unlocked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });

    // The list.
    let github = shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_email(snapshot)).as_deref(),
            Some(account.email.as_str())
        );
        assert!(nw_snapshot_last_sync(snapshot) > 0);
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Synced);
        assert_eq!(nw_snapshot_item_count(snapshot), 2);
        assert_eq!(
            string(nw_snapshot_item_name(snapshot, 0)).as_deref(),
            Some("Bank")
        );
        assert_eq!(
            string(nw_snapshot_item_name(snapshot, 1)).as_deref(),
            Some("GitHub")
        );
        assert_eq!(
            string(nw_snapshot_item_subtitle(snapshot, 1)).as_deref(),
            Some("octocat")
        );
        assert_eq!(nw_snapshot_item_kind(snapshot, 1), NwItemKind::Login);
        string(nw_snapshot_item_id(snapshot, 1)).unwrap()
    });

    // Searching.
    let needle = c("bank");
    unsafe { nw_app_set_search(shell.app, needle.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
        assert_eq!(
            string(nw_snapshot_search(snapshot)).as_deref(),
            Some("bank")
        );
    });
    // Why a list has nothing in it is said: here, nothing matches. With nothing searched
    // for, a place that has nothing says that.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::No);
    });
    let nothing_like_it = c("  no such thing anywhere ");
    unsafe { nw_app_set_search(shell.app, nothing_like_it.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::NothingFound);
    });
    let only_spaces = c("   ");
    unsafe {
        nw_app_set_search(shell.app, only_spaces.as_ptr());
        nw_app_set_scope(shell.app, NwScope::Trash as u32);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert_eq!(nw_snapshot_items_empty(snapshot), NwEmptiness::NothingThere);
    });
    unsafe {
        nw_app_set_scope(shell.app, NwScope::All as u32);
        assert_eq!(nw_snapshot_items_empty(ptr::null()), NwEmptiness::No);
    }
    unsafe { nw_app_set_search(shell.app, ptr::null()) };

    // The detail of one item, and its secrets on request.
    let id = c(&github);
    unsafe { nw_app_select(shell.app, id.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_has_detail(snapshot));
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("GitHub")
        );
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 5);
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 0),
            NwFieldRole::Username
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("octocat")
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 1),
            NwFieldRole::Password
        );
        assert!(nw_snapshot_detail_field_concealed(snapshot, 1));
        assert!(
            nw_snapshot_detail_field_value(snapshot, 1).is_null(),
            "no secret in a snapshot"
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 2),
            NwFieldRole::Totp
        );
        assert_eq!(nw_snapshot_detail_field_role(snapshot, 3), NwFieldRole::Uri);
        // What each value is, whether a click copies it, and what a browser opens for it
        // are said field by field, so that no shell works them out for itself.
        assert_eq!(
            nw_snapshot_detail_field_kind(snapshot, 0),
            NwValueKind::Text
        );
        assert!(nw_snapshot_detail_field_copies(snapshot, 0));
        assert!(nw_snapshot_detail_field_opens(snapshot, 0).is_null());
        let address = string(nw_snapshot_detail_field_value(snapshot, 3)).unwrap();
        assert_eq!(
            string(nw_snapshot_detail_field_opens(snapshot, 3)),
            Some(address)
        );
        assert!(nw_snapshot_detail_field_opens(snapshot, 99).is_null());
        assert!(!nw_snapshot_detail_field_copies(snapshot, 99));
        // A command that copies a field says which field it is about.
        let about = |command: NwCommand| nw_snapshot_detail_command_field(snapshot, command as u32);
        assert_eq!(about(NwCommand::CopyUsername), 0);
        assert_eq!(about(NwCommand::CopyPassword), 1);
        assert_eq!(about(NwCommand::CopySendLink), usize::MAX);
        assert_eq!(about(NwCommand::Sync), usize::MAX);
        assert_eq!(nw_snapshot_detail_command_field(snapshot, 999), usize::MAX);
        assert_eq!(
            nw_snapshot_detail_command_field(ptr::null(), NwCommand::CopyUsername as u32),
            usize::MAX
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 4),
            NwFieldRole::Custom
        );
        assert_eq!(
            string(nw_snapshot_detail_field_label(snapshot, 4)).as_deref(),
            Some("PIN")
        );
        assert!(nw_snapshot_detail_field_value(snapshot, 4).is_null());
    });
    unsafe {
        let revealed = nw_app_reveal(shell.app, id.as_ptr(), 1);
        assert_eq!(string(revealed).as_deref(), Some("hunter2"));
        nw_string_free(revealed);
        let (mut seconds_left, mut period) = (0u32, 0u32);
        let code = nw_app_totp(shell.app, id.as_ptr(), &mut seconds_left, &mut period);
        assert_eq!(string(code).unwrap().len(), 6);
        assert!((1..=30).contains(&seconds_left));
        // How long a code lasts in all is said too, so that no shell has to guess it.
        assert_eq!(period, 30);
        nw_string_free(code);
        assert!(nw_app_reveal(shell.app, id.as_ptr(), 99).is_null());
    }
    // A character is a letter, a digit or something else, the same for every shell.
    assert_eq!(nw_character_kind('a' as u32), NwCharacterKind::Letter);
    assert_eq!(nw_character_kind('7' as u32), NwCharacterKind::Digit);
    assert_eq!(nw_character_kind('!' as u32), NwCharacterKind::Other);
    assert_eq!(nw_character_kind(0xD800), NwCharacterKind::Other);

    // Locking, a wrong password, and the right one.
    unsafe { nw_app_lock(shell.app) };
    shell.until("the lock screen", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert!(!nw_snapshot_has_detail(snapshot));
    });
    unsafe { assert!(nw_app_reveal(shell.app, id.as_ptr(), 1).is_null()) };
    let wrong = c("not the password");
    unsafe { nw_app_unlock(shell.app, wrong.as_ptr()) };
    shell.until("the wrong-password problem", |snapshot| unsafe {
        nw_snapshot_problem(snapshot) == NwProblem::WrongPassword
    });
    // A wrong password is its own explanation: there is a message, and nothing to add.
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_problem_message(snapshot).is_null());
        assert!(nw_snapshot_problem_detail(snapshot).is_null());
    });
    unsafe { nw_app_unlock(shell.app, password.as_ptr()) };
    shell.until("the unlocked vault again", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_problem(snapshot) == NwProblem::None
    });

    // The command line shares the vault the app holds. It finds it unlocked, without a
    // password of its own, and reads from it...
    let mut client = command_line(&shell);
    assert_eq!(state_seen_by(&mut client), VaultState::Unlocked);
    let Reply::Items(items) = client
        .call(Request::List {
            trash: true,
            address: None,
        })
        .unwrap()
    else {
        panic!("expected the items");
    };
    assert_eq!(items.len(), 2);
    // ...and when it locks the vault, the app shows the lock screen.
    client.call(Request::Lock).unwrap();
    shell.until(
        "the lock screen, locked from the command line",
        |snapshot| unsafe { nw_snapshot_screen(snapshot) == NwScreen::Locked },
    );
    assert_eq!(state_seen_by(&mut client), VaultState::Locked);
}

/// Logs a shell in to a new account that has a folder and one login in it.
fn logged_in_shell() -> (Shell, nw_testkit::TestAccount) {
    logged_in(Shell::new(false))
}

/// Logs this shell in to a new account that has a folder and one login in it.
fn logged_in(shell: Shell) -> (Shell, nw_testkit::TestAccount) {
    use nw_testkit::{LoginSpec, TestAccount, TestKdf};

    let server = nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server");
    let setup = tokio::runtime::Runtime::new().unwrap();
    let account = setup.block_on(async {
        let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
        account.create_folder("Work").await;
        account.create_folder("Personal").await;
        account
            .create_login(&LoginSpec {
                name: "GitHub",
                username: Some("octocat"),
                password: Some("hunter2"),
                totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                uris: &["https://github.com/login", "https://gist.github.com"],
                notes: Some("A sample login."),
                fields: &[("Plan", "free", false), ("PIN", "1234", true)],
                ..LoginSpec::default()
            })
            .await;
        account
    });

    let (address, email, password) = (c(&account.server), c(&account.email), c(&account.password));
    unsafe { log_in(shell.app, &address, &email, &password) };
    shell.until("the unlocked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    (shell, account)
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn an_item_is_made_and_changed_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let check = tokio::runtime::Runtime::new().unwrap();
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_can_change(snapshot));
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });

    // MARK: a new login

    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
    let opened_at = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_draft_can_save(snapshot), "it has no name yet");
        nw_snapshot_draft_revision(snapshot)
    });
    assert!(opened_at > 0);
    shell.draft(|draft| unsafe {
        assert_eq!(nw_draft_kind(draft), NwItemKind::Login);
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some(""));
        assert!(nw_draft_folder(draft).is_null());
        assert!(!nw_draft_favorite(draft));
        // The folders there are, in alphabetical order.
        assert_eq!(nw_draft_folder_count(draft), 2);
        assert_eq!(
            string(nw_draft_folder_name(draft, 0)).as_deref(),
            Some("Personal")
        );
        assert_eq!(
            string(nw_draft_folder_name(draft, 1)).as_deref(),
            Some("Work")
        );
        assert!(nw_draft_folder_name(draft, 2).is_null());
        assert!(nw_draft_can_add(draft, NwFieldRole::Uri as u32));
        assert!(nw_draft_can_add(draft, NwFieldRole::Custom as u32));
        assert!(!nw_draft_can_add(draft, NwFieldRole::Password as u32));
        assert!(!nw_draft_can_add(draft, 9_999));
        // Past the end.
        assert!(nw_draft_field_value(draft, 99).is_null());
        assert!(!nw_draft_field_can_remove(draft, 99));
    });
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::Username,
            NwFieldRole::Password,
            NwFieldRole::Totp,
            NwFieldRole::Uri,
            NwFieldRole::Notes,
        ]
    );

    // Saving what cannot be saved says why and leaves the editor open.
    unsafe { nw_app_save(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
    });

    // What is typed goes in without the draft having to be read again.
    let (name, username, address) = (c("Example"), c("someone"), c("https://example.com"));
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 0, username.as_ptr());
        nw_app_draft_set_value(app, 3, address.as_ptr());
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), opened_at);
        assert!(nw_snapshot_draft_changed(snapshot));
        assert!(nw_snapshot_draft_can_save(snapshot));
    });

    // A generated password is something the shell has to read back.
    unsafe { nw_app_draft_generate_password(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), opened_at + 1);
    });
    let generated = shell.draft(|draft| unsafe {
        assert!(nw_draft_field_concealed(draft, 1));
        string(nw_draft_field_value(draft, 1)).unwrap()
    });
    assert_eq!(generated.len(), 20);

    // Rows are added after the last of their kind, and the draft is to be read again.
    unsafe {
        nw_app_draft_add_field(app, NwFieldRole::Uri as u32);
        nw_app_draft_add_field(app, NwFieldRole::Custom as u32);
        // Neither of these is a kind there can be more of.
        nw_app_draft_add_field(app, NwFieldRole::Password as u32);
        nw_app_draft_add_field(app, 9_999);
    }
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::Username,
            NwFieldRole::Password,
            NwFieldRole::Totp,
            NwFieldRole::Uri,
            NwFieldRole::Uri,
            NwFieldRole::Custom,
            NwFieldRole::Notes,
        ]
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), opened_at + 3);
    });
    shell.draft(|draft| unsafe {
        let can_remove: Vec<bool> = (0..7)
            .map(|index| nw_draft_field_can_remove(draft, index))
            .collect();
        assert_eq!(can_remove, [false, false, false, true, true, true, false]);
    });
    let (label, pin, notes, folder) = (c("PIN"), c("4321"), c("Made in a test."), c("Work"));
    let no_such_folder = c("No such folder");
    unsafe {
        // The second address is left empty, and is not saved.
        nw_app_draft_set_label(app, 5, label.as_ptr());
        nw_app_draft_set_value(app, 5, pin.as_ptr());
        nw_app_draft_set_concealed(app, 5, true);
        nw_app_draft_set_value(app, 6, notes.as_ptr());
        nw_app_draft_set_folder(app, no_such_folder.as_ptr());
        nw_app_draft_set_folder(app, folder.as_ptr());
        nw_app_draft_set_favorite(app, true);
        // A name is for a custom field. The username has none to set.
        nw_app_draft_set_label(app, 0, label.as_ptr());
    }
    shell.draft(|draft| unsafe {
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some("Example"));
        assert_eq!(string(nw_draft_folder(draft)).as_deref(), Some("Work"));
        assert!(nw_draft_favorite(draft));
        assert_eq!(string(nw_draft_field_label(draft, 0)).as_deref(), Some(""));
        assert_eq!(
            string(nw_draft_field_label(draft, 5)).as_deref(),
            Some("PIN")
        );
        assert_eq!(
            string(nw_draft_field_value(draft, 5)).as_deref(),
            Some("4321")
        );
        assert!(nw_draft_field_concealed(draft, 5));
    });

    // While the editor is open, what is selected and what is listed stay put.
    unsafe {
        nw_app_set_scope(app, NwScope::Trash as u32);
        nw_app_trash_selected(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
    });

    unsafe { nw_app_save(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Saving);
    });
    assert_eq!(shell.settled("the login saved"), NwProblem::None);
    let example = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert!(!nw_snapshot_draft_changed(snapshot));
        // The new login is the selected one.
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("Example")
        );
        assert_eq!(
            string(nw_snapshot_detail_folder(snapshot)).as_deref(),
            Some("Work")
        );
        assert!(nw_snapshot_detail_favorite(snapshot));
        assert!(!nw_snapshot_detail_trashed(snapshot));
        // Username, password, one address, the field, the notes.
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 5);
        assert!(nw_snapshot_detail_field_concealed(snapshot, 3));
        string(nw_snapshot_detail_id(snapshot)).unwrap()
    });
    assert_eq!(shell.names(), ["Example", "GitHub"]);
    assert!(unsafe { nw_app_draft(app) }.is_null());
    unsafe {
        let id = c(&example);
        let revealed = nw_app_reveal(app, id.as_ptr(), 1);
        assert_eq!(string(revealed), Some(generated));
        nw_string_free(revealed);
    }

    // MARK: an existing item

    shell.select("GitHub");
    unsafe { nw_app_edit_selected(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::Item);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_draft_can_save(snapshot), "nothing has changed");
    });
    let github = shell.read(|snapshot| unsafe { string(nw_snapshot_detail_id(snapshot)).unwrap() });
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::Username,
            NwFieldRole::Password,
            NwFieldRole::Totp,
            NwFieldRole::Uri,
            NwFieldRole::Uri,
            NwFieldRole::Custom,
            NwFieldRole::Custom,
            NwFieldRole::Notes,
        ]
    );
    shell.draft(|draft| unsafe {
        let value = |index| string(nw_draft_field_value(draft, index)).unwrap();
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some("GitHub"));
        assert_eq!(value(0), "octocat");
        // The secrets are there to be edited,
        assert_eq!(value(1), "hunter2");
        // and of the authenticator, the key and not a code.
        assert_eq!(value(2), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(value(4), "https://gist.github.com");
        assert_eq!(
            string(nw_draft_field_label(draft, 6)).as_deref(),
            Some("PIN")
        );
        assert_eq!(value(6), "1234");
        assert!(nw_draft_field_concealed(draft, 6));
        assert!(!nw_draft_field_concealed(draft, 5));
    });

    // Selecting something else is not done while an editor is open.
    let other = c(&example);
    unsafe { nw_app_select(app, other.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_detail_id(snapshot)),
            Some(github.clone())
        );
    });

    // Abandoning an edit leaves the item as it was.
    let renamed = c("GitHub (renamed)");
    unsafe { nw_app_draft_set_name(app, renamed.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_draft_changed(snapshot));
        assert!(nw_snapshot_draft_can_save(snapshot));
    });
    // Something would be lost, so the core asks before it closes the editor, and does not
    // close it on a no.
    unsafe { nw_app_cancel_edit(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::DiscardEdits);
        assert_eq!(
            string(nw_snapshot_confirm_subject(snapshot)).as_deref(),
            Some("")
        );
        assert_ne!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe { nw_app_answer_confirm(app, false) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
        assert_ne!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert!(nw_snapshot_draft_changed(snapshot));
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    // A no to nothing is nothing, and a yes to nothing is refused.
    unsafe { nw_app_answer_confirm(app, false) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    unsafe { nw_app_answer_confirm(app, true) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        assert_ne!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe {
        nw_app_cancel_edit(app);
        nw_app_answer_confirm(app, true);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("GitHub")
        );
    });

    // A real edit: a new name and password, the first address gone, a field shown that was
    // concealed, another added, and out of favour with no folder.
    unsafe { nw_app_edit_selected(app) };
    let (name, password, tier, gold) =
        (c("GitHub (work)"), c("correct horse"), c("Tier"), c("gold"));
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 1, password.as_ptr());
        nw_app_draft_remove_field(app, 3);
        // The username cannot be taken away, only emptied.
        nw_app_draft_remove_field(app, 0);
    }
    assert_eq!(shell.draft_roles().len(), 7);
    let pin = shell.last_field(NwFieldRole::Custom);
    unsafe {
        nw_app_draft_set_concealed(app, pin, false);
        nw_app_draft_add_field(app, NwFieldRole::Custom as u32);
    }
    let added = shell.last_field(NwFieldRole::Custom);
    assert_eq!(added, pin + 1);
    unsafe {
        nw_app_draft_set_label(app, added, tier.as_ptr());
        nw_app_draft_set_value(app, added, gold.as_ptr());
        nw_app_draft_set_folder(app, folder.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the item saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(
            string(nw_snapshot_detail_id(snapshot)),
            Some(github.clone())
        );
        assert_eq!(
            string(nw_snapshot_detail_name(snapshot)).as_deref(),
            Some("GitHub (work)")
        );
        assert_eq!(
            string(nw_snapshot_detail_folder(snapshot)).as_deref(),
            Some("Work")
        );
        let fields: Vec<(NwFieldRole, Option<String>)> =
            (0..nw_snapshot_detail_field_count(snapshot))
                .map(|index| {
                    (
                        nw_snapshot_detail_field_role(snapshot, index),
                        string(nw_snapshot_detail_field_value(snapshot, index)),
                    )
                })
                .collect();
        assert_eq!(
            fields,
            [
                (NwFieldRole::Username, Some("octocat".into())),
                (NwFieldRole::Password, None),
                (NwFieldRole::Totp, None),
                (NwFieldRole::Uri, Some("https://gist.github.com".into())),
                (NwFieldRole::Custom, Some("free".into())),
                // No longer concealed.
                (NwFieldRole::Custom, Some("1234".into())),
                (NwFieldRole::Custom, Some("gold".into())),
                (NwFieldRole::Notes, Some("A sample login.".into())),
            ]
        );
    });
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);
    // The server has it, with the old password in its history.
    let stored = check.block_on(account.item(&github));
    assert_eq!(stored["passwordHistory"].as_array().map(Vec::len), Some(1));
    assert_eq!(stored["login"]["uris"].as_array().map(Vec::len), Some(1));
    assert_eq!(stored["fields"].as_array().map(Vec::len), Some(3));

    // MARK: favourites, the trash, and for good

    unsafe { nw_app_set_scope(app, NwScope::Favorites as u32) };
    assert_eq!(shell.names(), ["Example"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Favorites);
        // What is not in the trash stays selected across these two scopes.
        assert!(nw_snapshot_has_detail(snapshot));
    });
    unsafe { nw_app_set_favorite(app, true) };
    assert_eq!(shell.settled("the item marked"), NwProblem::None);
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);
    unsafe { nw_app_set_favorite(app, false) };
    assert_eq!(shell.settled("the item unmarked"), NwProblem::None);
    assert_eq!(shell.names(), ["Example"]);
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };

    // Into the trash: out of the list, and no longer selected.
    shell.select("GitHub (work)");
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("the item trashed"), NwProblem::None);
    assert_eq!(shell.names(), ["Example"]);
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_has_detail(snapshot)) });
    // With nothing selected there is nothing to trash.
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("nothing"), NwProblem::InvalidInput);

    unsafe { nw_app_set_scope(app, NwScope::Trash as u32) };
    assert_eq!(shell.names(), ["GitHub (work)"]);
    shell.select("GitHub (work)");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_trashed(snapshot)) });
    // What is in the trash is not edited, marked or trashed again.
    for refused in [
        nw_app_edit_selected as unsafe extern "C" fn(*const NwApp),
        nw_app_trash_selected,
    ] {
        unsafe { refused(app) };
        assert_eq!(shell.settled("a refusal"), NwProblem::InvalidInput);
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        });
    }

    // Back out of it.
    unsafe { nw_app_restore_selected(app) };
    assert_eq!(shell.settled("the item restored"), NwProblem::None);
    assert!(shell.names().is_empty());
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_has_detail(snapshot)) });
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);

    // An item that is not in the trash is not deleted, whatever is asked.
    shell.select("Example");
    unsafe { nw_app_delete_selected(app) };
    assert_eq!(shell.settled("a refusal"), NwProblem::InvalidInput);
    unsafe { nw_app_restore_selected(app) };
    assert_eq!(shell.settled("a refusal"), NwProblem::InvalidInput);
    assert_eq!(shell.names(), ["Example", "GitHub (work)"]);

    // Thrown away, and then deleted.
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("the item trashed"), NwProblem::None);
    unsafe { nw_app_set_scope(app, NwScope::Trash as u32) };
    shell.select("Example");
    // Deleting is asked about, by the item's name, and is not done until the answer is yes.
    let asked = || {
        shell.read(|snapshot| unsafe {
            (
                nw_snapshot_confirm(snapshot),
                string(nw_snapshot_confirm_subject(snapshot)),
            )
        })
    };
    assert_eq!(asked(), (NwConfirm::None, None));
    unsafe { nw_app_delete_selected(app) };
    assert_eq!(asked(), (NwConfirm::DeleteItem, Some("Example".to_owned())));
    assert_eq!(shell.names(), ["Example"]);
    unsafe { nw_app_answer_confirm(app, false) };
    assert_eq!(asked(), (NwConfirm::None, None));
    assert_eq!(shell.names(), ["Example"]);
    // The question is about the item that is being looked at, and goes when that does.
    unsafe {
        nw_app_delete_selected(app);
        nw_app_select(app, ptr::null());
    }
    assert_eq!(asked(), (NwConfirm::None, None));
    unsafe { nw_app_answer_confirm(app, true) };
    assert_eq!(shell.settled("a yes to nothing"), NwProblem::InvalidInput);
    assert_eq!(shell.names(), ["Example"]);
    shell.select("Example");
    assert_eq!(asked(), (NwConfirm::None, None));
    unsafe {
        nw_app_delete_selected(app);
        nw_app_answer_confirm(app, true);
    }
    assert_eq!(shell.settled("the item deleted"), NwProblem::None);
    assert_eq!(asked(), (NwConfirm::None, None));
    assert!(shell.names().is_empty());
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };
    assert_eq!(shell.names(), ["GitHub (work)"]);

    // MARK: an editor does not outlast the open vault

    shell.select("GitHub (work)");
    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_set_name(app, renamed.as_ptr());
        nw_app_set_scope(app, NwScope::Favorites as u32);
        nw_app_lock(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert!(!nw_snapshot_draft_changed(snapshot));
        assert!(!nw_snapshot_can_change(snapshot));
    });
    assert!(unsafe { nw_app_draft(app) }.is_null());
    let password = c(&account.password);
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    shell.until("the vault open again", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    // Nothing of the abandoned edit was saved.
    assert_eq!(shell.names(), ["GitHub (work)"]);
}

/// The places in the snapshot, each as its scope, the kind or the folder that goes with it,
/// and how many items it has.
fn places(shell: &Shell) -> Vec<(NwScope, NwItemKind, Option<String>, usize)> {
    shell.read(|snapshot| unsafe {
        (0..nw_snapshot_place_count(snapshot))
            .map(|index| {
                (
                    nw_snapshot_place_scope(snapshot, index),
                    nw_snapshot_place_kind(snapshot, index),
                    string(nw_snapshot_place_folder(snapshot, index)),
                    nw_snapshot_place_items(snapshot, index),
                )
            })
            .collect()
    })
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn every_kind_of_item_and_the_places_they_are_in_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let other = NwItemKind::Other;
    // So that the server has its answer ready when the app asks for this icon below.
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(account.warm_icon("github.com"));

    // MARK: the places

    let at_first = places(&shell);
    assert_eq!(
        at_first,
        [
            (NwScope::All, other, None, 1),
            (NwScope::Favorites, other, None, 0),
            (NwScope::Kind, NwItemKind::Login, None, 1),
            (NwScope::Kind, NwItemKind::Card, None, 0),
            (NwScope::Kind, NwItemKind::Identity, None, 0),
            (NwScope::Kind, NwItemKind::SecureNote, None, 0),
            (NwScope::Kind, NwItemKind::SshKey, None, 0),
            (NwScope::Folder, other, Some("Personal".to_owned()), 0),
            (NwScope::Folder, other, Some("Work".to_owned()), 0),
            (NwScope::NoFolder, other, None, 1),
            (NwScope::Sends, other, None, 0),
            (NwScope::Trash, other, None, 0),
        ]
    );
    // Which part of the list each place is in, the core says: a shell puts its headings
    // where the part changes.
    let sections: Vec<NwPlaceSection> = shell.read(|snapshot| unsafe {
        (0..nw_snapshot_place_count(snapshot))
            .map(|index| nw_snapshot_place_section(snapshot, index))
            .collect()
    });
    {
        use NwPlaceSection::{Apart, Everything, Folders, Kinds};
        assert_eq!(
            sections,
            [
                Everything, Everything, Kinds, Kinds, Kinds, Kinds, Kinds, Folders, Folders,
                Folders, Apart, Apart
            ]
        );
    }
    // Which place the list is showing is said, and a place is chosen by where it is among
    // them: a shell compares no scopes.
    let (count, current) = shell.read(|snapshot| unsafe {
        (
            nw_snapshot_place_count(snapshot),
            nw_snapshot_place_current(snapshot),
        )
    });
    assert_eq!(
        (count, current),
        (12, 0),
        "everything is what is shown first"
    );
    let trash = shell.read(|snapshot| unsafe {
        (0..count)
            .find(|&index| nw_snapshot_place_scope(snapshot, index) == NwScope::Trash)
            .unwrap()
    });
    unsafe { nw_app_choose_place(shell.app, trash) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_place_current(snapshot), trash);
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Trash);
    });
    // One that is not there is refused, and what is shown stays.
    unsafe { nw_app_choose_place(shell.app, count) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        assert_eq!(nw_snapshot_place_current(snapshot), trash);
    });
    unsafe {
        nw_app_choose_place(shell.app, 0);
        nw_app_choose_place(ptr::null(), 0);
        assert_eq!(nw_snapshot_place_current(ptr::null()), 0);
    }
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_place_current(snapshot), 0) });
    // A code is shown in two halves, where it has them.
    unsafe {
        let shown = nw_code_grouped(c("123456").as_ptr());
        assert_eq!(string(shown).as_deref(), Some("123 456"));
        nw_string_free(shown);
        assert!(nw_code_grouped(ptr::null()).is_null());
    }
    let places_at = shell.read(|snapshot| unsafe {
        // Past the end.
        assert_eq!(nw_snapshot_place_scope(snapshot, 99), NwScope::All);
        assert_eq!(
            nw_snapshot_place_section(snapshot, 99),
            NwPlaceSection::Everything
        );
        assert!(nw_snapshot_place_folder(snapshot, 99).is_null());
        assert_eq!(nw_snapshot_place_items(snapshot, 99), 0);
        nw_snapshot_places_revision(snapshot)
    });

    // MARK: the selected login, and how its addresses are matched

    shell.select("GitHub");
    shell.read(|snapshot| unsafe {
        // The website it is for, by the first of its addresses.
        assert_eq!(
            string(nw_snapshot_detail_icon(snapshot)).as_deref(),
            Some("github.com")
        );
        assert_eq!(
            string(nw_snapshot_item_icon(snapshot, 0)).as_deref(),
            Some("github.com")
        );
        assert!(nw_snapshot_item_icon(snapshot, 99).is_null());
        let made = nw_snapshot_detail_created(snapshot);
        assert!(made > 1_700_000_000, "{made}");
        assert!(nw_snapshot_detail_revised(snapshot) >= made);
        assert_eq!(nw_snapshot_detail_attachment_count(snapshot), 0);
        assert!(nw_snapshot_detail_attachment_name(snapshot, 0).is_null());
        assert!(nw_snapshot_detail_attachment_save_name(snapshot, 0).is_null());
        assert_eq!(nw_snapshot_detail_attachment_size(snapshot, 0), -1);
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 3),
            NwUriMatch::Default
        );
    });
    // An icon is never waited for: there is none the first time it is asked for, and asking
    // for the icon of something that is no website on the internet asks nobody.
    let mut length = 0_usize;
    let (host, local) = (c("github.com"), c("192.168.1.1"));
    unsafe {
        assert!(nw_app_icon(app, host.as_ptr(), &mut length).is_null());
        assert!(nw_app_icon(app, local.as_ptr(), &mut length).is_null());
        assert!(nw_app_icon(app, host.as_ptr(), ptr::null_mut()).is_null());
        nw_bytes_free(ptr::null_mut(), 0);
    }
    // The icon arrives, the snapshot says so, and asking again gives it: an image, as the
    // server's icon service sent it.
    shell.until("the icon", |snapshot| unsafe {
        nw_snapshot_icons_revision(snapshot) > 0
    });
    let icon = unsafe {
        let bytes = nw_app_icon(app, host.as_ptr(), &mut length);
        assert!(!bytes.is_null());
        let icon = std::slice::from_raw_parts(bytes, length).to_vec();
        nw_bytes_free(bytes, length);
        icon
    };
    assert!(icon.len() > 16, "{length} bytes are no image");
    // It is kept, so that it is not fetched again the next time, in a file that says neither
    // which site it is for nor what it shows.
    let cache = shell.dir.path().join("icons");
    let kept: Vec<std::path::PathBuf> = std::fs::read_dir(&cache)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(kept.len(), 1);
    let name = kept[0].file_name().unwrap().to_str().unwrap();
    assert!(
        name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{name}"
    );
    let contents = std::fs::read(&kept[0]).unwrap();
    assert!(contents.len() > icon.len());
    assert!(!contents.windows(16).any(|window| window == &icon[..16]));
    assert!(!contents.windows(6).any(|window| window == b"github"));

    unsafe { nw_app_edit_selected(app) };
    let first_address = shell
        .draft_roles()
        .iter()
        .position(|&role| role == NwFieldRole::Uri)
        .unwrap();
    unsafe {
        nw_app_draft_set_matching(app, first_address, NwUriMatch::Host as u32);
        // Neither a way of matching that there is not, nor a field that is no address.
        nw_app_draft_set_matching(app, first_address + 1, 99);
        nw_app_draft_set_matching(app, 0, NwUriMatch::Never as u32);
    }
    shell.draft(|draft| unsafe {
        assert_eq!(
            nw_draft_field_matching(draft, first_address),
            NwUriMatch::Host
        );
        assert_eq!(
            nw_draft_field_matching(draft, first_address + 1),
            NwUriMatch::Default
        );
        assert_eq!(nw_draft_field_matching(draft, 0), NwUriMatch::Default);
        assert_eq!(nw_draft_field_choice_count(draft, 0), 0);
        assert!(!nw_draft_field_fixed(draft, 0));
        // What each field is edited with, and under which heading, the core says.
        assert_eq!(nw_draft_field_control(draft, 0), NwControl::Text);
        assert_eq!(nw_draft_field_control(draft, 1), NwControl::Secret);
        assert_eq!(nw_draft_field_group(draft, 0), NwFieldGroup::Main);
        assert_eq!(
            nw_draft_field_group(draft, first_address),
            NwFieldGroup::Websites
        );
        assert!(!nw_draft_field_fixed_width(draft, 0) && nw_draft_field_fixed_width(draft, 1));
        assert!(!nw_draft_field_named(draft, 0) && !nw_draft_field_conceals(draft, 1));
        let last = nw_draft_field_count(draft) - 1;
        assert_eq!(nw_draft_field_control(draft, last), NwControl::Lines);
        assert_eq!(nw_draft_field_group(draft, last), NwFieldGroup::Notes);
        // An item of the vault is filed, can be a favourite, and can ask again.
        for part in [
            NwDraftPart::Folder,
            NwDraftPart::Favorite,
            NwDraftPart::Reprompt,
        ] {
            assert!(nw_draft_has(draft, part as u32));
        }
        assert!(!nw_draft_has(draft, 99));
        // The groups the fields are edited in, each with where its fields are.
        let groups: Vec<(NwFieldGroup, Vec<usize>, bool)> = (0..nw_draft_group_count(draft))
            .map(|group| {
                let fields = (0..nw_draft_group_field_count(draft, group))
                    .map(|index| nw_draft_group_field(draft, group, index))
                    .collect();
                (
                    nw_draft_group(draft, group),
                    fields,
                    nw_draft_group_adds(draft, group),
                )
            })
            .collect();
        // What a login is first of all, its two addresses, the two fields of its own, and
        // its notes.
        assert_eq!(
            groups,
            [
                (NwFieldGroup::Main, (0..first_address).collect(), false),
                (
                    NwFieldGroup::Websites,
                    vec![first_address, first_address + 1],
                    true
                ),
                (
                    NwFieldGroup::Custom,
                    (first_address + 2..last).collect(),
                    true
                ),
                (NwFieldGroup::Notes, vec![last], false),
            ]
        );
        assert_eq!(nw_draft_group_field(draft, 0, 99), usize::MAX);
        assert_eq!(nw_draft_group_field(draft, 99, 0), usize::MAX);
        assert_eq!(nw_draft_group(draft, 99), NwFieldGroup::Main);
        assert!(!nw_draft_group_adds(draft, 99));
        // What can be added to each group, which a shell offers and does not work out, and
        // what the core can make for a field.
        let adds: Vec<Vec<NwFieldRole>> = (0..nw_draft_group_count(draft))
            .map(|group| {
                (0..nw_draft_group_add_count(draft, group))
                    .map(|index| nw_draft_group_add(draft, group, index))
                    .collect()
            })
            .collect();
        assert!(adds.contains(&vec![NwFieldRole::Uri]));
        assert!(adds.contains(&vec![
            NwFieldRole::Custom,
            NwFieldRole::CustomBoolean,
            NwFieldRole::CustomLinked
        ]));
        assert_eq!(nw_draft_group_add_count(draft, 99), 0);
        assert_eq!(nw_draft_group_add(draft, 0, 99), NwFieldRole::Custom);
        let fields = nw_draft_field_count(draft);
        let made: Vec<NwMakes> = (0..fields)
            .map(|index| nw_draft_field_makes(draft, index))
            .filter(|made| *made != NwMakes::Nothing)
            .collect();
        assert_eq!(made, [NwMakes::Password]);
        for index in 0..fields {
            assert_eq!(
                nw_draft_field_chooses_matching(draft, index),
                nw_draft_field_role(draft, index) == NwFieldRole::Uri
            );
        }
        assert_eq!(nw_draft_field_makes(draft, 99), NwMakes::Nothing);
        assert!(!nw_draft_field_chooses_matching(draft, 99));
    });
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_draft_can_save(snapshot)) });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("the matching saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 3),
            NwUriMatch::Host
        );
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 4),
            NwUriMatch::Default
        );
        assert_eq!(
            nw_snapshot_detail_field_matching(snapshot, 0),
            NwUriMatch::Default
        );
    });

    // MARK: a card, made while looking at a folder

    let work = c("Work");
    unsafe { nw_app_set_scope_folder(app, work.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Folder);
        assert_eq!(
            string(nw_snapshot_scope_folder(snapshot)).as_deref(),
            Some("Work")
        );
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
    });
    unsafe {
        // A kind that nothing can be made of opens no editor.
        nw_app_new_item(app, NwItemKind::Other as u32);
        nw_app_new_item(app, 99);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe { nw_app_new_item(app, NwItemKind::Card as u32) };
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::CardholderName,
            NwFieldRole::CardBrand,
            NwFieldRole::CardNumber,
            NwFieldRole::CardExpiryMonth,
            NwFieldRole::CardExpiryYear,
            NwFieldRole::CardSecurityCode,
            NwFieldRole::Notes,
        ]
    );
    shell.draft(|draft| unsafe {
        assert_eq!(nw_draft_kind(draft), NwItemKind::Card);
        // It starts out in the folder being looked at.
        assert_eq!(string(nw_draft_folder(draft)).as_deref(), Some("Work"));
        assert!(!nw_draft_can_add(draft, NwFieldRole::Uri as u32));
        assert_eq!(nw_draft_field_choice_count(draft, 1), 10);
        assert_eq!(
            string(nw_draft_field_choice(draft, 1, 0)).as_deref(),
            Some("Visa")
        );
        assert!(nw_draft_field_choice(draft, 1, 10).is_null());
        assert_eq!(nw_draft_field_choice_count(draft, 3), 12);
        assert_eq!(
            string(nw_draft_field_choice(draft, 3, 11)).as_deref(),
            Some("12")
        );
        assert_eq!(nw_draft_field_choice_count(draft, 2), 0);
        assert!(nw_draft_field_choice(draft, 99, 0).is_null());
        assert!(nw_draft_field_concealed(draft, 2) && nw_draft_field_concealed(draft, 5));
        // A brand is one of a few things or none of them; a number is a secret line.
        assert_eq!(nw_draft_field_control(draft, 1), NwControl::Choice);
        assert!(!nw_draft_field_required(draft, 1));
        assert_eq!(nw_draft_field_control(draft, 2), NwControl::Secret);
        assert!(nw_draft_field_fixed_width(draft, 2));
    });
    let (name, brand, no_brand, number, month) = (
        c("Visa"),
        c("Visa"),
        c("Monopoly"),
        c("4111111111111111"),
        c("7"),
    );
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 1, brand.as_ptr());
        // What is not one of the brands is not taken.
        nw_app_draft_set_value(app, 1, no_brand.as_ptr());
        nw_app_draft_set_value(app, 2, number.as_ptr());
        nw_app_draft_set_value(app, 3, month.as_ptr());
    }
    shell.draft(|draft| unsafe {
        assert_eq!(
            string(nw_draft_field_value(draft, 1)).as_deref(),
            Some("Visa")
        );
    });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("the card saved"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        // It is the selected item, in the folder that is still being looked at.
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Folder);
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::Card);
        assert_eq!(
            string(nw_snapshot_detail_folder(snapshot)).as_deref(),
            Some("Work")
        );
        assert!(nw_snapshot_detail_icon(snapshot).is_null());
        assert!(nw_snapshot_item_icon(snapshot, 0).is_null());
        let roles: Vec<NwFieldRole> = (0..nw_snapshot_detail_field_count(snapshot))
            .map(|index| nw_snapshot_detail_field_role(snapshot, index))
            .collect();
        assert_eq!(
            roles,
            [
                NwFieldRole::CardBrand,
                NwFieldRole::CardNumber,
                NwFieldRole::CardExpiryMonth
            ]
        );
        assert!(nw_snapshot_places_revision(snapshot) > places_at);
    });

    // MARK: an SSH key, made among the cards

    unsafe { nw_app_set_scope_kind(app, NwItemKind::Card as u32) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Kind);
        assert_eq!(nw_snapshot_scope_kind(snapshot), NwItemKind::Card);
        assert!(nw_snapshot_scope_folder(snapshot).is_null());
        assert_eq!(nw_snapshot_item_count(snapshot), 1);
    });
    unsafe {
        // No such kind to look at.
        nw_app_set_scope_kind(app, NwItemKind::Other as u32);
        nw_app_set_scope(app, NwScope::Kind as u32);
        nw_app_set_scope(app, NwScope::Folder as u32);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope_kind(snapshot), NwItemKind::Card);
    });
    unsafe { nw_app_new_item(app, NwItemKind::SshKey as u32) };
    shell.read(|snapshot| unsafe {
        // An SSH key is not a card: the list shows everything again.
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
    });
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::SshPrivateKey,
            NwFieldRole::SshPublicKey,
            NwFieldRole::SshFingerprint,
            NwFieldRole::Notes,
        ]
    );
    let key = |shell: &Shell| {
        shell.draft(|draft| unsafe {
            assert!(!nw_draft_field_fixed(draft, 0));
            assert!(nw_draft_field_fixed(draft, 1) && nw_draft_field_fixed(draft, 2));
            assert!(nw_draft_field_concealed(draft, 0));
            assert_eq!(nw_draft_field_control(draft, 0), NwControl::SecretLines);
            assert_eq!(nw_draft_field_control(draft, 1), NwControl::Shown);
            assert_eq!(nw_draft_field_control(draft, 2), NwControl::Shown);
            [0, 1, 2].map(|index| string(nw_draft_field_value(draft, index)).unwrap())
        })
    };
    let [private, public, fingerprint] = key(&shell);
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(public.starts_with("ssh-ed25519 "));
    assert!(fingerprint.starts_with("SHA256:"));
    let revision = shell.read(|snapshot| unsafe { nw_snapshot_draft_revision(snapshot) });

    // Another key is made on request, and the draft is to be read again.
    unsafe { nw_app_draft_generate_ssh_key(app) };
    let [_, second_public, _] = key(&shell);
    assert_ne!(second_public, public);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), revision + 1);
    });
    // The first one pasted back: what follows from it follows, and is to be read again.
    // What follows cannot be typed over.
    let (pasted, nonsense, name) = (c(&private), c("ssh-ed25519 mine"), c("Server"));
    unsafe {
        nw_app_draft_set_value(app, 0, pasted.as_ptr());
        nw_app_draft_set_value(app, 1, nonsense.as_ptr());
        nw_app_draft_set_name(app, name.as_ptr());
    }
    assert_eq!(
        key(&shell),
        [private.clone(), public.clone(), fingerprint.clone()]
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_draft_revision(snapshot), revision + 2);
        assert!(nw_snapshot_draft_can_save(snapshot));
    });
    // Something that is no key cannot be saved, and saving says what is wrong with it.
    let no_key = c("hunter2");
    unsafe {
        nw_app_draft_set_value(app, 0, no_key.as_ptr());
        nw_app_save(app);
    }
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_draft_can_save(snapshot));
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        let why = string(nw_snapshot_problem_message(snapshot)).unwrap();
        assert!(why.contains("not a private key"), "{why}");
        // A problem with what is being edited is the editor's to show, and the line for
        // the vault goes on saying what it said.
        assert_eq!(nw_snapshot_status(snapshot), NwStatusLine::Synced);
    });
    unsafe {
        nw_app_draft_set_value(app, 0, pasted.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the SSH key saved"), NwProblem::None);
    let item = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::SshKey);
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 0),
            NwFieldRole::SshPublicKey
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)),
            Some(public.clone())
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 1)),
            Some(fingerprint.clone())
        );
        // The private key is there and is not in the snapshot.
        assert!(nw_snapshot_detail_field_concealed(snapshot, 2));
        assert!(nw_snapshot_detail_field_value(snapshot, 2).is_null());
        c(&string(nw_snapshot_detail_id(snapshot)).unwrap())
    });
    let revealed = unsafe { nw_app_reveal(app, item.as_ptr(), 2) };
    assert_eq!(string(revealed), Some(private));
    unsafe { nw_string_free(revealed) };

    // MARK: a note and an identity

    for (kind, fields) in [(NwItemKind::SecureNote, 1), (NwItemKind::Identity, 19)] {
        unsafe { nw_app_new_item(app, kind as u32) };
        assert_eq!(shell.draft_roles().len(), fields);
        let name = c(if kind == NwItemKind::Identity {
            "Me"
        } else {
            "A note"
        });
        let (text, title) = (c("some text"), c("Dr"));
        unsafe {
            nw_app_draft_set_name(app, name.as_ptr());
            nw_app_draft_set_value(app, fields - 1, text.as_ptr());
            if kind == NwItemKind::Identity {
                nw_app_draft_set_value(app, 0, title.as_ptr());
                nw_app_draft_set_value(app, 1, text.as_ptr());
            }
            nw_app_save(app);
        }
        assert_eq!(shell.settled("the item saved"), NwProblem::None);
        shell.read(|snapshot| unsafe {
            assert_eq!(nw_snapshot_detail_kind(snapshot), kind);
        });
    }
    assert_eq!(shell.names(), ["A note", "GitHub", "Me", "Server", "Visa"]);
    let now: Vec<usize> = places(&shell).iter().map(|place| place.3).collect();
    assert_eq!(now, [5, 0, 1, 1, 1, 1, 1, 0, 1, 4, 0, 0]);

    // MARK: folders

    let (new, renamed, taken, missing) = (c("Travel"), c("Trips"), c("Work"), c("No such"));
    unsafe { nw_app_create_folder(app, new.as_ptr()) };
    assert_eq!(shell.settled("the folder made"), NwProblem::None);
    let folders = |shell: &Shell| -> Vec<String> {
        places(shell)
            .into_iter()
            .filter_map(|place| place.2)
            .collect()
    };
    assert_eq!(folders(&shell), ["Personal", "Travel", "Work"]);
    // A name that is taken, and a folder that is not there.
    unsafe { nw_app_create_folder(app, taken.as_ptr()) };
    assert_eq!(shell.settled("the folder refused"), NwProblem::InvalidInput);
    unsafe { nw_app_rename_folder(app, new.as_ptr(), taken.as_ptr()) };
    assert_eq!(shell.settled("the name refused"), NwProblem::InvalidInput);
    unsafe { nw_app_rename_folder(app, missing.as_ptr(), renamed.as_ptr()) };
    assert_eq!(shell.settled("no such folder"), NwProblem::NotFound);
    unsafe { nw_app_delete_folder(app, missing.as_ptr()) };
    assert_eq!(shell.settled("no such folder"), NwProblem::NotFound);

    // A folder that is being looked at goes on being looked at under its new name.
    unsafe {
        nw_app_set_scope_folder(app, new.as_ptr());
        nw_app_rename_folder(app, new.as_ptr(), renamed.as_ptr());
    }
    assert_eq!(shell.settled("the folder renamed"), NwProblem::None);
    assert_eq!(folders(&shell), ["Personal", "Trips", "Work"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Folder);
        assert_eq!(
            string(nw_snapshot_scope_folder(snapshot)).as_deref(),
            Some("Trips")
        );
    });
    // And one that is deleted while it is looked at gives way to everything. What was in
    // a folder stays in the vault.
    unsafe {
        nw_app_set_scope_folder(app, taken.as_ptr());
        nw_app_delete_folder(app, taken.as_ptr());
    }
    // Asked about first, by the folder's name.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::DeleteFolder);
        assert_eq!(
            string(nw_snapshot_confirm_subject(snapshot)).as_deref(),
            Some("Work")
        );
    });
    assert_eq!(folders(&shell), ["Personal", "Trips", "Work"]);
    unsafe { nw_app_answer_confirm(app, true) };
    assert_eq!(shell.settled("the folder deleted"), NwProblem::None);
    assert_eq!(folders(&shell), ["Personal", "Trips"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
    assert_eq!(shell.names(), ["A note", "GitHub", "Me", "Server", "Visa"]);
    // Looking at a folder that is not there is looking at everything.
    unsafe { nw_app_set_scope_folder(app, missing.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
    unsafe { nw_app_set_scope(app, NwScope::NoFolder as u32) };
    assert_eq!(shell.names(), ["A note", "GitHub", "Me", "Server", "Visa"]);

    // MARK: logging out takes the kept icons along

    // Logging out is asked about, by the account, and a later question takes the place of
    // an earlier one.
    unsafe {
        nw_app_delete_folder(app, renamed.as_ptr());
        nw_app_logout(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::LogOut);
        assert_eq!(
            string(nw_snapshot_confirm_subject(snapshot)),
            string(nw_snapshot_email(snapshot))
        );
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
    });
    assert!(cache.exists());
    // It is still asked of a vault that has been locked meanwhile.
    unsafe { nw_app_lock(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::LogOut);
    });
    unsafe { nw_app_answer_confirm(app, true) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
        assert!(nw_snapshot_confirm_subject(snapshot).is_null());
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::LoggedOut);
        assert_eq!(nw_snapshot_place_count(snapshot), 0);
    });
    assert!(!cache.exists());
    // With nobody logged in there is nothing to ask.
    unsafe { nw_app_logout(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::None);
    });
    // And with the vault closed no icon is given out, known a moment ago or not.
    unsafe { assert!(nw_app_icon(app, host.as_ptr(), &mut length).is_null()) };

    // MARK: nothing of this without an app

    let nothing: *const NwApp = ptr::null();
    unsafe {
        nw_app_set_scope_kind(nothing, 0);
        nw_app_set_scope_folder(nothing, taken.as_ptr());
        nw_app_set_scope_folder(app, ptr::null());
        nw_app_create_folder(nothing, taken.as_ptr());
        nw_app_create_folder(app, ptr::null());
        nw_app_rename_folder(app, ptr::null(), ptr::null());
        nw_app_delete_folder(app, ptr::null());
        nw_app_save_attachment(nothing, 0, taken.as_ptr());
        nw_app_save_attachment(app, 0, ptr::null());
        nw_app_draft_set_matching(nothing, 0, 0);
        nw_app_draft_generate_ssh_key(nothing);
        assert!(nw_app_icon(nothing, host.as_ptr(), &mut length).is_null());
        assert!(nw_app_icon(app, ptr::null(), &mut length).is_null());
        let none: *const NwSnapshot = ptr::null();
        assert_eq!(nw_snapshot_place_count(none), 0);
        assert_eq!(nw_snapshot_places_revision(none), 0);
        assert_eq!(nw_snapshot_icons_revision(none), 0);
        assert_eq!(nw_snapshot_scope_kind(none), NwItemKind::Other);
        assert!(nw_snapshot_scope_folder(none).is_null());
        assert!(nw_snapshot_detail_icon(none).is_null());
        assert_eq!(nw_snapshot_detail_created(none), -1);
        assert_eq!(nw_snapshot_detail_revised(none), -1);
        assert_eq!(nw_snapshot_detail_attachment_count(none), 0);
        assert_eq!(
            nw_snapshot_detail_field_matching(none, 0),
            NwUriMatch::Default
        );
        let no_draft: *const NwDraft = ptr::null();
        assert_eq!(nw_draft_field_matching(no_draft, 0), NwUriMatch::Default);
        assert_eq!(nw_draft_field_choice_count(no_draft, 0), 0);
        assert!(nw_draft_field_choice(no_draft, 0, 0).is_null());
        assert!(!nw_draft_field_fixed(no_draft, 0));
        assert_eq!(nw_draft_field_control(no_draft, 0), NwControl::Text);
        assert_eq!(nw_draft_field_group(no_draft, 0), NwFieldGroup::Main);
        assert!(!nw_draft_field_required(no_draft, 0));
        assert!(!nw_draft_field_named(no_draft, 0));
        assert!(!nw_draft_field_conceals(no_draft, 0));
        assert!(!nw_draft_field_fixed_width(no_draft, 0));
        assert!(!nw_draft_has(no_draft, NwDraftPart::Folder as u32));
        assert_eq!(nw_draft_group_count(no_draft), 0);
        assert_eq!(nw_draft_group_field_count(no_draft, 0), 0);
        assert_eq!(nw_snapshot_detail_field_group(none, 0), NwFieldGroup::Main);
        assert!(!nw_snapshot_detail_field_fixed_width(none, 0));
    }
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn a_send_is_made_shown_changed_and_deleted_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let roles = |shell: &Shell| -> Vec<NwFieldRole> {
        shell.read(|snapshot| unsafe {
            (0..nw_snapshot_detail_field_count(snapshot))
                .map(|index| nw_snapshot_detail_field_role(snapshot, index))
                .collect()
        })
    };
    let position = |shell: &Shell, role: NwFieldRole| {
        shell
            .draft_roles()
            .iter()
            .position(|&found| found == role)
            .expect("the draft has a field of that kind")
    };

    // The Sends are a place of their own, after the folders and before the trash.
    let listed = places(&shell);
    assert_eq!(listed[listed.len() - 2].0, NwScope::Sends);
    assert_eq!(listed[listed.len() - 2].3, 0);
    unsafe { nw_app_set_scope(app, NwScope::Sends as u32) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Sends);
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
    });

    // MARK: a new Send of some text

    unsafe {
        // Neither of these is a kind of Send.
        nw_app_new_send(app, NwItemKind::Login as u32);
        nw_app_new_send(app, NwItemKind::OtherSend as u32);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
    });
    unsafe { nw_app_new_send(app, NwItemKind::TextSend as u32) };
    assert_eq!(
        shell.draft_roles(),
        [
            NwFieldRole::SendText,
            NwFieldRole::SendDeletion,
            NwFieldRole::SendExpiration,
            NwFieldRole::SendMaxAccessCount,
            NwFieldRole::SendPassword,
            NwFieldRole::SendHideEmail,
            NwFieldRole::SendDisabled,
            NwFieldRole::Notes,
        ]
    );
    shell.draft(|draft| unsafe {
        assert_eq!(nw_draft_kind(draft), NwItemKind::TextSend);
        // A Send has no custom fields and no addresses to add.
        assert!(!nw_draft_can_add(draft, NwFieldRole::Custom as u32));
        assert!(!nw_draft_can_add(draft, NwFieldRole::Uri as u32));
        // It lasts a week unless something else is chosen, and never stops working sooner.
        assert_eq!(
            string(nw_draft_field_value(draft, 1)).as_deref(),
            Some("604800")
        );
        assert_eq!(nw_draft_field_choice_count(draft, 1), 7);
        assert_eq!(
            string(nw_draft_field_value(draft, 2)).as_deref(),
            Some("never")
        );
        assert_eq!(
            string(nw_draft_field_choice(draft, 2, 0)).as_deref(),
            Some("never")
        );
        assert_eq!(nw_draft_field_choice_count(draft, 5), 2);
        // The text is as many lines as it takes, and whether it is concealed is for the
        // user to say. When a new Send goes has to be chosen: there is nothing to leave as
        // it is. What is a yes or a no is edited as one.
        assert_eq!(nw_draft_field_control(draft, 0), NwControl::Lines);
        assert!(nw_draft_field_conceals(draft, 0));
        assert_eq!(nw_draft_field_group(draft, 0), NwFieldGroup::Main);
        assert_eq!(nw_draft_field_control(draft, 1), NwControl::Choice);
        assert!(nw_draft_field_required(draft, 1) && nw_draft_field_required(draft, 2));
        assert_eq!(nw_draft_field_group(draft, 1), NwFieldGroup::Sharing);
        assert_eq!(nw_draft_field_control(draft, 5), NwControl::YesOrNo);
        assert!(!nw_draft_field_named(draft, 5));
        // A Send is not filed, is nobody's favourite, and does not ask again.
        for part in [
            NwDraftPart::Folder,
            NwDraftPart::Favorite,
            NwDraftPart::Reprompt,
        ] {
            assert!(!nw_draft_has(draft, part as u32));
        }
    });
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::NewItem);
        assert!(
            !nw_snapshot_draft_can_save(snapshot),
            "it has neither a name nor text"
        );
    });
    let (name, text_, password, most, day) = (
        c("Wifi"),
        c("the password is swordfish"),
        c("open sesame"),
        c("3"),
        c("86400"),
    );
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 0, text_.as_ptr());
        // Shown only when whoever opens it asks.
        nw_app_draft_set_concealed(app, 0, true);
        nw_app_draft_set_value(app, 1, day.as_ptr());
        nw_app_draft_set_value(app, 3, most.as_ptr());
        nw_app_draft_set_value(app, 4, password.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the Send saved"), NwProblem::None);
    assert_eq!(shell.names(), ["Wifi"]);
    let id = shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Sends);
        assert_eq!(nw_snapshot_item_kind(snapshot, 0), NwItemKind::TextSend);
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::TextSend);
        assert!(!nw_snapshot_detail_trashed(snapshot));
        c(&string(nw_snapshot_detail_id(snapshot)).unwrap())
    });
    assert_eq!(
        roles(&shell),
        [
            NwFieldRole::SendText,
            NwFieldRole::SendLink,
            NwFieldRole::SendDeletion,
            NwFieldRole::SendAccessCount,
            NwFieldRole::SendMaxAccessCount,
            NwFieldRole::SendPassword,
        ]
    );
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    shell.read(|snapshot| unsafe {
        // The text was shared hidden, so it is concealed here too, as the link always is.
        assert!(nw_snapshot_detail_field_concealed(snapshot, 0));
        assert!(nw_snapshot_detail_field_value(snapshot, 0).is_null());
        assert!(nw_snapshot_detail_field_concealed(snapshot, 1));
        assert!(nw_snapshot_detail_field_value(snapshot, 1).is_null());
        let deleted_at: i64 = string(nw_snapshot_detail_field_value(snapshot, 2))
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (now + 86_000..now + 86_800).contains(&deleted_at),
            "{deleted_at}"
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 3)).as_deref(),
            Some("0")
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 4)).as_deref(),
            Some("3")
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 5)).as_deref(),
            Some("true")
        );
    });
    let reveal = |field: usize| {
        let value = unsafe { nw_app_reveal(app, id.as_ptr(), field) };
        let text = string(value);
        unsafe { nw_string_free(value) };
        text
    };
    assert_eq!(reveal(0).as_deref(), Some("the password is swordfish"));
    let link = reveal(1).expect("the link");
    assert!(
        link.starts_with(&format!("{}/#/send/", account.server)),
        "{link}"
    );
    assert!(reveal(99).is_none());

    // The link and the password open it for someone who has no account.
    let received = tokio::runtime::Runtime::new().unwrap().block_on(async {
        assert!(
            nw_testkit::receive_send(&account.server, &link, None)
                .await
                .is_err(),
            "it opened without its password"
        );
        nw_testkit::receive_send(&account.server, &link, Some("open sesame"))
            .await
            .unwrap()
    });
    assert_eq!(received.name, "Wifi");
    assert_eq!(received.text.as_deref(), Some("the password is swordfish"));
    assert!(received.text_hidden);

    // MARK: changing it

    // A Send is not thrown away or marked: it has no trash and is no favourite.
    unsafe { nw_app_trash_selected(app) };
    assert_ne!(shell.settled("the trash refused"), NwProblem::None);
    unsafe { nw_app_remove_send_password(app) };
    assert_eq!(shell.settled("the password taken off"), NwProblem::None);
    assert!(!roles(&shell).contains(&NwFieldRole::SendPassword));

    unsafe { nw_app_edit_selected(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::Item);
        assert!(!nw_snapshot_draft_changed(snapshot));
    });
    shell.draft(|draft| unsafe {
        assert_eq!(string(nw_draft_name(draft)).as_deref(), Some("Wifi"));
        assert_eq!(
            string(nw_draft_field_value(draft, 0)).as_deref(),
            Some("the password is swordfish")
        );
        assert!(nw_draft_field_concealed(draft, 0));
        // Neither date is chosen again, so neither will change.
        assert_eq!(string(nw_draft_field_value(draft, 1)).as_deref(), Some(""));
        assert_eq!(string(nw_draft_field_value(draft, 2)).as_deref(), Some(""));
    });
    let (renamed, new_text, yes) = (c("Guest wifi"), c("the password is marlin"), c("true"));
    let disabled = position(&shell, NwFieldRole::SendDisabled);
    unsafe {
        nw_app_draft_set_name(app, renamed.as_ptr());
        nw_app_draft_set_value(app, 0, new_text.as_ptr());
        nw_app_draft_set_concealed(app, 0, false);
        nw_app_draft_set_value(app, disabled, yes.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the Send changed"), NwProblem::None);
    assert_eq!(shell.names(), ["Guest wifi"]);
    shell.read(|snapshot| unsafe {
        // Shown at once now, so it is in the snapshot.
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("the password is marlin")
        );
    });
    assert!(roles(&shell).contains(&NwFieldRole::SendDisabled));
    // The link is the same one: a Send keeps its secret when it is changed.
    assert_eq!(reveal(1).as_deref(), Some(link.as_str()));

    // MARK: deleting it

    unsafe { nw_app_delete_selected(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_confirm(snapshot), NwConfirm::DeleteSend);
    });
    unsafe { nw_app_answer_confirm(app, true) };
    assert_eq!(shell.settled("the Send deleted"), NwProblem::None);
    assert!(shell.names().is_empty());
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_has_detail(snapshot));
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Sends);
    });

    // MARK: a file, and nothing of this without an app

    unsafe { nw_app_new_send(app, NwItemKind::FileSend as u32) };
    assert_eq!(shell.draft_roles()[0], NwFieldRole::SendFile);
    let file = shell.dir.path().join("report.txt");
    std::fs::write(&file, b"the report").unwrap();
    let (name, path) = (c("Report"), c(file.to_str().unwrap()));
    unsafe {
        nw_app_draft_set_name(app, name.as_ptr());
        nw_app_draft_set_value(app, 0, path.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the file shared"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_kind(snapshot), NwItemKind::FileSend);
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, 0),
            NwFieldRole::SendFile
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("report.txt")
        );
        assert_eq!(
            string(nw_snapshot_item_subtitle(snapshot, 0)).as_deref(),
            Some("report.txt")
        );
    });
    let nothing: *const NwApp = ptr::null();
    unsafe {
        nw_app_new_send(nothing, NwItemKind::TextSend as u32);
        nw_app_remove_send_password(nothing);
    }
}

#[test]
fn the_settings_are_read_offered_and_changed_through_the_c_abi() {
    // What the number of each setting stands for, the kinds of item there are, and the
    // symbols a password is made with are the core's to say, with no vault behind them.
    let kind = |setting: NwSetting| nw_setting_kind(setting as u32);
    assert_eq!(kind(NwSetting::LockTimeout), NwSettingKind::Duration);
    assert_eq!(kind(NwSetting::SyncInterval), NwSettingKind::Duration);
    assert_eq!(kind(NwSetting::ClearClipboard), NwSettingKind::Duration);
    assert_eq!(kind(NwSetting::LockWhenAway), NwSettingKind::YesOrNo);
    assert_eq!(kind(NwSetting::SshAgent), NwSettingKind::YesOrNo);
    assert_eq!(kind(NwSetting::SshAgentAsk), NwSettingKind::SshAsk);
    assert_eq!(kind(NwSetting::GeneratorLength), NwSettingKind::Count);
    assert_eq!(kind(NwSetting::GeneratorSymbols), NwSettingKind::YesOrNo);
    assert_eq!(nw_setting_kind(999), NwSettingKind::YesOrNo);

    let kinds: Vec<NwItemKind> = (0..nw_item_kind_count())
        .map(|index| nw_item_kind(index))
        .collect();
    assert_eq!(
        kinds,
        [
            NwItemKind::Login,
            NwItemKind::Card,
            NwItemKind::Identity,
            NwItemKind::SecureNote,
            NwItemKind::SshKey
        ]
    );
    assert_eq!(nw_item_kind(kinds.len()), NwItemKind::Other);
    assert_eq!(string(nw_generator_symbols()).as_deref(), Some("!@#$%^&*"));
    // Changing one takes the vault being open.
    let shell = Shell::open(false);
    let app = shell.app;
    let value = |setting: NwSetting| unsafe { nw_app_setting(app, setting as u32) };
    let choices = |setting: NwSetting| -> Vec<u64> {
        unsafe {
            (0..nw_app_setting_choice_count(app, setting as u32))
                .map(|index| nw_app_setting_choice(app, setting as u32, index))
                .collect()
        }
    };
    // As they are when nobody has changed anything, with what there is to choose from.
    assert_eq!(value(NwSetting::LockTimeout), 3_600);
    assert_eq!(value(NwSetting::SyncInterval), 3_600);
    assert_eq!(value(NwSetting::ClearClipboard), 90);
    assert_eq!(value(NwSetting::WebsiteIcons), 1);
    assert_eq!(
        choices(NwSetting::LockTimeout),
        [60, 300, 900, 1_800, 3_600, 14_400, 0]
    );
    assert_eq!(choices(NwSetting::WebsiteIcons), [0, 1]);
    let before = shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });

    // A change is made at once, said in the snapshot, and written down.
    unsafe { nw_app_set_setting(app, NwSetting::ClearClipboard as u32, 30) };
    assert_eq!(value(NwSetting::ClearClipboard), 30);
    assert_eq!(unsafe { nw_app_clear_clipboard_seconds(app) }, 30);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_settings_revision(snapshot), before + 1);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    let file = shell.dir.path().join("settings.json");
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["clear_clipboard_secs"], 30);
    assert_eq!(written["lock_timeout_secs"], 3_600);

    // It is signed: the file is there to be read, and is believed as this wrote it.
    assert!(written["signature"].as_str().unwrap().starts_with("v1."));

    // A value that is none of the usual ones is offered as well, for as long as it is set.
    // What something else wrote into the file meanwhile is not taken over when the file
    // is written again: it is written from what is known to be this program's own.
    std::fs::write(
        &file,
        r#"{"lock_timeout_secs": 60, "something_else": {"slipped": "in"}}"#,
    )
    .unwrap();
    unsafe {
        nw_app_set_setting(app, NwSetting::LockTimeout as u32, 42);
        nw_app_set_setting(app, NwSetting::WebsiteIcons as u32, 0);
        nw_app_set_setting(app, NwSetting::SyncInterval as u32, 0);
    }
    assert_eq!(
        choices(NwSetting::LockTimeout),
        [60, 300, 900, 1_800, 3_600, 14_400, 0, 42]
    );
    assert_eq!(value(NwSetting::WebsiteIcons), 0);
    assert_eq!(value(NwSetting::SyncInterval), 0);
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["lock_timeout_secs"], 42);
    assert_eq!(written["website_icons"], false);
    assert_eq!(written["clear_clipboard_secs"], 30);
    assert!(written.get("something_else").is_none());
    assert!(written["signature"].as_str().unwrap().starts_with("v1."));
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_notice(snapshot), NwNotice::None);
    });

    // A number that is no setting, and no app.
    unsafe {
        nw_app_set_setting(app, 99, 1);
        assert_eq!(nw_app_setting(app, 99), 0);
        assert_eq!(nw_app_setting_choice_count(app, 99), 0);
        assert_eq!(
            nw_app_setting_choice(app, NwSetting::LockTimeout as u32, 99),
            0
        );
        let nothing: *const NwApp = ptr::null();
        nw_app_set_setting(nothing, 0, 1);
        assert_eq!(nw_app_setting(nothing, 0), 0);
        assert_eq!(nw_snapshot_settings_revision(ptr::null()), 0);
    }
    // Which of an item's own fields a number stands for is known without any vault.
    assert_eq!(nw_linked_field_role(100), NwFieldRole::Username);
    assert_eq!(nw_linked_field_role(101), NwFieldRole::Password);
    assert_eq!(nw_linked_field_role(305), NwFieldRole::CardNumber);
    assert_eq!(nw_linked_field_role(7), NwFieldRole::Custom);
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn collections_past_passwords_field_kinds_and_asking_again_through_the_c_abi() {
    use nw_testkit::LoginSpec;

    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let password = c(&account.password);
    let detail_roles = |shell: &Shell| -> Vec<NwFieldRole> {
        shell.read(|snapshot| unsafe {
            (0..nw_snapshot_detail_field_count(snapshot))
                .map(|index| nw_snapshot_detail_field_role(snapshot, index))
                .collect()
        })
    };

    // MARK: a collection of an organisation

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let organization = account.create_organization("Acme").await;
        account
            .create_organization_login(
                &organization,
                &LoginSpec {
                    name: "Shared login",
                    username: Some("team"),
                    password: Some("shared-password"),
                    ..LoginSpec::default()
                },
            )
            .await;
    });
    unsafe { nw_app_sync(app) };
    shell.until("the organisation's item", |snapshot| unsafe {
        nw_snapshot_activity(snapshot) == NwActivity::Idle && nw_snapshot_item_count(snapshot) == 2
    });
    let collection = places(&shell)
        .iter()
        .position(|place| place.0 == NwScope::Collection)
        .expect("a place for the collection");
    let collection_id = shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_place_name(snapshot, collection)).as_deref(),
            Some("Default collection")
        );
        assert_eq!(nw_snapshot_place_items(snapshot, collection), 1);
        // Only a collection has a name of its own; the other places are named by the shell.
        assert!(nw_snapshot_place_name(snapshot, 0).is_null());
        assert!(nw_snapshot_place_collection(snapshot, 0).is_null());
        assert!(nw_snapshot_scope_collection(snapshot).is_null());
        c(&string(nw_snapshot_place_collection(snapshot, collection)).unwrap())
    });
    unsafe { nw_app_set_scope_collection(app, collection_id.as_ptr()) };
    assert_eq!(shell.names(), ["Shared login"]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::Collection);
        assert_eq!(
            string(nw_snapshot_scope_collection(snapshot)),
            Some(collection_id.to_str().unwrap().to_owned())
        );
    });
    shell.select("Shared login");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_collection_count(snapshot), 1);
        assert_eq!(
            string(nw_snapshot_detail_collection_name(snapshot, 0)).as_deref(),
            Some("Default collection")
        );
        assert!(nw_snapshot_detail_collection_name(snapshot, 1).is_null());
        assert_eq!(
            string(nw_snapshot_detail_organization(snapshot)).as_deref(),
            Some("Acme")
        );
    });
    // What is made is the user's own, and in no collection: the list shows everything.
    unsafe { nw_app_new_item(app, NwItemKind::Login as u32) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });
    unsafe { nw_app_cancel_edit(app) };
    // A collection that is not there is everything.
    let missing = c("00000000-0000-0000-0000-000000000000");
    unsafe { nw_app_set_scope_collection(app, missing.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_scope(snapshot), NwScope::All);
    });

    // MARK: the passwords an item had before

    shell.select("GitHub");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_collection_count(snapshot), 0);
        assert_eq!(nw_snapshot_detail_past_password_count(snapshot), 0);
        assert!(!nw_snapshot_detail_needs_password(snapshot));
    });
    let id = shell.read(|snapshot| unsafe { c(&string(nw_snapshot_detail_id(snapshot)).unwrap()) });
    for new in ["hunter3", "hunter4"] {
        let new = c(new);
        unsafe {
            nw_app_edit_selected(app);
            nw_app_draft_set_value(app, 1, new.as_ptr());
            nw_app_save(app);
        }
        assert_eq!(shell.settled("the password changed"), NwProblem::None);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_detail_past_password_count(snapshot), 2);
        assert!(nw_snapshot_detail_past_password_date(snapshot, 0) > 1_700_000_000);
        assert_eq!(nw_snapshot_detail_past_password_date(snapshot, 2), -1);
    });
    let past = |index: usize| {
        let value = unsafe { nw_app_past_password(app, id.as_ptr(), index) };
        let text = string(value);
        unsafe { nw_string_free(value) };
        text
    };
    // Newest first.
    assert_eq!(past(0).as_deref(), Some("hunter3"));
    assert_eq!(past(1).as_deref(), Some("hunter2"));
    assert_eq!(past(2), None);

    // MARK: custom fields of every kind

    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_add_field(app, NwFieldRole::CustomBoolean as u32);
        nw_app_draft_add_field(app, NwFieldRole::CustomLinked as u32);
    }
    let checkbox = shell.last_field(NwFieldRole::CustomBoolean);
    let link = shell.last_field(NwFieldRole::CustomLinked);
    assert_eq!(link, checkbox + 1, "each goes after the fields there are");
    shell.draft(|draft| unsafe {
        assert!(nw_draft_can_add(draft, NwFieldRole::CustomBoolean as u32));
        assert!(nw_draft_can_add(draft, NwFieldRole::CustomLinked as u32));
        assert_eq!(
            string(nw_draft_field_value(draft, checkbox)).as_deref(),
            Some("false")
        );
        assert_eq!(nw_draft_field_choice_count(draft, checkbox), 2);
        // The fields the user added have names of their own, whatever they are edited with.
        assert_eq!(nw_draft_field_control(draft, checkbox), NwControl::YesOrNo);
        assert_eq!(nw_draft_field_control(draft, link), NwControl::Choice);
        assert!(nw_draft_field_named(draft, checkbox) && nw_draft_field_named(draft, link));
        assert_eq!(nw_draft_field_group(draft, checkbox), NwFieldGroup::Custom);
        assert!(!nw_draft_field_conceals(draft, checkbox));
        assert!(
            nw_draft_field_conceals(draft, checkbox - 1),
            "a field of text"
        );
        // What a login has for a field to stand for: its username and its password.
        assert_eq!(nw_draft_field_choice_count(draft, link), 2);
        assert_eq!(
            string(nw_draft_field_choice(draft, link, 1)).as_deref(),
            Some("101")
        );
        assert!(nw_draft_field_can_remove(draft, checkbox));
        assert!(nw_draft_field_can_remove(draft, link));
    });
    let (agreed, yes, user, stands_for) = (c("Agreed"), c("true"), c("User"), c("100"));
    unsafe {
        nw_app_draft_set_label(app, checkbox, agreed.as_ptr());
        nw_app_draft_set_value(app, checkbox, yes.as_ptr());
        nw_app_draft_set_label(app, link, user.as_ptr());
    }
    // A link that stands for nothing yet keeps the item from being saved.
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_draft_can_save(snapshot)) });
    unsafe {
        nw_app_draft_set_value(app, link, stands_for.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the fields saved"), NwProblem::None);
    let roles = detail_roles(&shell);
    let checkbox = roles
        .iter()
        .position(|&role| role == NwFieldRole::CustomBoolean)
        .expect("the checkbox");
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_detail_field_label(snapshot, checkbox)).as_deref(),
            Some("Agreed")
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, checkbox)).as_deref(),
            Some("true")
        );
        assert_eq!(
            nw_snapshot_detail_field_role(snapshot, checkbox + 1),
            NwFieldRole::CustomLinked
        );
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, checkbox + 1)).as_deref(),
            Some("100")
        );
        // The two that were there are still there.
        assert_eq!(
            string(nw_snapshot_detail_field_label(snapshot, checkbox - 2)).as_deref(),
            Some("Plan")
        );
    });

    // MARK: an item that asks for the master password again

    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_set_reprompt(app, true);
    }
    shell.draft(|draft| unsafe { assert!(nw_draft_reprompt(draft)) });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("the item protected"), NwProblem::None);
    let reveal = |field: usize| {
        let value = unsafe { nw_app_reveal(app, id.as_ptr(), field) };
        let text = string(value);
        unsafe { nw_string_free(value) };
        text
    };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_detail_needs_password(snapshot));
        // What is not concealed is in the snapshot as ever.
        assert_eq!(
            string(nw_snapshot_detail_field_value(snapshot, 0)).as_deref(),
            Some("octocat")
        );
    });
    // Until it has been given, nothing concealed comes out, and the item is not edited.
    assert_eq!(reveal(1), None);
    assert_eq!(past(0), None);
    unsafe {
        assert!(nw_app_totp(app, id.as_ptr(), ptr::null_mut(), ptr::null_mut()).is_null());
        nw_app_edit_selected(app);
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_editing(snapshot), NwEditing::None);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
        // Being refused is not being asked: a shell asks first whether a thing can be had.
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::None);
        assert!(nw_snapshot_password_ask_item(snapshot).is_null());
    });
    let ask = || shell.read(|snapshot| unsafe { nw_snapshot_password_ask(snapshot) });
    let ready =
        |wanted: NwWanted, field: usize| unsafe { nw_app_ready_for(app, wanted as u32, field) };
    // What the core hands back for the shell to do, once the master password was given.
    let granted = || unsafe {
        let (mut wanted, mut index) = (NwWanted::Delete, usize::MAX);
        nw_app_take_granted(app, &raw mut wanted, &raw mut index).then_some((wanted, index))
    };
    assert_eq!(granted(), None, "nothing was asked for yet");

    // Which of an item's things are kept for after the master password, the core says: what
    // is not concealed can be had, and nothing is asked for it.
    assert!(ready(NwWanted::ShowField, 0), "the username");
    assert!(ready(NwWanted::CopyField, 3), "the address");
    assert!(
        ready(NwWanted::ShowField, 99),
        "a field there is not: nothing to keep back"
    );
    assert_eq!(ask(), NwPasswordAsk::None);
    assert_eq!(
        granted(),
        None,
        "what could be had at once is not handed back"
    );
    // What is concealed, the code, the passwords it had, its files and the editor cannot,
    // and the core asks for the master password, by the item's name.
    assert!(!ready(NwWanted::ShowField, 1), "the password");
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::Wanted);
        assert_eq!(
            string(nw_snapshot_password_ask_item(snapshot)).as_deref(),
            Some("GitHub")
        );
    });
    assert!(!ready(NwWanted::CopyField, 2), "the code");
    assert!(!ready(NwWanted::ShowPastPassword, 0));
    assert!(!ready(NwWanted::SaveAttachment, 0));
    assert!(!ready(NwWanted::RemoveAttachment, 0));
    assert!(!ready(NwWanted::Editor, 0));
    assert!(!ready(NwWanted::CopyPastPassword, 3));
    assert!(
        !unsafe { nw_app_ready_for(app, 99, 0) },
        "nothing a shell can want"
    );
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    assert_eq!(granted(), None, "nothing is had while it is asked for");

    // A wrong one is asked for again, and that is all that is said about it.
    let wrong = c("not the password");
    unsafe { nw_app_confirm_password(app, wrong.as_ptr()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Verifying);
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::Checking);
    });
    assert_eq!(shell.settled("the wrong password refused"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::Wrong);
        assert!(nw_snapshot_detail_needs_password(snapshot));
    });
    assert_eq!(reveal(1), None);
    assert_eq!(granted(), None, "a wrong password gets nothing");

    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("the password accepted"), NwProblem::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_password_ask(snapshot), NwPasswordAsk::None);
        assert!(!nw_snapshot_detail_needs_password(snapshot));
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
    });
    // What was wanted is handed back for the shell to do: the last thing that was asked
    // for while the password was, with its place, and once.
    assert_eq!(granted(), Some((NwWanted::CopyPastPassword, 3)));
    assert_eq!(granted(), None);
    assert!(ready(NwWanted::ShowField, 1));
    assert!(ready(NwWanted::Editor, 0));
    assert_eq!(granted(), None);
    assert_eq!(reveal(1).as_deref(), Some("hunter4"));
    assert_eq!(past(0).as_deref(), Some("hunter3"));
    unsafe {
        let code = nw_app_totp(app, id.as_ptr(), ptr::null_mut(), ptr::null_mut());
        assert!(!code.is_null());
        nw_string_free(code);
    }
    // It was given for this item while it was being looked at: look away and back, and it
    // is asked for again.
    shell.select("Shared login");
    shell.select("GitHub");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });
    assert_eq!(reveal(1), None);

    // Whoever is asked may not say, and then nothing is had and nothing is asked.
    assert!(!ready(NwWanted::ShowPastPassword, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    unsafe { nw_app_decline_password(app) };
    assert_eq!(ask(), NwPasswordAsk::None);
    assert_eq!(granted(), None, "what was wanted is forgotten");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });
    // An answer that nothing asked for is refused.
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(
        shell.settled("an answer to nothing refused"),
        NwProblem::InvalidInput
    );
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });
    // Leaving the item ends the asking for it.
    assert!(!ready(NwWanted::Editor, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    shell.select("Shared login");
    assert_eq!(ask(), NwPasswordAsk::None);
    assert!(ready(NwWanted::ShowField, 1), "an item that does not ask");
    shell.select("GitHub");
    assert_eq!(ask(), NwPasswordAsk::None);
    assert_eq!(granted(), None);
    // What was granted is for the item while it is looked at. Left before the shell took
    // it, it is gone, and coming back does not bring it back.
    assert!(!ready(NwWanted::CopyField, 1));
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("the password accepted"), NwProblem::None);
    shell.select("Shared login");
    assert_eq!(granted(), None);
    shell.select("GitHub");
    assert_eq!(granted(), None);
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });

    // Throwing the item away is kept for after the master password as well: whoever finds
    // the vault open cannot read what the item keeps, and is not to lose it for its owner
    // either. Asked of the library without the password, the item stays where it is, and
    // that is a problem and not an ask.
    let listed = |name: &str| shell.names().iter().any(|listed| listed == name);
    // A file of it is not taken off it either, and that is said before the file is even
    // looked for: this item has none.
    unsafe { nw_app_remove_attachment(app, 0) };
    assert_eq!(
        shell.settled("the removal refused"),
        NwProblem::InvalidInput
    );
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("the trash refused"), NwProblem::InvalidInput);
    assert_eq!(ask(), NwPasswordAsk::None);
    assert!(listed("GitHub"));
    // It is not in the trash, so it could not be deleted anyway, and nothing is asked for
    // that. Moving it there is what is asked about.
    assert!(ready(NwWanted::Delete, 0));
    assert_eq!(ask(), NwPasswordAsk::None);
    assert!(!ready(NwWanted::Trash, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("the password accepted"), NwProblem::None);
    assert_eq!(granted(), Some((NwWanted::Trash, 0)));
    assert!(ready(NwWanted::Trash, 0));
    unsafe { nw_app_trash_selected(app) };
    assert_eq!(shell.settled("the item trashed"), NwProblem::None);
    assert!(!listed("GitHub"));

    // The password was given for the item while it was being looked at. In the trash it
    // asks again before it is deleted for good, and is not deleted without.
    unsafe { nw_app_set_scope(app, NwScope::Trash as u32) };
    shell.select("GitHub");
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_detail_trashed(snapshot));
        assert!(nw_snapshot_detail_needs_password(snapshot));
    });
    unsafe { nw_app_delete_selected(app) };
    assert_eq!(
        shell.settled("the deletion refused"),
        NwProblem::InvalidInput
    );
    assert!(listed("GitHub"));
    assert!(ready(NwWanted::Trash, 0), "it is there already");
    assert!(!ready(NwWanted::Delete, 0));
    assert_eq!(ask(), NwPasswordAsk::Wanted);
    unsafe { nw_app_decline_password(app) };
    assert_eq!(ask(), NwPasswordAsk::None);
    // Taking it back out loses nothing, and is not asked about.
    unsafe { nw_app_restore_selected(app) };
    assert_eq!(shell.settled("the item restored"), NwProblem::None);
    unsafe { nw_app_set_scope(app, NwScope::All as u32) };
    shell.select("GitHub");
    shell.read(|snapshot| unsafe { assert!(nw_snapshot_detail_needs_password(snapshot)) });

    // Given again, the item can be edited, and told not to ask any more.
    assert!(!ready(NwWanted::Editor, 0));
    unsafe { nw_app_confirm_password(app, password.as_ptr()) };
    assert_eq!(shell.settled("the password accepted"), NwProblem::None);
    assert_eq!(granted(), Some((NwWanted::Editor, 0)));
    unsafe {
        nw_app_edit_selected(app);
        nw_app_draft_set_reprompt(app, false);
        nw_app_save(app);
    }
    assert_eq!(shell.settled("the item unprotected"), NwProblem::None);
    shell.select("Shared login");
    shell.select("GitHub");
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_detail_needs_password(snapshot)) });
    assert!(ready(NwWanted::ShowField, 1));
    assert_eq!(reveal(1).as_deref(), Some("hunter4"));

    let nothing: *const NwApp = ptr::null();
    unsafe {
        assert!(!nw_app_take_granted(
            nothing,
            ptr::null_mut(),
            ptr::null_mut()
        ));
        assert!(!nw_app_take_granted(app, ptr::null_mut(), ptr::null_mut()));
    }
    unsafe {
        nw_app_confirm_password(nothing, password.as_ptr());
        nw_app_confirm_password(app, ptr::null());
        nw_app_decline_password(nothing);
        assert!(!nw_app_ready_for(nothing, NwWanted::ShowField as u32, 0));
        nw_app_set_scope_collection(nothing, missing.as_ptr());
        nw_app_draft_set_reprompt(nothing, true);
        assert!(nw_app_past_password(nothing, id.as_ptr(), 0).is_null());
        let none: *const NwSnapshot = ptr::null();
        assert!(!nw_snapshot_detail_needs_password(none));
        assert_eq!(nw_snapshot_password_ask(none), NwPasswordAsk::None);
        assert!(nw_snapshot_password_ask_item(none).is_null());
        assert_eq!(nw_snapshot_detail_collection_count(none), 0);
        assert_eq!(nw_snapshot_detail_past_password_count(none), 0);
        assert!(nw_snapshot_place_name(none, 0).is_null());
        assert!(!nw_draft_reprompt(ptr::null()));
    }
}

#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn a_vault_is_unlocked_with_the_devices_secret_through_the_c_abi() {
    let (shell, account) = logged_in_shell();
    let app = shell.app;
    let (secret, wrong) = ([7_u8; 32], [8_u8; 32]);
    let given = b"what the shell needs to have the secret made again";
    let handle = |app: *const NwApp| -> Option<Vec<u8>> {
        let mut length = 0_usize;
        unsafe {
            let bytes = nw_app_device_unlock_handle(app, &mut length);
            if bytes.is_null() {
                return None;
            }
            let copy = std::slice::from_raw_parts(bytes, length).to_vec();
            nw_bytes_free(bytes, length);
            Some(copy)
        }
    };
    let is_set_up =
        |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_device_unlock(snapshot) });

    assert!(!is_set_up(&shell));
    assert_eq!(handle(app), None);
    let password = c(&account.password);
    let enable = |length: usize, password: &CStr| unsafe {
        nw_app_enable_device_unlock(
            app,
            secret.as_ptr(),
            length,
            given.as_ptr(),
            given.len(),
            password.as_ptr(),
        )
    };
    // Who can open the vault is not changed on the strength of its being open: it takes
    // the master password, and another one sets nothing up.
    enable(secret.len(), &c("not the master password"));
    assert_eq!(
        shell.settled("the wrong password refused"),
        NwProblem::WrongPassword
    );
    assert!(!is_set_up(&shell));
    // A secret that is too short is refused, and says so.
    enable(16, &password);
    assert_eq!(
        shell.settled("the short secret refused"),
        NwProblem::InvalidInput
    );
    assert!(!is_set_up(&shell));

    enable(secret.len(), &password);
    assert_eq!(shell.settled("the device set up"), NwProblem::None);
    assert!(is_set_up(&shell));
    assert_eq!(handle(app).as_deref(), Some(given.as_slice()));

    // Locked, the snapshot still says it is set up, which is when a shell offers it.
    unsafe { nw_app_lock(app) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert!(nw_snapshot_device_unlock(snapshot));
    });
    // Another secret opens nothing. The right one opens the vault before the call returns.
    unsafe { nw_app_unlock_with_device(app, wrong.as_ptr(), wrong.len()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
    });
    unsafe { nw_app_unlock_with_device(app, secret.as_ptr(), secret.len()) };
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert_eq!(nw_snapshot_activity(snapshot), NwActivity::Idle);
    });
    assert_eq!(shell.names(), ["GitHub"]);
    // The master password opens it as before.
    let password = c(&account.password);
    unsafe {
        nw_app_lock(app);
        nw_app_unlock(app, password.as_ptr());
    }
    shell.until("the vault opened with the password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
    });

    // MARK: settings, which a locked vault lets nobody change

    let can_change = |shell: &Shell| {
        shell
            .read(|snapshot| unsafe { nw_snapshot_can(snapshot, NwCommand::ChangeSettings as u32) })
    };
    let timeout = || unsafe { nw_app_setting(app, NwSetting::LockTimeout as u32) };
    let problem = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_problem(snapshot) });
    assert!(can_change(&shell));
    let (usual, other) = (timeout(), 900);
    assert_ne!(usual, other);
    unsafe { nw_app_lock(app) };
    assert!(!can_change(&shell));
    // A shell that lets one be chosen all the same is refused, and told so: how the vault
    // locks is not changed by whoever finds it locked.
    let revision = shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, other) };
    assert_eq!(problem(&shell), NwProblem::Locked);
    assert_eq!(timeout(), usual);
    // The number that has a shell draw its settings again goes up, so that what was
    // chosen is put back to what is so.
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_settings_revision(snapshot) > revision);
    });
    // Nor is the device taken away as a way in.
    unsafe { nw_app_disable_device_unlock(app) };
    assert_eq!(problem(&shell), NwProblem::Locked);
    assert!(is_set_up(&shell));
    assert_eq!(handle(app).as_deref(), Some(given.as_slice()));
    // Opened, it is changed as before.
    unsafe { nw_app_unlock_with_device(app, secret.as_ptr(), secret.len()) };
    assert!(can_change(&shell));
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, other) };
    assert_eq!(problem(&shell), NwProblem::None);
    assert_eq!(timeout(), other);
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, usual) };

    // MARK: asking the device without being told to

    let asks = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_asks_device(snapshot) });
    let screen = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_screen(snapshot) });
    let answered = |answer: NwDeviceAnswer, secret: *const u8, length: usize| unsafe {
        nw_app_device_answered(app, 0, answer as u32, secret, length);
    };
    // Coming to an app whose vault is open is no reason to ask the device anything.
    unsafe { nw_app_note_present(app) };
    assert!(!asks(&shell));
    // Nor is locking it: whoever did that is still sitting there, and meant to.
    unsafe { nw_app_lock(app) };
    assert!(!asks(&shell));
    // Coming back to it is.
    unsafe { nw_app_note_present(app) };
    assert!(asks(&shell));
    // A device that cannot be asked just now ends that, and is asked the next time.
    answered(NwDeviceAnswer::Unavailable, ptr::null(), 0);
    assert!(!asks(&shell));
    unsafe { nw_app_note_present(app) };
    assert!(asks(&shell));
    // Called off, it is not asked again for coming back: the system's prompt going away
    // looks just like that, and would bring the prompt straight back.
    answered(NwDeviceAnswer::Declined, ptr::null(), 0);
    assert!(!asks(&shell));
    unsafe { nw_app_note_present(app) };
    assert!(!asks(&shell));
    assert_eq!(screen(&shell), NwScreen::Locked);
    // The proof the user then asks for themselves opens the vault all the same.
    answered(NwDeviceAnswer::Proved, secret.as_ptr(), secret.len());
    assert_eq!(screen(&shell), NwScreen::Unlocked);
    // Locked again, it is asked once again. A proof that comes with no secret opens
    // nothing and is no problem: with the vault open it would have done.
    unsafe {
        nw_app_lock(app);
        nw_app_note_present(app);
    }
    assert!(asks(&shell));
    answered(NwDeviceAnswer::Proved, ptr::null(), 0);
    assert!(!asks(&shell));
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    unsafe {
        nw_app_note_present(ptr::null());
        assert!(!nw_snapshot_asks_device(ptr::null()));
        nw_app_unlock(app, password.as_ptr());
    }
    shell.until("the vault opened with the password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });

    // Switched off, the secret opens nothing any more, and nobody is asked for it.
    unsafe { nw_app_disable_device_unlock(app) };
    assert!(!is_set_up(&shell));
    assert_eq!(handle(app), None);
    unsafe {
        nw_app_lock(app);
        nw_app_note_present(app);
    }
    assert!(!asks(&shell));
    unsafe {
        nw_app_unlock_with_device(app, secret.as_ptr(), secret.len());
    }
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
    });

    // Nothing of this with nothing to do it with.
    let nothing: *const NwApp = ptr::null();
    let mut length = 0_usize;
    unsafe {
        let word = password.as_ptr();
        nw_app_enable_device_unlock(
            nothing,
            secret.as_ptr(),
            32,
            given.as_ptr(),
            given.len(),
            word,
        );
        nw_app_enable_device_unlock(app, ptr::null(), 32, given.as_ptr(), given.len(), word);
        nw_app_enable_device_unlock(app, secret.as_ptr(), 32, ptr::null(), 0, word);
        // And nothing is set up without the master password being given at all.
        nw_app_enable_device_unlock(
            app,
            secret.as_ptr(),
            32,
            given.as_ptr(),
            given.len(),
            ptr::null(),
        );
        nw_app_unlock_with_device(nothing, secret.as_ptr(), 32);
        nw_app_unlock_with_device(app, ptr::null(), 32);
        nw_app_disable_device_unlock(nothing);
        assert!(nw_app_device_unlock_handle(nothing, &mut length).is_null());
        assert!(nw_app_device_unlock_handle(app, ptr::null_mut()).is_null());
        assert!(!nw_snapshot_device_unlock(ptr::null()));
    }
    shell.read(|snapshot| unsafe { assert!(!nw_snapshot_device_unlock(snapshot)) });
}

#[test]
fn whether_the_app_keeps_an_icon_in_the_menu_bar_is_a_setting_through_the_c_abi() {
    // With nobody logged in no setting is changed: whoever logs in next would find it
    // made. They are read all the same, and are as they are when nothing is set.
    let nobodys = Shell::new(false);
    nobodys.read(|snapshot| unsafe {
        assert!(!nw_snapshot_can(snapshot, NwCommand::ChangeSettings as u32));
    });
    unsafe {
        assert_eq!(nw_app_setting(nobodys.app, NwSetting::StatusIcon as u32), 1);
        nw_app_set_setting(nobodys.app, NwSetting::StatusIcon as u32, 0);
        assert_eq!(nw_app_setting(nobodys.app, NwSetting::StatusIcon as u32), 1);
    }
    nobodys.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::NotLoggedIn);
    });
    assert!(!nobodys.dir.path().join("settings.json").exists());

    // They are changed with the vault open, and only then: a locked one lets nobody
    // change them either, which the test of the device's secret has.
    let shell = Shell::open(false);
    let value = |setting: NwSetting| unsafe { nw_app_setting(shell.app, setting as u32) };
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_can(snapshot, NwCommand::ChangeSettings as u32));
    });
    // It does, unless it is told not to.
    assert_eq!(value(NwSetting::StatusIcon), 1);
    // With an icon to be found by, an app that something other than its user started,
    // as the system does at login, keeps its window to itself. One its user started
    // shows it, and so does no app at all, which has nothing to be found by.
    unsafe {
        assert!(nw_app_starts_quietly(shell.app, false));
        assert!(!nw_app_starts_quietly(shell.app, true));
        assert!(!nw_app_starts_quietly(ptr::null(), false));
    }
    unsafe { nw_app_set_setting(shell.app, NwSetting::StatusIcon as u32, 0) };
    assert_eq!(value(NwSetting::StatusIcon), 0);
    // Without the icon there is no way to the app but its window, whoever started it.
    unsafe {
        assert!(!nw_app_starts_quietly(shell.app, false));
        assert!(!nw_app_starts_quietly(shell.app, true));
    }
    // So with locking the vault when the machine is left, which a shell reports and the
    // core decides about.
    assert_eq!(value(NwSetting::LockWhenAway), 1);
    unsafe {
        nw_app_set_setting(shell.app, NwSetting::LockWhenAway as u32, 0);
        // With no vault open there is nothing to lock, and saying so does no harm. Nor
        // does saying it of no app.
        nw_app_note_away(shell.app);
        nw_app_note_away(ptr::null());
    }
    assert_eq!(value(NwSetting::LockWhenAway), 0);
    // There is no setting numbered past the last one.
    assert_eq!(
        unsafe { nw_app_setting(shell.app, NwSetting::LockWhenAway as u32 + 1) },
        0
    );
}

/// The settings file is believed as it was written with the vault open. One that something
/// else changed is found out when the vault is unlocked: every setting is back to how it
/// starts out, and the snapshot has that for the user to be told, until they have been.
#[test]
fn settings_that_something_else_changed_are_reset_and_said_through_the_c_abi() {
    let (shell, password) = Shell::opened(false);
    let app = shell.app;
    let timeout = || unsafe { nw_app_setting(app, NwSetting::LockTimeout as u32) };
    let notice = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_notice(snapshot) });
    let revision =
        |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    let file = shell.dir.path().join("settings.json");

    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, 300) };
    assert_eq!(timeout(), 300);
    // Locked and unlocked with the file as it was written, nothing is told.
    unsafe { nw_app_lock(app) };
    shell.unlock(&password);
    assert_eq!(notice(&shell), NwNotice::None);
    assert_eq!(timeout(), 300);

    // Something else writes into it while the vault is locked: that the vault never locks.
    unsafe { nw_app_lock(app) };
    let mut altered: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    altered["lock_timeout_secs"] = 0.into();
    std::fs::write(&file, serde_json::to_vec(&altered).unwrap()).unwrap();
    let before = revision(&shell);
    shell.unlock(&password);
    assert_eq!(notice(&shell), NwNotice::SettingsReset);
    assert_eq!(timeout(), 3_600);
    assert!(
        revision(&shell) > before,
        "a shell reads its settings again"
    );
    assert!(!file.exists());
    // It stays to be told until it has been, also across a lock.
    unsafe { nw_app_lock(app) };
    assert_eq!(notice(&shell), NwNotice::SettingsReset);
    shell.unlock(&password);
    assert_eq!(notice(&shell), NwNotice::SettingsReset);
    unsafe { nw_app_dismiss_notice(app) };
    assert_eq!(notice(&shell), NwNotice::None);
    // And the settings are made again as before.
    unsafe { nw_app_set_setting(app, NwSetting::LockTimeout as u32, 900) };
    unsafe { nw_app_lock(app) };
    shell.unlock(&password);
    assert_eq!(timeout(), 900);
    assert_eq!(notice(&shell), NwNotice::None);

    // Nothing of this with nothing to do it with.
    unsafe {
        nw_app_dismiss_notice(ptr::null());
        assert_eq!(nw_snapshot_notice(ptr::null()), NwNotice::None);
    }
}

#[test]
fn what_a_generated_password_is_made_of_is_set_through_the_c_abi() {
    let shell = Shell::open(false);
    let app = shell.app;
    let value = |setting: NwSetting| unsafe { nw_app_setting(app, setting as u32) };
    let set = |setting: NwSetting, to: u64| unsafe { nw_app_set_setting(app, setting as u32, to) };
    let generate = || owned(unsafe { nw_app_generate_password(app) }).unwrap();
    let problem = |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_problem(snapshot) });
    const KINDS: [NwSetting; 4] = [
        NwSetting::GeneratorLowercase,
        NwSetting::GeneratorUppercase,
        NwSetting::GeneratorDigits,
        NwSetting::GeneratorSymbols,
    ];

    // As it starts out: twenty characters of every kind.
    assert_eq!(value(NwSetting::GeneratorLength), 20);
    assert!(KINDS.iter().all(|kind| value(*kind) == 1));
    assert_eq!(value(NwSetting::GeneratorAvoidAmbiguous), 0);
    let choices: Vec<u64> = unsafe {
        (0..nw_app_setting_choice_count(app, NwSetting::GeneratorLength as u32))
            .map(|index| nw_app_setting_choice(app, NwSetting::GeneratorLength as u32, index))
            .collect()
    };
    assert_eq!(choices.first(), Some(&8));
    assert_eq!(choices.last(), Some(&128));
    assert!(choices.contains(&20));
    let password = generate();
    assert_eq!(password.len(), 20);
    assert_ne!(generate(), password, "another each time");

    // Longer, and digits only.
    set(NwSetting::GeneratorLength, 32);
    for kind in [
        NwSetting::GeneratorLowercase,
        NwSetting::GeneratorUppercase,
        NwSetting::GeneratorSymbols,
    ] {
        set(kind, 0);
    }
    assert_eq!(problem(&shell), NwProblem::None);
    let digits = generate();
    assert_eq!(digits.len(), 32);
    assert!(digits.bytes().all(|byte| byte.is_ascii_digit()), "{digits}");
    set(NwSetting::GeneratorAvoidAmbiguous, 1);
    for _ in 0..20 {
        let digits = generate();
        assert!(!digits.contains(['0', '1']), "{digits}");
    }

    // The last kind cannot be turned off: there would be nothing to make a password of.
    set(NwSetting::GeneratorDigits, 0);
    assert_eq!(problem(&shell), NwProblem::InvalidInput);
    assert_eq!(value(NwSetting::GeneratorDigits), 1);
    assert_eq!(generate().len(), 32);
    // Nor can it be made longer or shorter than a password can be.
    for length in [0, 500] {
        set(NwSetting::GeneratorLength, length);
        assert_eq!(problem(&shell), NwProblem::InvalidInput, "{length}");
        assert_eq!(value(NwSetting::GeneratorLength), 32);
    }
    // The next change that can be made takes the complaint away.
    set(NwSetting::GeneratorLength, 12);
    assert_eq!(problem(&shell), NwProblem::None);

    // It is written down with the other settings, for the next time.
    let written = std::fs::read_to_string(shell.dir.path().join("settings.json")).unwrap();
    let written: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(written["generator"]["length"], 12);
    assert_eq!(written["generator"]["digits"], true);
    assert_eq!(written["generator"]["lowercase"], false);
    assert_eq!(written["generator"]["avoid_ambiguous"], true);

    unsafe { assert!(nw_app_generate_password(ptr::null()).is_null()) };
}

// ---------------------------------------------------------------------------------------------
// The SSH agent
// ---------------------------------------------------------------------------------------------

/// A string a function handed over to be freed. Null becomes `None`.
fn owned(pointer: *mut c_char) -> Option<String> {
    let text = string(pointer);
    // SAFETY: the pointer is null or came from the library, and is not used again.
    unsafe { nw_string_free(pointer) };
    text
}

/// A connection to the SSH agent of an app, as `ssh` makes one, once it listens.
#[cfg(unix)]
fn ssh_connection(shell: &Shell) -> std::os::unix::net::UnixStream {
    let socket = Paths::in_dir(shell.dir.path()).ssh_socket_file();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match std::os::unix::net::UnixStream::connect(&socket) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                return stream;
            }
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the SSH agent never started listening: {error}"
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Sends the SSH agent one message and reads its answer, both without the length in front.
#[cfg(unix)]
fn ask_ssh_agent(stream: &mut std::os::unix::net::UnixStream, message: &[u8]) -> Vec<u8> {
    use std::io::{Read, Write};

    stream
        .write_all(&(message.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(message).unwrap();
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length).unwrap();
    let mut answer = vec![0_u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut answer).unwrap();
    answer
}

/// A string as SSH writes one.
#[cfg(unix)]
fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut string = (bytes.len() as u32).to_be_bytes().to_vec();
    string.extend_from_slice(bytes);
    string
}

#[test]
fn the_ssh_agent_is_set_up_through_the_c_abi() {
    let shell = Shell::open(true);
    let app = shell.app;
    let value = |setting: NwSetting| unsafe { nw_app_setting(app, setting as u32) };
    let choices = |setting: NwSetting| -> Vec<u64> {
        unsafe {
            (0..nw_app_setting_choice_count(app, setting as u32))
                .map(|index| nw_app_setting_choice(app, setting as u32, index))
                .collect()
        }
    };

    // It is off until it is turned on, and asks every time unless it is told otherwise.
    assert_eq!(value(NwSetting::SshAgent), 0);
    assert_eq!(value(NwSetting::SshAgentAsk), 0);
    assert_eq!(choices(NwSetting::SshAgent), [0, 1]);
    assert_eq!(choices(NwSetting::SshAgentAsk), [0, 1, 2]);
    for (asked, kept) in [(1, 1), (2, 2), (0, 0), (7, 0)] {
        unsafe { nw_app_set_setting(app, NwSetting::SshAgentAsk as u32, asked) };
        assert_eq!(value(NwSetting::SshAgentAsk), kept, "{asked}");
    }

    // How to point `ssh` at it, in the words of the platform this was built for.
    let part = |part: NwSshSetup| owned(unsafe { nw_app_ssh_setup(app, part as u32) }).unwrap();
    let address = part(NwSshSetup::Address);
    if cfg!(windows) {
        assert!(
            address.starts_with(r"\\.\pipe\nativewarden-ssh-"),
            "{address}"
        );
        assert!(part(NwSshSetup::Shell).contains(&address));
    } else {
        let socket = shell.dir.path().join("ssh-agent.sock");
        assert_eq!(address, socket.to_str().unwrap());
        assert!(part(NwSshSetup::Shell).starts_with("export SSH_AUTH_SOCK="));
        assert!(part(NwSshSetup::Shell).contains(&address));
        assert_eq!(
            part(NwSshSetup::Config),
            format!("Host *\n    IdentityAgent \"{address}\"\n")
        );
    }
    assert!(part(NwSshSetup::Config).starts_with("Host *\n    IdentityAgent \""));
    unsafe {
        assert!(nw_app_ssh_setup(app, 3).is_null());
        assert!(nw_app_ssh_setup(ptr::null(), 0).is_null());
        // There is no item to set a server up for, and nothing goes wrong asking.
        let nothing = c("no such item");
        for part in 0..4 {
            assert!(nw_app_ssh_host_setup(app, nothing.as_ptr(), part).is_null());
        }
        assert!(nw_app_ssh_host_setup(app, ptr::null(), 0).is_null());
        assert!(nw_app_ssh_host_setup(ptr::null(), nothing.as_ptr(), 0).is_null());
    }

    // Nothing is waiting for the user, and an answer to nothing changes nothing.
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_ssh_request(snapshot), 0);
        assert!(!nw_snapshot_ssh_request_needs_approval(snapshot));
        assert!(!nw_snapshot_ssh_request_forwarded(snapshot));
        assert_eq!(nw_snapshot_ssh_request_use(snapshot), NwSshUse::Unknown);
        for text in [
            nw_snapshot_ssh_request_item_id(snapshot),
            nw_snapshot_ssh_request_key_name(snapshot),
            nw_snapshot_ssh_request_fingerprint(snapshot),
            nw_snapshot_ssh_request_use_detail(snapshot),
            nw_snapshot_ssh_request_process(snapshot),
            nw_snapshot_ssh_request_parent(snapshot),
        ] {
            assert!(text.is_null());
        }
        assert_eq!(nw_snapshot_ssh_request(ptr::null()), 0);
        assert!(nw_snapshot_ssh_request_key_name(ptr::null()).is_null());
        assert_eq!(nw_snapshot_ssh_request_use(ptr::null()), NwSshUse::Unknown);
    });
    unsafe {
        nw_app_answer_ssh_request(app, 1, true);
        nw_app_answer_ssh_request(app, 0, false);
        nw_app_answer_ssh_request(ptr::null(), 1, true);
    }

    // An app that hosts the agent is the SSH agent while the setting says so: it starts
    // listening when it is turned on, and stops when it is turned off.
    #[cfg(unix)]
    {
        let socket = Paths::in_dir(shell.dir.path()).ssh_socket_file();
        // The agent for `nw` listens either way, and the SSH agent would by the time it does.
        let _ = command_line(&shell);
        assert!(!socket.exists());
        unsafe { nw_app_set_setting(app, NwSetting::SshAgent as u32, 1) };
        assert_eq!(value(NwSetting::SshAgent), 1);
        let mut stream = ssh_connection(&shell);
        // Which keys are there: none, with nobody logged in.
        assert_eq!(ask_ssh_agent(&mut stream, &[11]), [12, 0, 0, 0, 0]);
        unsafe { nw_app_set_setting(app, NwSetting::SshAgent as u32, 0) };
        let deadline = Instant::now() + Duration::from_secs(20);
        while socket.exists() {
            assert!(Instant::now() < deadline, "the SSH agent never stopped");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

/// `ssh` asks the app for a signature, the app shows the user what is wanted, and the
/// answer decides. The asking is done as `ssh` does it, over the agent's socket.
#[cfg(unix)]
#[test]
#[ignore = "needs NW_TEST_SERVER"]
fn a_request_to_use_an_ssh_key_is_shown_and_answered_through_the_c_abi() {
    let (shell, account) = logged_in(Shell::new(true));
    let app = shell.app;

    // An SSH key item, with the key the editor made for it.
    let name = c("Deploy key");
    unsafe {
        nw_app_new_item(app, NwItemKind::SshKey as u32);
        nw_app_draft_set_name(app, name.as_ptr());
    }
    let [public, fingerprint] = shell.draft(|draft| unsafe {
        [1, 2].map(|index| string(nw_draft_field_value(draft, index)).unwrap())
    });
    unsafe { nw_app_save(app) };
    assert_eq!(shell.settled("the saved key"), NwProblem::None);
    shell.select("Deploy key");
    let item_id =
        shell.read(|snapshot| unsafe { string(nw_snapshot_detail_id(snapshot)).unwrap() });

    // How to use this one key for one server.
    let id = c(&item_id);
    let host = |part: NwSshHostSetup| {
        owned(unsafe { nw_app_ssh_host_setup(app, id.as_ptr(), part as u32) }).unwrap()
    };
    assert_eq!(host(NwSshHostSetup::FileName), "deploy-key.pub");
    assert_eq!(
        host(NwSshHostSetup::PublicKey),
        format!("{public} Deploy key\n")
    );
    let config = host(NwSshHostSetup::Config);
    assert!(
        config.starts_with("Host example.com\n    IdentityAgent \""),
        "{config}"
    );
    assert!(
        config.ends_with("    IdentityFile ~/.ssh/deploy-key.pub\n    IdentitiesOnly yes\n"),
        "{config}"
    );
    // The folder the lines name is the one the file is offered to be saved in.
    let folder = host(NwSshHostSetup::Folder);
    assert!(std::path::Path::new(&folder).ends_with(".ssh"), "{folder}");
    unsafe { assert!(nw_app_ssh_host_setup(app, id.as_ptr(), 4).is_null()) };
    // A login has no key to set up.
    shell.select("GitHub");
    let login =
        c(&shell.read(|snapshot| unsafe { string(nw_snapshot_detail_id(snapshot)).unwrap() }));
    unsafe { assert!(nw_app_ssh_host_setup(app, login.as_ptr(), 0).is_null()) };

    // Turned on, the agent lists the key under the item's name.
    unsafe { nw_app_set_setting(app, NwSetting::SshAgent as u32, 1) };
    let mut stream = ssh_connection(&shell);
    let blob = data_encoding_blob(&public);
    let mut listed = vec![12];
    listed.extend(1_u32.to_be_bytes());
    listed.extend(ssh_string(&blob));
    listed.extend(ssh_string(b"Deploy key"));
    assert_eq!(ask_ssh_agent(&mut stream, &[11]), listed);

    // What `ssh` asks to have signed in order to log in as `git`.
    let mut to_sign = ssh_string(b"what names the connection");
    to_sign.push(50);
    for part in [&b"git"[..], b"ssh-connection", b"publickey"] {
        to_sign.extend(ssh_string(part));
    }
    to_sign.push(1);
    to_sign.extend(ssh_string(b"ssh-ed25519"));
    to_sign.extend(ssh_string(&blob));
    let mut request = vec![13];
    request.extend(ssh_string(&blob));
    request.extend(ssh_string(&to_sign));
    request.extend(0_u32.to_be_bytes());
    // Asked on a thread of its own, as the answer waits for the user.
    let ask = |mut stream: std::os::unix::net::UnixStream| {
        let request = request.clone();
        thread::spawn(move || ask_ssh_agent(&mut stream, &request))
    };
    let waiting = |shell: &Shell| -> u64 {
        shell.until("a request to use the key", |snapshot| unsafe {
            nw_snapshot_ssh_request(snapshot) != 0
        });
        shell.read(|snapshot| unsafe { nw_snapshot_ssh_request(snapshot) })
    };
    let gone = |shell: &Shell| {
        shell.until("no request waiting", |snapshot| unsafe {
            nw_snapshot_ssh_request(snapshot) == 0
        });
    };
    let is_signature = |answer: &[u8]| {
        // A signature, by a key of this kind, of the length such signatures have.
        let mut expected = vec![14];
        expected.extend((4 + 11 + 4 + 64_u32).to_be_bytes());
        expected.extend(ssh_string(b"ssh-ed25519"));
        expected.extend(64_u32.to_be_bytes());
        answer.len() == expected.len() + 64 && answer.starts_with(&expected)
    };

    // It asks every time, unless told otherwise: the request waits, and says what it is.
    let asked = ask(ssh_connection(&shell));
    let first = waiting(&shell);
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_ssh_request_needs_approval(snapshot));
        assert!(!nw_snapshot_ssh_request_forwarded(snapshot));
        assert_eq!(
            string(nw_snapshot_ssh_request_item_id(snapshot)).as_deref(),
            Some(item_id.as_str())
        );
        assert_eq!(
            string(nw_snapshot_ssh_request_key_name(snapshot)).as_deref(),
            Some("Deploy key")
        );
        assert_eq!(
            string(nw_snapshot_ssh_request_fingerprint(snapshot)).as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(nw_snapshot_ssh_request_use(snapshot), NwSshUse::Login);
        assert_eq!(
            string(nw_snapshot_ssh_request_use_detail(snapshot)).as_deref(),
            Some("git")
        );
        // The program at the other end of the socket is this test, and the system says so.
        let own = std::env::current_exe().unwrap();
        assert_eq!(
            string(nw_snapshot_ssh_request_process(snapshot)),
            own.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        );
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
        // Nothing but words to ask with: the vault is not set up for the device.
        assert_eq!(nw_snapshot_ssh_question(snapshot), NwSshQuestion::Words);
    });
    unsafe { nw_app_answer_ssh_request(app, first, true) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_ssh_question(snapshot), NwSshQuestion::None);
    });

    // No is an answer too, and `ssh` is told that it failed.
    let asked = ask(ssh_connection(&shell));
    let second = waiting(&shell);
    assert_ne!(second, first);
    unsafe { nw_app_answer_ssh_request(app, second, false) };
    assert_eq!(asked.join().unwrap(), [5]);
    gone(&shell);

    // A program that gives up takes its request away with it.
    let abandoned = ssh_connection(&shell);
    {
        use std::io::Write;
        let mut abandoned = &abandoned;
        abandoned
            .write_all(&(request.len() as u32).to_be_bytes())
            .unwrap();
        abandoned.write_all(&request).unwrap();
    }
    waiting(&shell);
    drop(abandoned);
    gone(&shell);

    // Locked, the key is still listed, and a request waits for the vault to be unlocked.
    // Yes means nothing until then.
    unsafe { nw_app_lock(app) };
    assert_eq!(ask_ssh_agent(&mut stream, &[11]), listed);
    let asked = ask(ssh_connection(&shell));
    let third = waiting(&shell);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert!(nw_snapshot_ssh_request_needs_approval(snapshot));
        // That it waits is the lock screen's to say, and there is no question yet.
        assert_eq!(nw_snapshot_ssh_question(snapshot), NwSshQuestion::None);
    });
    unsafe { nw_app_answer_ssh_request(app, third, true) };
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), third) });
    let password = c(&account.password);
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    shell.until("the vault opened with the password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    // Unlocking is not yet a yes.
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), third) });
    unsafe { nw_app_answer_ssh_request(app, third, true) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // MARK: with a device that can vouch for the user

    let (secret, device_handle) = ([7_u8; 32], *b"what the device keeps");
    unsafe {
        nw_app_enable_device_unlock(
            app,
            secret.as_ptr(),
            secret.len(),
            device_handle.as_ptr(),
            device_handle.len(),
            password.as_ptr(),
        );
    }
    assert_eq!(shell.settled("the device set up"), NwProblem::None);
    let question =
        |shell: &Shell| shell.read(|snapshot| unsafe { nw_snapshot_ssh_question(snapshot) });
    let answered = |request: u64, answer: NwDeviceAnswer, secret: &[u8]| unsafe {
        nw_app_device_answered(app, request, answer as u32, secret.as_ptr(), secret.len());
    };

    // How a request is put is the core's to say: now, by the device. A device that can
    // give no proof just now is not asked again, and the question is put in words.
    let asked = ask(ssh_connection(&shell));
    let fourth = waiting(&shell);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(fourth, NwDeviceAnswer::Unavailable, &[]);
    assert_eq!(question(&shell), NwSshQuestion::Words);
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), fourth) });
    // A proof is the yes.
    answered(fourth, NwDeviceAnswer::Proved, &secret);
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // Calling the proof off is the no, and one that fails is neither.
    let asked = ask(ssh_connection(&shell));
    let fifth = waiting(&shell);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(fifth, NwDeviceAnswer::Failed, &[]);
    assert_eq!(question(&shell), NwSshQuestion::Words);
    answered(fifth, NwDeviceAnswer::Declined, &[]);
    assert_eq!(asked.join().unwrap(), [5]);
    gone(&shell);
    // An answer about a request that is gone, or about none, or that is no answer, changes
    // nothing.
    answered(fifth, NwDeviceAnswer::Proved, &secret);
    answered(0, NwDeviceAnswer::Declined, &[]);
    unsafe { nw_app_device_answered(app, 0, 99, ptr::null(), 0) };
    unsafe { nw_app_device_answered(ptr::null(), 0, 0, ptr::null(), 0) };
    assert_eq!(question(&shell), NwSshQuestion::None);

    // Locked, what waits is a reason to ask the device, and the proof is what opens the
    // vault. A device that cannot be asked just now may be asked later; calling it off
    // says nothing about the request, which goes on waiting.
    unsafe { nw_app_lock(app) };
    let asked = ask(ssh_connection(&shell));
    let sixth = waiting(&shell);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(sixth, NwDeviceAnswer::Unavailable, &[]);
    assert_eq!(question(&shell), NwSshQuestion::Device);
    answered(sixth, NwDeviceAnswer::Declined, &[]);
    assert_eq!(question(&shell), NwSshQuestion::None);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_ssh_request(snapshot), sixth);
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
    });
    // What is not the device's secret opens nothing and allows nothing.
    answered(sixth, NwDeviceAnswer::Proved, &[8_u8; 32]);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Locked);
        assert_ne!(nw_snapshot_problem(snapshot), NwProblem::None);
        assert_eq!(nw_snapshot_ssh_request(snapshot), sixth);
    });
    // The proof the user then gives of their own accord opens the vault and is the yes.
    answered(sixth, NwDeviceAnswer::Proved, &secret);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_screen(snapshot), NwScreen::Unlocked);
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // Opened with the password after the device was asked, the question is put in words.
    unsafe { nw_app_lock(app) };
    let asked = ask(ssh_connection(&shell));
    let seventh = waiting(&shell);
    answered(seventh, NwDeviceAnswer::Failed, &[]);
    assert_eq!(question(&shell), NwSshQuestion::None);
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    shell.until("the vault opened with the password", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    assert_eq!(question(&shell), NwSshQuestion::Words);
    unsafe { nw_app_answer_ssh_request(app, seventh, true) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);

    // Set never to ask, a locked vault is all a request waits for, and unlocking lets it go.
    unsafe {
        nw_app_set_setting(app, NwSetting::SshAgentAsk as u32, 2);
        nw_app_lock(app);
    }
    let asked = ask(ssh_connection(&shell));
    waiting(&shell);
    shell.read(|snapshot| unsafe {
        assert!(!nw_snapshot_ssh_request_needs_approval(snapshot));
    });
    unsafe { nw_app_unlock(app, password.as_ptr()) };
    assert!(is_signature(&asked.join().unwrap()));
    gone(&shell);
    // And with the vault open nothing waits at all.
    assert!(is_signature(&ask_ssh_agent(&mut stream, &request)));
    shell.read(|snapshot| unsafe { assert_eq!(nw_snapshot_ssh_request(snapshot), 0) });
}

/// What follows the type's name in a public key, out of base64, which is how SSH sends a key.
#[cfg(unix)]
fn data_encoding_blob(public_key: &str) -> Vec<u8> {
    // Base64 by hand: this crate has no use for a library that does it but here.
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encoded = public_key.split_whitespace().nth(1).unwrap();
    let mut bytes = Vec::new();
    let (mut bits, mut count) = (0_u32, 0);
    for character in encoded.bytes().filter(|byte| *byte != b'=') {
        let value = ALPHABET
            .iter()
            .position(|known| *known == character)
            .unwrap() as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    bytes
}

#[test]
#[cfg(unix)]
#[ignore = "needs NW_TEST_SERVER"]
fn what_fills_logins_in_is_a_client_of_the_app_through_the_c_abi() {
    const GITHUB_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let (shell, account) = logged_in_shell();
    let app = shell.app;

    // What the system may be told: the login's two places, and nothing secret.
    let told = unsafe { nw_app_fill_identities(app) };
    let places: Vec<(String, bool, String, bool)> = (0..unsafe { nw_fill_identities_count(told) })
        .map(|index| unsafe {
            assert!(string(nw_fill_identities_id(told, index)).is_some());
            (
                string(nw_fill_identities_service(told, index)).unwrap(),
                nw_fill_identities_service_is_url(told, index),
                string(nw_fill_identities_username(told, index)).unwrap(),
                nw_fill_identities_has_code(told, index),
            )
        })
        .collect();
    assert_eq!(
        places,
        [
            ("github.com".to_owned(), false, "octocat".to_owned(), true),
            (
                "gist.github.com".to_owned(),
                false,
                "octocat".to_owned(),
                true
            ),
        ]
    );
    unsafe {
        assert!(nw_fill_identities_id(told, places.len()).is_null());
        nw_fill_identities_free(told);
    }

    // The app listens where it and its extension can both reach. Until it does, and for
    // anyone who looks somewhere else, nothing answers.
    let socket = shell.dir.path().join("fills.sock");
    let nowhere = c(shell.dir.path().join("nowhere.sock").to_str().unwrap());
    let lost = unsafe { nw_filler_new(nowhere.as_ptr(), None, ptr::null_mut()) };
    unsafe {
        assert_eq!(nw_filler_state(lost), NwFillerState::Unreachable);
        assert_eq!(nw_filler_unlock(lost, c("x").as_ptr()), NwProblem::Network);
        assert!(nw_filler_candidates(lost, ptr::null(), false).is_null());
        assert!(nw_filler_message(lost).is_null());
        nw_filler_free(lost);
    }
    let path = c(socket.to_str().unwrap());
    assert!(unsafe { nw_app_serve_fills(app, path.as_ptr(), None, ptr::null_mut()) });
    let filler = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    let deadline = Instant::now() + Duration::from_secs(10);
    while unsafe { nw_filler_state(filler) } == NwFillerState::Unreachable {
        assert!(Instant::now() < deadline, "the app never listened");
        thread::sleep(Duration::from_millis(20));
    }
    unsafe {
        assert_eq!(nw_filler_state(filler), NwFillerState::Unlocked);
        let said = nw_filler_account(filler);
        assert_eq!(string(said), Some(account.email.clone()));
        nw_string_free(said);
    }

    // A page asks: the login for its site is offered, and nothing is for another site.
    let names = |candidates: *const NwFillCandidates| -> Vec<String> {
        (0..unsafe { nw_fill_candidates_count(candidates) })
            .map(|index| unsafe { string(nw_fill_candidates_name(candidates, index)).unwrap() })
            .collect()
    };
    unsafe { nw_filler_add_target(filler, c("https://github.com/session").as_ptr(), true) };
    let offered = unsafe { nw_filler_candidates(filler, ptr::null(), false) };
    assert_eq!(names(offered), ["GitHub"]);
    let id = unsafe {
        assert_eq!(
            string(nw_fill_candidates_username(offered, 0)).unwrap(),
            "octocat"
        );
        assert!(nw_fill_candidates_has_password(offered, 0));
        assert!(nw_fill_candidates_has_code(offered, 0));
        assert!(!nw_fill_candidates_reprompt(offered, 0));
        assert!(nw_fill_candidates_name(offered, 1).is_null());
        let id = c(&string(nw_fill_candidates_id(offered, 0)).unwrap());
        nw_fill_candidates_free(offered);
        id
    };
    let elsewhere = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    unsafe {
        nw_filler_add_target(elsewhere, c("example.org").as_ptr(), false);
        let offered = nw_filler_candidates(elsewhere, ptr::null(), false);
        assert!(!offered.is_null());
        assert_eq!(nw_fill_candidates_count(offered), 0);
        nw_fill_candidates_free(offered);
        // Looked for, it is found whatever asks.
        let found = nw_filler_candidates(elsewhere, c("octo").as_ptr(), false);
        assert_eq!(names(found), ["GitHub"]);
        nw_fill_candidates_free(found);
        // An app that is there is not waited for.
        assert_eq!(nw_filler_wait_for_app(elsewhere), NwFillerState::Unlocked);
    }
    // Where a code is what is wanted, only what has one is offered: which that is, is not
    // for what fills in to work out. Here is a login that has none.
    let (plain, its_password) = (c("Plain login"), c("no code goes with this"));
    unsafe {
        nw_app_new_item(app, NwItemKind::Login as u32);
        nw_app_draft_set_name(app, plain.as_ptr());
        nw_app_draft_set_value(app, 1, its_password.as_ptr());
        nw_app_save(app);
    }
    assert_eq!(shell.settled("a login without a code"), NwProblem::None);
    unsafe {
        let everything = nw_filler_candidates(elsewhere, c("i").as_ptr(), false);
        let with_code = nw_filler_candidates(elsewhere, c("i").as_ptr(), true);
        assert_eq!(names(everything), ["GitHub", "Plain login"]);
        assert_eq!(names(with_code), ["GitHub"]);
        nw_fill_candidates_free(everything);
        nw_fill_candidates_free(with_code);
    }

    // The login is given whole, with the code for now. Given for its code, which then
    // went where it was asked for, nothing of it is offered to the person afterwards.
    let mut problem = NwProblem::Internal;
    let give = |wanted: NwFillWanted, problem: &mut NwProblem| unsafe {
        nw_filler_credential(filler, id.as_ptr(), ptr::null(), wanted, problem)
    };
    let given = give(NwFillWanted::Code, &mut problem);
    assert_eq!(problem, NwProblem::None);
    unsafe {
        assert_eq!(
            string(nw_fill_credential_username(given)).unwrap(),
            "octocat"
        );
        assert_eq!(
            string(nw_fill_credential_password(given)).unwrap(),
            "hunter2"
        );
        let code = string(nw_fill_credential_code(given)).unwrap();
        assert!(
            code == nw_testkit::authenticator_code(GITHUB_KEY)
                || code == nw_testkit::next_authenticator_code(GITHUB_KEY),
            "{code}"
        );
        nw_fill_credential_free(given);
    }
    let offered = || shell.read(|snapshot| unsafe { nw_snapshot_code_offer(snapshot) });
    assert_eq!(offered(), 0);
    // Given for its username and password, its code had nowhere to go, and the app offers
    // it to the person: what fills in shows nothing once it is gone.
    let is_a_code = |code: &str| {
        code == nw_testkit::authenticator_code(GITHUB_KEY)
            || code == nw_testkit::next_authenticator_code(GITHUB_KEY)
    };
    let given = give(NwFillWanted::Password, &mut problem);
    assert_eq!(problem, NwProblem::None);
    unsafe { nw_fill_credential_free(given) };
    shell.until("the code to be offered", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) != 0
    });
    let offer = offered();
    shell.read(|snapshot| unsafe {
        assert_eq!(
            string(nw_snapshot_code_login(snapshot)).as_deref(),
            Some("GitHub")
        );
        // Logins are not typed as the settings start out, so neither is a code.
        assert!(!nw_snapshot_code_types(snapshot));
        // What fills logins in for the system does not say where the fields are, and
        // nothing is stored where nothing is known.
        let (mut x, mut y, mut width, mut height) = (7i32, 7i32, 7u32, 7u32);
        assert!(!nw_snapshot_code_near(
            snapshot,
            &mut x,
            &mut y,
            &mut width,
            &mut height
        ));
        assert_eq!((x, y, width, height), (7, 7, 7, 7));
        assert!(!nw_snapshot_code_near(
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut()
        ));
    });
    unsafe {
        // The code is shown for as long as the offer stands, and for no other offer.
        let (mut left, mut period) = (0u32, 0u32);
        let shown = nw_app_offered_code(app, offer, &mut left, &mut period);
        assert!(is_a_code(&string(shown).unwrap()));
        assert!(
            (1..=30).contains(&left) && period == 30,
            "{left} of {period}"
        );
        nw_string_free(shown);
        let shown = nw_app_offered_code(app, offer, ptr::null_mut(), ptr::null_mut());
        assert!(!shown.is_null());
        nw_string_free(shown);
        assert!(nw_app_offered_code(app, offer + 1, &mut left, &mut period).is_null());
        assert!(nw_app_offered_code(ptr::null(), offer, &mut left, &mut period).is_null());
        // What it floats in never has the keyboard: the keys that type a login, with the
        // letter V for typing the code and the letter C for copying it.
        let keys = nw_app_typing_shortcut(app) & !0xff;
        assert_eq!(
            nw_app_code_shortcut(app, NwCodeUse::Type),
            keys | u32::from(b'V')
        );
        assert_eq!(
            nw_app_code_shortcut(app, NwCodeUse::Copy),
            keys | u32::from(b'C')
        );
        assert_eq!(nw_app_code_shortcut(ptr::null(), NwCodeUse::Copy), 0);
        // It is not handed over to be typed where logins are not typed, and the offer
        // stands. To be copied it is, and that is the end of the offer.
        assert!(nw_app_take_code(app, offer, NwCodeUse::Type).is_null());
        assert!(nw_app_take_code(app, offer + 1, NwCodeUse::Copy).is_null());
        assert!(nw_app_take_code(ptr::null(), offer, NwCodeUse::Copy).is_null());
        assert_eq!(offered(), offer);
        let taken = nw_app_take_code(app, offer, NwCodeUse::Copy);
        assert!(is_a_code(&string(taken).unwrap()));
        nw_string_free(taken);
        assert!(nw_app_take_code(app, offer, NwCodeUse::Copy).is_null());
    }
    assert_eq!(offered(), 0);
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_code_login(snapshot).is_null());
        assert!(!nw_snapshot_code_types(snapshot));
    });
    // Offered again, it is another offer. Where logins are typed, it is handed over to be
    // typed as well.
    unsafe {
        nw_app_set_setting(app, NwSetting::Autotype as u32, 1);
        nw_fill_credential_free(give(NwFillWanted::Password, &mut problem));
    }
    shell.until("the code to be offered again", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) > offer && nw_snapshot_code_types(snapshot)
    });
    let again = offered();
    unsafe {
        let taken = nw_app_take_code(app, again, NwCodeUse::Type);
        assert!(is_a_code(&string(taken).unwrap()));
        nw_string_free(taken);
    }
    assert_eq!(offered(), 0);
    // An offer ends when the code is given where it was asked for after all, and when
    // the person puts it away.
    unsafe { nw_fill_credential_free(give(NwFillWanted::Password, &mut problem)) };
    shell.until("a third offer", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) > again
    });
    unsafe { nw_fill_credential_free(give(NwFillWanted::Code, &mut problem)) };
    shell.until("the offer to end with the code given", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) == 0
    });
    unsafe { nw_fill_credential_free(give(NwFillWanted::Password, &mut problem)) };
    shell.until("a fourth offer", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) != 0
    });
    unsafe {
        nw_app_dismiss_code(app);
        nw_app_dismiss_code(ptr::null());
        nw_app_set_setting(app, NwSetting::Autotype as u32, 0);
    }
    shell.until("the offer to be put away", |snapshot| unsafe {
        nw_snapshot_code_offer(snapshot) == 0
    });
    unsafe {
        assert_eq!(nw_snapshot_code_offer(ptr::null()), 0);
        assert!(nw_snapshot_code_login(ptr::null()).is_null());
        assert!(!nw_snapshot_code_types(ptr::null()));
    }
    let missing = unsafe {
        nw_filler_credential(
            filler,
            c("no such item").as_ptr(),
            ptr::null(),
            NwFillWanted::Password,
            &mut problem,
        )
    };
    assert!(missing.is_null());
    assert_eq!(problem, NwProblem::NotFound);
    unsafe {
        let said = nw_filler_message(filler);
        assert!(string(said).unwrap().contains("no such item"));
        nw_string_free(said);
    }

    // Locked in the app, the vault is locked for what fills in, which can unlock it: and
    // then it is open in the app as well.
    unsafe { nw_app_lock(app) };
    shell.until("the lock screen", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    unsafe {
        assert_eq!(nw_filler_state(filler), NwFillerState::Locked);
        // Unlocking with the device is not set up for this account, which is known from
        // how things stand, and asking for it says so.
        assert!(!nw_filler_device_unlock(filler));
        assert_eq!(nw_filler_ask_device_unlock(filler), NwProblem::Unsupported);
        assert!(nw_filler_candidates(filler, ptr::null(), false).is_null());
        assert!(
            nw_filler_credential(
                filler,
                id.as_ptr(),
                ptr::null(),
                NwFillWanted::Password,
                &mut problem
            )
            .is_null()
        );
        assert_eq!(problem, NwProblem::Locked);
        assert_eq!(
            nw_filler_unlock(filler, c("not the password").as_ptr()),
            NwProblem::WrongPassword
        );
        assert_eq!(nw_filler_state(filler), NwFillerState::Locked);
        assert_eq!(
            nw_filler_unlock(filler, c(&account.password).as_ptr()),
            NwProblem::None
        );
        assert_eq!(nw_filler_state(filler), NwFillerState::Unlocked);
    }
    shell.until("the open vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
    });
    let offered = unsafe { nw_filler_candidates(filler, ptr::null(), false) };
    assert_eq!(names(offered), ["GitHub"]);
    unsafe {
        nw_fill_candidates_free(offered);
        nw_filler_free(elsewhere);
        nw_filler_free(filler);
    }
}

#[test]
#[cfg(unix)]
fn each_side_of_filling_in_asks_the_shell_whether_the_other_is_its_own() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    /// What a shell's check is called with here: whether to say yes, and what it saw.
    struct Asked {
        welcome: AtomicBool,
        times: AtomicUsize,
        token_length: AtomicUsize,
    }
    impl Asked {
        fn new() -> Self {
            Self {
                welcome: AtomicBool::new(true),
                times: AtomicUsize::new(0),
                token_length: AtomicUsize::new(usize::MAX),
            }
        }
        fn context(&self) -> *mut c_void {
            ptr::from_ref(self).cast_mut().cast()
        }
    }
    extern "C" fn check(context: *mut c_void, audit_token: *const u8, length: usize) -> bool {
        // SAFETY: the context is an `Asked` that outlives the app and the fillers below.
        let asked = unsafe { &*context.cast::<Asked>() };
        asked.times.fetch_add(1, SeqCst);
        let seen = if audit_token.is_null() { 0 } else { length };
        asked.token_length.store(seen, SeqCst);
        asked.welcome.load(SeqCst)
    }
    let state_of = |filler: *const NwFiller| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = unsafe { nw_filler_state(filler) };
            if state != NwFillerState::Unreachable || Instant::now() > deadline {
                return state;
            }
            thread::sleep(Duration::from_millis(20));
        }
    };

    let (host, client) = (Asked::new(), Asked::new());
    let shell = Shell::new(false);
    let path = c(shell.dir.path().join("fills.sock").to_str().unwrap());
    assert!(unsafe { nw_app_serve_fills(shell.app, path.as_ptr(), Some(check), host.context()) });

    // Both say yes: the two talk, and each was asked about the other first, with what the
    // system knows of it. On a Mac that is the process's audit token.
    let filler = unsafe { nw_filler_new(path.as_ptr(), Some(check), client.context()) };
    assert_eq!(state_of(filler), NwFillerState::LoggedOut);
    assert_eq!(client.times.load(SeqCst), 1);
    assert!(host.times.load(SeqCst) >= 1);
    let expected = if cfg!(target_os = "macos") { 32 } else { 0 };
    assert_eq!(client.token_length.load(SeqCst), expected);
    assert_eq!(host.token_length.load(SeqCst), expected);

    // What fills logins in does not know what answers: it says so, and has sent nothing.
    client.welcome.store(false, SeqCst);
    let wary = unsafe { nw_filler_new(path.as_ptr(), Some(check), client.context()) };
    unsafe {
        assert_eq!(nw_filler_state(wary), NwFillerState::Untrusted);
        assert_eq!(
            nw_filler_unlock(wary, c("the master password").as_ptr()),
            NwProblem::Network
        );
        assert!(nw_filler_candidates(wary, ptr::null(), false).is_null());
        nw_filler_free(wary);
    }

    // The app does not know what asks: it is hung up on, which is the same to it as
    // nothing being there.
    host.welcome.store(false, SeqCst);
    let shut_out = unsafe { nw_filler_new(path.as_ptr(), None, ptr::null_mut()) };
    unsafe {
        assert_eq!(nw_filler_state(shut_out), NwFillerState::Unreachable);
        nw_filler_free(shut_out);
    }

    // A place that cannot be listened at is said to be that, there and then.
    let nowhere = c("/no/such/folder/fills.sock");
    assert!(!unsafe { nw_app_serve_fills(shell.app, nowhere.as_ptr(), None, ptr::null_mut()) });
    unsafe { nw_filler_free(filler) };
    // The checks' contexts outlive the app, which may ask until it is freed.
    drop(shell);
}

#[test]
fn filling_in_is_answered_with_nulls_where_there_is_nothing_to_ask() {
    unsafe {
        assert!(!nw_app_serve_fills(
            ptr::null(),
            ptr::null(),
            None,
            ptr::null_mut()
        ));
        assert!(nw_app_fill_identities(ptr::null()).is_null());
        assert_eq!(nw_fill_identities_count(ptr::null()), 0);
        assert!(nw_fill_identities_id(ptr::null(), 0).is_null());
        assert!(!nw_fill_identities_service_is_url(ptr::null(), 0));
        nw_fill_identities_free(ptr::null_mut());

        assert!(nw_filler_new(ptr::null(), None, ptr::null_mut()).is_null());
        assert_eq!(nw_filler_state(ptr::null()), NwFillerState::Unreachable);
        assert!(nw_filler_account(ptr::null()).is_null());
        assert!(nw_filler_message(ptr::null()).is_null());
        assert_eq!(
            nw_filler_unlock(ptr::null(), ptr::null()),
            NwProblem::InvalidInput
        );
        assert!(!nw_filler_device_unlock(ptr::null()));
        assert_eq!(
            nw_filler_ask_device_unlock(ptr::null()),
            NwProblem::InvalidInput
        );
        assert_eq!(nw_snapshot_device_unlock_asked(ptr::null()), 0);
        nw_filler_add_target(ptr::null(), ptr::null(), true);
        assert!(nw_filler_candidates(ptr::null(), ptr::null(), false).is_null());
        assert_eq!(nw_fill_candidates_count(ptr::null()), 0);
        assert!(nw_fill_candidates_username(ptr::null(), 0).is_null());
        assert!(!nw_fill_candidates_reprompt(ptr::null(), 0));
        nw_fill_candidates_free(ptr::null_mut());
        let mut problem = NwProblem::None;
        assert!(
            nw_filler_credential(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                NwFillWanted::Password,
                &mut problem
            )
            .is_null()
        );
        assert_eq!(problem, NwProblem::InvalidInput);
        assert!(nw_fill_credential_password(ptr::null()).is_null());
        assert!(nw_fill_credential_code(ptr::null()).is_null());
        nw_fill_credential_free(ptr::null_mut());
        nw_filler_free(ptr::null_mut());
    }
    // A shell with nobody logged in has nothing to tell the system.
    let shell = Shell::new(false);
    assert!(unsafe { nw_app_fill_identities(shell.app) }.is_null());
}

/// Typing a login into another program's window, as a shell goes through it: it says
/// which window its shortcut was pressed in, shows what the snapshot says of the request,
/// passes on what the user chooses, and takes what there is to type, one thing at a time.
#[test]
fn a_login_is_typed_into_another_programs_window_through_the_c_abi() {
    use nw_core::{FieldInput, ItemKind, NewItem, testing};

    let dir = tempfile::tempdir().unwrap();
    let paths = nw_core::Paths::in_dir(dir.path());
    let password = testing::account_on_disk(testing::CLASSIC, &paths);
    let login = |name: &str, username: &str, secret: &str, address: &str| {
        let mut new = NewItem::named(ItemKind::Login, name);
        new.username = Some(username.to_owned());
        new.password = Some(secret.to_owned());
        new.uris = vec![address.into()];
        new
    };
    let mut remote = login(
        "Remote Desktop",
        "admin",
        "rdp-password",
        "apptitle://Remote Desktop",
    );
    remote.totp = Some("JBSWY3DPEHPK3PXP".into());
    remote.fields = vec![
        FieldInput {
            name: "Domain".into(),
            value: "CORP".into(),
            hidden: Some(false),
            kind: None,
            linked_id: None,
        },
        FieldInput {
            name: "PIN".into(),
            value: "4321".into(),
            hidden: Some(true),
            kind: None,
            linked_id: None,
        },
    ];
    let mut guarded = login(
        "Guarded",
        "root",
        "guarded-password",
        "apptitle://Guarded Tool",
    );
    guarded.reprompt = true;
    let ids = testing::items_on_disk(
        testing::CLASSIC,
        &paths,
        &[
            remote,
            login("VPN one", "one", "vpn-one", "apptitle://Example VPN"),
            login("VPN two", "two", "vpn-two", "apptitle://example vpn"),
            guarded,
        ],
    );
    let shell = Shell::in_dir(dir, false);
    let password = c(&password);
    shell.unlock(&password);
    let app = shell.app;

    let ask = |title: &str, program: Option<&str>, reachable: bool| {
        let title = c(title);
        let program = program.map(c);
        // SAFETY: the app is valid, and the texts are NUL-terminated or null.
        unsafe {
            nw_app_type_into(
                app,
                title.as_ptr(),
                program.as_ref().map_or(ptr::null(), |it| it.as_ptr()),
                reachable,
            )
        }
    };
    let stage = || shell.read(|snapshot| unsafe { nw_snapshot_typing_stage(snapshot) });
    let offered = || {
        shell.read(|snapshot| unsafe {
            (0..nw_snapshot_typing_login_count(snapshot))
                .map(|index| {
                    (
                        str_from(nw_snapshot_typing_login_name(snapshot, index))
                            .unwrap()
                            .to_owned(),
                        str_from(nw_snapshot_typing_login_username(snapshot, index))
                            .unwrap()
                            .to_owned(),
                    )
                })
                .collect::<Vec<_>>()
        })
    };
    // What is typed for one of the things a login has, and nothing where there is
    // nothing to take.
    let take = |request: u64, field: usize| unsafe {
        let text = nw_app_take_typing(app, request, field);
        let taken = string(text);
        nw_string_free(text);
        taken
    };
    let mstsc = Some(r"C:\Windows\System32\mstsc.exe");

    // Logins are not typed unless the setting says so, which it does not at first.
    let setting = NwSetting::Autotype as u32;
    unsafe {
        assert_eq!(nw_setting_kind(setting), NwSettingKind::YesOrNo);
        assert_eq!(nw_app_setting(app, setting), 0);
    }
    assert_eq!(ask("Remote Desktop Connection", mstsc, true), 0);
    assert_eq!(stage(), NwTypingStage::None);
    unsafe { nw_app_set_setting(app, setting, 1) };

    // The one login for the window is the one that is meant, and what it has to type is
    // listed, with nothing secret in the list.
    let request = ask("Remote Desktop Connection", mstsc, true);
    assert_eq!(request, 1);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Fields);
        assert_eq!(nw_snapshot_typing_request(snapshot), 1);
        assert_eq!(
            str_from(nw_snapshot_typing_window(snapshot)),
            Some("Remote Desktop Connection")
        );
        assert_eq!(
            str_from(nw_snapshot_typing_login(snapshot)),
            Some("Remote Desktop")
        );
        assert_eq!(nw_snapshot_typing_caution(snapshot), NwTypingCaution::None);
        assert_eq!(nw_snapshot_typing_login_count(snapshot), 0);
        let listed: Vec<_> = (0..nw_snapshot_typing_field_count(snapshot))
            .map(|index| {
                (
                    nw_snapshot_typing_field_kind(snapshot, index),
                    str_from(nw_snapshot_typing_field_label(snapshot, index)).unwrap(),
                    str_from(nw_snapshot_typing_field_shown(snapshot, index)),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (NwTypedField::Username, "", Some("admin")),
                (NwTypedField::Password, "", None),
                (NwTypedField::Code, "", None),
                (NwTypedField::Custom, "Domain", Some("CORP")),
                (NwTypedField::Custom, "PIN", None),
            ]
        );
        // Past the last there is nothing.
        assert_eq!(
            nw_snapshot_typing_field_kind(snapshot, 5),
            NwTypedField::Custom
        );
        assert!(nw_snapshot_typing_field_label(snapshot, 5).is_null());
        assert!(nw_snapshot_typing_field_shown(snapshot, 5).is_null());
    });
    // Each is handed over when it is asked for, as often as it is, and the request goes on.
    assert_eq!(take(request, 1).as_deref(), Some("rdp-password"));
    assert_eq!(take(request, 0).as_deref(), Some("admin"));
    assert_eq!(take(request, 0).as_deref(), Some("admin"));
    let code = take(request, 2).unwrap();
    assert!(code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()));
    assert_eq!(take(request, 3).as_deref(), Some("CORP"));
    assert_eq!(take(request, 4).as_deref(), Some("4321"));
    assert_eq!(take(request, 5), None, "not a place there is nothing at");
    assert_eq!(take(request + 1, 0), None, "not for another request");
    assert_eq!(stage(), NwTypingStage::Fields);
    // Saying that it is done ends it.
    unsafe { nw_app_typing_cancel(app) };
    assert_eq!(stage(), NwTypingStage::None);
    assert_eq!(take(request, 0), None);

    // Two logins for the window: the user says which, and may look for another.
    let request = ask("Example VPN", None, true);
    assert_eq!(stage(), NwTypingStage::Choose);
    assert_eq!(
        offered(),
        [
            ("VPN one".to_owned(), "one".to_owned()),
            ("VPN two".to_owned(), "two".to_owned())
        ]
    );
    let looked_for = c("remote");
    unsafe { nw_app_typing_search(app, looked_for.as_ptr()) };
    assert_eq!(
        offered(),
        [("Remote Desktop".to_owned(), "admin".to_owned())]
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(
            str_from(nw_snapshot_typing_search(snapshot)),
            Some("remote")
        );
        assert_eq!(
            str_from(nw_snapshot_typing_login_id(snapshot, 0)),
            Some(ids[0].as_str())
        );
        assert!(nw_snapshot_typing_login_id(snapshot, 1).is_null());
        assert!(nw_snapshot_typing_login_name(snapshot, 1).is_null());
        assert!(nw_snapshot_typing_login_username(snapshot, 1).is_null());
        assert!(nw_snapshot_typing_login(snapshot).is_null());
        assert_eq!(nw_snapshot_typing_field_count(snapshot), 0);
    });
    unsafe { nw_app_typing_search(app, ptr::null()) };
    assert_eq!(offered().len(), 2);
    // What is not offered is not chosen.
    let other = c(&ids[0]);
    unsafe { nw_app_typing_choose(app, other.as_ptr(), ptr::null()) };
    assert_eq!(stage(), NwTypingStage::Choose);
    let chosen = c(&ids[2]);
    unsafe { nw_app_typing_choose(app, chosen.as_ptr(), ptr::null()) };
    assert_eq!(stage(), NwTypingStage::Fields);
    assert_eq!(take(request, 0).as_deref(), Some("two"));
    assert_eq!(take(request, 1).as_deref(), Some("vpn-two"));

    // A browser's window: the user is asked though there is one login, and the snapshot
    // says why.
    ask(
        "Remote Desktop Connection",
        Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
        true,
    );
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Choose);
        assert_eq!(
            nw_snapshot_typing_caution(snapshot),
            NwTypingCaution::Browser
        );
        assert_eq!(nw_snapshot_typing_login_count(snapshot), 1);
    });

    // A login that is chosen can be remembered for the window, by words the snapshot
    // offers. This vault has no server to change the login on: that it could not be
    // remembered is said beside what there is to type, which is there all the same.
    let request = ask("Sign in - Example VPN", mstsc, true);
    shell.read(|snapshot| unsafe {
        assert_eq!(
            str_from(nw_snapshot_typing_remember(snapshot)),
            Some("Example VPN")
        );
        assert!(nw_snapshot_typing_remembered(snapshot).is_null());
        assert_eq!(
            nw_snapshot_typing_remember_problem(snapshot),
            NwProblem::None
        );
    });
    let chosen = c(&ids[1]);
    let not_there = c("Another program");
    unsafe { nw_app_typing_choose(app, chosen.as_ptr(), not_there.as_ptr()) };
    assert_eq!(stage(), NwTypingStage::Choose);
    // Words the window's title does not have are refused, which the request says
    // for itself: the app's own problem may be of something else and older.
    shell.read(|snapshot| unsafe {
        assert_eq!(
            nw_snapshot_typing_remember_problem(snapshot),
            NwProblem::InvalidInput
        );
        assert!(!nw_snapshot_typing_remember_problem_message(snapshot).is_null());
        assert_eq!(
            str_from(nw_snapshot_typing_remember(snapshot)),
            Some("Example VPN")
        );
    });
    let words = c("Example VPN");
    unsafe { nw_app_typing_choose(app, chosen.as_ptr(), words.as_ptr()) };
    assert_eq!(stage(), NwTypingStage::Fields);
    // What was refused before is not said of this one. That it could not be saved is,
    // once that is known.
    shell.read(|snapshot| unsafe {
        assert_ne!(
            nw_snapshot_typing_remember_problem(snapshot),
            NwProblem::InvalidInput
        );
    });
    shell.until("word that it could not be remembered", |snapshot| unsafe {
        nw_snapshot_typing_remember_problem(snapshot) != NwProblem::None
    });
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_typing_remember(snapshot).is_null());
        assert!(nw_snapshot_typing_remembered(snapshot).is_null());
        assert!(!nw_snapshot_typing_remember_problem_message(snapshot).is_null());
        assert_eq!(nw_snapshot_problem(snapshot), NwProblem::None);
    });
    assert_eq!(take(request, 0).as_deref(), Some("one"));
    // The shortcut, pressed again in that window, puts the list away.
    assert_eq!(ask("Sign in - Example VPN", mstsc, true), 0);
    assert_eq!(stage(), NwTypingStage::None);
    // Each thing a login has is typed from the keyboard by the shortcut's keys and the
    // digit of its place.
    unsafe {
        let usual = NW_SHORTCUT_CONTROL | NW_SHORTCUT_ALT;
        assert_eq!(
            nw_app_typing_field_shortcut(app, 0),
            usual | u32::from(b'1')
        );
        assert_eq!(
            nw_app_typing_field_shortcut(app, 8),
            usual | u32::from(b'9')
        );
        assert_eq!(nw_app_typing_field_shortcut(app, 9), 0);
        assert_eq!(nw_app_typing_field_shortcut(ptr::null(), 0), 0);
    }

    // A window that nothing typed would reach.
    let request = ask("Remote Desktop Connection", mstsc, false);
    assert_eq!(stage(), NwTypingStage::Unreachable);
    assert_eq!(take(request, 0), None);
    unsafe { nw_app_typing_cancel(app) };
    assert_eq!(stage(), NwTypingStage::None);

    // A login that asks for the master password is typed once that has been given.
    let request = ask("Guarded Tool", mstsc, true);
    shell.read(|snapshot| unsafe {
        assert_eq!(nw_snapshot_typing_stage(snapshot), NwTypingStage::Password);
        assert_eq!(
            str_from(nw_snapshot_typing_login(snapshot)),
            Some("Guarded")
        );
        assert!(!nw_snapshot_typing_wrong(snapshot));
    });
    assert_eq!(take(request, 0), None);
    let wrong = c("not the master password");
    unsafe { nw_app_typing_password(app, wrong.as_ptr()) };
    shell.until("word that it was not the one", |snapshot| unsafe {
        nw_snapshot_typing_wrong(snapshot) && nw_snapshot_activity(snapshot) == NwActivity::Idle
    });
    assert_eq!(stage(), NwTypingStage::Password);
    unsafe { nw_app_typing_password(app, password.as_ptr()) };
    shell.until("the login to type", |snapshot| unsafe {
        nw_snapshot_typing_stage(snapshot) == NwTypingStage::Fields
    });
    assert_eq!(take(request, 1).as_deref(), Some("guarded-password"));

    // Asked of a locked vault, it waits for the vault to be opened.
    unsafe { nw_app_lock(app) };
    shell.until("the locked vault", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Locked
    });
    let request = ask("Remote Desktop Connection", mstsc, true);
    assert_eq!(stage(), NwTypingStage::Unlock);
    assert_eq!(take(request, 0), None);
    shell.unlock(&password);
    assert_eq!(stage(), NwTypingStage::Fields);
    assert_eq!(take(request, 0).as_deref(), Some("admin"));
    unsafe { nw_app_typing_cancel(app) };

    // The shortcut is a setting: the one Bitwarden has, until another is chosen, and
    // only keys that make a shortcut.
    let usual = NW_SHORTCUT_CONTROL | NW_SHORTCUT_ALT | u32::from(b'B');
    let revision = || shell.read(|snapshot| unsafe { nw_snapshot_settings_revision(snapshot) });
    unsafe {
        assert_eq!(nw_app_typing_shortcut(app), usual);
        let before = revision();
        let chosen = NW_SHORTCUT_META | NW_SHORTCUT_SHIFT | u32::from(b'7');
        nw_app_set_typing_shortcut(app, chosen);
        assert_eq!(nw_app_typing_shortcut(app), chosen);
        assert_eq!(revision(), before + 1);
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(shell.dir.path().join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(written["autotype_shortcut"], "shift+meta+7");
        // A key by itself, a key with Shift alone, and a key that is no letter or digit.
        for not_one in [
            u32::from(b'K'),
            NW_SHORTCUT_SHIFT | u32::from(b'K'),
            NW_SHORTCUT_CONTROL | u32::from(b'-'),
            NW_SHORTCUT_CONTROL,
        ] {
            nw_app_set_typing_shortcut(app, not_one);
            assert_eq!(nw_app_typing_shortcut(app), chosen, "{not_one:#x}");
            shell.read(|snapshot| {
                assert_eq!(nw_snapshot_problem(snapshot), NwProblem::InvalidInput);
            });
        }
        assert_eq!(revision(), before + 5);
    }

    // Nothing of this is there for no app and no snapshot.
    let title = c("Remote Desktop Connection");
    unsafe {
        assert_eq!(
            nw_app_type_into(ptr::null(), title.as_ptr(), ptr::null(), true),
            0
        );
        nw_app_typing_search(ptr::null(), ptr::null());
        nw_app_typing_choose(ptr::null(), ptr::null(), ptr::null());
        nw_app_typing_password(ptr::null(), ptr::null());
        nw_app_typing_cancel(ptr::null());
        assert!(nw_app_take_typing(ptr::null(), 1, 0).is_null());
        assert_eq!(nw_app_typing_shortcut(ptr::null()), 0);
        nw_app_set_typing_shortcut(ptr::null(), usual);
        assert_eq!(nw_snapshot_typing_stage(ptr::null()), NwTypingStage::None);
        assert_eq!(nw_snapshot_typing_request(ptr::null()), 0);
        assert!(nw_snapshot_typing_window(ptr::null()).is_null());
        assert!(nw_snapshot_typing_search(ptr::null()).is_null());
        assert_eq!(
            nw_snapshot_typing_caution(ptr::null()),
            NwTypingCaution::None
        );
        assert_eq!(nw_snapshot_typing_login_count(ptr::null()), 0);
        assert!(nw_snapshot_typing_login_id(ptr::null(), 0).is_null());
        assert!(nw_snapshot_typing_login(ptr::null()).is_null());
        assert_eq!(nw_snapshot_typing_field_count(ptr::null()), 0);
        assert_eq!(
            nw_snapshot_typing_field_kind(ptr::null(), 0),
            NwTypedField::Custom
        );
        assert!(nw_snapshot_typing_field_label(ptr::null(), 0).is_null());
        assert!(nw_snapshot_typing_field_shown(ptr::null(), 0).is_null());
        assert!(!nw_snapshot_typing_wrong(ptr::null()));
        assert!(nw_snapshot_typing_remember(ptr::null()).is_null());
        assert!(nw_snapshot_typing_remembered(ptr::null()).is_null());
        assert_eq!(
            nw_snapshot_typing_remember_problem(ptr::null()),
            NwProblem::None
        );
        assert!(nw_snapshot_typing_remember_problem_message(ptr::null()).is_null());
    }
    shell.read(|snapshot| unsafe {
        assert!(nw_snapshot_typing_window(snapshot).is_null());
        assert!(nw_snapshot_typing_search(snapshot).is_null());
    });
}
