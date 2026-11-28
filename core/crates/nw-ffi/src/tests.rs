//! Tests that call the exported functions the way a shell written in C would: through raw
//! pointers, with a callback, and sometimes with arguments a careful caller would never pass.

use std::{
    ffi::CStr,
    sync::{
        atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};

use nw_agent::protocol::Reply;
use nw_core::VaultState;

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
        let dir = tempfile::tempdir().unwrap();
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
        assert_eq!(nw_snapshot_challenge(snapshot), NwChallenge::None);
        assert_eq!(nw_snapshot_two_factor_count(snapshot), 0);
        assert!(nw_snapshot_email(snapshot).is_null());
        assert!(nw_snapshot_server(snapshot).is_null());
        assert_eq!(nw_snapshot_last_sync(snapshot), -1);
        assert_eq!(string(nw_snapshot_search(snapshot)).as_deref(), Some(""));
        assert_eq!(nw_snapshot_item_count(snapshot), 0);
        assert!(!nw_snapshot_has_detail(snapshot));
        assert!(nw_snapshot_detail_id(snapshot).is_null());
        assert_eq!(nw_snapshot_detail_field_count(snapshot), 0);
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
        assert!(nw_app_totp(shell.app, id.as_ptr(), ptr::null_mut()).is_null());
    }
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
        nw_app_login(nothing, ptr::null(), ptr::null(), ptr::null());
        nw_app_answer_two_factor(nothing, 0, ptr::null());
        nw_app_request_email_code(nothing);
        nw_app_answer_device_verification(nothing, ptr::null());
        nw_app_cancel_login(nothing);
        nw_app_unlock(nothing, ptr::null());
        nw_app_lock(nothing);
        nw_app_logout(nothing);
        nw_app_sync(nothing);
        nw_app_set_search(nothing, ptr::null());
        nw_app_select(nothing, ptr::null());
        assert!(nw_app_reveal(nothing, ptr::null(), 0).is_null());
        assert!(nw_app_totp(nothing, ptr::null(), ptr::null_mut()).is_null());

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
        nw_app_answer_two_factor(shell.app, 99, ptr::null());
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
    let before = shell.read(|snapshot| unsafe { nw_snapshot_revision(snapshot) });
    // Nothing listens on port 9, so this fails without needing a server.
    let (server, email, password) = (c("http://127.0.0.1:9"), c("nobody@example.com"), c("x"));
    let started = Instant::now();
    unsafe {
        nw_app_login(
            shell.app,
            server.as_ptr(),
            email.as_ptr(),
            password.as_ptr(),
        )
    };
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
    });
    // The changes came through the shell's dispatcher, not straight from a core thread.
    assert!(shell.context.dispatched.load(Ordering::SeqCst) > 0);
    assert!(*shell.context.changes.lock().unwrap() > 0);

    // An empty email address is refused by the core, and that is a problem to show as well.
    let empty = c("");
    unsafe {
        nw_app_login(
            shell.app,
            server.as_ptr(),
            empty.as_ptr(),
            password.as_ptr(),
        )
    };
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
    unsafe { nw_app_login(app, server.as_ptr(), email.as_ptr(), password.as_ptr()) };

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
    unsafe {
        nw_app_login(
            shell.app,
            address.as_ptr(),
            email.as_ptr(),
            password.as_ptr(),
        )
    };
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
        let mut seconds_left = 0u32;
        let code = nw_app_totp(shell.app, id.as_ptr(), &mut seconds_left);
        assert_eq!(string(code).unwrap().len(), 6);
        assert!((1..=30).contains(&seconds_left));
        nw_string_free(code);
        assert!(nw_app_reveal(shell.app, id.as_ptr(), 99).is_null());
    }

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
    unsafe { nw_app_unlock(shell.app, password.as_ptr()) };
    shell.until("the unlocked vault again", |snapshot| unsafe {
        nw_snapshot_screen(snapshot) == NwScreen::Unlocked
            && nw_snapshot_problem(snapshot) == NwProblem::None
    });

    // The command line shares the vault the app holds. It finds it unlocked, without a
    // password of its own, and reads from it...
    let mut client = command_line(&shell);
    assert_eq!(state_seen_by(&mut client), VaultState::Unlocked);
    let Reply::Items(items) = client.call(Request::List).unwrap() else {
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
