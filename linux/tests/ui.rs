//! Tests that drive the app's real window against the real core, with an account on disk that
//! unlocks without a server.
//!
//! GTK only works on the main thread and needs a display, so this is a test program of its
//! own and not a set of `#[test]` functions. It starts a display that nothing shows
//! (`gtk4-broadwayd`, which comes with GTK), runs itself again on that display, and there runs
//! each test in turn. No window ever appears on the desktop of whoever runs the tests.
//!
//! - `NW_TEST_REQUIRE_DISPLAY=1` fails when `gtk4-broadwayd` is missing, where the tests are
//!   otherwise skipped with a note. CI sets it.
//! - `NW_RENDER_DIR=<folder>` saves a picture of the window at each step worth seeing.
//! - An argument runs only the tests whose names contain it.

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    on_linux::main()
}

#[cfg(target_os = "linux")]
mod on_linux {
    use std::{
        cell::RefCell,
        env,
        io::{BufRead, BufReader},
        panic::{AssertUnwindSafe, catch_unwind},
        path::{Path, PathBuf},
        process::{Child, Command, ExitCode, Stdio},
        rc::Rc,
        sync::Mutex,
        time::{Duration, Instant},
    };

    use adw::prelude::*;
    use gtk::{gdk, gio, glib, gsk};
    use nw_agent::protocol::{Reply, Request};
    use nw_core::{
        CharacterKind, ErrorCode, FieldInput, FieldRole, ItemKind, NewItem, Paths, ProxyKind,
        ProxyMode, Screen, Setting, UriInput, character_kind,
        testing::{CLASSIC, account_on_disk, items_on_disk},
    };
    use nw_linux::{
        application::Running,
        autostart,
        away::Away,
        chrome::Chrome,
        preferences::TitleBar,
        shell::Shell,
        typing::{Desktop, Window},
        ui,
        window::MainWindow,
    };
    use nw_testkit::{LoginSpec, TestAccount, TestKdf};

    /// Set for the run of this program that has a display and runs the tests.
    const ON_DISPLAY: &str = "NW_TEST_ON_DISPLAY";

    type Test = (&'static str, fn());

    const TESTS: &[Test] = &[
        (
            "a_new_profile_starts_at_the_login_screen_with_the_cores_form",
            a_new_profile_starts_at_the_login_screen_with_the_cores_form,
        ),
        (
            "the_lock_screen_unlocks_with_the_master_password",
            the_lock_screen_unlocks_with_the_master_password,
        ),
        (
            "the_vault_lists_what_the_core_lists_and_shows_the_selected_item",
            the_vault_lists_what_the_core_lists_and_shows_the_selected_item,
        ),
        (
            "a_secret_is_fetched_only_when_asked_for_and_copied_as_a_secret",
            a_secret_is_fetched_only_when_asked_for_and_copied_as_a_secret,
        ),
        (
            "an_item_that_asks_again_takes_the_master_password_first",
            an_item_that_asks_again_takes_the_master_password_first,
        ),
        (
            "the_editor_is_built_from_the_cores_draft_and_asks_before_discarding",
            the_editor_is_built_from_the_cores_draft_and_asks_before_discarding,
        ),
        (
            "searching_and_choosing_a_place_go_through_the_core",
            searching_and_choosing_a_place_go_through_the_core,
        ),
        (
            "locking_takes_everything_out_of_the_window",
            locking_takes_everything_out_of_the_window,
        ),
        (
            "preferences_show_and_change_the_cores_settings",
            preferences_show_and_change_the_cores_settings,
        ),
        (
            "a_proxy_is_chosen_and_entered_before_logging_in",
            a_proxy_is_chosen_and_entered_before_logging_in,
        ),
        (
            "a_proxy_that_is_down_is_said_with_the_way_to_its_settings",
            a_proxy_that_is_down_is_said_with_the_way_to_its_settings,
        ),
        (
            "the_window_is_built_for_either_title_bar",
            the_window_is_built_for_either_title_bar,
        ),
        (
            "a_login_with_an_authenticator_key_shows_its_current_code",
            a_login_with_an_authenticator_key_shows_its_current_code,
        ),
        (
            "logging_out_is_asked_about_first",
            logging_out_is_asked_about_first,
        ),
        (
            "a_narrow_window_shows_one_pane_at_a_time",
            a_narrow_window_shows_one_pane_at_a_time,
        ),
        (
            "a_send_and_an_ssh_key_are_shown_and_edited_like_any_item",
            a_send_and_an_ssh_key_are_shown_and_edited_like_any_item,
        ),
        (
            "a_revealed_secret_tells_digits_and_punctuation_from_letters",
            a_revealed_secret_tells_digits_and_punctuation_from_letters,
        ),
        (
            "the_app_has_its_icons_whatever_the_icon_theme",
            the_app_has_its_icons_whatever_the_icon_theme,
        ),
        (
            "an_alert_is_answered_once_and_then_gone",
            an_alert_is_answered_once_and_then_gone,
        ),
        (
            "the_generator_makes_passwords_from_the_cores_options",
            the_generator_makes_passwords_from_the_cores_options,
        ),
        (
            "a_pasted_ssh_key_is_followed_by_its_public_half_in_the_same_form",
            a_pasted_ssh_key_is_followed_by_its_public_half_in_the_same_form,
        ),
        (
            "an_authenticator_key_is_read_from_a_copied_picture_of_its_qr_code",
            an_authenticator_key_is_read_from_a_copied_picture_of_its_qr_code,
        ),
        (
            "an_authenticator_key_is_read_from_a_screenshot_the_desktop_takes",
            an_authenticator_key_is_read_from_a_screenshot_the_desktop_takes,
        ),
        (
            "the_app_keeps_to_the_tray_when_its_window_is_closed",
            the_app_keeps_to_the_tray_when_its_window_is_closed,
        ),
        (
            "without_a_tray_closing_the_window_closes_the_app",
            without_a_tray_closing_the_window_closes_the_app,
        ),
        (
            "launched_at_login_where_there_is_no_tray_the_window_opens_after_all",
            launched_at_login_where_there_is_no_tray_the_window_opens_after_all,
        ),
        (
            "launched_at_login_the_app_starts_without_a_window",
            launched_at_login_the_app_starts_without_a_window,
        ),
        (
            "the_browser_extension_has_the_vault_unlocked_in_a_small_window",
            the_browser_extension_has_the_vault_unlocked_in_a_small_window,
        ),
        (
            "nw_uses_the_vault_the_app_unlocked",
            nw_uses_the_vault_the_app_unlocked,
        ),
        (
            "opening_at_login_is_an_entry_in_the_autostart_folder",
            opening_at_login_is_an_entry_in_the_autostart_folder,
        ),
        (
            "the_vault_locks_when_the_computer_sleeps_or_the_session_is_locked",
            the_vault_locks_when_the_computer_sleeps_or_the_session_is_locked,
        ),
        (
            "openssh_is_asked_about_before_it_uses_a_key",
            openssh_is_asked_about_before_it_uses_a_key,
        ),
        (
            "a_login_is_typed_into_the_window_the_shortcut_was_pressed_in",
            a_login_is_typed_into_the_window_the_shortcut_was_pressed_in,
        ),
        (
            "a_login_is_chosen_for_a_window_that_none_is_known_for",
            a_login_is_chosen_for_a_window_that_none_is_known_for,
        ),
        (
            "preferences_name_their_pages_above_them_when_there_are_six",
            preferences_name_their_pages_above_them_when_there_are_six,
        ),
        (
            "the_small_windows_can_be_closed_where_no_title_bar_has_a_button_for_it",
            the_small_windows_can_be_closed_where_no_title_bar_has_a_button_for_it,
        ),
        (
            "a_login_chosen_in_the_app_is_typed_into_the_window_the_person_goes_to",
            a_login_chosen_in_the_app_is_typed_into_the_window_the_person_goes_to,
        ),
        (
            "an_offered_code_is_typed_into_the_browser_where_the_app_can_type",
            an_offered_code_is_typed_into_the_browser_where_the_app_can_type,
        ),
        (
            "a_wayland_compositor_is_typed_into_on_a_keyboard_of_the_apps_own",
            a_wayland_compositor_is_typed_into_on_a_keyboard_of_the_apps_own,
        ),
        (
            "an_x_server_is_typed_into_on_keys_the_layout_leaves_unused",
            an_x_server_is_typed_into_on_keys_the_layout_leaves_unused,
        ),
        (
            "a_secret_on_a_wayland_clipboard_says_that_it_is_one",
            a_secret_on_a_wayland_clipboard_says_that_it_is_one,
        ),
        (
            "a_secret_on_an_x_clipboard_says_that_it_is_one",
            a_secret_on_an_x_clipboard_says_that_it_is_one,
        ),
        (
            "a_filled_logins_code_is_offered_in_a_notification_and_in_the_window",
            a_filled_logins_code_is_offered_in_a_notification_and_in_the_window,
        ),
        (
            "a_typed_login_is_offered_for_saving_and_a_site_can_be_left_out",
            a_typed_login_is_offered_for_saving_and_a_site_can_be_left_out,
        ),
    ];

    /// The tests that log in to a real server, named by `NW_TEST_SERVER`, and change what
    /// is on it. They run with `--ignored`, like the other tests that need the server.
    const LIVE_TESTS: &[Test] = &[
        (
            "logging_in_through_the_form_opens_the_vault_on_the_server",
            logging_in_through_the_form_opens_the_vault_on_the_server,
        ),
        (
            "an_item_is_created_changed_trashed_restored_and_deleted_on_the_server",
            an_item_is_created_changed_trashed_restored_and_deleted_on_the_server,
        ),
        (
            "a_folder_is_created_renamed_and_deleted_on_the_server",
            a_folder_is_created_renamed_and_deleted_on_the_server,
        ),
        (
            "an_attachment_is_shown_and_removed_on_the_server",
            an_attachment_is_shown_and_removed_on_the_server,
        ),
        (
            "a_send_is_created_and_its_link_copied",
            a_send_is_created_and_its_link_copied,
        ),
        (
            "two_step_login_asks_for_a_code_and_takes_it",
            two_step_login_asks_for_a_code_and_takes_it,
        ),
        (
            "two_step_login_by_email_takes_the_emailed_code",
            two_step_login_by_email_takes_the_emailed_code,
        ),
        (
            "a_file_send_is_created_and_its_file_received",
            a_file_send_is_created_and_its_file_received,
        ),
        (
            "an_organizations_item_shows_where_it_is_shared",
            an_organizations_item_shows_where_it_is_shared,
        ),
        (
            "a_passkey_is_shown_and_removed_in_the_editor",
            a_passkey_is_shown_and_removed_in_the_editor,
        ),
        (
            "a_typed_login_is_saved_on_the_server_and_its_password_updated",
            a_typed_login_is_saved_on_the_server_and_its_password_updated,
        ),
        (
            "a_websites_icon_is_shown_when_it_arrives_in_the_square_every_item_has",
            a_websites_icon_is_shown_when_it_arrives_in_the_square_every_item_has,
        ),
    ];

    pub fn main() -> ExitCode {
        let arguments: Vec<String> = env::args().skip(1).collect();
        // As everywhere in the workspace, `--ignored` asks for the tests that need a server,
        // and without a server to test against there are none to run.
        let live = arguments.iter().any(|argument| argument == "--ignored");
        if live && nw_testkit::server().is_none() {
            println!("\nrunning 0 tests\n");
            return ExitCode::SUCCESS;
        }
        let filter = arguments.iter().find(|argument| !argument.starts_with('-'));
        let tests: Vec<&Test> = if live { LIVE_TESTS } else { TESTS }
            .iter()
            .filter(|(name, _)| filter.is_none_or(|filter| name.contains(filter.as_str())))
            .collect();
        if arguments.iter().any(|argument| argument == "--list") {
            for (name, _) in tests {
                println!("{name}: test");
            }
            return ExitCode::SUCCESS;
        }
        if env::var_os(ON_DISPLAY).is_some() {
            return run(&tests);
        }
        run_on_a_display_of_its_own(&arguments)
    }

    /// Starts a display that nothing shows and runs this program again on it.
    fn run_on_a_display_of_its_own(arguments: &[String]) -> ExitCode {
        let cannot = |what: &str| {
            if env::var_os("NW_TEST_REQUIRE_DISPLAY").is_some() {
                eprintln!("{what} is needed to test the window and could not be started");
                return ExitCode::FAILURE;
            }
            println!("skipping the window tests: {what} is not installed");
            ExitCode::SUCCESS
        };
        let number = 100 + std::process::id() % 800;
        let display = format!(":{number}");
        let home = tempfile::tempdir().unwrap();
        // The display and the windows on it find each other in the session's folder for
        // what runs. Where there is no session, as in a container, they are given one.
        let session = env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                use std::os::unix::fs::DirBuilderExt as _;
                let session = home.path().join("session");
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&session)
                    .unwrap();
                session
            });
        // The display also serves what it shows to web browsers, on every address of the
        // machine unless told otherwise. The tests' windows are for nobody else on the network.
        let Ok(mut server) = Command::new("gtk4-broadwayd")
            .args(["--address", "127.0.0.1"])
            .arg(&display)
            .env("XDG_RUNTIME_DIR", &session)
            .spawn()
        else {
            return cannot("gtk4-broadwayd (part of GTK 4)");
        };
        // The tests get a session bus of their own as well, so that a tray icon or a
        // notification of theirs never reaches the desktop of whoever runs them.
        let Some((mut bus, address)) = start_session_bus(home.path()) else {
            stop(&mut server);
            return cannot("dbus-daemon");
        };
        wait_for_display(&session, number);
        let done = env::current_exe().and_then(|program| {
            Command::new(program)
                .args(arguments)
                .env(ON_DISPLAY, "1")
                .env("GDK_BACKEND", "broadway")
                .env("BROADWAY_DISPLAY", &display)
                .env("XDG_RUNTIME_DIR", &session)
                // The one bus stands in for the system's as well, which is where the login
                // manager is, so that the tests never hear the real one.
                .env("DBUS_SYSTEM_BUS_ADDRESS", &address)
                .env("DBUS_SESSION_BUS_ADDRESS", &address)
                // Nothing of the desktop the tests happen to run on reaches them: not its
                // settings, not its color scheme, not its screen reader, and nothing the
                // tests write lands in the home of whoever runs them.
                .env("GSETTINGS_BACKEND", "memory")
                .env("ADW_DISABLE_PORTAL", "1")
                .env("GTK_A11Y", "none")
                .env("XDG_CONFIG_HOME", home.path().join("config"))
                .env("XDG_DATA_HOME", home.path().join("data"))
                .env("XDG_CACHE_HOME", home.path().join("cache"))
                .env("XDG_STATE_HOME", home.path().join("state"))
                .env_remove("GTK_THEME")
                // And nothing the tests start can show itself on that desktop.
                .env("WAYLAND_DISPLAY", NO_DISPLAY)
                .env_remove("DISPLAY")
                .status()
        });
        stop(&mut bus);
        stop(&mut server);
        match done {
            Ok(status) if status.success() => ExitCode::SUCCESS,
            Ok(_) => ExitCode::FAILURE,
            Err(error) => {
                eprintln!("could not run the tests on their display: {error}");
                ExitCode::FAILURE
            }
        }
    }

    /// The name of a display that is not there, for whatever would otherwise find the real one.
    const NO_DISPLAY: &str = "no-display-for-the-tests";

    /// Starts a session bus and returns it with its address, which it prints when it is up.
    ///
    /// The bus knows of no services to start, unlike the desktop's own: a name the tests do
    /// not own is simply not there, and asking for it never starts the desktop's notification
    /// daemon, its portals, or anything else that would show itself to whoever runs the tests.
    fn start_session_bus(folder: &Path) -> Option<(Child, String)> {
        let configuration = folder.join("bus.conf");
        std::fs::write(
            &configuration,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <keep_umask/>
  <listen>unix:dir={}</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                folder.display()
            ),
        )
        .ok()?;
        let mut bus = Command::new("dbus-daemon")
            .arg("--config-file")
            .arg(&configuration)
            .args(["--nofork", "--print-address"])
            .env("WAYLAND_DISPLAY", NO_DISPLAY)
            .env_remove("DISPLAY")
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut address = String::new();
        BufReader::new(bus.stdout.take()?)
            .read_line(&mut address)
            .ok()?;
        let address = address.trim().to_owned();
        if address.is_empty() {
            stop(&mut bus);
            return None;
        }
        Some((bus, address))
    }

    /// Waits until the display server listens. It names its socket by the number after the
    /// display's.
    fn wait_for_display(session: &Path, number: u32) {
        let socket = session.join(format!("broadway{}.socket", number + 1));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(server: &mut Child) {
        let _ = server.kill();
        let _ = server.wait();
    }

    /// What GTK and libadwaita warned about during the test that is running. A warning from
    /// them is a mistake in how the app uses them, so it fails the test.
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// Warnings that say nothing about the app: a window closed by a test while a field in
    /// it had the cursor, and the display that nothing shows reporting a frame twice.
    const BESIDE_THE_POINT: [&str; 2] = [
        "did not receive a focus-out event",
        "gdk_frame_timings_submitted",
    ];

    fn note_warnings() {
        glib::log_set_writer_func(|level, fields| {
            let message = fields
                .iter()
                .find(|field| field.key() == "MESSAGE")
                .and_then(|field| field.value_str())
                .unwrap_or_default();
            let is_warning = matches!(level, glib::LogLevel::Warning | glib::LogLevel::Critical);
            if is_warning && !BESIDE_THE_POINT.iter().any(|known| message.contains(known)) {
                WARNINGS.lock().unwrap().push(message.to_owned());
                if env::var_os("NW_TEST_TRACE_WARNINGS").is_some() {
                    eprintln!("{}", std::backtrace::Backtrace::force_capture());
                }
            }
            glib::log_writer_default(level, fields)
        });
    }

    fn run(tests: &[&Test]) -> ExitCode {
        note_warnings();
        if let Err(error) = gtk::init().and_then(|()| adw::init()) {
            eprintln!("could not start GTK on the test display: {error}");
            return ExitCode::FAILURE;
        }
        ui::load_style();
        // Without animations a change is in place as soon as it is made, so a test can look
        // at once.
        if let Some(settings) = gtk::Settings::default() {
            settings.set_gtk_enable_animations(false);
        }
        println!("\nrunning {} tests", tests.len());
        let mut failed = Vec::new();
        for (name, test) in tests {
            WARNINGS.lock().unwrap().clear();
            let finished = catch_unwind(AssertUnwindSafe(test)).is_ok();
            let warnings = std::mem::take(&mut *WARNINGS.lock().unwrap());
            for warning in &warnings {
                eprintln!("{name} was warned: {warning}");
            }
            let passed = finished && warnings.is_empty();
            println!("test {name} ... {}", if passed { "ok" } else { "FAILED" });
            if !passed {
                failed.push(*name);
            }
            // What a failed test left open is closed before the next one starts.
            for window in gtk::Window::list_toplevels() {
                if let Ok(window) = window.downcast::<gtk::Window>() {
                    window.destroy();
                }
            }
            settle();
        }
        println!(
            "\ntest result: {}. {} passed; {} failed\n",
            if failed.is_empty() { "ok" } else { "FAILED" },
            tests.len() - failed.len(),
            failed.len()
        );
        if failed.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }

    // ---------------------------------------------------------------------------------------
    // What the tests are written with
    // ---------------------------------------------------------------------------------------

    /// A profile in a folder of its own, the app's window on it, and the account's password.
    struct Opened {
        shell: Rc<Shell>,
        main: Rc<MainWindow>,
        password: String,
        /// The profile's folder, removed when the test is done.
        _folder: tempfile::TempDir,
    }

    impl Opened {
        /// A profile nobody has logged in to.
        fn empty() -> Self {
            Self::with(false, &[], TitleBar::App, None)
        }

        /// A profile with Bitwarden's test account logged in and locked, its vault holding the
        /// account's own items and `more`.
        fn locked(more: &[NewItem]) -> Self {
            Self::with(true, more, TitleBar::App, None)
        }

        /// The same, unlocked.
        fn unlocked(more: &[NewItem]) -> Self {
            let opened = Self::locked(more);
            opened.shell.app().unlock(&opened.password);
            opened.wait("the vault to unlock", || {
                opened.shell.view().screen == Screen::Unlocked
            });
            opened
        }

        /// A profile as asked for, in a window with the title bar asked for, of the `size`
        /// given or of the usual one.
        fn with(
            account: bool,
            more: &[NewItem],
            title_bar: TitleBar,
            size: Option<(i32, i32)>,
        ) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let paths = Paths::in_dir(folder.path());
            let password = if account {
                let password = account_on_disk(CLASSIC, &paths);
                if !more.is_empty() {
                    items_on_disk(CLASSIC, &paths, more);
                }
                password
            } else {
                String::new()
            };
            let shell = Shell::start(Some(folder.path()), false).unwrap();
            shell.preferences.set_title_bar(title_bar);
            if let Some((width, height)) = size {
                shell.preferences.set_window(width, height, false);
            }
            let main = MainWindow::new(None, &shell);
            main.window.present();
            let opened = Self {
                shell,
                main,
                password,
                _folder: folder,
            };
            opened.wait("the window to be laid out", || {
                opened.main.window.width() > 0
            });
            opened
        }

        /// Runs the main loop until `done`, which is how every change the core makes arrives.
        fn wait(&self, what: &str, done: impl Fn() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                if Instant::now() >= deadline {
                    let view = self.shell.view();
                    panic!(
                        "timed out waiting for {what}; the core has {:?}, {:?}, searching {:?}, {} items, empty {:?}, selected {:?}, editing {:?}, problem {:?}",
                        view.screen,
                        view.activity,
                        view.search,
                        view.items.len(),
                        view.empty,
                        view.detail.as_ref().map(|detail| &detail.name),
                        view.editing,
                        view.problem,
                    );
                }
                turn();
            }
            settle();
        }

        /// The widget a person would know by `name`.
        fn find<W: IsA<gtk::Widget>>(&self, name: &str) -> W {
            self.look::<W>(name)
                .unwrap_or_else(|| panic!("the window has no {name}"))
        }

        /// The widget named `name`, in the window or in a dialog over it, if there is one.
        fn look<W: IsA<gtk::Widget>>(&self, name: &str) -> Option<W> {
            look(name)
        }

        /// Whether the widget named `name` is there and can be seen.
        fn shows(&self, name: &str) -> bool {
            shows(name)
        }

        /// The names of the items in the list, as the list's own model has them.
        fn listed(&self) -> Vec<String> {
            let list: gtk::ListView = self.find("vault.items");
            let model = list.model().unwrap();
            (0..model.n_items())
                .filter_map(|position| model.item(position).and_downcast::<glib::BoxedAnyObject>())
                .map(|row| row.borrow::<nw_core::Row>().name.clone())
                .collect()
        }

        /// The square that the item called `name` has its icon in, in the list, and the icon
        /// in it. Only a row that is drawn has one.
        fn icon_in_list(&self, name: &str) -> Option<(adw::Bin, gtk::Image)> {
            let list: gtk::ListView = self.find("vault.items");
            let mut row = list.first_child();
            while let Some(drawn) = row {
                // What a row holds: the square, the item's texts, and its star.
                let square = drawn
                    .first_child()
                    .and_then(|content| content.first_child())
                    .and_downcast::<adw::Bin>();
                let called = square
                    .as_ref()
                    .and_then(|square| square.next_sibling())
                    .and_then(|texts| texts.first_child())
                    .and_downcast::<gtk::Label>();
                if let (Some(square), Some(called)) = (square, called)
                    && called.label() == name
                {
                    let icon = square.child().and_downcast::<gtk::Image>()?;
                    return Some((square, icon));
                }
                row = drawn.next_sibling();
            }
            None
        }

        /// Chooses the item called `name` in the list, the way a click does.
        fn choose(&self, name: &str) {
            let list: gtk::ListView = self.find("vault.items");
            let position = self
                .listed()
                .iter()
                .position(|listed| listed == name)
                .unwrap_or_else(|| panic!("the list has no {name}"));
            list.model()
                .and_downcast::<gtk::SingleSelection>()
                .unwrap()
                .set_selected(position as u32);
            self.wait("the item to be shown", || {
                self.shell
                    .view()
                    .detail
                    .as_ref()
                    .is_some_and(|detail| detail.name == name)
            });
        }

        /// What the row of the selected item's field at `index` is called and says.
        fn field(&self, index: usize) -> (String, String) {
            said(&self.find(&format!("item.field.{index}")))
        }

        /// Clicks the button named `name`.
        fn click(&self, name: &str) {
            self.find::<gtk::Button>(name).emit_clicked();
            settle();
        }

        /// Presses the button that gives `response` in the dialog named `name`.
        fn answer(&self, name: &str, response: &str) {
            answer(name, response);
        }

        /// Does the window's action `name`, as its menu item or shortcut does.
        fn act(&self, name: &str) {
            let action = self
                .main
                .window
                .lookup_action(name)
                .unwrap_or_else(|| panic!("the window has no action {name}"));
            assert!(action.is_enabled(), "{name} is not available now");
            action.activate(None);
            settle();
        }

        /// Whether the window's action `name` is available now.
        fn can(&self, name: &str) -> bool {
            self.main
                .window
                .lookup_action(name)
                .is_some_and(|action| action.is_enabled())
        }

        /// Saves a picture of the window, and of any dialog over it, when asked to.
        fn picture(&self, name: &str) {
            let Some(folder) = env::var_os("NW_RENDER_DIR") else {
                return;
            };
            settle();
            for (number, window) in gtk::Window::list_toplevels().into_iter().enumerate() {
                let Ok(window) = window.downcast::<gtk::Window>() else {
                    continue;
                };
                if !window.is_mapped() {
                    continue;
                }
                let file = if window == *self.main.window.upcast_ref::<gtk::Window>() {
                    format!("{name}.png")
                } else {
                    format!("{name}-dialog{number}.png")
                };
                save_picture(&window, &Path::new(&folder).join(file));
            }
        }
    }

    impl Drop for Opened {
        fn drop(&mut self) {
            self.shell.unfollow_all();
            for window in gtk::Window::list_toplevels() {
                if let Ok(window) = window.downcast::<gtk::Window>() {
                    window.destroy();
                }
            }
            settle();
        }
    }

    /// The widget named `name`, in any of the app's windows or in a dialog over one, if there
    /// is one.
    fn look<W: IsA<gtk::Widget>>(name: &str) -> Option<W> {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|window| window.downcast::<gtk::Widget>().ok())
            .find_map(|window| ui::find::<W>(&window, name))
    }

    /// Whether the widget named `name` is there and can be seen.
    fn shows(name: &str) -> bool {
        look::<gtk::Widget>(name).is_some_and(|widget| widget.is_mapped())
    }

    /// Presses the button that gives `response` in the dialog named `name`, the way a person
    /// does: once the button is there to be pressed, which with libadwaita 1.5 is a couple of
    /// frames after the dialog was presented. Then waits for the dialog to be gone.
    fn answer(name: &str, response: &str) {
        let dialog: adw::AlertDialog =
            look(name).unwrap_or_else(|| panic!("there is no {name} to answer"));
        let label = dialog.response_label(response);
        let mut buttons = Vec::new();
        collect::<gtk::Button>(dialog.upcast_ref(), &mut buttons);
        let button = buttons
            .into_iter()
            .find(|button| button.label().as_deref() == Some(label.as_str()))
            .unwrap_or_else(|| panic!("{name} has no button for {response}"));
        until("the dialog to open", 30, || button.is_mapped());
        button.emit_clicked();
        // A dialog in its window is taken out of it, and one that has a window of its own
        // goes with that window.
        until("the dialog to close", 30, || !dialog.is_mapped());
        settle();
    }

    /// Closes the dialog named `name` the way a person does, once it has opened, and waits
    /// for it to be gone.
    fn close_dialog(name: &str) {
        let dialog: adw::Dialog =
            look(name).unwrap_or_else(|| panic!("there is no {name} to close"));
        until("the dialog to open", 30, || {
            dialog.child().is_some_and(|content| content.is_mapped())
        });
        dialog.close();
        // A dialog in its window is taken out of it, and one that has a window of its own
        // goes with that window.
        until("the dialog to close", 30, || !dialog.is_mapped());
        settle();
    }

    /// What a row is called and what it says, as a person reads them: the text of its two
    /// labels, whether or not a label is written as markup. The labels are asked because a
    /// row's own account of a subtitle written as markup differs between libadwaita versions.
    fn said(row: &adw::ActionRow) -> (String, String) {
        let label = |class: &str| written(row, class).map(|label| label.text().to_string());
        (
            label("title").unwrap_or_default(),
            label("subtitle").unwrap_or_default(),
        )
    }

    /// The label of `row` that is its title or its subtitle, by the style class it has.
    fn written(row: &adw::ActionRow, class: &str) -> Option<gtk::Label> {
        let mut labels = Vec::new();
        collect::<gtk::Label>(row.upcast_ref(), &mut labels);
        labels.into_iter().find(|label| label.has_css_class(class))
    }

    /// The text on the clipboard, if it holds any.
    fn copied_text() -> Option<String> {
        let read: Rc<RefCell<Option<Option<String>>>> = Rc::default();
        gdk::Display::default()
            .unwrap()
            .clipboard()
            .read_text_async(gio::Cancellable::NONE, {
                let read = read.clone();
                move |text| {
                    read.replace(Some(text.ok().flatten().map(|text| text.to_string())));
                }
            });
        while read.borrow().is_none() {
            turn();
        }
        read.take().unwrap()
    }

    /// A picture of a QR code that says `text`, as a page shows one: dark squares, four
    /// pixels wide, on white. Without a text the picture is as large and all white.
    fn qr_picture(text: Option<&str>) -> gdk::Texture {
        const SQUARE: usize = 4;
        const MARGIN: usize = 24;
        let code = text.map(|text| qrcode::QrCode::new(text).unwrap());
        let squares = code.as_ref().map_or(41, qrcode::QrCode::width);
        let side = squares * SQUARE + 2 * MARGIN;
        let mut pixels = vec![0xFF_u8; side * side * 4];
        if let Some(code) = &code {
            for y in 0..squares * SQUARE {
                for x in 0..squares * SQUARE {
                    if code[(x / SQUARE, y / SQUARE)] == qrcode::Color::Dark {
                        let at = ((MARGIN + y) * side + MARGIN + x) * 4;
                        pixels[at..at + 3].fill(0);
                    }
                }
            }
        }
        gdk::MemoryTexture::new(
            side as i32,
            side as i32,
            gdk::MemoryFormat::B8g8r8a8,
            &glib::Bytes::from_owned(pixels),
            side * 4,
        )
        .upcast()
    }

    /// Runs what the main loop has to run now, and has every window draw a frame. A display
    /// that nothing shows asks for few frames by itself, and some of what an app does waits
    /// for one: a dialog of libadwaita 1.5 only opens two frames after it was presented.
    fn turn() {
        for window in gtk::Window::list_toplevels() {
            if let Some(clock) = window
                .downcast_ref::<gtk::Window>()
                .and_then(|window| window.is_mapped().then(|| window.frame_clock()).flatten())
            {
                clock.request_phase(gdk::FrameClockPhase::UPDATE);
            }
        }
        let context = glib::MainContext::default();
        while context.iteration(false) {}
        std::thread::sleep(Duration::from_millis(2));
    }

    /// Runs the main loop a little longer, for what a change sets off in turn: the next view,
    /// a layout, a dialog opening.
    fn settle() {
        for _ in 0..25 {
            turn();
        }
    }

    /// Draws `window` as it is and saves that as a PNG file.
    fn save_picture(window: &impl IsA<gtk::Widget>, file: &Path) {
        // What is drawn is the window as last laid out, so a frame is run first.
        if let Some(clock) = window.frame_clock() {
            let before = clock.frame_counter();
            let deadline = Instant::now() + Duration::from_secs(2);
            while clock.frame_counter() < before + 2 && Instant::now() < deadline {
                clock.request_phase(gdk::FrameClockPhase::LAYOUT | gdk::FrameClockPhase::PAINT);
                turn();
            }
        }
        let (width, height) = (window.width(), window.height());
        if width <= 0 || height <= 0 {
            return;
        }
        let snapshot = gtk::Snapshot::new();
        gtk::WidgetPaintable::new(Some(window)).snapshot(
            &snapshot,
            f64::from(width),
            f64::from(height),
        );
        let Some(node) = snapshot.to_node() else {
            return;
        };
        let renderer = gsk::CairoRenderer::new();
        if renderer.realize(None::<&gdk::Surface>).is_err() {
            return;
        }
        let texture = renderer.render_texture(&node, None);
        renderer.unrealize();
        if let Err(error) = texture.save_to_png(file) {
            eprintln!("could not save {}: {error}", file.display());
        }
    }

    /// A login to put in the test vault.
    fn login(name: &str, username: &str, password: &str) -> NewItem {
        NewItem {
            username: Some(username.to_owned()),
            password: Some(password.to_owned()),
            ..NewItem::named(ItemKind::Login, name)
        }
    }

    // ---------------------------------------------------------------------------------------
    // The tests
    // ---------------------------------------------------------------------------------------

    fn a_new_profile_starts_at_the_login_screen_with_the_cores_form() {
        let opened = Opened::empty();
        assert!(opened.shows("login.email"));
        assert!(!opened.shows("unlock.password"));
        assert!(!opened.shows("vault.items"));
        // The address the form starts with is the core's default, not a copy kept here.
        let server: adw::EntryRow = opened.find("login.server");
        assert_eq!(server.text(), opened.shell.view().login.server);
        assert_eq!(server.text(), nw_core::ServerUrls::DEFAULT);
        assert!(!opened.shows("login.allowsUnencrypted"));
        opened.picture("login");

        // Whether an address needs a warning is the core's rule; the screen shows its answer.
        server.set_text("http://vault.example.com");
        opened.wait("the warning about plain HTTP", || {
            opened.shows("login.allowsUnencrypted")
        });
        assert!(opened.shell.view().login.warns_unencrypted);
        let allows: adw::SwitchRow = opened.find("login.allowsUnencrypted");
        allows.set_active(true);
        opened.wait("the core to note the choice", || {
            opened.shell.view().login.allows_unencrypted
        });
        opened.picture("login-unencrypted");
        server.set_text("https://vault.example.com");
        opened.wait("the warning to go", || {
            !opened.shows("login.allowsUnencrypted")
        });
        // Nothing but logging in is on offer before there is an account, and what that may
        // take: the proxy, which Preferences then has.
        for action in ["sync", "lock", "log-out", "new-item", "find"] {
            assert!(!opened.can(action), "{action}");
        }
        assert!(opened.can("preferences"));
    }

    fn the_lock_screen_unlocks_with_the_master_password() {
        let opened = Opened::locked(&[]);
        assert!(opened.shows("unlock.password"));
        assert!(!opened.shows("login.email"));
        let account = opened.shell.view().account.clone().unwrap();
        let shown: gtk::Label = opened.find("unlock.account");
        assert!(shown.label().contains(&account.email));
        assert!(opened.can("log-out"));
        assert!(
            !opened.can("preferences"),
            "settings need an unlocked vault"
        );
        opened.picture("locked");

        let password: adw::PasswordEntryRow = opened.find("unlock.password");
        password.set_text("not the password");
        opened.click("unlock.submit");
        opened.wait("the wrong password to be refused", || {
            opened.shows("unlock.problem")
        });
        let problem: gtk::Label = opened.find("unlock.problem");
        assert_eq!(problem.label(), "Incorrect master password.");
        assert_eq!(
            password.text(),
            "",
            "a wrong password is typed again from the start"
        );
        assert_eq!(opened.shell.view().screen, Screen::Locked);
        opened.picture("locked-wrong-password");

        password.set_text(&opened.password);
        password.emit_by_name::<()>("entry-activated", &[]);
        opened.wait("the vault to unlock", || opened.shows("vault.items"));
        assert!(!opened.shows("unlock.password"));
        assert_eq!(
            password.text(),
            "",
            "the password does not stay in the field"
        );
        assert!(opened.can("lock") && opened.can("preferences") && opened.can("sync"));
        opened.picture("unlocked");
    }

    fn the_vault_lists_what_the_core_lists_and_shows_the_selected_item() {
        let mut note = NewItem::named(ItemKind::SecureNote, "A Note");
        note.notes = Some("Remember <this> & that.".to_owned());
        let mut site = login("Example", "someone@example.com", "correct horse");
        site.uris = vec![UriInput::from("https://example.com/login")];
        site.favorite = true;
        site.fields = vec![FieldInput {
            name: "Recovery <code>".to_owned(),
            value: "1234 & 5678".to_owned(),
            ..FieldInput::default()
        }];
        let opened = Opened::unlocked(&[note, site]);
        let view = opened.shell.view();

        // The sidebar lists the core's places, in its order, with its counts.
        let places: gtk::ListBox = opened.find("vault.places");
        let mut rows = 0;
        while places.row_at_index(rows).is_some() {
            rows += 1;
        }
        assert_eq!(rows as usize, view.places.len());
        assert_eq!(
            places.selected_row().map(|row| row.index() as usize),
            view.place
        );
        // The list is the core's list.
        let names: Vec<String> = view.items.iter().map(|row| row.name.clone()).collect();
        assert_eq!(opened.listed(), names);
        assert!(names.contains(&"Example".to_owned()) && names.contains(&"A Note".to_owned()));
        assert!(!opened.shows("item.name"), "nothing is selected yet");
        opened.picture("vault");

        opened.choose("Example");
        let name: gtk::Label = opened.find("item.name");
        assert_eq!(name.label(), "Example");
        assert_eq!(
            opened.field(0),
            ("Username".into(), "someone@example.com".into())
        );
        // A password is not in the view at all, so there is nothing to show but dots.
        let (title, value) = opened.field(1);
        assert_eq!(title, "Password");
        assert!(!value.contains("correct horse"), "{value}");
        assert!(opened.look::<gtk::Button>("item.field.1.reveal").is_some());
        // An address the core says can be opened gets a button for it; nothing else does.
        assert_eq!(opened.field(2).1, "https://example.com/login");
        assert!(opened.look::<gtk::Button>("item.field.2.open").is_some());
        assert!(opened.look::<gtk::Button>("item.field.0.open").is_none());
        // What is in a vault is shown as it is, never read as markup.
        assert_eq!(
            opened.field(3),
            ("Recovery <code>".into(), "1234 & 5678".into())
        );
        assert!(opened.can("edit") && opened.can("favorite") && opened.can("trash"));
        assert!(opened.can("copy-username") && opened.can("copy-password"));
        assert!(
            !opened.can("copy-code"),
            "this login has no authenticator key"
        );
        assert!(!opened.can("restore") && !opened.can("delete"));
        opened.picture("item");

        opened.choose("A Note");
        assert_eq!(
            opened.field(0),
            ("Notes".into(), "Remember <this> & that.".into())
        );
        assert!(!opened.can("copy-password"));
        opened.picture("note");

        // Escape lets go of the item, through the core.
        opened.act("back");
        opened.wait("the item to be let go of", || {
            opened.shell.view().detail.is_none()
        });
        assert!(!opened.shows("item.name"));
        assert!(!opened.can("back"));
    }

    fn a_secret_is_fetched_only_when_asked_for_and_copied_as_a_secret() {
        let opened = Opened::unlocked(&[login("Example", "someone", "correct horse")]);
        opened.choose("Example");
        let hidden = opened.field(1).1;
        opened.click("item.field.1.reveal");
        assert_eq!(opened.field(1).1, "correct horse");
        opened.picture("item-revealed");
        opened.click("item.field.1.reveal");
        assert_eq!(opened.field(1).1, hidden, "shown again as it was before");

        let clipboard = gdk::Display::default().unwrap().clipboard();
        opened.click("item.field.0.copy");
        assert!(
            !clipboard
                .formats()
                .contain_mime_type("x-kde-passwordManagerHint"),
            "a username is not a secret"
        );
        opened.act("copy-password");
        let formats = clipboard.formats();
        assert!(
            formats.contain_mime_type("x-kde-passwordManagerHint"),
            "clipboard managers are asked not to keep a password: {formats}"
        );
        assert!(formats.contains_type(glib::Type::STRING));
        // The copied password is cleared when the core's delay is up, and only if it is
        // still what the clipboard holds.
        assert!(opened.shell.app().clear_clipboard_secs() > 0);
        opened.shell.clipboard.clear();
        settle();
        assert!(!clipboard.formats().contains_type(glib::Type::STRING));
        opened.click("item.field.0.copy");
        opened.shell.clipboard.clear();
        settle();
        assert!(
            clipboard.formats().contains_type(glib::Type::STRING),
            "what was copied since is left alone"
        );
    }

    fn an_item_that_asks_again_takes_the_master_password_first() {
        let mut guarded = login("Guarded", "someone", "kept back");
        guarded.reprompt = true;
        let opened = Opened::unlocked(&[guarded]);
        opened.choose("Guarded");
        assert!(opened.shell.view().detail.as_ref().unwrap().needs_password);
        assert!(!opened.shows("ask.password.entry"));

        // Asking to see the password is what brings up the question; the core decides that.
        opened.click("item.field.1.reveal");
        opened.wait("the master password to be asked for", || {
            opened.shows("ask.password.entry")
        });
        assert!(!opened.field(1).1.contains("kept back"));
        opened.picture("reprompt");
        let entry: gtk::PasswordEntry = opened.find("ask.password.entry");
        let prompt: adw::AlertDialog = opened.find("ask.password");
        assert!(
            !prompt.is_response_enabled("continue"),
            "nothing to check until something is typed"
        );
        entry.set_text("not the password");
        opened.answer("ask.password", "continue");
        opened.wait("the wrong password to be refused", || {
            opened
                .shell
                .view()
                .password_ask
                .as_ref()
                .is_some_and(|ask| ask.wrong && !ask.checking)
                && opened.shows("ask.password.entry")
        });
        // The prompt is asked again, and says why.
        let prompt: adw::AlertDialog = opened.find("ask.password");
        assert_eq!(
            prompt.body(),
            "Incorrect master password. Please try again."
        );
        let entry: gtk::PasswordEntry = opened.find("ask.password.entry");
        assert_eq!(entry.text(), "");
        assert!(!opened.field(1).1.contains("kept back"));
        opened.picture("reprompt-wrong");

        // Return in the field answers, as the button does. The key reaches the text inside
        // the field, which is what passes it on to the prompt.
        entry.set_text(&opened.password);
        let text = entry.first_child().and_downcast::<gtk::Text>().unwrap();
        text.emit_by_name::<()>("activate", &[]);
        opened.wait("the password to be shown", || {
            opened.field(1).1 == "kept back"
        });
        assert!(
            !opened.shows("ask.password.entry"),
            "the question is answered"
        );
        assert!(opened.shell.view().password_ask.is_none());

        // Declining leaves everything as it was.
        opened.choose("Guarded");
        opened.act("back");
        opened.wait("the item to be let go of", || {
            opened.shell.view().detail.is_none()
        });
        opened.choose("Guarded");
        opened.act("edit");
        opened.wait("the master password to be asked for again", || {
            opened.shows("ask.password.entry")
        });
        opened.answer("ask.password", "cancel");
        opened.wait("the question to be withdrawn", || {
            opened.shell.view().password_ask.is_none()
        });
        assert!(opened.shell.view().editing.is_none());
    }

    fn the_editor_is_built_from_the_cores_draft_and_asks_before_discarding() {
        let opened = Opened::unlocked(&[login("Example", "someone", "correct horse")]);
        opened.choose("Example");
        opened.act("edit");
        opened.wait("the editor", || opened.shows("editor.name"));
        let draft = opened.shell.app().draft().unwrap();
        let name: adw::EntryRow = opened.find("editor.name");
        assert_eq!(name.text(), "Example");
        // Each field has the control the core names for it, with the draft's value in it.
        let username: adw::EntryRow = opened.find("editor.field.0");
        assert_eq!(username.text(), "someone");
        assert_eq!(draft.fields[0].value, "someone");
        let password: adw::PasswordEntryRow = opened.find("editor.field.1");
        assert_eq!(password.text(), "correct horse");
        assert!(
            opened
                .look::<gtk::Button>("editor.field.1.generate")
                .is_some()
        );
        assert!(opened.shows("editor.folder") && opened.shows("editor.favorite"));
        assert!(!opened.can("save"), "nothing has changed yet");
        assert!(!opened.can("edit"), "one thing is edited at a time");
        assert!(opened.can("lock"));
        opened.picture("editor");

        // Typing goes to the core's draft, which is what says the draft can be saved.
        name.set_text("Example, renamed");
        opened.wait("the core to see the change", || {
            opened.shell.view().draft_changed
        });
        assert_eq!(opened.shell.app().draft().unwrap().name, "Example, renamed");
        assert!(opened.can("save"));

        // Generating a password is the core's doing, and the form shows what it made.
        opened.click("editor.field.1.generate");
        opened.wait("the generated password", || {
            opened
                .look::<adw::PasswordEntryRow>("editor.field.1")
                .is_some_and(|row| row.text() != "correct horse")
        });
        let generated = opened
            .find::<adw::PasswordEntryRow>("editor.field.1")
            .text();
        assert_eq!(
            generated,
            opened.shell.app().draft().unwrap().fields[1].value.as_str()
        );
        // The form took the password in place. It is the form that was there, so whoever is
        // typing in it keeps their place.
        assert_eq!(
            opened.find::<adw::PasswordEntryRow>("editor.field.1"),
            password
        );
        assert_eq!(opened.find::<adw::EntryRow>("editor.name"), name);
        // What a generated password is made of is set beside the button that makes one, in
        // the same options the Password Generator has, and not in a window of its own.
        let options: gtk::MenuButton = opened.find("editor.field.1.options");
        let popover = options.popover().unwrap();
        options.popup();
        opened.wait("the options", || popover.is_mapped());
        assert!(!opened.shows("generator.password"));
        opened.picture("editor-password-options");
        // A popover is not part of the window's own picture.
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &popover,
                &Path::new(&folder).join("editor-password-options-popover.png"),
            );
        }
        let app = opened.shell.app();
        let (length, lengths) = app.setting(Setting::GeneratorLength);
        let picker: adw::ComboRow = opened.find("settings.GeneratorLength");
        assert!(picker.is_ancestor(&popover));
        let other = lengths.iter().position(|choice| *choice != length).unwrap();
        picker.set_selected(other as u32);
        opened.wait("the core to take the length", || {
            app.setting(Setting::GeneratorLength).0 == lengths[other]
        });
        // Changing them changes the next password, not the one in the field.
        assert_eq!(password.text().as_str(), generated);
        opened.click("editor.field.1.generate");
        opened.wait("a password of the length chosen", || {
            password.text().chars().count() as u64 == lengths[other]
        });
        let generated = password.text();
        // The core refuses a change that would leave nothing to make a password of, and the
        // options say why, where the change was made.
        let kinds = [
            "settings.GeneratorLowercase",
            "settings.GeneratorUppercase",
            "settings.GeneratorDigits",
            "settings.GeneratorSymbols",
        ];
        let problem: gtk::Label = opened.find("generator.problem");
        assert!(!problem.is_visible());
        for kind in kinds {
            opened.find::<adw::SwitchRow>(kind).set_active(false);
            settle();
        }
        let left: Vec<bool> = kinds
            .iter()
            .map(|kind| opened.find::<adw::SwitchRow>(kind).is_active())
            .collect();
        assert_eq!(left, [false, false, false, true], "the last one stays on");
        assert!(problem.is_visible() && !problem.label().is_empty());
        for kind in kinds {
            opened.find::<adw::SwitchRow>(kind).set_active(true);
            settle();
        }
        assert!(
            !problem.is_visible(),
            "a change the core takes says nothing"
        );
        options.popdown();
        settle();

        // Adding a website is the core's doing too.
        let websites = draft
            .fields
            .iter()
            .filter(|field| field.role == nw_core::FieldRole::Uri)
            .count();
        opened
            .find::<adw::ActionRow>("editor.add.Uri")
            .emit_by_name::<()>("activated", &[]);
        opened.wait("the new website field", || {
            opened
                .shell
                .app()
                .draft()
                .unwrap()
                .fields
                .iter()
                .filter(|field| field.role == nw_core::FieldRole::Uri)
                .count()
                == websites + 1
        });
        // A draft with other fields gets a form built for it, which says what the draft says.
        opened.wait("the form with the new field", || {
            opened
                .look::<adw::EntryRow>("editor.name")
                .is_some_and(|row| row != name)
        });
        assert_eq!(
            opened.find::<adw::EntryRow>("editor.name").text(),
            "Example, renamed"
        );
        assert_eq!(
            opened
                .find::<adw::PasswordEntryRow>("editor.field.1")
                .text(),
            generated
        );
        opened.picture("editor-changed");

        // Closing an editor with changes is asked about first, by the core.
        opened.act("cancel-edit");
        opened.wait("the question about discarding", || {
            opened.shows("ask.confirm")
        });
        opened.picture("discard");
        let question: adw::AlertDialog = opened.find("ask.confirm");
        assert_eq!(
            question.heading().as_deref(),
            Some("Discard unsaved changes?")
        );
        opened.answer("ask.confirm", "cancel");
        opened.wait("the question to be answered", || {
            opened.shell.view().confirm.is_none()
        });
        assert!(opened.shell.view().editing.is_some(), "still editing");

        opened.act("back");
        opened.wait("the question again", || opened.shows("ask.confirm"));
        opened.answer("ask.confirm", "confirm");
        opened.wait("the editor to close", || {
            opened.shell.view().editing.is_none()
        });
        assert!(!opened.shows("editor.name"));
        // A closed editor keeps nothing of the draft.
        assert!(
            opened
                .look::<adw::PasswordEntryRow>("editor.field.1")
                .is_none()
        );
        assert_eq!(opened.find::<gtk::Label>("item.name").label(), "Example");

        // A new item starts from the core's empty draft for its kind.
        opened
            .main
            .window
            .lookup_action("new-item")
            .unwrap()
            .activate(Some(&"card".to_variant()));
        opened.wait("the editor for a new card", || opened.shows("editor.name"));
        let draft = opened.shell.app().draft().unwrap();
        assert_eq!(draft.kind, ItemKind::Card);
        assert_eq!(opened.find::<adw::EntryRow>("editor.name").text(), "");
        opened.picture("editor-new-card");
        opened.act("cancel-edit");
        opened.wait("the editor to close", || {
            opened.shell.view().editing.is_none()
        });
    }

    fn searching_and_choosing_a_place_go_through_the_core() {
        let mut filed = login("Filed", "someone", "password");
        filed.favorite = true;
        let opened = Opened::unlocked(&[filed, login("Other", "someone else", "password")]);
        let everything = opened.listed();

        let search: gtk::SearchEntry = opened.find("vault.search");
        search.set_text("filed");
        opened.wait("the list to be narrowed", || opened.listed() == ["Filed"]);
        assert_eq!(opened.shell.view().search, "filed");
        search.set_text("nothing is called this");
        opened.wait("the list to be empty", || opened.shows("vault.nothing"));
        assert_eq!(
            opened.find::<adw::StatusPage>("vault.nothing").title(),
            "No Results"
        );
        opened.picture("search-nothing");
        search.set_text("");
        opened.wait("the whole list", || opened.listed() == everything);

        // Choosing a place is the core's `choose_place`; the list is then the core's again.
        let view = opened.shell.view();
        let favorites = view
            .places
            .iter()
            .position(|place| place.scope == nw_core::Scope::Favorites)
            .unwrap();
        let places: gtk::ListBox = opened.find("vault.places");
        places.select_row(places.row_at_index(favorites as i32).as_ref());
        opened.wait("the favorites", || opened.listed() == ["Filed"]);
        assert_eq!(opened.shell.view().scope, nw_core::Scope::Favorites);

        let trash = view
            .places
            .iter()
            .position(|place| place.scope == nw_core::Scope::Trash)
            .unwrap();
        places.select_row(places.row_at_index(trash as i32).as_ref());
        opened.wait("the empty trash", || opened.shows("vault.nothing"));
        assert_eq!(
            opened.find::<adw::StatusPage>("vault.nothing").title(),
            "Trash Is Empty"
        );
    }

    fn locking_takes_everything_out_of_the_window() {
        let opened = Opened::unlocked(&[login("Example", "someone", "correct horse")]);
        opened.choose("Example");
        opened.click("item.field.1.reveal");
        assert_eq!(opened.field(1).1, "correct horse");
        opened.act("lock");
        opened.wait("the lock screen", || opened.shows("unlock.password"));
        assert_eq!(opened.shell.view().screen, Screen::Locked);
        // The window holds nothing of the vault once it is locked: no item, no list.
        assert!(opened.look::<adw::ActionRow>("item.field.1").is_none());
        assert!(opened.look::<gtk::Label>("item.name").is_none());
        assert!(opened.listed().is_empty());
        let places: gtk::ListBox = opened.find("vault.places");
        assert!(places.row_at_index(0).is_none());
        for action in [
            "sync",
            "lock",
            "preferences",
            "new-item",
            "edit",
            "copy-password",
        ] {
            assert!(!opened.can(action), "{action}");
        }
    }

    fn preferences_show_and_change_the_cores_settings() {
        let opened = Opened::unlocked(&[]);
        opened.act("preferences");
        opened.wait("Preferences", || opened.shows("settings.StatusIcon"));
        opened.picture("preferences");
        let app = opened.shell.app();

        // One page for each thing the settings are about. Auto-Type has one only where the
        // desktop allows it, and what a generated password is made of is not a page: it is
        // set where passwords are made.
        let dialog: adw::PreferencesDialog = opened.find("settings");
        let pages = |dialog: &adw::PreferencesDialog| {
            fn walk(widget: &gtk::Widget, found: &mut Vec<(String, String)>) {
                // The dialog has a page of its own for what a search finds, which has no
                // name.
                if let Some(page) = widget.downcast_ref::<adw::PreferencesPage>() {
                    if let Some(name) = page.name() {
                        found.push((page.title().to_string(), name.to_string()));
                    }
                    return;
                }
                let mut child = widget.first_child();
                while let Some(next) = child {
                    walk(&next, found);
                    child = next.next_sibling();
                }
            }
            let mut found = Vec::new();
            walk(dialog.upcast_ref(), &mut found);
            found
        };
        let titles: Vec<String> = pages(&dialog).into_iter().map(|(title, _)| title).collect();
        assert_eq!(
            titles,
            ["General", "Security", "Browser", "SSH Agent", "Proxy"]
        );
        for (_, name) in pages(&dialog) {
            dialog.set_visible_page_name(&name);
            opened.picture(&format!("preferences-{name}"));
        }
        dialog.set_visible_page_name("general");
        // Each setting is on the page that is about it.
        for (row, page) in [
            ("settings.StatusIcon", "general"),
            ("settings.atLogin", "general"),
            ("settings.SyncInterval", "general"),
            ("settings.titleBar", "general"),
            ("settings.LockTimeout", "security"),
            ("settings.LockWhenAway", "security"),
            ("settings.ClearClipboard", "security"),
            ("settings.Browser", "browser"),
            ("settings.neverSaved", "browser"),
            ("settings.SshAgent", "ssh-agent"),
            ("settings.sshConfig", "ssh-agent"),
            ("settings.proxy.System", "proxy"),
        ] {
            let on = opened
                .find::<gtk::Widget>(row)
                .ancestor(adw::PreferencesPage::static_type())
                .and_downcast::<adw::PreferencesPage>()
                .and_then(|page| page.name());
            assert_eq!(on.as_deref(), Some(page), "{row}");
        }
        assert!(
            opened
                .look::<gtk::Widget>("settings.GeneratorLength")
                .is_none()
        );

        // A switch shows the core's value and changes it.
        let icons: adw::SwitchRow = opened.find("settings.WebsiteIcons");
        let (was, _) = app.setting(Setting::WebsiteIcons);
        assert_eq!(icons.is_active(), was != 0);
        icons.set_active(was == 0);
        opened.wait("the core to take the change", || {
            app.setting(Setting::WebsiteIcons).0 != was
        });

        // A picker lists the core's choices and sends the one picked.
        let timeout: adw::ComboRow = opened.find("settings.LockTimeout");
        let (value, choices) = app.setting(Setting::LockTimeout);
        assert_eq!(timeout.model().unwrap().n_items() as usize, choices.len());
        let chosen = choices.iter().position(|choice| *choice == value).unwrap();
        assert_eq!(timeout.selected() as usize, chosen);
        let other = (chosen + 1) % choices.len();
        timeout.set_selected(other as u32);
        opened.wait("the core to take the choice", || {
            app.setting(Setting::LockTimeout).0 == choices[other]
        });

        // How to point `ssh` at the agent is the core's to say, in each of the three ways.
        let setup = app.ssh_setup();
        for (name, lines) in [
            ("settings.sshSocket", &setup.address),
            ("settings.sshSetup", &setup.shell),
            ("settings.sshConfig", &setup.config),
        ] {
            let row: adw::ActionRow = opened.find(name);
            assert_eq!(row.subtitle().unwrap_or_default(), lines.as_str());
        }

        // The title bar is the app's own preference, kept with the profile.
        let title_bar: adw::ComboRow = opened.find("settings.titleBar");
        assert_eq!(title_bar.selected(), 1, "these tests ask for the app's own");
        title_bar.set_selected(2);
        assert_eq!(
            opened.shell.preferences.title_bar(),
            TitleBar::WindowManager
        );

        // Settings are only changed while the vault is unlocked, so locking closes them.
        app.lock();
        opened.wait("Preferences to close", || {
            !opened.shows("settings.StatusIcon")
        });
    }

    fn a_proxy_is_chosen_and_entered_before_logging_in() {
        let opened = Opened::empty();
        let app = opened.shell.app();
        opened.act("preferences");
        opened.wait("Preferences", || opened.shows("settings.proxy.System"));
        // Everything else there is to set belongs to an account.
        assert!(!opened.shows("settings.StatusIcon"));
        opened.picture("preferences-proxy-logged-out");

        let mode = |mode: ProxyMode| -> gtk::CheckButton {
            opened.find(&format!("settings.proxy.{mode:?}"))
        };
        assert!(mode(ProxyMode::System).is_active());
        assert!(!opened.shows("settings.proxy.host"));
        assert!(!opened.shows("settings.proxy.save"));
        mode(ProxyMode::Off).set_active(true);
        assert_eq!(app.proxy().mode, ProxyMode::Off);

        // Choosing to enter one shows the fields for it, and changes nothing else yet.
        mode(ProxyMode::Manual).set_active(true);
        opened.wait("the fields", || opened.shows("settings.proxy.host"));
        assert!(!app.proxy().in_use);
        let kind: adw::ComboRow = opened.find("settings.proxy.kind");
        let port: adw::EntryRow = opened.find("settings.proxy.port");
        assert_eq!(port.title(), "Port (Usually 8080)");
        // SOCKS 4 has no user names and passwords.
        kind.set_selected(1);
        settle();
        assert_eq!(port.title(), "Port (Usually 1080)");
        assert!(!opened.shows("settings.proxy.username"));
        assert!(!opened.shows("settings.proxy.password"));
        kind.set_selected(2);
        settle();
        assert!(opened.shows("settings.proxy.username"));

        // What cannot be a proxy is refused, and stays in the fields to be corrected.
        let host: adw::EntryRow = opened.find("settings.proxy.host");
        let username: adw::EntryRow = opened.find("settings.proxy.username");
        let password: adw::PasswordEntryRow = opened.find("settings.proxy.password");
        host.set_text("proxy.example");
        port.set_text("ten");
        username.set_text("alice");
        password.set_text("s3cret");
        assert!(!opened.shows("settings.proxy.problem"));
        opened.click("settings.proxy.save");
        opened.wait("the refusal", || opened.shows("settings.proxy.problem"));
        assert_eq!(port.text(), "ten");
        assert_eq!(password.text(), "s3cret");
        assert_eq!(kind.selected(), 2);
        opened.picture("preferences-proxy-refused");

        port.set_text("1080");
        opened.click("settings.proxy.save");
        opened.wait("the proxy to be used", || app.proxy().in_use);
        assert!(!opened.shows("settings.proxy.problem"));
        let saved = app.proxy();
        assert_eq!(saved.kind, ProxyKind::Socks5);
        assert_eq!(
            [&saved.host, &saved.port, &saved.username],
            ["proxy.example", "1080", "alice"]
        );
        // The password is kept, but never shown again.
        assert!(saved.has_password);
        assert_eq!(password.text(), "");
        assert_eq!(password.title(), "Password (Saved)");
        opened.picture("preferences-proxy-manual");

        // The proxy entered is kept while another choice is made, and used again at once.
        mode(ProxyMode::System).set_active(true);
        opened.wait("the fields to go", || !opened.shows("settings.proxy.host"));
        assert_eq!(app.proxy().mode, ProxyMode::System);
        mode(ProxyMode::Manual).set_active(true);
        assert!(app.proxy().in_use);
        assert_eq!(host.text(), "proxy.example");
        close_dialog("settings");
    }

    fn a_proxy_that_is_down_is_said_with_the_way_to_its_settings() {
        let opened = Opened::empty();
        let app = opened.shell.app();
        // Nothing listens on a port that was just given up.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        app.save_proxy(nw_core::ProxyInput {
            kind: ProxyKind::Http,
            host: "127.0.0.1",
            port: &port.to_string(),
            username: "",
            password: "",
        });
        assert!(!opened.shows("login.proxy"));
        app.set_login_server("https://vault.invalid");
        app.submit_login("nobody@example.com", "not a real password");
        opened.wait("the login to fail", || opened.shows("login.proxy"));
        let code = |opened: &Opened| opened.shell.view().problem.as_ref().map(|it| it.code);
        assert_eq!(code(&opened), Some(ErrorCode::ManualProxy));
        let problem: gtk::Label = opened.find("login.problem");
        assert!(problem.label().starts_with("Could not connect through"));
        opened.picture("login-proxy-problem");

        // The button leads to the choice, which says the same until another one is made.
        opened.click("login.proxy");
        opened.wait("Preferences", || opened.shows("settings.proxy.problem"));
        opened
            .find::<gtk::CheckButton>("settings.proxy.System")
            .set_active(true);
        opened.wait("the problem to go", || !opened.shows("login.proxy"));
        assert!(!opened.shows("settings.proxy.problem"));
        assert_eq!(code(&opened), None);
        close_dialog("settings");

        // The words for the system's proxy name the way out.
        let advice = nw_linux::words::problem_advice(ErrorCode::SystemProxy).unwrap();
        for said in ["may be down", "user name and password", "manual proxy"] {
            assert!(advice.contains(said), "{said}");
        }
    }

    fn the_window_is_built_for_either_title_bar() {
        for (title_bar, chrome) in [
            (TitleBar::App, Chrome::HeaderBar),
            (TitleBar::WindowManager, Chrome::WindowManager),
        ] {
            let opened = Opened::with(true, &[], title_bar, None);
            assert_eq!(opened.main.chrome, chrome);
            // The app's own title bar takes libadwaita's window. The window manager's takes
            // a window that brings no title bar of its own, which is what gets decorated.
            assert_eq!(
                opened.main.window.is::<adw::ApplicationWindow>(),
                chrome == Chrome::HeaderBar
            );
            opened.shell.app().unlock(&opened.password);
            opened.wait("the vault to unlock", || opened.shows("vault.items"));
            // Under the window manager's title bar the header bars are toolbars: none of
            // them draws the window's buttons a second time.
            let mut bars = Vec::new();
            collect::<adw::HeaderBar>(opened.main.window.upcast_ref(), &mut bars);
            assert!(bars.len() >= 3);
            for bar in bars {
                assert_eq!(
                    bar.shows_end_title_buttons() || bar.shows_start_title_buttons(),
                    chrome == Chrome::HeaderBar
                );
            }
            opened.picture(match chrome {
                Chrome::HeaderBar => "title-bar-app",
                Chrome::WindowManager => "title-bar-window-manager",
            });
            // What the core asks, and Preferences, open over either kind of window: inside
            // libadwaita's, and as windows of their own over a plain one.
            opened.act("preferences");
            opened.wait("Preferences", || opened.shows("settings.StatusIcon"));
            opened.picture(match chrome {
                Chrome::HeaderBar => "title-bar-app-preferences",
                Chrome::WindowManager => "title-bar-window-manager-preferences",
            });
            close_dialog("settings");
            opened.act("log-out");
            opened.wait("the question about logging out", || {
                opened.shows("ask.confirm")
            });
            opened.answer("ask.confirm", "cancel");
            opened.wait("the question to be answered", || {
                opened.shell.view().confirm.is_none()
            });
            assert_eq!(opened.shell.view().screen, Screen::Unlocked);
        }
        // Left to itself, the app asks GTK who decorates windows here.
        let opened = Opened::with(true, &[], TitleBar::Automatic, None);
        assert_eq!(
            opened.main.chrome == Chrome::WindowManager,
            nw_linux::chrome::window_manager_draws_title_bars()
        );
    }

    fn a_login_with_an_authenticator_key_shows_its_current_code() {
        let mut keyed = login("Two Steps", "someone", "password");
        keyed.totp = Some("JBSWY3DPEHPK3PXP".to_owned());
        let opened = Opened::unlocked(&[keyed]);
        opened.choose("Two Steps");
        let item = opened.shell.view().detail.as_ref().unwrap().id.clone();
        // The row shows the code the core computes now, not the key and not dots, and has
        // nothing to reveal: a code that is shown is always the current one.
        let (title, shown) = opened.field(2);
        assert_eq!(title, "Verification Code");
        let codes: Vec<String> = (0..2)
            .map(|_| nw_core::grouped_code(&opened.shell.app().totp(&item).unwrap().code))
            .collect();
        assert!(codes.contains(&shown), "{shown} is not the current code");
        assert!(shown.len() == 7 && shown.contains(' '), "{shown}");
        assert!(opened.look::<gtk::Button>("item.field.2.reveal").is_none());
        assert!(opened.can("copy-code"));
        // How long the code is still good for is drawn beside it.
        assert!(
            opened
                .find::<gtk::DrawingArea>("item.field.2.ring")
                .is_mapped()
        );
        opened.picture("item-code");
        // The code is copied as the digits alone, and as a secret.
        opened.act("copy-code");
        let formats = gdk::Display::default().unwrap().clipboard().formats();
        assert!(formats.contain_mime_type("x-kde-passwordManagerHint"));
        opened.shell.clipboard.clear();
    }

    fn logging_out_is_asked_about_first() {
        let opened = Opened::locked(&[]);
        let email = opened.shell.view().account.clone().unwrap().email;
        opened.click("unlock.logOut");
        opened.wait("the question about logging out", || {
            opened.shows("ask.confirm")
        });
        let question: adw::AlertDialog = opened.find("ask.confirm");
        assert_eq!(
            question.heading().as_deref(),
            Some(format!("Log out of {email}?").as_str())
        );
        opened.picture("log-out");
        opened.answer("ask.confirm", "cancel");
        opened.wait("the question to be answered", || {
            opened.shell.view().confirm.is_none()
        });
        assert_eq!(
            opened.shell.view().screen,
            Screen::Locked,
            "nothing happened"
        );

        opened.act("log-out");
        opened.wait("the question again", || opened.shows("ask.confirm"));
        opened.answer("ask.confirm", "confirm");
        opened.wait("the login screen", || opened.shows("login.email"));
        assert_eq!(opened.shell.view().screen, Screen::LoggedOut);
        assert!(!opened.can("log-out"));
    }

    fn a_narrow_window_shows_one_pane_at_a_time() {
        let opened = Opened::with(
            true,
            &[login("Example", "someone", "password")],
            TitleBar::App,
            Some((420, 640)),
        );
        opened.shell.app().unlock(&opened.password);
        opened.wait("the vault to unlock", || opened.shows("vault.items"));
        let panes: adw::NavigationSplitView = opened.find("vault.panes");
        let item_panes: adw::NavigationSplitView = opened.find("vault.itemPanes");
        assert!(
            panes.is_collapsed() && item_panes.is_collapsed(),
            "a window {} wide has its panes folded: {} and {}",
            opened.main.window.width(),
            panes.is_collapsed(),
            item_panes.is_collapsed()
        );
        assert!(
            !item_panes.shows_content(),
            "the list comes before any item"
        );
        opened.picture("narrow-list");
        // The status line is the vault's and sits under the sidebar. With the sidebar folded
        // away behind the list, it is under the list, where it can be seen.
        assert!(status_is_under(&opened, "vault.items"));
        panes.set_collapsed(false);
        settle();
        assert!(status_is_under(&opened, "vault.places"));
        panes.set_collapsed(true);
        settle();
        assert!(status_is_under(&opened, "vault.items"));

        // Choosing an item moves on to it, and going back lets go of it, through the core.
        opened.choose("Example");
        assert!(item_panes.shows_content());
        assert!(opened.shows("item.name") && !opened.shows("vault.search"));
        opened.picture("narrow-item");
        item_panes.set_show_content(false);
        opened.wait("the item to be let go of", || {
            opened.shell.view().detail.is_none()
        });
        assert!(opened.shows("vault.search") && !opened.shows("item.name"));

        // A wide window shows all three panes at once.
        let wide = Opened::with(true, &[], TitleBar::App, Some((1100, 700)));
        let panes: adw::NavigationSplitView = wide.find("vault.panes");
        let item_panes: adw::NavigationSplitView = wide.find("vault.itemPanes");
        assert!(!panes.is_collapsed() && !item_panes.is_collapsed());
        assert!(status_is_under(&wide, "vault.places"));
    }

    /// Whether the status line is in the pane that holds the widget called `name`: the
    /// sidebar's places, or the list's items.
    fn status_is_under(opened: &Opened, name: &str) -> bool {
        let status: gtk::Label = opened.find("vault.status");
        let pane = status.ancestor(adw::ToolbarView::static_type());
        let held: gtk::Widget = opened.find(name);
        pane.is_some_and(|pane| held.is_ancestor(&pane))
    }

    fn a_send_and_an_ssh_key_are_shown_and_edited_like_any_item() {
        let opened = Opened::unlocked(&[NewItem::named(ItemKind::SshKey, "Deploy Key")]);
        opened.choose("Deploy Key");
        let detail = opened.shell.view().detail.clone().unwrap();
        // The key's public half and fingerprint are shown; its private half is not in the view.
        let titles: Vec<String> = (0..detail.fields.len())
            .map(|index| opened.field(index).0)
            .collect();
        assert_eq!(titles, ["Public Key", "Fingerprint", "Private Key"]);
        assert!(opened.field(0).1.starts_with("ssh-ed25519 "));
        assert!(!opened.field(2).1.contains("PRIVATE KEY"));
        opened.picture("ssh-key");
        // How to use the key for a host is the core's to say.
        opened.act("ssh-setup");
        opened.wait("the setup for a host", || {
            opened.shows("ask.sshSetup.config")
        });
        let lines: gtk::Label = opened.find("ask.sshSetup.config");
        let setup = opened.shell.app().ssh_host_setup(&detail.id).unwrap();
        assert_eq!(lines.label(), setup.config.as_str());
        opened.picture("ssh-setup");
        opened.answer("ask.sshSetup", "close");
        settle();

        // A Send is edited through the same draft as an item, without the parts it lacks.
        opened
            .main
            .window
            .lookup_action("new-send")
            .unwrap()
            .activate(Some(&"text".to_variant()));
        opened.wait("the editor for a new Send", || opened.shows("editor.name"));
        let draft = opened.shell.app().draft().unwrap();
        assert_eq!(draft.send, Some(nw_core::SendKind::Text));
        assert!(opened.look::<gtk::Widget>("editor.folder").is_none());
        assert!(opened.look::<gtk::Widget>("editor.favorite").is_none());
        assert_eq!(opened.shell.view().scope, nw_core::Scope::Sends);
        opened.picture("editor-new-send");
        opened.act("cancel-edit");
        opened.wait("the editor to close", || {
            opened.shell.view().editing.is_none()
        });
    }

    fn a_revealed_secret_tells_digits_and_punctuation_from_letters() {
        // A password and a field name that would be markup, were they read as markup.
        const PASSWORD: &str = "O0l1 <b>&amp;!</b>";
        const NAMED: &str = "PIN & <more>";
        let mut item = login("Example", "someone", PASSWORD);
        item.fields.push(FieldInput {
            name: NAMED.to_owned(),
            value: "12ab".to_owned(),
            hidden: Some(true),
            ..FieldInput::default()
        });
        let opened = Opened::unlocked(&[item]);
        opened.choose("Example");
        let row: adw::ActionRow = opened.find("item.field.1");
        assert!(!row.uses_markup(), "nothing from the vault is markup");

        opened.click("item.field.1.reveal");
        assert_eq!(
            opened.field(1),
            ("Password".to_owned(), PASSWORD.to_owned())
        );
        // Which characters stand out is the core's to say, and a digit stands out in another
        // color than punctuation does.
        let written = written(&row, "subtitle").unwrap().label();
        let colors: Vec<&str> = written
            .split("foreground=\"")
            .skip(1)
            .map(|rest| &rest[..7])
            .collect();
        let kinds: Vec<CharacterKind> = PASSWORD
            .chars()
            .map(character_kind)
            .filter(|kind| *kind != CharacterKind::Letter)
            .collect();
        assert!(kinds.contains(&CharacterKind::Digit) && kinds.contains(&CharacterKind::Other));
        assert_eq!(colors.len(), kinds.len(), "{written}");
        for (color, kind) in colors.iter().zip(&kinds) {
            for (other, other_kind) in colors.iter().zip(&kinds) {
                assert_eq!(color == other, kind == other_kind, "{written}");
            }
        }
        opened.picture("item-revealed-in-color");
        opened.click("item.field.1.reveal");
        assert!(!row.uses_markup());
        assert_eq!(row.title(), "Password");
        assert!(!opened.field(1).1.contains('O'));

        // A field the person named keeps its name as text through it all.
        let named = opened
            .shell
            .view()
            .detail
            .as_ref()
            .unwrap()
            .fields
            .iter()
            .position(|field| field.label == NAMED)
            .unwrap();
        let row: adw::ActionRow = opened.find(&format!("item.field.{named}"));
        assert_eq!(row.title(), NAMED);
        opened.click(&format!("item.field.{named}.reveal"));
        assert_eq!(opened.field(named), (NAMED.to_owned(), "12ab".to_owned()));
        opened.click(&format!("item.field.{named}.reveal"));
        assert_eq!(row.title(), NAMED);
        assert!(!row.uses_markup());
    }

    fn the_app_has_its_icons_whatever_the_icon_theme() {
        // A desktop whose icon theme has none of the symbols, as the themes of desktops other
        // than GNOME lack half of them. What is left is what GTK and libadwaita bring along
        // themselves, and the copies the app carries under the same names.
        let settings = gtk::Settings::default().unwrap();
        let usual = settings.gtk_icon_theme_name();
        settings.set_gtk_icon_theme_name(Some("no-such-icon-theme"));
        settle();
        let theme = gtk::IconTheme::for_display(&gdk::Display::default().unwrap());
        let missing: Vec<&str> = nw_linux::icons::OWN
            .into_iter()
            .chain([
                "dialog-password-symbolic",
                "dialog-question-symbolic",
                "document-save-symbolic",
                "edit-copy-symbolic",
                "emblem-system-symbolic",
                "folder-publicshare-symbolic",
                "folder-symbolic",
                "go-next-symbolic",
                "list-add-symbolic",
                "network-workgroup-symbolic",
                "open-menu-symbolic",
                "user-trash-symbolic",
                "view-conceal-symbolic",
                "view-grid-symbolic",
                "view-more-symbolic",
                "view-refresh-symbolic",
                "view-reveal-symbolic",
                "window-close-symbolic",
            ])
            .filter(|name| !theme.has_icon(name))
            .collect();
        // Each copy is in the program itself.
        let carried = nw_linux::icons::OWN.into_iter().all(|name| {
            gio::resources_lookup_data(
                &format!("/app/nativewarden/icons/scalable/actions/{name}.svg"),
                gio::ResourceLookupFlags::NONE,
            )
            .is_ok()
        });
        // And it is what is shown, as a symbol to be colored like the text beside it. An
        // older GTK also looks in the Adwaita icons whatever the theme is, where they are
        // installed, and those then have the icon.
        let astray: Vec<String> = nw_linux::icons::OWN
            .into_iter()
            .filter_map(|name| {
                let icon = theme.lookup_icon(
                    name,
                    &[],
                    16,
                    1,
                    gtk::TextDirection::Ltr,
                    gtk::IconLookupFlags::empty(),
                );
                let from = icon.file().map(|file| file.uri().to_string());
                let right = from.as_ref().is_some_and(|from| {
                    from.starts_with("resource:///app/nativewarden/icons/")
                        || from.contains("/icons/Adwaita/")
                }) && icon.is_symbolic();
                (!right).then(|| format!("{name} from {from:?}"))
            })
            .collect();
        // The app's own icon is in the program too. Where the tests run, nothing of the app
        // is installed as a rule; where it is, the system's icon of it does as well.
        let own = theme
            .lookup_icon(
                nw_linux::APP_ID,
                &[],
                96,
                1,
                gtk::TextDirection::Ltr,
                gtk::IconLookupFlags::empty(),
            )
            .file()
            .map(|file| file.uri().to_string());
        settings.set_gtk_icon_theme_name(usual.as_deref());
        settle();
        assert!(missing.is_empty(), "no icon for {missing:?}");
        assert!(carried, "the app does not carry every copy it says it does");
        assert!(
            own.as_ref().is_some_and(|from| {
                from.starts_with("resource:///app/nativewarden/icons/")
                    || from.contains("/hicolor/")
            }),
            "the app's own icon comes from {own:?}"
        );
        assert!(astray.is_empty(), "not shown as the app's copy: {astray:?}");
    }

    fn an_alert_is_answered_once_and_then_gone() {
        // Once the way the other tests run, and once with the animations a person sees, in
        // which a dialog takes a while to open and to close.
        for animated in [false, true] {
            let settings = gtk::Settings::default().unwrap();
            settings.set_gtk_enable_animations(animated);
            let outcome = catch_unwind(AssertUnwindSafe(an_alert_is_answered_and_closed));
            settings.set_gtk_enable_animations(false);
            if let Err(failed) = outcome {
                std::panic::resume_unwind(failed);
            }
        }
    }

    fn an_alert_is_answered_and_closed() {
        let opened = Opened::unlocked(&[]);
        let answers: Rc<RefCell<Vec<String>>> = Rc::default();
        let ask = |name: &str| {
            let alert = adw::AlertDialog::new(Some("A Question"), Some("With two answers."));
            alert.add_responses(&[("no", "No"), ("yes", "Yes")]);
            alert.set_close_response("no");
            alert.set_widget_name(name);
            alert.connect_response(None, {
                let answers = answers.clone();
                move |_, answer| answers.borrow_mut().push(answer.to_owned())
            });
            alert.present(Some(&opened.main.window));
            alert
        };
        // Answered by its button, an alert gives that answer and no other, and is gone.
        ask("alert.one");
        answer("alert.one", "yes");
        assert_eq!(*answers.borrow(), ["yes"]);
        assert!(look::<adw::AlertDialog>("alert.one").is_none());

        // Closed by the app before it has had a frame to open in, it goes all the same and
        // stays gone, which counts once as the answer that closing stands for. Closed by
        // the app once it is open, likewise.
        for wait_for_it_to_open in [false, true] {
            answers.borrow_mut().clear();
            let alert = ask("alert.two");
            if wait_for_it_to_open {
                until("the alert to open", 30, || {
                    alert.child().is_some_and(|content| content.is_mapped())
                });
            }
            ui::close_for_good(&alert);
            until("the alert to go", 30, || !alert.is_mapped());
            for _ in 0..60 {
                turn();
            }
            assert!(look::<adw::AlertDialog>("alert.two").is_none());
            assert_eq!(*answers.borrow(), ["no"]);
        }
    }

    fn the_generator_makes_passwords_from_the_cores_options() {
        let opened = Opened::unlocked(&[]);
        let app = opened.shell.app();
        opened.act("generator");
        opened.wait("the generator", || opened.shows("generator.password"));
        let row: adw::ActionRow = opened.find("generator.password");
        let made = || said(&row).1;
        let first = made();
        let (length, lengths) = app.setting(Setting::GeneratorLength);
        assert_eq!(first.chars().count() as u64, length);
        opened.picture("generator");
        opened.click("generator.again");
        assert_ne!(made(), first, "another password each time");

        // The options are the core's settings, and a change makes a password to match.
        let picker: adw::ComboRow = opened.find("settings.GeneratorLength");
        let other = lengths.iter().position(|choice| *choice != length).unwrap();
        picker.set_selected(other as u32);
        opened.wait("a password of the length chosen", || {
            made().chars().count() as u64 == lengths[other]
        });
        assert_eq!(app.setting(Setting::GeneratorLength).0, lengths[other]);
        let digits: adw::SwitchRow = opened.find("settings.GeneratorDigits");
        assert!(digits.is_active());
        digits.set_active(false);
        opened.wait("a password without digits", || {
            app.setting(Setting::GeneratorDigits).0 == 0
                && !made()
                    .chars()
                    .any(|character| character_kind(character) == CharacterKind::Digit)
        });

        // Copying copies what is shown, as a secret.
        opened.click("generator.copy");
        let formats = gdk::Display::default().unwrap().clipboard().formats();
        assert!(formats.contain_mime_type("x-kde-passwordManagerHint"));
        assert_eq!(copied_text(), Some(made()));
        opened.shell.clipboard.clear();

        // A password can be made while the vault is locked. What it is made of is a setting,
        // and settings wait for the vault.
        app.lock();
        opened.wait("the options to wait for the vault", || {
            !picker.is_sensitive()
        });
        let before = made();
        opened.click("generator.again");
        assert_ne!(made(), before);
        assert_eq!(made().chars().count() as u64, lengths[other]);
        close_dialog("generator");
    }

    fn a_pasted_ssh_key_is_followed_by_its_public_half_in_the_same_form() {
        let opened = Opened::unlocked(&[]);
        let app = opened.shell.app();
        opened
            .main
            .window
            .lookup_action("new-item")
            .unwrap()
            .activate(Some(&"ssh-key".to_variant()));
        opened.wait("the editor for a new SSH key", || {
            opened.shows("editor.name")
        });
        let draft = app.draft().unwrap();
        let at = |role: FieldRole| {
            draft
                .fields
                .iter()
                .position(|field| field.role == role)
                .unwrap()
        };
        let private = at(FieldRole::SshPrivateKey);
        let public: adw::ActionRow =
            opened.find(&format!("editor.field.{}", at(FieldRole::SshPublicKey)));
        let fingerprint: adw::ActionRow =
            opened.find(&format!("editor.field.{}", at(FieldRole::SshFingerprint)));
        let typed: gtk::TextView = opened.find(&format!("editor.field.{private}.text"));
        let says = |row: &adw::ActionRow| row.subtitle().unwrap_or_default().to_string();

        // A key the person already has is taken from the clipboard, and the core works out
        // the rest of it.
        let key = nw_core::generate_ssh_key().unwrap();
        gdk::Display::default()
            .unwrap()
            .clipboard()
            .set_text(&key.private_key);
        opened.click(&format!("editor.field.{private}.paste"));
        opened.wait("the public half of the pasted key", || {
            says(&public) == key.public_key
        });
        assert_eq!(says(&fingerprint), key.fingerprint);
        assert_eq!(app.draft().unwrap().fields[private].value, key.private_key);
        let buffer = typed.buffer();
        let (start, end) = buffer.bounds();
        assert_eq!(buffer.text(&start, &end, false), key.private_key.as_str());
        opened.picture("editor-ssh-key");

        // The same goes for a key that is typed, and the form stays the one being typed in:
        // what follows from the key changes under the person's hands, the field does not.
        let other = nw_core::generate_ssh_key().unwrap();
        buffer.set_text(&other.private_key);
        opened.wait("the public half of the typed key", || {
            says(&public) == other.public_key
        });
        assert_eq!(says(&fingerprint), other.fingerprint);
        assert_eq!(
            opened.find::<gtk::TextView>(&format!("editor.field.{private}.text")),
            typed
        );
        let (start, end) = buffer.bounds();
        assert_eq!(buffer.text(&start, &end, false), other.private_key.as_str());

        opened.act("cancel-edit");
        opened.wait("the question about discarding", || {
            opened.shows("ask.confirm")
        });
        opened.answer("ask.confirm", "confirm");
        opened.wait("the editor to close", || {
            opened.shell.view().editing.is_none()
        });
        gdk::Display::default().unwrap().clipboard().set_text("");
    }

    /// The key that the tests' QR codes hold.
    const SCANNED_KEY: &str =
        "otpauth://totp/Example:someone?secret=JBSWY3DPEHPK3PXP&issuer=Example";

    /// Opens the editor for a new login and returns the place of the field that takes an
    /// authenticator key with the button that scans one.
    fn scanning(opened: &Opened) -> (usize, gtk::MenuButton) {
        opened
            .main
            .window
            .lookup_action("new-item")
            .unwrap()
            .activate(Some(&"login".to_variant()));
        opened.wait("the editor for a new login", || opened.shows("editor.name"));
        let field = opened
            .shell
            .app()
            .draft()
            .unwrap()
            .fields
            .iter()
            .position(nw_core::DraftField::scans)
            .expect("a login takes an authenticator key");
        let scan = opened.find(&format!("editor.field.{field}.scan"));
        (field, scan)
    }

    fn an_authenticator_key_is_read_from_a_copied_picture_of_its_qr_code() {
        let opened = Opened::unlocked(&[]);
        let app = opened.shell.app();
        let (field, scan) = scanning(&opened);
        let key = || app.draft().unwrap().fields[field].value.clone();
        let clipboard = gdk::Display::default().unwrap().clipboard();

        // With no picture copied there is none to read, and the app says what to do.
        clipboard.set_text("not a picture");
        scan.activate_action("scan.clipboard", None).unwrap();
        opened.wait("word that no picture was copied", || {
            opened.shows("editor.scan.unavailable")
        });
        opened.picture("scan-no-picture");
        opened.answer("editor.scan.unavailable", "close");
        assert_eq!(key(), "");
        assert!(opened.shell.view().problem.is_none());

        // A picture without a code in it is the core's to turn down.
        clipboard.set_texture(&qr_picture(None));
        scan.activate_action("scan.clipboard", None).unwrap();
        opened.wait("the core to find no code", || {
            opened.shell.view().problem.is_some()
        });
        assert!(opened.find::<adw::Banner>("editor.problem").is_revealed());
        assert_eq!(key(), "");

        // A picture of the code is handed to the core, which reads the key from it, and the
        // form shows what the core read.
        clipboard.set_texture(&qr_picture(Some(SCANNED_KEY)));
        scan.activate_action("scan.clipboard", None).unwrap();
        opened.wait("the key from the copied picture", || key() == SCANNED_KEY);
        let row: adw::PasswordEntryRow = opened.find(&format!("editor.field.{field}"));
        assert_eq!(row.text(), SCANNED_KEY);
        assert!(
            opened.shell.view().problem.is_none(),
            "nothing is wrong any more"
        );
        opened.picture("scan-read");
        clipboard.set_text("");
    }

    /// The desktop's screenshot portal, as far as the app uses it: asked for a screenshot,
    /// it answers the way the tests say and notes what it was asked.
    struct FakePortal {
        bus: gio::DBusConnection,
        owned: Option<gio::OwnerId>,
        object: Option<gio::RegistrationId>,
        /// What the next request is answered with: the portal's response, zero for done and
        /// one for called off, and where the screenshot is.
        answer: Rc<RefCell<(u32, Option<String>)>>,
        /// Of each request, whether it left the choice of area to the person, and whether
        /// the app's window was in the picture.
        asked: Rc<RefCell<Vec<(bool, bool)>>>,
    }

    impl FakePortal {
        const NAME: &'static str = "org.freedesktop.portal.Desktop";

        fn start(window: &gtk::ApplicationWindow) -> Self {
            let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).unwrap();
            let described = gio::DBusNodeInfo::for_xml(
                r#"<node><interface name="org.freedesktop.portal.Screenshot">
                     <method name="Screenshot">
                       <arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
                       <arg type="o" direction="out"/>
                     </method>
                   </interface></node>"#,
            )
            .unwrap();
            let answer: Rc<RefCell<(u32, Option<String>)>> = Rc::default();
            let asked: Rc<RefCell<Vec<(bool, bool)>>> = Rc::default();
            let object = bus
                .register_object(
                    "/org/freedesktop/portal/desktop",
                    &described
                        .lookup_interface("org.freedesktop.portal.Screenshot")
                        .unwrap(),
                )
                .method_call({
                    let answer = answer.clone();
                    let asked = asked.clone();
                    let window = window.clone();
                    move |bus, sender, _, _, _, arguments, invocation| {
                        let options = glib::VariantDict::new(Some(&arguments.child_value(1)));
                        let interactive = options
                            .lookup::<bool>("interactive")
                            .unwrap()
                            .unwrap_or(false);
                        asked.borrow_mut().push((interactive, window.is_visible()));
                        // A portal answers on an object named after who asked and the word
                        // they chose.
                        let token = options
                            .lookup::<String>("handle_token")
                            .unwrap()
                            .unwrap_or_default();
                        let asker = sender
                            .unwrap_or_default()
                            .trim_start_matches(':')
                            .replace('.', "_");
                        let request =
                            format!("/org/freedesktop/portal/desktop/request/{asker}/{token}");
                        let handle = glib::variant::ObjectPath::try_from(request.clone()).unwrap();
                        invocation.return_value(Some(&(handle,).to_variant()));
                        let (response, uri) = answer.borrow().clone();
                        let results = glib::VariantDict::new(None);
                        if let Some(uri) = uri {
                            results.insert("uri", uri.as_str());
                        }
                        let answered =
                            glib::Variant::tuple_from_iter([response.to_variant(), results.end()]);
                        bus.emit_signal(
                            None,
                            &request,
                            "org.freedesktop.portal.Request",
                            "Response",
                            Some(&answered),
                        )
                        .unwrap();
                    }
                })
                .build()
                .unwrap();
            let owned = gio::bus_own_name_on_connection(
                &bus,
                Self::NAME,
                gio::BusNameOwnerFlags::NONE,
                |_, _| {},
                |_, _| {},
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while !bus_has(Self::NAME) && Instant::now() < deadline {
                turn();
            }
            Self {
                bus,
                owned: Some(owned),
                object: Some(object),
                answer,
                asked,
            }
        }

        /// Has the next request answered with `response` and the screenshot at `uri`.
        fn answers(&self, response: u32, uri: Option<String>) {
            self.answer.replace((response, uri));
        }
    }

    impl Drop for FakePortal {
        fn drop(&mut self) {
            if let Some(object) = self.object.take() {
                let _ = self.bus.unregister_object(object);
            }
            if let Some(owned) = self.owned.take() {
                gio::bus_unown_name(owned);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while bus_has(Self::NAME) && Instant::now() < deadline {
                turn();
            }
        }
    }

    fn an_authenticator_key_is_read_from_a_screenshot_the_desktop_takes() {
        let opened = Opened::unlocked(&[]);
        let app = opened.shell.app();
        let (field, scan) = scanning(&opened);
        let key = || app.draft().unwrap().fields[field].value.clone();
        let window = &opened.main.window;

        // A desktop that takes no screenshots for apps says so at once, and the app says
        // what to do instead. Its window is back by then.
        assert!(!bus_has(FakePortal::NAME));
        scan.activate_action("scan.screen", None).unwrap();
        opened.wait("word that the desktop took no screenshot", || {
            opened.shows("editor.scan.unavailable")
        });
        assert!(window.is_visible());
        opened.picture("scan-no-screenshot");
        opened.answer("editor.scan.unavailable", "close");
        assert_eq!(key(), "");

        // Calling the screenshot off is not answered with anything.
        let portal = FakePortal::start(window);
        portal.answers(1, None);
        scan.activate_action("scan.screen", None).unwrap();
        opened.wait("the desktop to be asked", || {
            portal.asked.borrow().len() == 1 && window.is_visible()
        });
        settle();
        assert!(!opened.shows("editor.scan.unavailable"));
        assert!(opened.shell.view().problem.is_none());
        assert_eq!(key(), "");

        // The screenshot the desktop took is read by the core and then removed: it shows a
        // secret, and was made for this alone.
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("Screenshot.png");
        qr_picture(Some(SCANNED_KEY)).save_to_png(&file).unwrap();
        portal.answers(0, Some(gio::File::for_path(&file).uri().to_string()));
        scan.activate_action("scan.screen", None).unwrap();
        opened.wait("the key from the screenshot", || key() == SCANNED_KEY);
        assert!(!file.exists(), "the screenshot is left lying around");
        assert!(window.is_visible(), "the window is back");
        let row: adw::PasswordEntryRow = opened.find(&format!("editor.field.{field}"));
        assert_eq!(row.text(), SCANNED_KEY);
        // Each time the person was left to choose the area, with the app's own window out
        // of the picture.
        assert_eq!(*portal.asked.borrow(), [(true, false), (true, false)]);

        // A screenshot that cannot be read is told to the core as an area that shows no code.
        portal.answers(0, Some("file:///nowhere/Screenshot.png".to_owned()));
        scan.activate_action("scan.screen", None).unwrap();
        opened.wait("the core to find no code", || {
            opened.shell.view().problem.is_some()
        });
        assert_eq!(key(), SCANNED_KEY, "the key that was read stays");
    }

    // ---------------------------------------------------------------------------------------
    // The app beyond its window
    // ---------------------------------------------------------------------------------------

    /// Calls a method on the tests' session bus and runs the main loop until it is answered:
    /// the app answers from that same loop.
    fn bus_call(
        name: &str,
        path: &str,
        interface: &str,
        method: &str,
        arguments: Option<glib::Variant>,
    ) -> Result<glib::Variant, glib::Error> {
        let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).unwrap();
        let answer: Rc<RefCell<Option<Result<glib::Variant, glib::Error>>>> = Rc::default();
        bus.call(
            Some(name),
            path,
            interface,
            method,
            arguments.as_ref(),
            None,
            gio::DBusCallFlags::NONE,
            5_000,
            gio::Cancellable::NONE,
            {
                let answer = answer.clone();
                move |result| {
                    answer.replace(Some(result));
                }
            },
        );
        while answer.borrow().is_none() {
            turn();
        }
        answer.take().unwrap()
    }

    /// Whether anything on the tests' session bus goes by `name`.
    fn bus_has(name: &str) -> bool {
        bus_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            Some((name,).to_variant()),
        )
        .ok()
        .and_then(|answer| answer.child_value(0).get::<bool>())
        .unwrap_or(false)
    }

    /// A system tray for the app to put its icon in: the watcher that icons are announced
    /// to, which notes what was announced.
    struct FakeTray {
        bus: gio::DBusConnection,
        owned: Option<gio::OwnerId>,
        object: Option<gio::RegistrationId>,
        announced: Rc<RefCell<Vec<String>>>,
    }

    impl FakeTray {
        fn start() -> Self {
            let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).unwrap();
            let described = gio::DBusNodeInfo::for_xml(
                r#"<node><interface name="org.kde.StatusNotifierWatcher">
                     <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
                     <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
                   </interface></node>"#,
            )
            .unwrap();
            let announced: Rc<RefCell<Vec<String>>> = Rc::default();
            let object = bus
                .register_object(
                    "/StatusNotifierWatcher",
                    &described
                        .lookup_interface("org.kde.StatusNotifierWatcher")
                        .unwrap(),
                )
                .method_call({
                    let announced = announced.clone();
                    move |_, _, _, _, _, arguments, invocation| {
                        if let Some(item) = arguments.child_value(0).get::<String>() {
                            announced.borrow_mut().push(item);
                        }
                        invocation.return_value(None);
                    }
                })
                .property(|_, _, _, _, _| true.to_variant())
                .build()
                .unwrap();
            let owned = gio::bus_own_name_on_connection(
                &bus,
                "org.kde.StatusNotifierWatcher",
                gio::BusNameOwnerFlags::NONE,
                |_, _| {},
                |_, _| {},
            );
            let tray = Self {
                bus,
                owned: Some(owned),
                object: Some(object),
                announced,
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            while !bus_has("org.kde.StatusNotifierWatcher") && Instant::now() < deadline {
                turn();
            }
            tray
        }

        /// The bus name of the icon the app last announced, if it still goes by it.
        fn icon(&self) -> Option<String> {
            let name = self.announced.borrow().last().cloned()?;
            bus_has(&name).then_some(name)
        }

        /// A property of the announced icon.
        fn icon_says(&self, property: &str) -> glib::Variant {
            bus_call(
                &self.icon().expect("an icon in the tray"),
                "/StatusNotifierItem",
                "org.freedesktop.DBus.Properties",
                "Get",
                Some(("org.kde.StatusNotifierItem", property).to_variant()),
            )
            .unwrap()
            .child_value(0)
            .as_variant()
            .unwrap()
        }

        /// The icon's menu: what each entry says, with whether it can be chosen, by its number.
        fn menu(&self) -> Vec<(i32, String, bool)> {
            let layout = bus_call(
                &self.icon().expect("an icon in the tray"),
                "/MenuBar",
                "com.canonical.dbusmenu",
                "GetLayout",
                Some((0i32, -1i32, Vec::<String>::new()).to_variant()),
            )
            .unwrap();
            layout
                .child_value(1)
                .child_value(2)
                .iter()
                .map(|entry| {
                    let entry = entry.as_variant().unwrap();
                    let said = glib::VariantDict::new(Some(&entry.child_value(1)));
                    (
                        entry.child_value(0).get::<i32>().unwrap(),
                        said.lookup::<String>("label").unwrap().unwrap_or_default(),
                        said.lookup::<bool>("enabled").unwrap().unwrap_or(true),
                    )
                })
                .collect()
        }

        /// Chooses the menu entry that says `label`, as a click in the tray's menu does.
        fn choose(&self, label: &str) {
            let (entry, _, _) = self
                .menu()
                .into_iter()
                .find(|(_, said, _)| said == label)
                .unwrap_or_else(|| panic!("the tray's menu has no {label}"));
            bus_call(
                &self.icon().unwrap(),
                "/MenuBar",
                "com.canonical.dbusmenu",
                "Event",
                Some((entry, "clicked", 0i32.to_variant(), 0u32).to_variant()),
            )
            .unwrap();
            settle();
        }

        /// Clicks the icon itself.
        fn click(&self) {
            bus_call(
                &self.icon().unwrap(),
                "/StatusNotifierItem",
                "org.kde.StatusNotifierItem",
                "Activate",
                Some((0i32, 0i32).to_variant()),
            )
            .unwrap();
            settle();
        }
    }

    impl Drop for FakeTray {
        fn drop(&mut self) {
            if let Some(object) = self.object.take() {
                let _ = self.bus.unregister_object(object);
            }
            if let Some(owned) = self.owned.take() {
                gio::bus_unown_name(owned);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while bus_has("org.kde.StatusNotifierWatcher") && Instant::now() < deadline {
                turn();
            }
        }
    }

    thread_local! {
        /// The one application the tests' windows belong to. It has a name of the tests'
        /// own, so that it is not taken for the one instance of the real app.
        static APPLICATION: adw::Application = {
            let application = adw::Application::builder()
                .application_id("app.nativewarden.Tests")
                .flags(gio::ApplicationFlags::NON_UNIQUE)
                .build();
            application.register(gio::Cancellable::NONE).unwrap();
            application
        };
    }

    fn test_application() -> adw::Application {
        APPLICATION.with(Clone::clone)
    }

    /// The app as it runs, on a profile of its own with Bitwarden's test account logged in
    /// and locked, serving `nw` from that profile.
    struct Started {
        running: Rc<Running>,
        _application: adw::Application,
        password: String,
        folder: tempfile::TempDir,
    }

    impl Started {
        fn locked() -> Self {
            Self::locked_with(&[])
        }

        /// The same, with `more` in the vault beside the account's own items.
        fn locked_with(more: &[NewItem]) -> Self {
            Self::locked_under(more, None)
        }

        /// The same, in a profile that already says who draws its windows' title bars.
        fn locked_under(more: &[NewItem], title_bar: Option<TitleBar>) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let paths = Paths::in_dir(folder.path());
            let password = account_on_disk(CLASSIC, &paths);
            if !more.is_empty() {
                items_on_disk(CLASSIC, &paths, more);
            }
            if let Some(title_bar) = title_bar {
                nw_linux::preferences::Preferences::open(folder.path()).set_title_bar(title_bar);
            }
            let application = test_application();
            let running = Running::start(&application, Some(folder.path())).unwrap();
            let started = Self {
                running,
                _application: application,
                password,
                folder,
            };
            started.wait("the app to see its tray", || true);
            started
        }

        fn shell(&self) -> &Rc<Shell> {
            self.running.shell()
        }

        fn window(&self) -> gtk::ApplicationWindow {
            self.running.window().window.clone()
        }

        fn unlock(&self) {
            self.shell().app().unlock(&self.password);
            self.wait("the vault to unlock", || {
                self.shell().view().screen == Screen::Unlocked
            });
        }

        fn wait(&self, what: &str, done: impl Fn() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                turn();
            }
            settle();
        }

        /// Asks the app what `nw` would, over the socket it serves in its profile.
        fn as_nw(&self, request: Request) -> Reply {
            nw_agent::Client::connect(&Paths::in_dir(self.folder.path()))
                .expect("the app serves nw")
                .call(request)
                .expect("an answer")
        }
    }

    impl Drop for Started {
        fn drop(&mut self) {
            self.shell().unfollow_all();
            for window in gtk::Window::list_toplevels() {
                if let Ok(window) = window.downcast::<gtk::Window>() {
                    window.destroy();
                }
            }
            settle();
        }
    }

    /// One notification as the desktop was asked to show it.
    #[derive(Clone, Debug)]
    struct Noted {
        id: u32,
        title: String,
        body: String,
        /// What each button does, as the desktop would say back, with what the button says.
        buttons: Vec<(String, String)>,
    }

    /// The desktop's notifications for the app to post to: it notes what it is asked to
    /// show and to take down, and presses a notification's button when a test says so.
    struct FakeNotifications {
        bus: gio::DBusConnection,
        owned: Option<gio::OwnerId>,
        object: Option<gio::RegistrationId>,
        shown: Rc<RefCell<Vec<Noted>>>,
        taken_down: Rc<RefCell<Vec<u32>>>,
    }

    impl FakeNotifications {
        const NAME: &str = "org.freedesktop.Notifications";
        const PATH: &str = "/org/freedesktop/Notifications";

        fn start() -> Self {
            let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).unwrap();
            let described = gio::DBusNodeInfo::for_xml(
                r#"<node><interface name="org.freedesktop.Notifications">
                     <method name="GetCapabilities"><arg type="as" direction="out"/></method>
                     <method name="GetServerInformation">
                       <arg type="s" direction="out"/><arg type="s" direction="out"/>
                       <arg type="s" direction="out"/><arg type="s" direction="out"/>
                     </method>
                     <method name="Notify">
                       <arg type="s" direction="in"/><arg type="u" direction="in"/>
                       <arg type="s" direction="in"/><arg type="s" direction="in"/>
                       <arg type="s" direction="in"/><arg type="as" direction="in"/>
                       <arg type="a{sv}" direction="in"/><arg type="i" direction="in"/>
                       <arg type="u" direction="out"/>
                     </method>
                     <method name="CloseNotification"><arg type="u" direction="in"/></method>
                     <signal name="ActionInvoked"><arg type="u"/><arg type="s"/></signal>
                     <signal name="NotificationClosed"><arg type="u"/><arg type="u"/></signal>
                   </interface></node>"#,
            )
            .unwrap();
            let shown: Rc<RefCell<Vec<Noted>>> = Rc::default();
            let taken_down: Rc<RefCell<Vec<u32>>> = Rc::default();
            let object =
                bus.register_object(Self::PATH, &described.lookup_interface(Self::NAME).unwrap())
                    .method_call({
                        let shown = shown.clone();
                        let taken_down = taken_down.clone();
                        move |_, _, _, _, method, arguments, invocation| match method {
                            "GetCapabilities" => invocation
                                .return_value(Some(&(vec!["actions", "body"],).to_variant())),
                            "GetServerInformation" => invocation.return_value(Some(
                                &("tests", "NativeWarden", "1", "1.2").to_variant(),
                            )),
                            "Notify" => {
                                let id = shown.borrow().len() as u32 + 1;
                                let said: Vec<String> = arguments.child_value(5).get().unwrap();
                                shown.borrow_mut().push(Noted {
                                    id,
                                    title: arguments.child_value(3).get().unwrap(),
                                    body: arguments.child_value(4).get().unwrap(),
                                    buttons: said
                                        .chunks(2)
                                        .map(|pair| (pair[0].clone(), pair[1].clone()))
                                        .collect(),
                                });
                                invocation.return_value(Some(&(id,).to_variant()));
                            }
                            _ => {
                                if let Some(id) = arguments.child_value(0).get::<u32>() {
                                    taken_down.borrow_mut().push(id);
                                }
                                invocation.return_value(None);
                            }
                        }
                    })
                    .build()
                    .unwrap();
            let owned = gio::bus_own_name_on_connection(
                &bus,
                Self::NAME,
                gio::BusNameOwnerFlags::NONE,
                |_, _| {},
                |_, _| {},
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while !bus_has(Self::NAME) && Instant::now() < deadline {
                turn();
            }
            Self {
                bus,
                owned: Some(owned),
                object: Some(object),
                shown,
                taken_down,
            }
        }

        /// The latest notification with `title` that is still up.
        fn up(&self, title: &str) -> Option<Noted> {
            let taken_down = self.taken_down.borrow();
            self.shown
                .borrow()
                .iter()
                .rev()
                .find(|noted| noted.title == title && !taken_down.contains(&noted.id))
                .cloned()
        }

        /// Presses the button of `noted` that says `label`, as the person would.
        fn press(&self, noted: &Noted, label: &str) {
            let (does, _) = noted
                .buttons
                .iter()
                .find(|(_, said)| said == label)
                .unwrap_or_else(|| panic!("{noted:?} has no button {label}"));
            self.bus
                .emit_signal(
                    None,
                    Self::PATH,
                    Self::NAME,
                    "ActionInvoked",
                    Some(&(noted.id, does.as_str()).to_variant()),
                )
                .unwrap();
            // A desktop takes a notification down once one of its buttons is pressed.
            self.taken_down.borrow_mut().push(noted.id);
            self.bus
                .emit_signal(
                    None,
                    Self::PATH,
                    Self::NAME,
                    "NotificationClosed",
                    Some(&(noted.id, 2u32).to_variant()),
                )
                .unwrap();
            settle();
        }
    }

    impl Drop for FakeNotifications {
        fn drop(&mut self) {
            if let Some(object) = self.object.take() {
                let _ = self.bus.unregister_object(object);
            }
            if let Some(owned) = self.owned.take() {
                gio::bus_unown_name(owned);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while bus_has(Self::NAME) && Instant::now() < deadline {
                turn();
            }
        }
    }

    /// A field of a web page as the browser extension reports it.
    fn page_field(field: u32, kind: &str, autocomplete: &str) -> nw_core::PageField {
        nw_core::PageField {
            field,
            kind: kind.to_owned(),
            autocomplete: autocomplete.to_owned(),
            name: autocomplete.to_owned(),
            form: Some(0),
            shown: true,
            editable: true,
            ..nw_core::PageField::default()
        }
    }

    impl Started {
        /// Turns on the core's setting that lets the browser extension ask at all.
        fn allow_the_browser(&self) {
            self.shell().app().set_setting(Setting::Browser, 1);
            self.wait("the browser to be allowed", || {
                self.shell().app().setting(Setting::Browser).0 == 1
            });
        }

        /// Reports a login typed into a page and accepted by its website, as the browser
        /// extension does: what was submitted, and that the next page asks for no password.
        fn type_a_login(&self, page: &str, username: &str, password: &str) {
            let held = |field, value: &str| nw_core::HeldField {
                field,
                value: value.to_owned(),
            };
            let typed = self.as_nw(Request::BrowserTyped {
                tab: 7,
                page: page.to_owned(),
                fields: vec![
                    held(page_field(1, "text", "username"), username),
                    held(page_field(2, "password", "current-password"), password),
                ],
            });
            assert!(
                matches!(typed, Reply::Waits(true)),
                "the core waits for the outcome"
            );
            self.as_nw(Request::BrowserLanded {
                tab: 7,
                asks: false,
            });
            self.wait("the offer to save", || self.shell().view().save.is_some());
        }
    }

    impl Started {
        /// Has the browser extension fill the login `item` into a page that asks for a
        /// username and a password and has no field for a code, which is when the core
        /// offers the login's verification code.
        fn fill_without_a_code(&self, item: String) {
            let page = "https://example.com/login";
            let filled = self.as_nw(Request::BrowserFill {
                id: item,
                page: page.to_owned(),
                frames: vec![nw_core::PageFrame {
                    frame: 0,
                    page: page.to_owned(),
                    origin: "https://example.com".to_owned(),
                    fields: vec![
                        page_field(1, "text", "username"),
                        page_field(2, "password", "current-password"),
                    ],
                }],
                closed: Vec::new(),
                elsewhere: false,
            });
            assert!(matches!(filled, Reply::PageFilling(_)));
            self.wait("the offer of a code", || self.shell().view().code.is_some());
        }
    }

    fn a_filled_logins_code_is_offered_in_a_notification_and_in_the_window() {
        let notes = FakeNotifications::start();
        let mut keyed = login("Two Steps", "someone", "password");
        keyed.totp = Some("JBSWY3DPEHPK3PXP".to_owned());
        keyed.uris = vec![UriInput::from("https://example.com/login")];
        let started = Started::locked_with(&[keyed]);
        started.unlock();
        started.allow_the_browser();
        let item = started
            .shell()
            .view()
            .items
            .iter()
            .find(|row| row.name == "Two Steps")
            .unwrap()
            .id
            .clone();

        // The extension fills the login into a page that has no field for a code.
        started.fill_without_a_code(item);
        let offer = started.shell().view().code.clone().unwrap();
        assert_eq!(offer.login, "Two Steps");

        // The person is in the browser, so the desktop is asked to say so. The code itself
        // is in neither the notification nor anything else a desktop might keep.
        started.wait("the notification", || {
            notes.up("Verification code for Two Steps").is_some()
        });
        let noted = notes.up("Verification code for Two Steps").unwrap();
        let code = started
            .shell()
            .app()
            .offered_code(offer.offer)
            .unwrap()
            .code;
        assert!(!noted.body.contains(&code) && !noted.title.contains(&code));
        assert_eq!(noted.buttons.len(), 2, "{noted:?}");
        assert_eq!(noted.buttons[1].1, "Copy Code");

        // The window shows the same offer, with the code as it is now.
        started.running.show_window();
        started.wait("the offer in the window", || {
            ui::find::<adw::ActionRow>(&started.window(), "offer.code")
                .is_some_and(|row| row.is_mapped())
        });
        let row: adw::ActionRow = ui::find(&started.window(), "offer.code").unwrap();
        assert_eq!(row.title(), "Verification Code for “Two Steps”");
        assert!(
            row.subtitle()
                .unwrap()
                .starts_with(&nw_core::grouped_code(&code))
        );

        // The notification's button copies the code, as a secret, and that ends the offer.
        notes.press(&noted, "Copy Code");
        started.wait("the offer to be taken", || {
            started.shell().view().code.is_none()
        });
        let clipboard = gdk::Display::default().unwrap().clipboard();
        assert!(
            clipboard
                .formats()
                .contain_mime_type("x-kde-passwordManagerHint")
        );
        let copied = clipboard
            .content()
            .and_then(|content| content.value(glib::Type::STRING).ok())
            .and_then(|value| value.get::<String>().ok())
            .unwrap();
        assert!(copied.len() == 6 && copied.chars().all(|digit| digit.is_ascii_digit()));
        started.wait("the notification to be taken down", || {
            notes.up("Verification code for Two Steps").is_none()
        });
        assert!(!row.is_mapped(), "nothing is on offer in the window either");
        started.shell().clipboard.clear();
    }

    fn a_typed_login_is_offered_for_saving_and_a_site_can_be_left_out() {
        let notes = FakeNotifications::start();
        let started = Started::locked();
        started.unlock();
        started.allow_the_browser();
        started.type_a_login(
            "https://login.example.org/signin",
            "someone",
            "typed in a page",
        );
        let offer = started.shell().view().save.clone().unwrap();
        assert_eq!(offer.kind, nw_core::SaveKind::New);

        started.wait("the notification", || {
            notes.up("Save this login?").is_some()
        });
        let noted = notes.up("Save this login?").unwrap();
        assert_eq!(noted.body, format!("someone on {}", offer.site));
        assert!(!noted.body.contains("typed in a page"));
        let said: Vec<&str> = noted
            .buttons
            .iter()
            .skip(1)
            .map(|(_, said)| said.as_str())
            .collect();
        assert_eq!(said, ["Save", "Never for This Site", "Edit…"]);

        // The window offers the same. Saving goes to the server, which this profile has
        // never synced with, and the offer stays with what went wrong.
        started.running.show_window();
        let window = started.window();
        started.wait("the offer in the window", || {
            ui::find::<adw::ActionRow>(&window, "offer.save").is_some_and(|row| row.is_mapped())
        });
        let row: adw::ActionRow = ui::find(&window, "offer.save").unwrap();
        assert_eq!(row.title(), "Save this login?");
        assert_eq!(row.subtitle().unwrap(), noted.body.as_str());
        assert!(
            !ui::find::<gtk::Widget>(&window, "offer.save.password")
                .unwrap()
                .is_visible(),
            "a new login asks for no master password"
        );
        ui::find::<gtk::Button>(&window, "offer.save.save")
            .unwrap()
            .emit_clicked();
        started.wait("the save to fail", || {
            started
                .shell()
                .view()
                .save
                .as_ref()
                .is_some_and(|save| save.problem.is_some() && !save.saving)
        });
        let problem: gtk::Label = ui::find(&window, "offer.save.problem").unwrap();
        // What went wrong is said in the core's words for it.
        let wrong = started
            .shell()
            .view()
            .save
            .clone()
            .unwrap()
            .problem
            .unwrap();
        assert!(problem.is_visible());
        assert_eq!(problem.label(), nw_linux::words::problem_text(&wrong));

        // Leaving the site out is the core's doing, and Preferences lists the site.
        ui::find::<gtk::Button>(&window, "offer.save.never")
            .unwrap()
            .emit_clicked();
        started.wait("the offer to go", || started.shell().view().save.is_none());
        assert_eq!(started.shell().app().never_saved_sites(), ["example.org"]);
        assert!(!row.is_mapped());
        started.wait("the notification to be taken down", || {
            notes.up("Save this login?").is_none()
        });
        started.running.window().open_settings();
        started.wait("Preferences", || {
            ui::find::<adw::ExpanderRow>(&window, "settings.neverSaved").is_some()
        });
        let never: adw::ExpanderRow = ui::find(&window, "settings.neverSaved").unwrap();
        assert_eq!(never.subtitle(), "1 site");
        started.shell().app().allow_saving("example.org");
        started.wait("the list to empty", || never.subtitle() == "None");

        // Asked about again, the site's logins are offered again, and the notification's
        // own button can leave it out as well.
        started.window().set_visible(false);
        started.type_a_login(
            "https://login.example.org/signin",
            "someone",
            "typed in a page",
        );
        started.wait("the notification", || {
            notes.up("Save this login?").is_some()
        });
        notes.press(
            &notes.up("Save this login?").unwrap(),
            "Never for This Site",
        );
        started.wait("the offer to go", || started.shell().view().save.is_none());
        assert_eq!(started.shell().app().never_saved_sites(), ["example.org"]);
    }

    fn the_app_keeps_to_the_tray_when_its_window_is_closed() {
        let tray = FakeTray::start();
        let started = Started::locked();
        started.running.open(false, false);
        started.wait("the icon to be announced", || tray.icon().is_some());
        assert!(started.window().is_visible());
        assert_eq!(
            tray.icon_says("Title").get::<String>().unwrap(),
            "NativeWarden"
        );
        assert_eq!(
            tray.icon_says("IconName").get::<String>().unwrap(),
            "app.nativewarden"
        );
        assert_eq!(tray.icon_says("Status").get::<String>().unwrap(), "Active");
        // The menu offers to lock only what is unlocked.
        let menu = tray.menu();
        let said: Vec<&str> = menu.iter().map(|(_, label, _)| label.as_str()).collect();
        assert_eq!(said, ["Open NativeWarden", "Lock Vault", "", "Quit"]);
        assert!(!menu[1].2, "nothing to lock yet");

        // Closing the window leaves the app running, and the icon brings the window back.
        started.window().close();
        started.wait("the window to go", || !started.window().is_visible());
        assert!(
            gtk::Window::list_toplevels().contains(started.window().upcast_ref()),
            "the window is out of sight, not gone"
        );
        tray.click();
        started.wait("the window to come back", || started.window().is_visible());
        started.window().close();
        started.wait("the window to go", || !started.window().is_visible());
        tray.choose("Open NativeWarden");
        started.wait("the window to come back", || started.window().is_visible());
        assert!(
            !started.running.has_ended(),
            "the app was not asked to quit"
        );

        started.unlock();
        started.wait("the menu to offer locking", || tray.menu()[1].2);
        tray.choose("Lock Vault");
        started.wait("the vault to lock", || {
            started.shell().view().screen == Screen::Locked
        });

        // The setting is the core's. Turned off, the icon goes, and closing the window is
        // closing the app again.
        started.unlock();
        started.shell().app().set_setting(Setting::StatusIcon, 0);
        started.wait("the icon to go", || tray.icon().is_none());
        let window = started.window();
        window.close();
        started.wait("the window to close", || {
            !gtk::Window::list_toplevels().contains(window.upcast_ref())
        });
        assert!(started.running.has_ended(), "the app was asked to quit");
    }

    fn without_a_tray_closing_the_window_closes_the_app() {
        let started = Started::locked();
        started.running.open(false, false);
        assert!(started.window().is_visible());
        assert_ne!(
            started.shell().app().setting(Setting::StatusIcon).0,
            0,
            "the core's setting asks for the tray"
        );
        // With no tray to be found in, the app does not hide: it ends, although the windows
        // it keeps for unlocking over the browser and for Auto-Type are still its own.
        let window = started.window();
        assert!(!started.running.has_ended());
        window.close();
        started.wait("the window to close", || {
            !gtk::Window::list_toplevels().contains(window.upcast_ref())
        });
        assert!(started.running.has_ended(), "the app was asked to quit");
    }

    fn launched_at_login_where_there_is_no_tray_the_window_opens_after_all() {
        let started = Started::locked();
        // The core's rule is to start out of sight, as its setting keeps the app in the tray.
        assert!(started.shell().app().starts_quietly(false));
        started.running.open(true, false);
        settle();
        assert!(
            !started.window().is_visible(),
            "a tray that starts with the session is given a moment"
        );
        // None comes, and an app nobody can see is one nobody can reach.
        let since = Instant::now();
        started.wait("the window", || started.window().is_visible());
        assert!(
            since.elapsed() + Duration::from_secs(1) >= nw_linux::application::TRAY_APPEARS_WITHIN
        );
    }

    fn launched_at_login_the_app_starts_without_a_window() {
        let _tray = FakeTray::start();
        let started = Started::locked();
        // Whether to start out of sight is the core's rule: launched by the session, with
        // the app kept in the tray.
        assert!(started.shell().app().starts_quietly(false));
        started.running.open(true, false);
        settle();
        assert!(!started.window().is_visible());
        // Launched by the person, the window opens.
        started.running.open(false, false);
        started.wait("the window", || started.window().is_visible());

        // An app that is not kept in the tray always opens its window.
        started.unlock();
        started.shell().app().set_setting(Setting::StatusIcon, 0);
        started.wait("the setting to be taken", || {
            started.shell().app().setting(Setting::StatusIcon).0 == 0
        });
        started.window().set_visible(false);
        assert!(!started.shell().app().starts_quietly(false));
        started.running.open(true, false);
        started.wait("the window", || started.window().is_visible());
    }

    fn the_browser_extension_has_the_vault_unlocked_in_a_small_window() {
        let started = Started::locked();
        let prompt = started.running.prompt().window.clone();
        assert!(!prompt.is_visible());
        // `nw` asks for the extension, and the core says that this app takes it up.
        assert!(matches!(
            started.as_nw(Request::BrowserUnlock),
            Reply::Unlocks(true)
        ));
        started.wait("the small window", || prompt.is_visible());
        assert!(
            !started.window().is_visible(),
            "the main window stays where it was"
        );
        let account = started.shell().view().account.clone().unwrap();
        assert_eq!(
            ui::find::<gtk::Label>(&prompt, "prompt.account")
                .unwrap()
                .label(),
            account.email.as_str()
        );

        let password: adw::PasswordEntryRow = ui::find(&prompt, "prompt.password").unwrap();
        password.set_text("not the password");
        ui::find::<gtk::Button>(&prompt, "prompt.submit")
            .unwrap()
            .emit_clicked();
        started.wait("the wrong password to be refused", || {
            ui::find::<gtk::Label>(&prompt, "prompt.problem")
                .is_some_and(|problem| problem.is_visible())
        });
        assert_eq!(started.shell().view().screen, Screen::Locked);
        assert_eq!(password.text(), "");

        password.set_text(&started.password);
        ui::find::<gtk::Button>(&prompt, "prompt.submit")
            .unwrap()
            .emit_clicked();
        started.wait("the vault to unlock", || {
            started.shell().view().screen == Screen::Unlocked
        });
        started.wait("the small window to go", || !prompt.is_visible());
        assert_eq!(
            password.text(),
            "",
            "the password does not stay in the field"
        );
        // An unlocked vault has nothing to ask.
        assert!(matches!(
            started.as_nw(Request::BrowserUnlock),
            Reply::Unlocks(false)
        ));

        // Closing the small window is saying not now, and the vault stays locked.
        started.shell().app().lock();
        started.wait("the vault to lock", || {
            started.shell().view().screen == Screen::Locked
        });
        assert!(matches!(
            started.as_nw(Request::BrowserUnlock),
            Reply::Unlocks(true)
        ));
        started.wait("the small window again", || prompt.is_visible());
        prompt.close();
        started.wait("the request to be let go of", || {
            started.shell().view().browser_unlock.is_none()
        });
        assert_eq!(started.shell().view().screen, Screen::Locked);

        // Launched by `nw` for the extension, the app goes straight to the small window.
        started.running.open(false, true);
        started.wait("the small window once more", || prompt.is_visible());
        assert!(!started.window().is_visible());
    }

    fn nw_uses_the_vault_the_app_unlocked() {
        let started = Started::locked();
        started.running.open(false, false);
        let state = |reply: Reply| match reply {
            Reply::Status(status) => status.state,
            _ => panic!("nw asked for the status"),
        };
        assert_eq!(
            state(started.as_nw(Request::Status)),
            nw_core::VaultState::Locked
        );
        started.unlock();
        assert_eq!(
            state(started.as_nw(Request::Status)),
            nw_core::VaultState::Unlocked
        );
        // What `nw` locks is locked in the window too.
        assert!(!matches!(started.as_nw(Request::Lock), Reply::Failure(_)));
        started.wait("the window to show the lock screen", || {
            ui::find::<gtk::Widget>(&started.window(), "unlock.password")
                .is_some_and(|field| field.is_mapped())
        });
    }

    fn opening_at_login_is_an_entry_in_the_autostart_folder() {
        // The folder is the tests' own; see `run_on_a_display_of_its_own`.
        let entry = glib::user_config_dir()
            .join("autostart")
            .join("app.nativewarden.desktop");
        assert!(!autostart::is_on() && !entry.exists());
        let opened = Opened::unlocked(&[]);
        opened.act("preferences");
        opened.wait("Preferences", || opened.shows("settings.atLogin"));
        let at_login: adw::SwitchRow = opened.find("settings.atLogin");
        assert!(!at_login.is_active());
        at_login.set_active(true);
        assert!(autostart::is_on());
        let written = std::fs::read_to_string(&entry).unwrap();
        // The entry starts this very program and says that the session did.
        let program = env::current_exe().unwrap();
        assert!(
            written.contains(&format!("Exec=\"{}\" --at-login\n", program.display())),
            "{written}"
        );
        assert!(written.starts_with("[Desktop Entry]\nType=Application\n"));
        at_login.set_active(false);
        assert!(!autostart::is_on() && !entry.exists());
    }

    /// The login manager, as far as the app listens to it: it says which session the app is
    /// in, and announces what the tests have it announce.
    struct FakeLogin {
        bus: gio::DBusConnection,
        owned: Option<gio::OwnerId>,
        object: Option<gio::RegistrationId>,
        /// What it was asked to wait for, in the order asked.
        waits: Rc<RefCell<Vec<Wait>>>,
    }

    /// Something the login manager was asked to hold up until whoever asked lets go.
    struct Wait {
        /// What is held up, who asked, why, and whether it is delayed or refused.
        asked: [String; 4],
        /// The other end of what the asker was handed: it reads as ended once the asker has
        /// closed theirs.
        held: std::io::PipeReader,
    }

    impl FakeLogin {
        const NAME: &'static str = "org.freedesktop.login1";
        const PATH: &'static str = "/org/freedesktop/login1";
        const SESSION: &'static str = "/org/freedesktop/login1/session/_7";

        fn start() -> Self {
            let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).unwrap();
            let waits: Rc<RefCell<Vec<Wait>>> = Rc::default();
            let described = gio::DBusNodeInfo::for_xml(
                r#"<node><interface name="org.freedesktop.login1.Manager">
                     <method name="GetSessionByPID">
                       <arg type="u" direction="in"/><arg type="o" direction="out"/>
                     </method>
                     <method name="GetSession">
                       <arg type="s" direction="in"/><arg type="o" direction="out"/>
                     </method>
                     <method name="Inhibit">
                       <arg type="s" direction="in"/><arg type="s" direction="in"/>
                       <arg type="s" direction="in"/><arg type="s" direction="in"/>
                       <arg type="h" direction="out"/>
                     </method>
                     <signal name="PrepareForSleep"><arg type="b"/></signal>
                   </interface></node>"#,
            )
            .unwrap();
            let object = bus
                .register_object(
                    Self::PATH,
                    &described
                        .lookup_interface("org.freedesktop.login1.Manager")
                        .unwrap(),
                )
                .method_call({
                    let waits = waits.clone();
                    move |_, _, _, _, method, arguments, invocation| {
                        if method == "Inhibit" {
                            // The asker is handed one end of a pipe, and holds things up for as
                            // long as it keeps it open.
                            use std::os::fd::AsFd as _;
                            let (held, handed) = std::io::pipe().unwrap();
                            rustix::fs::fcntl_setfl(held.as_fd(), rustix::fs::OFlags::NONBLOCK)
                                .unwrap();
                            let fds = gio::UnixFDList::new();
                            let place = fds.append(&handed).unwrap();
                            drop(handed);
                            let asked = [0, 1, 2, 3].map(|argument| {
                                arguments.child_value(argument).get::<String>().unwrap()
                            });
                            waits.borrow_mut().push(Wait { asked, held });
                            invocation.return_value_with_unix_fd_list(
                                Some(&(glib::variant::Handle(place),).to_variant()),
                                Some(&fds),
                            );
                            return;
                        }
                        // Only the app itself is in the session, as the login manager sees it.
                        let own = method == "GetSessionByPID"
                            && arguments.child_value(0).get::<u32>() == Some(std::process::id());
                        if own {
                            let session =
                                glib::variant::ObjectPath::try_from(Self::SESSION.to_owned())
                                    .unwrap();
                            invocation.return_value(Some(&(session,).to_variant()));
                        } else {
                            invocation.return_dbus_error(
                                "org.freedesktop.login1.NoSessionForPID",
                                "there is no such session",
                            );
                        }
                    }
                })
                .build()
                .unwrap();
            let owned = gio::bus_own_name_on_connection(
                &bus,
                Self::NAME,
                gio::BusNameOwnerFlags::NONE,
                |_, _| {},
                |_, _| {},
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while !bus_has(Self::NAME) && Instant::now() < deadline {
                turn();
            }
            Self {
                bus,
                owned: Some(owned),
                object: Some(object),
                waits,
            }
        }

        /// How many times the login manager was asked to wait for someone.
        fn asked_to_wait(&self) -> usize {
            self.waits.borrow().len()
        }

        /// What the latest such asking said: what is held up, by whom, why, and how.
        fn last_asked(&self) -> Option<[String; 4]> {
            self.waits.borrow().last().map(|wait| wait.asked.clone())
        }

        /// Whether whoever asked the `place`th time still holds things up.
        fn still_waits(&self, place: usize) -> bool {
            use std::io::Read as _;
            let mut waits = self.waits.borrow_mut();
            // Nothing is ever written, so there is either nothing to read yet or the end.
            waits[place].held.read(&mut [0]).is_err()
        }

        /// Announces `signal` of `interface` on the object at `path`.
        fn announce(&self, path: &str, interface: &str, signal: &str, said: Option<glib::Variant>) {
            self.bus
                .emit_signal(None, path, interface, signal, said.as_ref())
                .unwrap();
            settle();
        }

        /// The computer is about to sleep, or with `false` has woken up.
        fn sleeps(&self, about_to: bool) {
            self.announce(
                Self::PATH,
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
                Some((about_to,).to_variant()),
            );
        }

        /// The session is asked to lock.
        fn asks_to_lock(&self) {
            self.announce(
                Self::SESSION,
                "org.freedesktop.login1.Session",
                "Lock",
                None,
            );
        }

        /// The session's screen locker says whether it has locked the screen.
        fn says_locked(&self, locked: bool) {
            let changed = glib::VariantDict::new(None);
            changed.insert("LockedHint", locked);
            self.announce(
                Self::SESSION,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                Some(glib::Variant::tuple_from_iter([
                    "org.freedesktop.login1.Session".to_variant(),
                    changed.end(),
                    Vec::<String>::new().to_variant(),
                ])),
            );
        }
    }

    impl Drop for FakeLogin {
        fn drop(&mut self) {
            if let Some(object) = self.object.take() {
                let _ = self.bus.unregister_object(object);
            }
            if let Some(owned) = self.owned.take() {
                gio::bus_unown_name(owned);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while bus_has(Self::NAME) && Instant::now() < deadline {
                turn();
            }
        }
    }

    fn the_vault_locks_when_the_computer_sleeps_or_the_session_is_locked() {
        let login = FakeLogin::start();
        let opened = Opened::unlocked(&[]);
        let app = opened.shell.app();
        let away = Away::watch(app);
        opened.wait("the app to find its session", || away.hears_the_session());
        let locked = || opened.shell.view().screen == Screen::Locked;
        let unlock = || {
            app.unlock(&opened.password);
            opened.wait("the vault to unlock", || !locked());
        };
        assert_eq!(app.setting(Setting::LockWhenAway).0, 1);

        // Sleep is announced and then happens, unless the login manager has been asked to
        // wait. The app asks, so that the vault is locked before the computer sleeps and
        // not whenever the app next gets a turn.
        opened.wait("the app to ask sleep to wait for it", || {
            login.asked_to_wait() == 1
        });
        let asked = login.last_asked().unwrap();
        assert_eq!(
            (asked[0].as_str(), asked[1].as_str(), asked[3].as_str()),
            ("sleep", "NativeWarden", "delay")
        );
        assert!(login.still_waits(0));

        // Going to sleep locks the vault, and only then is the computer let go.
        login.sleeps(true);
        opened.wait("the computer to be let go to sleep", || {
            !login.still_waits(0)
        });
        assert!(locked(), "the vault was locked first");
        assert!(opened.shows("unlock.password"));
        // Waking up is no reason to lock. It is when the app asks to be waited for again.
        unlock();
        login.sleeps(false);
        opened.wait("the app to ask again", || login.asked_to_wait() == 2);
        assert!(login.still_waits(1));
        assert!(!locked());
        login.sleeps(true);
        opened.wait("the vault to lock before sleep", locked);
        login.sleeps(false);
        opened.wait("the app to ask again", || login.asked_to_wait() == 3);

        // So is the session being asked to lock, and the screen locker saying it has.
        unlock();
        login.asks_to_lock();
        opened.wait("the vault to lock with the session", locked);
        unlock();
        login.says_locked(false);
        assert!(!locked());
        login.says_locked(true);
        opened.wait("the vault to lock with the screen", locked);

        // Whether stepping away locks the vault is the core's setting.
        unlock();
        app.set_setting(Setting::LockWhenAway, 0);
        opened.wait("the setting to be taken", || {
            app.setting(Setting::LockWhenAway).0 == 0
        });
        login.sleeps(true);
        login.asks_to_lock();
        assert!(!locked());
        // The computer is not kept from sleeping for a vault that stays as it is.
        opened.wait("the computer to be let go to sleep", || {
            !login.still_waits(2)
        });
        login.sleeps(false);
        opened.wait("the app to ask again", || login.asked_to_wait() == 4);

        // Once nothing listens any more, nothing is heard, and nothing is held up.
        app.set_setting(Setting::LockWhenAway, 1);
        opened.wait("the setting to be taken", || {
            app.setting(Setting::LockWhenAway).0 == 1
        });
        assert!(login.still_waits(3));
        drop(away);
        assert!(!login.still_waits(3));
        login.sleeps(true);
        assert!(!locked());
    }

    /// Runs one of OpenSSH's programs against the agent at `socket` and not the person's own.
    fn openssh(program: &str, socket: &str, arguments: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .args(arguments)
            .env("SSH_AUTH_SOCK", socket)
            .env_remove("SSH_ASKPASS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn openssh_is_asked_about_before_it_uses_a_key() {
        if Command::new("ssh-keygen").arg("-?").output().is_err() {
            assert!(
                env::var_os("NW_TEST_REQUIRE_DISPLAY").is_none(),
                "OpenSSH is needed to test the SSH agent's question"
            );
            println!("skipped: there is no ssh-keygen on this machine");
            return;
        }
        let started = Started::locked_with(&[NewItem::named(ItemKind::SshKey, "Deploy Key")]);
        started.unlock();
        let app = started.shell().app();
        app.set_setting(Setting::SshAgent, 1);
        let socket = app.ssh_setup().address;
        started.wait("the agent to listen", || Path::new(&socket).exists());
        assert_eq!(app.setting(Setting::SshAgentAsk).0, 0, "asked every time");

        // Which keys there are is not a secret, and listing them asks nothing.
        let listed = openssh("ssh-add", &socket, &["-L"]).output().unwrap();
        let key = String::from_utf8(listed.stdout).unwrap();
        assert!(key.starts_with("ssh-ed25519 "), "{key}");
        assert!(!shows("ask.ssh"));
        let folder = tempfile::tempdir().unwrap();
        let (public, data) = (folder.path().join("key.pub"), folder.path().join("data"));
        std::fs::write(&public, &key).unwrap();
        std::fs::write(&data, "what is signed").unwrap();
        let signature = folder.path().join("data.sig");
        let sign = || {
            openssh(
                "ssh-keygen",
                &socket,
                &[
                    "-Y",
                    "sign",
                    "-n",
                    "file",
                    "-f",
                    public.to_str().unwrap(),
                    data.to_str().unwrap(),
                ],
            )
            .spawn()
            .unwrap()
        };
        let finish = |mut signing: Child| {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(status) = signing.try_wait().unwrap() {
                    return status.success();
                }
                if Instant::now() >= deadline {
                    // A program left waiting would outlive the test.
                    let _ = signing.kill();
                    let _ = signing.wait();
                    let view = started.shell().view();
                    panic!(
                        "ssh-keygen never finished; the core has {:?}, asking {:?} about {:?}",
                        view.screen,
                        view.ssh_question,
                        view.ssh_request.as_ref().map(|request| request.id)
                    );
                }
                turn();
            }
        };

        // Using a key is asked about, and the question says which key and what for. The
        // window comes forward for it, since whoever asked is waiting at a terminal.
        started.window().set_visible(false);
        let signing = sign();
        started.wait("the question about the key", || shows("ask.ssh"));
        assert!(started.window().is_visible());
        let question: adw::AlertDialog = look("ask.ssh").unwrap();
        assert_eq!(
            question.heading().as_deref(),
            Some("Allow use of SSH key “Deploy Key”?")
        );
        let request = started.shell().view().ssh_request.clone().unwrap();
        assert!(
            question.body().contains(&request.fingerprint),
            "{}",
            question.body()
        );
        // Neither Return nor Escape allows anything.
        assert_eq!(question.default_response().as_deref(), Some("deny"));
        assert_eq!(question.close_response(), "deny");
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &started.window(),
                &Path::new(&folder).join("ssh-question.png"),
            );
        }
        answer("ask.ssh", "deny");
        assert!(!finish(signing), "a refused request signs nothing");
        assert!(!signature.exists());
        started.wait("the question to be done with", || {
            started.shell().view().ssh_request.is_none() && !shows("ask.ssh")
        });

        // Allowed, the key signs, and OpenSSH finds the signature good.
        let signing = sign();
        started.wait("the question about the key", || shows("ask.ssh"));
        answer("ask.ssh", "allow");
        assert!(finish(signing), "an allowed request is signed");
        let checked = Command::new("ssh-keygen")
            .args(["-Y", "check-novalidate", "-n", "file", "-s"])
            .arg(&signature)
            .stdin(std::fs::File::open(&data).unwrap())
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );

        // A request made while the vault is locked waits for it, and the lock screen says
        // what is waiting. Unlocking is not yet allowing: the question still comes.
        app.lock();
        started.wait("the vault to lock", || {
            started.shell().view().screen == Screen::Locked
        });
        std::fs::remove_file(&signature).unwrap();
        let signing = sign();
        started.wait("word of the waiting request", || {
            look::<gtk::Label>("unlock.waiting").is_some_and(|note| note.is_mapped())
        });
        let note = look::<gtk::Label>("unlock.waiting").unwrap().label();
        assert!(note.contains("“Deploy Key”"), "{note}");
        assert!(!shows("ask.ssh"));
        started.unlock();
        started.wait("the question about the key", || shows("ask.ssh"));
        answer("ask.ssh", "allow");
        assert!(finish(signing));
        assert!(signature.exists());
    }

    /// A desktop for Auto-Type to work on: it has the windows the tests give it, hands the
    /// keyboard to them when asked, and notes what is typed and where.
    #[derive(Default)]
    struct FakeDesktop {
        /// The windows there are.
        windows: RefCell<Vec<Window>>,
        /// The one that has the keyboard, if any of them has.
        focused: RefCell<Option<u64>>,
        /// What was typed, with the window that had the keyboard then.
        typed: RefCell<Vec<(Option<u64>, String)>>,
        heard: RefCell<Vec<Rc<dyn Fn()>>>,
        /// Whether this desktop lets an app listen for shortcuts, and those listened for.
        hears: bool,
        listened: RefCell<Vec<nw_core::Shortcut>>,
        pressed: RefCell<Option<Pressed>>,
    }

    /// Who the desktop tells which of the shortcuts listened for was pressed.
    type Pressed = Rc<dyn Fn(usize)>;

    impl FakeDesktop {
        fn with(windows: &[(u64, &str, &str)], hears: bool) -> Rc<Self> {
            let desktop = Self {
                hears,
                ..Self::default()
            };
            for (id, title, app) in windows {
                desktop.windows.borrow_mut().push(Window {
                    id: *id,
                    title: (*title).to_owned(),
                    app: Some((*app).to_owned()),
                });
            }
            Rc::new(desktop)
        }

        /// The person goes to `window`, or to one of the app's own with `None`.
        fn go_to(&self, window: Option<u64>) {
            self.focused.replace(window);
            let heard: Vec<Rc<dyn Fn()>> = self.heard.borrow().clone();
            for heard in heard {
                heard();
            }
            settle();
        }

        /// Presses the shortcut at `place` among those listened for.
        fn press(&self, place: usize) {
            let pressed = self.pressed.borrow().clone();
            pressed.expect("shortcuts are listened for")(place);
            settle();
        }
    }

    impl Desktop for FakeDesktop {
        fn focused(&self) -> Option<Window> {
            let focused = (*self.focused.borrow())?;
            self.windows
                .borrow()
                .iter()
                .find(|window| window.id == focused)
                .cloned()
        }

        fn give_keyboard(&self, window: u64) {
            if self.windows.borrow().iter().any(|has| has.id == window) {
                self.focused.replace(Some(window));
            }
        }

        fn type_text(&self, text: &str) -> Result<(), String> {
            self.typed
                .borrow_mut()
                .push((*self.focused.borrow(), text.to_owned()));
            Ok(())
        }

        fn on_focus(&self, heard: Rc<dyn Fn()>) {
            self.heard.borrow_mut().push(heard);
        }

        fn hears_shortcuts(&self) -> bool {
            self.hears
        }

        fn listen(&self, shortcuts: &[nw_core::Shortcut], pressed: Rc<dyn Fn(usize)>) -> bool {
            self.listened.replace(shortcuts.to_vec());
            self.pressed.replace(Some(pressed));
            true
        }
    }

    /// A login that is for the windows whose title has `words`.
    fn login_for_window(name: &str, words: &str, password: &str) -> NewItem {
        let mut login = login(name, "someone", password);
        login
            .uris
            .push(format!("apptitle://{words}").as_str().into());
        login
    }

    impl Started {
        /// Sets Auto-Type up on `desktop` and turns it on, with its shortcut, which takes an
        /// unlocked vault as every setting does.
        fn types_on(&self, desktop: &Rc<FakeDesktop>) {
            self.running.set_desktop(Some(desktop.clone()));
            self.unlock();
            let app = self.shell().app();
            app.set_setting(Setting::Autotype, 1);
            app.set_setting(Setting::AutotypeByShortcut, 1);
            self.wait("Auto-Type to be on", || app.uses_typing_shortcut());
        }

        /// The stage the core's Auto-Type request is at.
        fn typing_at(&self) -> Option<nw_core::TypingStage> {
            self.shell()
                .view()
                .typing
                .as_ref()
                .map(|typing| typing.stage)
        }
    }

    /// Clicks the button named `name` in whichever of the app's windows has it.
    fn press_button(name: &str) {
        look::<gtk::Button>(name)
            .unwrap_or_else(|| panic!("there is no {name} to click"))
            .emit_clicked();
        settle();
    }

    fn a_login_is_typed_into_the_window_the_shortcut_was_pressed_in() {
        let desktop = FakeDesktop::with(
            &[(7, "build-server — Remote Desktop", "org.remmina.Remmina")],
            false,
        );
        let started = Started::locked_with(&[
            login_for_window("Build Server", "Remote Desktop", "typed by the app"),
            login("Something Else", "nobody", "not this one"),
        ]);
        // Where the desktop allows no Auto-Type, the core does not offer it and it cannot be
        // turned on.
        started.unlock();
        let app = started.shell().app();
        app.set_setting(Setting::Autotype, 1);
        settle();
        assert_eq!(app.setting(Setting::Autotype).0, 0);
        started.running.type_now();
        assert_eq!(started.typing_at(), None);

        started.types_on(&desktop);
        // The shortcut does nothing while one of the app's own windows has the keyboard.
        started.running.type_now();
        assert_eq!(started.typing_at(), None);
        assert!(!shows("typing.fields"));

        // Pressed in another app's window while the vault is locked, it asks for the vault
        // first, in a window of its own and not the app's whole one.
        app.lock();
        started.wait("the vault to lock", || {
            started.shell().view().screen == Screen::Locked
        });
        desktop.go_to(Some(7));
        started.running.type_now();
        started.wait("the vault to be asked for", || {
            shows("typing.unlock.password")
        });
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Unlock));
        assert!(!started.window().is_visible());
        assert_eq!(
            look::<gtk::Label>("typing.into").unwrap().label(),
            "build-server — Remote Desktop"
        );
        look::<adw::PasswordEntryRow>("typing.unlock.password")
            .unwrap()
            .set_text(&started.password);
        press_button("typing.unlock.submit");

        // The one login that is for this window is offered at once, and the keyboard goes
        // back to the window, where the cursor has to be.
        started.wait("the login's fields", || shows("typing.field.0"));
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Fields));
        assert_eq!(
            look::<gtk::Label>("typing.login").unwrap().label(),
            "Build Server"
        );
        let username: adw::ActionRow = look("typing.field.0").unwrap();
        assert_eq!(
            (
                username.title().as_str(),
                username.subtitle().unwrap().as_str()
            ),
            ("Username", "someone")
        );
        let password: adw::ActionRow = look("typing.field.1").unwrap();
        assert_eq!(password.title(), "Password");
        assert_eq!(
            password.subtitle().unwrap_or_default(),
            "",
            "a password is not shown"
        );
        started.wait("the keyboard to go back", || {
            *desktop.focused.borrow() == Some(7)
        });
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &look::<gtk::Window>("typing").unwrap(),
                &Path::new(&folder).join("typing-fields.png"),
            );
        }

        // Clicking in the app's window takes the keyboard there. A field is typed only once
        // the other window has it back, and one field at a time.
        desktop.go_to(None);
        press_button("typing.field.1.type");
        started.wait("the password to be typed", || {
            !desktop.typed.borrow().is_empty()
        });
        assert_eq!(
            *desktop.typed.borrow(),
            [(Some(7), "typed by the app".to_owned())]
        );
        desktop.go_to(None);
        press_button("typing.field.0.type");
        started.wait("the username to be typed", || {
            desktop.typed.borrow().len() == 2
        });
        assert_eq!(desktop.typed.borrow()[1], (Some(7), "someone".to_owned()));

        // A window that is gone is typed into no more, and nothing goes anywhere else.
        desktop.windows.borrow_mut().clear();
        desktop.go_to(None);
        press_button("typing.field.1.type");
        started.wait("word that the window did not come forward", || {
            look::<gtk::Label>("typing.note").is_some_and(|note| note.is_visible())
        });
        assert_eq!(desktop.typed.borrow().len(), 2);

        // Closing the window calls the request off.
        look::<gtk::Window>("typing").unwrap().close();
        started.wait("the request to be over", || started.typing_at().is_none());
        assert!(!shows("typing.fields"));
    }

    fn a_login_is_chosen_for_a_window_that_none_is_known_for() {
        let desktop = FakeDesktop::with(
            &[
                (3, "Accounts — Ledger", "org.example.Ledger"),
                (4, "Sign in — Mozilla Firefox", "org.mozilla.firefox"),
            ],
            false,
        );
        let mut guarded = login("Ledger", "bookkeeper", "kept back");
        guarded.reprompt = true;
        let started = Started::locked_with(&[
            guarded,
            login_for_window("Bank", "Sign in", "for the bank's own app"),
        ]);
        started.types_on(&desktop);

        // No login is for this window, so the person looks for one.
        desktop.go_to(Some(3));
        started.running.type_now();
        started.wait("the choice of login", || shows("typing.search"));
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Choose));
        assert!(look::<adw::ActionRow>("typing.login.0").is_none());
        assert!(!look::<gtk::Label>("typing.caution").unwrap().is_visible());
        look::<gtk::SearchEntry>("typing.search")
            .unwrap()
            .set_text("ledg");
        started.wait("the login searched for", || {
            look::<adw::ActionRow>("typing.login.0").is_some_and(|row| row.title() == "Ledger")
        });
        // The core suggests what of the title to remember the login by.
        let words: adw::EntryRow = look("typing.remember.words").unwrap();
        assert_eq!(words.text(), "Ledger");
        assert!(!words.is_visible(), "only once remembering is asked for");

        // This login asks for the master password before it is used, here as anywhere.
        look::<adw::ActionRow>("typing.login.0")
            .unwrap()
            .emit_by_name::<()>("activated", &[]);
        started.wait("the master password to be asked for", || {
            shows("typing.password")
        });
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Password));
        let asked: adw::PasswordEntryRow = look("typing.password").unwrap();
        asked.set_text("not the password");
        press_button("typing.password.submit");
        started.wait("the wrong password to be refused", || {
            look::<gtk::Label>("typing.note").is_some_and(|note| note.is_visible())
        });
        assert_eq!(
            look::<gtk::Label>("typing.note").unwrap().label(),
            "Incorrect master password. Please try again."
        );
        assert!(desktop.typed.borrow().is_empty());
        asked.set_text(&started.password);
        press_button("typing.password.submit");
        started.wait("the login's fields", || shows("typing.field.1"));
        desktop.go_to(None);
        press_button("typing.field.1.type");
        started.wait("the password to be typed", || {
            !desktop.typed.borrow().is_empty()
        });
        assert_eq!(*desktop.typed.borrow(), [(Some(3), "kept back".to_owned())]);
        started.shell().app().typing_cancel();
        started.wait("the request to be over", || started.typing_at().is_none());

        // A web page chooses the title of its browser's window, so in a browser the login
        // that the title asks for is never offered unchosen, and nothing is remembered.
        desktop.go_to(Some(4));
        started.running.type_now();
        started.wait("the choice of login", || shows("typing.login.0"));
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Choose));
        assert!(look::<gtk::Label>("typing.caution").unwrap().is_visible());
        assert!(
            !look::<adw::SwitchRow>("typing.remember")
                .unwrap()
                .is_mapped()
        );
        assert_eq!(
            look::<adw::ActionRow>("typing.login.0").unwrap().title(),
            "Bank"
        );
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &look::<gtk::Window>("typing").unwrap(),
                &Path::new(&folder).join("typing-choose.png"),
            );
        }
        // Escape calls it off.
        started.shell().app().typing_cancel();
        started.wait("the request to be over", || started.typing_at().is_none());
        assert!(!look::<gtk::Window>("typing").unwrap().is_visible());
    }

    /// The buttons for the window itself that `window` has in the bar the app gives it, by
    /// what each does: "close", "minimize", "maximize". A title bar that GTK or a window
    /// manager adds is not the app's bar.
    fn own_window_buttons(window: &gtk::Window) -> Vec<(String, gtk::Button)> {
        fn walk(widget: &gtk::Widget, found: &mut Vec<(String, gtk::Button)>) {
            if let Some(button) = widget.downcast_ref::<gtk::Button>()
                && button
                    .ancestor(gtk::WindowControls::static_type())
                    .is_some()
                && button.ancestor(adw::HeaderBar::static_type()).is_some()
            {
                let does = ["close", "minimize", "maximize"]
                    .into_iter()
                    .find(|does| button.has_css_class(does))
                    .unwrap_or("other");
                found.push((does.to_owned(), button.clone()));
            }
            let mut child = widget.first_child();
            while let Some(next) = child {
                walk(&next, found);
                child = next.next_sibling();
            }
        }
        let mut found = Vec::new();
        walk(window.upcast_ref(), &mut found);
        found
    }

    fn preferences_name_their_pages_above_them_when_there_are_six() {
        fn bar_under(widget: &gtk::Widget) -> Option<adw::ViewSwitcherBar> {
            if let Some(bar) = widget.downcast_ref::<adw::ViewSwitcherBar>() {
                return Some(bar.clone());
            }
            let mut child = widget.first_child();
            while let Some(next) = child {
                if let Some(bar) = bar_under(&next) {
                    return Some(bar);
                }
                child = next.next_sibling();
            }
            None
        }
        // libadwaita puts the pages' names in a bar under the pages once the dialog is not
        // wide enough for them, as in a narrow window. Where the desktop allows Auto-Type
        // there are six pages, more than a dialog is wide enough for unless it is told to be
        // wider. That holds under either title bar: under the window manager's, the
        // dialog is a window of its own and nothing but its own width decides.
        for title_bar in [TitleBar::App, TitleBar::WindowManager] {
            let started = Started::locked_under(&[], Some(title_bar));
            let desktop = FakeDesktop::with(&[], true);
            started.types_on(&desktop);
            started.running.open(false, false);
            started.running.window().open_settings();
            started.wait("Preferences", || {
                look::<adw::SwitchRow>("settings.Autotype").is_some_and(|row| row.is_mapped())
                    || look::<adw::SwitchRow>("settings.StatusIcon")
                        .is_some_and(|row| row.is_mapped())
            });
            let dialog: adw::PreferencesDialog = look("settings").unwrap();
            let under = bar_under(dialog.upcast_ref()).unwrap();
            started.wait("the dialog to be laid out", || dialog.width() > 0);
            settle();
            assert!(
                !under.reveals(),
                "under {title_bar:?}, the pages' names are above the pages"
            );
            close_dialog("settings");
        }
    }

    fn the_small_windows_can_be_closed_where_no_title_bar_has_a_button_for_it() {
        let logins = [login_for_window(
            "Build Server",
            "Remote Desktop",
            "typed by the app",
        )];
        // Under the window manager's title bar, nothing says that bar has a button to close
        // a window with: a window manager that tiles draws no title bars, or draws them
        // without buttons. So each of the app's two small windows has that one button of its
        // own, in the corner where a dialog has it, and nothing else of a title bar.
        let started = Started::locked_under(&logins, Some(TitleBar::WindowManager));
        let prompt = started.running.prompt().window.clone();
        assert!(matches!(
            started.as_nw(Request::BrowserUnlock),
            Reply::Unlocks(true)
        ));
        started.wait("the small window", || prompt.is_visible());
        let closes = |window: &gtk::Window| {
            let buttons = own_window_buttons(window);
            let does: Vec<&str> = buttons.iter().map(|(does, _)| does.as_str()).collect();
            assert_eq!(does, ["close"], "the one button, and no other");
            let (_, close) = buttons.into_iter().next().unwrap();
            assert!(close.is_mapped());
            close
        };
        let close = closes(&prompt);
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &prompt,
                &Path::new(&folder).join("prompt-without-a-bar.png"),
            );
        }
        close.emit_clicked();
        started.wait("the small window to go", || !prompt.is_visible());
        assert_eq!(
            started.shell().view().screen,
            Screen::Locked,
            "not now is not unlocking"
        );

        let desktop = FakeDesktop::with(&[(7, "Remote Desktop", "org.remmina.Remmina")], false);
        started.types_on(&desktop);
        desktop.go_to(Some(7));
        started.running.type_now();
        started.wait("the login's fields", || shows("typing.field.0"));
        let typing: gtk::Window = look("typing").unwrap();
        let close = closes(&typing);
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &typing,
                &Path::new(&folder).join("typing-without-a-bar.png"),
            );
        }
        close.emit_clicked();
        started.wait("the window to go", || !typing.is_visible());
        assert_eq!(started.typing_at(), None, "closing calls the request off");
        drop(started);

        // With the app's own title bar, that bar is the windows' whole title bar, with the
        // button that closes them among whichever the desktop has in a title bar.
        let own = Started::locked_under(&logins, Some(TitleBar::App));
        let prompt = own.running.prompt().window.clone();
        assert!(matches!(
            own.as_nw(Request::BrowserUnlock),
            Reply::Unlocks(true)
        ));
        own.wait("the small window", || prompt.is_visible());
        assert!(
            own_window_buttons(&prompt)
                .iter()
                .any(|(does, _)| does == "close")
        );
    }

    fn a_login_chosen_in_the_app_is_typed_into_the_window_the_person_goes_to() {
        let desktop = FakeDesktop::with(&[(9, "Sign In", "org.example.Game")], true);
        let started = Started::locked_with(&[login("Game", "player", "typed where I went")]);
        started.unlock();
        started.running.open(false, false);
        let window = started.window();
        let action = |name: &str| window.lookup_action(name).unwrap();
        let choose = |name: &str| {
            let item = started
                .shell()
                .view()
                .items
                .iter()
                .find(|row| row.name == name)
                .map(|row| row.id.clone())
                .unwrap();
            started.shell().app().select(Some(&item));
            started.wait("the item to be shown", || {
                started
                    .shell()
                    .view()
                    .detail
                    .as_ref()
                    .is_some_and(|detail| detail.id == item)
            });
        };
        choose("Game");
        assert!(
            !action("type-into-app").is_enabled(),
            "not offered where the desktop does not allow it"
        );

        started.types_on(&desktop);
        // The app listens for the shortcut that the core has, where the desktop lets it.
        let app = started.shell().app();
        assert_eq!(*desktop.listened.borrow(), [app.typing_shortcut()]);
        choose("Game");
        started.wait("typing to be offered", || {
            action("type-into-app").is_enabled()
        });

        // The app gets out of the way, and the first window the person goes to is the one.
        desktop.go_to(None);
        action("type-into-app").activate(None);
        started.wait("the app to step aside", || !window.is_visible());
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Target));
        assert!(!shows("typing.fields"));
        desktop.go_to(Some(9));
        started.wait("the login's fields", || shows("typing.field.0"));
        assert_eq!(started.typing_at(), Some(nw_core::TypingStage::Fields));
        assert_eq!(
            look::<gtk::Label>("typing.into").unwrap().label(),
            "Sign In"
        );

        // Each field has a shortcut of its own while the fields are shown, which types it
        // without the keyboard ever leaving the window.
        let listened = desktop.listened.borrow().clone();
        assert_eq!(listened.len(), 3, "{listened:?}");
        assert_eq!(listened[1], app.typing_field_shortcut(0).unwrap());
        desktop.press(2);
        started.wait("the password to be typed", || {
            !desktop.typed.borrow().is_empty()
        });
        assert_eq!(
            *desktop.typed.borrow(),
            [(Some(9), "typed where I went".to_owned())]
        );
        // The shortcut pressed again in that window puts the fields away.
        desktop.press(0);
        started.wait("the request to be over", || started.typing_at().is_none());
        assert_eq!(*desktop.listened.borrow(), [app.typing_shortcut()]);

        // Coming back to the app instead of going to a window calls it off.
        started.running.show_window();
        choose("Game");
        desktop.go_to(None);
        action("type-into-app").activate(None);
        started.wait("the app to step aside", || !window.is_visible());
        started.running.show_window();
        started.wait("the request to be over", || started.typing_at().is_none());
        assert!(window.is_visible());

        // Preferences has the settings for it, and the shortcut the app listens for.
        started.running.window().open_settings();
        started.wait("Preferences", || {
            look::<adw::SwitchRow>("settings.Autotype").is_some()
        });
        let page = look::<adw::SwitchRow>("settings.Autotype")
            .and_then(|row| row.ancestor(adw::PreferencesPage::static_type()))
            .and_downcast::<adw::PreferencesPage>()
            .unwrap();
        assert_eq!(page.title(), "Auto-Type");
        let dialog: adw::PreferencesDialog = look("settings").unwrap();
        dialog.set_visible_page_name("auto-type");
        if let Some(folder) = env::var_os("NW_RENDER_DIR") {
            save_picture(
                &started.window(),
                &Path::new(&folder).join("preferences-auto-type.png"),
            );
        }
        assert!(
            look::<adw::SwitchRow>("settings.Autotype")
                .unwrap()
                .is_active()
        );
        assert_eq!(
            look::<adw::ActionRow>("settings.typingShortcut")
                .unwrap()
                .subtitle()
                .unwrap(),
            "Ctrl+Alt+B"
        );
        assert!(look::<adw::ActionRow>("settings.typeCommand").is_none());
        app.set_typing_shortcut(nw_core::Shortcut::parse("meta+shift+k").unwrap());
        started.wait("the new shortcut to be listened for", || {
            *desktop.listened.borrow() == [nw_core::Shortcut::parse("meta+shift+k").unwrap()]
        });
        assert_eq!(
            look::<adw::ActionRow>("settings.typingShortcut")
                .unwrap()
                .subtitle()
                .unwrap(),
            "Shift+Super+K"
        );
        close_dialog("settings");

        // On a desktop that lets no app listen for a shortcut, Preferences gives the command
        // to bind a key to in its place.
        let quiet = FakeDesktop::with(&[], false);
        started.running.set_desktop(Some(quiet.clone()));
        assert!(quiet.listened.borrow().is_empty());
        started.running.window().open_settings();
        started.wait("Preferences", || {
            look::<adw::ActionRow>("settings.typeCommand").is_some()
        });
        let command = look::<adw::ActionRow>("settings.typeCommand")
            .unwrap()
            .subtitle()
            .unwrap();
        assert!(command.ends_with(" --type"), "{command}");
        assert!(look::<adw::ActionRow>("settings.typingShortcut").is_none());
    }

    fn an_offered_code_is_typed_into_the_browser_where_the_app_can_type() {
        let notes = FakeNotifications::start();
        let desktop = FakeDesktop::with(&[(5, "Sign in — Mozilla Firefox", "firefox")], true);
        let mut keyed = login("Two Steps", "someone", "password");
        keyed.totp = Some("JBSWY3DPEHPK3PXP".to_owned());
        keyed.uris = vec![UriInput::from("https://example.com/login")];
        let started = Started::locked_with(&[keyed]);
        started.types_on(&desktop);
        started.allow_the_browser();
        let app = started.shell().app();
        let item = || {
            let view = started.shell().view();
            view.items
                .iter()
                .find(|row| row.name == "Two Steps")
                .unwrap()
                .id
                .clone()
        };
        let current = |offer: u64| app.offered_code(offer).unwrap().code;

        // With Auto-Type on, the notification offers to type the code as well as to copy it.
        desktop.go_to(Some(5));
        started.fill_without_a_code(item());
        let offer = started.shell().view().code.clone().unwrap();
        assert!(offer.types);
        started.wait("the notification", || {
            notes.up("Verification code for Two Steps").is_some()
        });
        let noted = notes.up("Verification code for Two Steps").unwrap();
        let said: Vec<&str> = noted
            .buttons
            .iter()
            .skip(1)
            .map(|(_, said)| said.as_str())
            .collect();
        assert_eq!(said, ["Copy Code", "Type Code"]);
        let code = current(offer.offer);
        notes.press(&noted, "Type Code");
        started.wait("the code to be typed", || {
            !desktop.typed.borrow().is_empty()
        });
        assert_eq!(*desktop.typed.borrow(), [(Some(5), code)]);
        started.wait("the offer to be over", || {
            started.shell().view().code.is_none()
        });

        // While a code is offered it has shortcuts of its own, beside the one that starts
        // Auto-Type, and they go with the offer.
        started.fill_without_a_code(item());
        let offer = started.shell().view().code.clone().unwrap();
        let to_type = app.code_shortcut(nw_core::CodeUse::Type).unwrap();
        started.wait("the code's shortcuts to be listened for", || {
            desktop.listened.borrow().contains(&to_type)
        });
        let place = desktop
            .listened
            .borrow()
            .iter()
            .position(|shortcut| *shortcut == to_type)
            .unwrap();
        // Nothing is typed into one of the app's own windows.
        desktop.go_to(None);
        desktop.press(place);
        assert_eq!(desktop.typed.borrow().len(), 1);
        assert!(
            started.shell().view().code.is_some(),
            "the offer still stands"
        );
        desktop.go_to(Some(5));
        let code = current(offer.offer);
        desktop.press(place);
        started.wait("the code to be typed", || desktop.typed.borrow().len() == 2);
        assert_eq!(desktop.typed.borrow()[1], (Some(5), code));
        started.wait("the code's shortcuts to go", || {
            *desktop.listened.borrow() == [app.typing_shortcut()]
        });
    }

    // ---------------------------------------------------------------------------------------
    // Auto-Type on real display servers
    // ---------------------------------------------------------------------------------------

    /// A text with what layouts differ in, what needs a modifier on most of them, what is on
    /// none of them, and the two keys that are not characters.
    const TYPED: &str = "Tr0ub4dor&3 zy/Z?~ äé€😀\tq\n";

    /// Whether the programs the tests of a display server need are there. Without them the
    /// test is skipped, unless the tests were told that they have to run.
    fn installed(programs: &[&str]) -> bool {
        let missing: Vec<&&str> = programs
            .iter()
            .filter(|program| {
                !env::var_os("PATH").is_some_and(|path| {
                    env::split_paths(&path).any(|folder| folder.join(program).is_file())
                })
            })
            .collect();
        if missing.is_empty() {
            return true;
        }
        assert!(
            env::var_os("NW_TEST_REQUIRE_DISPLAY_SERVERS").is_none(),
            "{missing:?} are needed to test against a display server and are not installed"
        );
        println!("skipped: {missing:?} are not installed");
        false
    }

    /// A program that reports the keys its window is sent, and what it has reported so far.
    struct Listener {
        program: Child,
        said: std::sync::Arc<Mutex<String>>,
    }

    impl Listener {
        /// Starts `program`, which reports to its standard output. It is made to report line
        /// by line: left to itself, a program holds back what it writes to anything but a
        /// terminal until there is a good deal of it.
        fn start(program: &str, set_up: impl FnOnce(&mut Command)) -> Self {
            let mut command = Command::new("stdbuf");
            command.args(["--output=L", program]);
            set_up(&mut command);
            let mut program = command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let said = std::sync::Arc::new(Mutex::new(String::new()));
            let mut output = BufReader::new(program.stdout.take().unwrap());
            let heard = said.clone();
            std::thread::spawn(move || {
                // A report may hold what a key made in an encoding that is not this
                // program's, so the lines are taken as bytes.
                let mut line = Vec::new();
                while output
                    .read_until(b'\n', &mut line)
                    .is_ok_and(|read| read > 0)
                {
                    heard
                        .lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&line));
                    line.clear();
                }
            });
            Self { program, said }
        }

        /// The characters of the keys pressed in the window, read from each report of a
        /// press by the number of the symbol in it, which follows `before`.
        fn typed(&self, press: &str, before: &str, radix: u32) -> String {
            let said = self.said.lock().unwrap();
            let mut typed = String::new();
            for report in said.split(press).skip(1) {
                let Some(symbol) = report.split(before).nth(1).and_then(|rest| {
                    let digits: String = rest
                        .chars()
                        .take_while(|digit| digit.is_digit(radix))
                        .collect();
                    u32::from_str_radix(&digits, radix).ok()
                }) else {
                    continue;
                };
                typed.extend(match symbol {
                    0xff09 => Some('\t'),
                    0xff0d => Some('\n'),
                    // The other keys that are not characters, such as a Control key that a
                    // test holds for a shortcut, type nothing.
                    0xff00..=0xffff => None,
                    0x0100_0000.. => char::from_u32(symbol - 0x0100_0000),
                    plain => char::from_u32(plain),
                });
            }
            typed
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            stop(&mut self.program);
        }
    }

    /// Waits for what `arrived` gives to be `text`, and says what there was instead if it
    /// never is.
    fn until_typed(text: &str, arrived: impl Fn() -> String) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while arrived() != text {
            assert!(
                Instant::now() < deadline,
                "{text:?} was typed and {:?} arrived",
                arrived()
            );
            turn();
        }
    }

    /// Runs the main loop until `done`, for at most `seconds`.
    fn until(what: &str, seconds: u64, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            turn();
        }
    }

    /// Hands the keyboard to `window` and waits for it to be there.
    fn hand_keyboard_to(desktop: &Rc<dyn Desktop>, window: u64) {
        let handed: Rc<std::cell::Cell<Option<bool>>> = Rc::default();
        nw_linux::typing::hand_back(desktop, window, {
            let handed = handed.clone();
            move |has| handed.set(Some(has))
        });
        until("the keyboard to be handed over", 10, || {
            handed.get().is_some()
        });
        assert_eq!(
            handed.get(),
            Some(true),
            "window {window} took the keyboard"
        );
    }

    fn a_wayland_compositor_is_typed_into_on_a_keyboard_of_the_apps_own() {
        if !installed(&["sway", "wev"]) {
            return;
        }
        // A compositor that draws nowhere, with no keyboard of its own, in a folder of its own.
        let folder = tempfile::tempdir().unwrap();
        let configuration = folder.path().join("sway.conf");
        std::fs::write(&configuration, "xwayland disable\n").unwrap();
        let in_session = |command: &mut Command| {
            command
                .env("XDG_RUNTIME_DIR", folder.path())
                .env("WLR_BACKENDS", "headless")
                .env("WLR_RENDERER", "pixman")
                .env("WLR_LIBINPUT_NO_DEVICES", "1")
                .env_remove("DISPLAY")
                .env_remove("SWAYSOCK");
        };
        let mut compositor = Command::new("sway");
        compositor
            .arg("--config")
            .arg(&configuration)
            .env_remove("WAYLAND_DISPLAY")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        in_session(&mut compositor);
        let mut compositor = compositor.spawn().unwrap();
        let socket = folder.path().join("wayland-1");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let listener = || {
            Listener::start("wev", |command| {
                command.args(["-f", "wl_keyboard:key"]);
                command.env("WAYLAND_DISPLAY", "wayland-1");
                in_session(command);
            })
        };
        let typed = |listener: &Listener| listener.typed("(pressed)", "(", 10);
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            assert!(socket.exists(), "sway did not start");
            let first = listener();
            let wayland = nw_linux::typing::wayland::Wayland::connect(Some(&socket))
                .expect("sway offers what Auto-Type takes");
            let desktop: Rc<dyn Desktop> = wayland;
            let moves: Rc<std::cell::Cell<u32>> = Rc::default();
            desktop.on_focus(Rc::new({
                let moves = moves.clone();
                move || moves.set(moves.get() + 1)
            }));
            // The compositor says which window has the keyboard, by its title and its app.
            until("the first window to have the keyboard", 20, || {
                desktop.focused().is_some()
            });
            let one = desktop.focused().unwrap();
            assert_eq!(
                (one.title.as_str(), one.app.as_deref()),
                ("wev", Some("wev"))
            );
            assert!(
                moves.get() >= 1,
                "the keyboard going to a window was heard of"
            );

            // This compositor has no keyboard until the app brings its own, and a window
            // only listens for keys once it has seen one. So keys are typed until one is
            // reported, which a session with a keyboard attached has no need of.
            let deadline = Instant::now() + Duration::from_secs(20);
            while typed(&first).is_empty() {
                assert!(Instant::now() < deadline, "no key ever reached the window");
                desktop.type_text(" ").unwrap();
                let tried = Instant::now();
                while typed(&first).is_empty() && tried.elapsed() < Duration::from_millis(300) {
                    turn();
                }
            }
            settle();
            let before = typed(&first);

            // What is typed arrives as it is, character for character.
            desktop.type_text(TYPED).unwrap();
            until_typed(&format!("{before}{TYPED}"), || typed(&first));

            // Another window takes the keyboard when it opens, and the first is handed it
            // back before anything is typed, so nothing goes to the other one.
            let second = listener();
            until("the second window to have the keyboard", 20, || {
                desktop
                    .focused()
                    .is_some_and(|focused| focused.id != one.id)
            });
            let two = desktop.focused().unwrap();
            hand_keyboard_to(&desktop, one.id);
            desktop.type_text("back").unwrap();
            until_typed(&format!("{before}{TYPED}back"), || typed(&first));
            assert_eq!(typed(&second), "");
            hand_keyboard_to(&desktop, two.id);
            desktop.type_text("there").unwrap();
            until_typed("there", || typed(&second));
            assert_eq!(typed(&first), format!("{before}{TYPED}back"));

            // A window that is closed has the keyboard no more.
            drop(second);
            until("the closed window to be gone", 20, || {
                desktop.focused().is_none_or(|focused| focused.id != two.id)
            });
        }));
        stop(&mut compositor);
        if let Err(failed) = outcome {
            std::panic::resume_unwind(failed);
        }
    }

    /// A secret as someone copies it: with characters that take more than a byte.
    const COPIED: &str = "s3cret zy/Z?~ äé€";
    /// The type by which clipboard managers know a secret, and what they read under it.
    const MARK: &str = "x-kde-passwordManagerHint";

    /// What a program writes that asks what is on a clipboard. It is this program that
    /// answers it, so the main loop turns for as long as the other one runs.
    fn answered(asking: &mut Command) -> Vec<u8> {
        use std::io::Read as _;
        let asking = RefCell::new(
            asking
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        until(
            "a program that asked the clipboard to be answered",
            20,
            || asking.borrow_mut().try_wait().unwrap().is_some(),
        );
        let mut said = Vec::new();
        let mut output = asking.borrow_mut().stdout.take().unwrap();
        output.read_to_end(&mut said).unwrap();
        said
    }

    fn a_secret_on_a_wayland_clipboard_says_that_it_is_one() {
        use nw_linux::clipboard::Marked;
        if !installed(&["sway", "wl-paste", "wl-copy"]) {
            return;
        }
        // A compositor that draws nowhere, in a folder of its own.
        let folder = tempfile::tempdir().unwrap();
        let configuration = folder.path().join("sway.conf");
        std::fs::write(&configuration, "xwayland disable\n").unwrap();
        let in_session = |command: &mut Command| {
            command
                .env("XDG_RUNTIME_DIR", folder.path())
                .env("WLR_BACKENDS", "headless")
                .env("WLR_RENDERER", "pixman")
                .env("WLR_LIBINPUT_NO_DEVICES", "1")
                .env_remove("DISPLAY")
                .env_remove("SWAYSOCK");
        };
        let mut compositor = Command::new("sway");
        compositor
            .arg("--config")
            .arg(&configuration)
            .env_remove("WAYLAND_DISPLAY")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        in_session(&mut compositor);
        let mut compositor = compositor.spawn().unwrap();
        let socket = folder.path().join("wayland-1");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        // Another program in that session, as a clipboard manager is one.
        let other = |program: &str, arguments: &[&str]| {
            let mut command = Command::new(program);
            command.args(arguments).env("WAYLAND_DISPLAY", "wayland-1");
            in_session(&mut command);
            command
        };
        let pasted = |arguments: &[&str]| answered(&mut other("wl-paste", arguments));
        let mut copying: Option<Child> = None;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            assert!(socket.exists(), "sway did not start");
            let clipboard: Rc<dyn Marked> =
                nw_linux::clipboard::wayland::Wayland::connect(Some(&socket))
                    .expect("sway lets an app put things on the clipboard");
            assert!(clipboard.hold(COPIED));
            let kinds = String::from_utf8(pasted(&["--list-types"])).unwrap();
            for kind in [
                MARK,
                "text/plain;charset=utf-8",
                "text/plain",
                "UTF8_STRING",
            ] {
                assert!(kinds.lines().any(|offered| offered == kind), "{kinds}");
            }
            // What a clipboard manager goes by is what the mark says, not that it is there.
            assert_eq!(pasted(&["--no-newline", "--type", MARK]), b"secret");
            assert_eq!(pasted(&["--no-newline"]), COPIED.as_bytes());
            assert_eq!(
                pasted(&["--no-newline", "--type", "UTF8_STRING"]),
                COPIED.as_bytes()
            );
            assert!(clipboard.holds());

            // What is copied elsewhere since is not this app's to take off.
            let elsewhere = other("wl-copy", &["--foreground", "copied elsewhere"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            copying = Some(elsewhere);
            until("the secret to be replaced", 20, || !clipboard.holds());
            clipboard.release();
            settle();
            assert_eq!(pasted(&["--no-newline"]), b"copied elsewhere");

            // A secret that is still there is.
            assert!(clipboard.hold(COPIED));
            assert_eq!(pasted(&["--no-newline"]), COPIED.as_bytes());
            clipboard.release();
            assert!(!clipboard.holds());
            assert_eq!(pasted(&["--no-newline"]), b"");
        }));
        if let Some(mut copying) = copying {
            stop(&mut copying);
        }
        stop(&mut compositor);
        if let Err(failed) = outcome {
            std::panic::resume_unwind(failed);
        }
    }

    fn a_secret_on_an_x_clipboard_says_that_it_is_one() {
        use nw_linux::clipboard::Marked;
        if !installed(&["Xvfb", "xclip"]) {
            return;
        }
        let number = 1000 + std::process::id() % 700;
        let display = format!(":{number}");
        let mut server = Command::new("Xvfb")
            .args([
                display.as_str(),
                "-screen",
                "0",
                "800x600x24",
                "-nolisten",
                "tcp",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let socket = PathBuf::from(format!("/tmp/.X11-unix/X{number}"));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        // Another program on that server, as a clipboard manager is one.
        let other = |arguments: &[&str]| {
            let mut command = Command::new("xclip");
            command
                .args(["-display", &display, "-selection", "clipboard"])
                .args(arguments);
            command
        };
        let pasted = |kind: &str| answered(&mut other(&["-out", "-target", kind]));
        let mut copying: Option<Child> = None;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            use std::io::Write as _;
            assert!(socket.exists(), "Xvfb did not start");
            let clipboard: Rc<dyn Marked> = nw_linux::clipboard::x11::X11::connect(Some(&display))
                .expect("an X server has a clipboard");
            assert!(clipboard.hold(COPIED));
            let kinds = String::from_utf8(pasted("TARGETS")).unwrap();
            for kind in [MARK, "UTF8_STRING", "text/plain;charset=utf-8", "STRING"] {
                assert!(kinds.lines().any(|offered| offered == kind), "{kinds}");
            }
            // What a clipboard manager goes by is what the mark says, not that it is there.
            assert_eq!(pasted(MARK), b"secret");
            assert_eq!(pasted("UTF8_STRING"), COPIED.as_bytes());
            assert_eq!(pasted("text/plain;charset=utf-8"), COPIED.as_bytes());
            // The oldest type has no euro sign.
            assert_eq!(pasted("STRING"), b"s3cret zy/Z?~ \xe4\xe9?");
            assert_eq!(pasted("image/png"), b"", "a type there is none of");
            assert!(clipboard.holds());

            // What is copied elsewhere since is not this app's to take off.
            let mut elsewhere = other(&["-in", "-quiet", "-target", "UTF8_STRING"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut typed = elsewhere.stdin.take().unwrap();
            typed.write_all(b"copied elsewhere").unwrap();
            drop(typed);
            copying = Some(elsewhere);
            until("the secret to be replaced", 20, || !clipboard.holds());
            clipboard.release();
            settle();
            assert_eq!(pasted("UTF8_STRING"), b"copied elsewhere");

            // A secret that is still there is.
            assert!(clipboard.hold(COPIED));
            assert_eq!(pasted("UTF8_STRING"), COPIED.as_bytes());
            clipboard.release();
            assert!(!clipboard.holds());
            assert_eq!(pasted("UTF8_STRING"), b"");
        }));
        if let Some(mut copying) = copying {
            stop(&mut copying);
        }
        stop(&mut server);
        if let Err(failed) = outcome {
            std::panic::resume_unwind(failed);
        }
    }

    /// Presses the keys that make `symbols` together on the X server, and lets go of them.
    fn press_together(server: &x11rb::rust_connection::RustConnection, symbols: &[u32]) {
        use x11rb::{
            connection::Connection as _,
            protocol::{xproto::ConnectionExt as _, xtest::ConnectionExt as _},
        };
        let setup = server.setup();
        let (first, last) = (setup.min_keycode, setup.max_keycode);
        let layout = server
            .get_keyboard_mapping(first, last - first + 1)
            .unwrap()
            .reply()
            .unwrap();
        let keys: Vec<u8> = symbols
            .iter()
            .map(|symbol| {
                layout
                    .keysyms
                    .chunks(usize::from(layout.keysyms_per_keycode))
                    .zip(first..=last)
                    .find(|(means, _)| means.first() == Some(symbol))
                    .map(|(_, key)| key)
                    .unwrap_or_else(|| panic!("no key makes {symbol:#x}"))
            })
            .collect();
        let root = setup.roots[0].root;
        for key in &keys {
            server.xtest_fake_input(2, *key, 0, root, 0, 0, 0).unwrap();
        }
        for key in keys.iter().rev() {
            server.xtest_fake_input(3, *key, 0, root, 0, 0, 0).unwrap();
        }
        server.flush().unwrap();
    }

    fn an_x_server_is_typed_into_on_keys_the_layout_leaves_unused() {
        if !installed(&["Xvfb", "xev", "openbox"]) {
            return;
        }
        let number = 200 + std::process::id() % 700;
        let display = format!(":{number}");
        let mut server = Command::new("Xvfb")
            .args([
                display.as_str(),
                "-screen",
                "0",
                "800x600x24",
                "-nolisten",
                "tcp",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let socket = PathBuf::from(format!("/tmp/.X11-unix/X{number}"));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let listener = || {
            Listener::start("xev", |command| {
                command.args(["-display", &display, "-event", "keyboard"]);
            })
        };
        let typed = |listener: &Listener| listener.typed("KeyPress event", "(keysym 0x", 16);
        let mut manager: Option<Child> = None;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            use x11rb::{
                connection::Connection as _,
                protocol::xproto::{ConnectionExt as _, MapState},
            };
            assert!(socket.exists(), "Xvfb did not start");
            let x11 = nw_linux::typing::x11::X11::connect(Some(&display))
                .expect("the server presses keys for an app");
            let desktop: Rc<dyn Desktop> = x11;
            let (looking, _) =
                x11rb::rust_connection::RustConnection::connect(Some(&display)).unwrap();
            let root = looking.setup().roots[0].root;
            // The windows there are, by what they are called.
            let windows = || -> Vec<(u32, String)> {
                let mut found = Vec::new();
                let mut left = vec![root];
                while let Some(window) = left.pop() {
                    let Ok(tree) = looking.query_tree(window).unwrap().reply() else {
                        continue;
                    };
                    for child in tree.children {
                        let name = looking
                            .get_property(false, child, 39u32, 0u32, 0, 256)
                            .unwrap()
                            .reply()
                            .map(|kept| String::from_utf8_lossy(&kept.value).into_owned())
                            .unwrap_or_default();
                        if !name.is_empty() {
                            found.push((child, name));
                        }
                        left.push(child);
                    }
                }
                found
            };
            // A window has its name before it is shown, and the server gives the keyboard to
            // no window that is not.
            let shown = |window: u32| {
                looking
                    .get_window_attributes(window)
                    .unwrap()
                    .reply()
                    .is_ok_and(|window| window.map_state == MapState::VIEWABLE)
            };
            let tester = |nth: usize| {
                let mut testers: Vec<u32> = windows()
                    .into_iter()
                    .filter(|(window, name)| name == "Event Tester" && shown(*window))
                    .map(|(window, _)| window)
                    .collect();
                testers.sort_unstable();
                testers.get(nth).copied()
            };

            // With no window manager, the server itself is asked who has the keyboard and
            // is told who gets it.
            let first = listener();
            until("the first window", 20, || tester(0).is_some());
            let one = u64::from(tester(0).unwrap());
            hand_keyboard_to(&desktop, one);
            let focused = desktop.focused().unwrap();
            assert_eq!(focused.title, "Event Tester");
            desktop.type_text(TYPED).unwrap();
            until_typed(TYPED, || typed(&first));
            // The keys that were borrowed mean nothing again.
            let setup = looking.setup();
            let layout = looking
                .get_keyboard_mapping(setup.min_keycode, setup.max_keycode - setup.min_keycode + 1)
                .unwrap()
                .reply()
                .unwrap();
            assert!(
                !layout.keysyms.contains(&0x0101_f600),
                "a key was left meaning what was typed"
            );

            // With a window manager, it is the one that is asked for the keyboard to go to a
            // window, and the one that says where the keyboard is.
            manager = Some(
                Command::new("openbox")
                    .env("DISPLAY", &display)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let managing = looking
                .intern_atom(false, b"_NET_SUPPORTING_WM_CHECK")
                .unwrap()
                .reply()
                .unwrap()
                .atom;
            until("the window manager to start", 20, || {
                looking
                    .get_property(false, root, managing, 0u32, 0, 1)
                    .unwrap()
                    .reply()
                    .is_ok_and(|kept| !kept.value.is_empty())
            });
            let second = listener();
            until("the second window", 20, || tester(1).is_some());
            let two = u64::from(tester(1).unwrap());
            hand_keyboard_to(&desktop, two);
            let focused = desktop.focused().unwrap();
            assert_eq!((focused.id, focused.title.as_str()), (two, "Event Tester"));
            desktop.type_text("there").unwrap();
            until_typed("there", || typed(&second));
            // The window manager gives a new window the keyboard by itself, which may be over
            // before anyone listens for it. So the move that is listened for is the one back,
            // which only happens when it is asked for here.
            settle();
            let moves: Rc<std::cell::Cell<u32>> = Rc::default();
            desktop.on_focus(Rc::new({
                let moves = moves.clone();
                move || moves.set(moves.get() + 1)
            }));
            hand_keyboard_to(&desktop, one);
            until("word of the keyboard having gone elsewhere", 20, || {
                moves.get() > 0
            });
            desktop.type_text("back").unwrap();
            until_typed(&format!("{TYPED}back"), || typed(&first));
            assert_eq!(typed(&second), "there");

            // The shortcut is heard wherever it is pressed, with a lock on or not, and held
            // keys are let go of before anything is typed.
            let pressed: Rc<RefCell<Vec<usize>>> = Rc::default();
            let listening = desktop.listen(
                &[
                    nw_core::Shortcut::USUAL,
                    nw_core::Shortcut::USUAL.for_field(0).unwrap(),
                ],
                Rc::new({
                    let pressed = pressed.clone();
                    move |place| pressed.borrow_mut().push(place)
                }),
            );
            assert!(listening && desktop.hears_shortcuts());
            const CONTROL: u32 = 0xffe3;
            const ALT: u32 = 0xffe9;
            press_together(&looking, &[CONTROL, ALT, u32::from(b'b')]);
            until("the shortcut to be heard", 20, || {
                !pressed.borrow().is_empty()
            });
            press_together(&looking, &[CONTROL, ALT, u32::from(b'1')]);
            until("the field's shortcut to be heard", 20, || {
                pressed.borrow().len() == 2
            });
            assert_eq!(*pressed.borrow(), [0, 1]);
            assert_eq!(
                (typed(&first), typed(&second)),
                (format!("{TYPED}back"), "there".to_owned()),
                "a shortcut is not typed into a window"
            );
            desktop.listen(&[], Rc::new(|_| {}));
            press_together(&looking, &[CONTROL, ALT, u32::from(b'b')]);
            settle();
            assert_eq!(pressed.borrow().len(), 2, "no longer listened for");
        }));
        if let Some(mut manager) = manager {
            stop(&mut manager);
        }
        stop(&mut server);
        if let Err(failed) = outcome {
            std::panic::resume_unwind(failed);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The tests against a server
    // ---------------------------------------------------------------------------------------

    /// Runs one of the test kit's requests to the server to its end.
    fn now<Done>(request: impl Future<Output = Done>) -> Done {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(request)
    }

    /// A new account on the test server.
    fn registered() -> TestAccount {
        now(TestAccount::register(
            &nw_testkit::server().unwrap(),
            TestKdf::Pbkdf2,
        ))
    }

    impl Opened {
        /// Types `account`'s address and password into the login form and submits it.
        fn submit_login(&self, account: &TestAccount, password: &str) {
            self.find::<adw::EntryRow>("login.server")
                .set_text(&account.server);
            self.find::<adw::EntryRow>("login.email")
                .set_text(&account.email);
            self.find::<adw::PasswordEntryRow>("login.password")
                .set_text(password);
            self.click("login.submit");
        }

        /// A new profile logged in to `account` through the login form.
        fn logged_in(account: &TestAccount) -> Self {
            let opened = Self::empty();
            opened.submit_login(account, &account.password);
            // An empty vault shows no list, so the search field is what says the vault is open.
            opened.wait("the vault to open", || opened.shows("vault.search"));
            opened.idle();
            opened
        }

        /// Waits until the core has nothing in progress.
        fn idle(&self) {
            self.wait("the core to finish", || {
                self.shell.view().activity == nw_core::Activity::Idle
            });
        }

        /// Shows the place with `scope` in the list, the way a click in the sidebar does.
        fn go_to(&self, scope: &nw_core::Scope) {
            let place = self
                .shell
                .view()
                .places
                .iter()
                .position(|place| place.scope == *scope)
                .unwrap_or_else(|| panic!("the sidebar has no {scope:?}"));
            let places: gtk::ListBox = self.find("vault.places");
            places.select_row(places.row_at_index(place as i32).as_ref());
            self.wait("the place to be shown", || {
                self.shell.view().scope == *scope
            });
        }

        /// Where the draft has its first field of `role`.
        fn draft_field(&self, role: nw_core::FieldRole) -> usize {
            self.shell
                .app()
                .draft()
                .expect("an editor is open")
                .fields
                .iter()
                .position(|field| field.role == role)
                .unwrap_or_else(|| panic!("the draft has no {role:?}"))
        }

        /// Saves the draft and waits for the server to have taken it.
        fn save(&self) {
            // What was typed reaches the core at once; that the draft can now be saved comes
            // back with the next view.
            self.wait("the draft to be ready to save", || self.can("save"));
            self.act("save");
            self.wait("the draft to be saved", || {
                let view = self.shell.view();
                assert!(view.problem.is_none(), "{:?}", view.problem);
                view.editing.is_none() && view.activity == nw_core::Activity::Idle
            });
        }

        /// Answers the question the core asks before it does something that cannot be undone.
        fn confirm(&self) {
            self.wait("the question", || self.shows("ask.confirm"));
            self.answer("ask.confirm", "confirm");
            self.wait("the answer to be taken", || {
                self.shell.view().confirm.is_none()
            });
            self.idle();
        }

        /// The text on the clipboard, which this app put there.
        fn copied(&self) -> String {
            copied_text().unwrap_or_default()
        }
    }

    fn logging_in_through_the_form_opens_the_vault_on_the_server() {
        let account = registered();
        now(account.create_login(&LoginSpec {
            name: "From the Server",
            username: Some("someone"),
            password: Some("kept on the server"),
            uris: &["https://example.com"],
            ..LoginSpec::default()
        }));
        let opened = Opened::empty();

        // A wrong password is the server's to refuse, and the form says so.
        opened.submit_login(&account, "not the password");
        opened.wait("the login to be refused", || opened.shows("login.problem"));
        assert_eq!(
            opened.find::<gtk::Label>("login.problem").label(),
            "Incorrect email address or master password."
        );
        assert_eq!(opened.shell.view().screen, Screen::LoggedOut);

        opened.submit_login(&account, &account.password);
        // An empty vault shows no list, so the search field is what says the vault is open.
        opened.wait("the vault to open", || opened.shows("vault.search"));
        opened.idle();
        assert_eq!(opened.listed(), ["From the Server"]);
        assert_eq!(
            opened
                .find::<adw::PasswordEntryRow>("login.password")
                .text(),
            "",
            "the password does not stay in the form"
        );
        opened.choose("From the Server");
        opened.click("item.field.1.reveal");
        assert_eq!(opened.field(1).1, "kept on the server");
        opened.picture("live-item");

        // What changes on the server shows up after a sync.
        now(account.create_login(&LoginSpec {
            name: "Added Elsewhere",
            ..LoginSpec::default()
        }));
        opened.act("sync");
        opened.wait("the new item", || {
            opened.listed().contains(&"Added Elsewhere".to_owned())
        });

        // Locking and unlocking go through the lock screen; logging out goes back to the form.
        opened.act("lock");
        opened.wait("the lock screen", || opened.shows("unlock.password"));
        opened
            .find::<adw::PasswordEntryRow>("unlock.password")
            .set_text(&account.password);
        opened.click("unlock.submit");
        opened.wait("the vault to unlock", || opened.shows("vault.items"));
        opened.act("log-out");
        opened.confirm();
        opened.wait("the login form", || opened.shows("login.email"));
    }

    fn a_websites_icon_is_shown_when_it_arrives_in_the_square_every_item_has() {
        let account = registered();
        now(account.create_login(&LoginSpec {
            name: "With a Website",
            username: Some("someone"),
            uris: &["https://example.com"],
            ..LoginSpec::default()
        }));
        now(account.create_login(&LoginSpec {
            name: "Without One",
            ..LoginSpec::default()
        }));
        let opened = Opened::logged_in(&account);
        opened.wait("the items", || opened.listed().len() == 2);
        // Drawing an item's row is what asks the server for its website's icon, and the
        // server takes its time over a website it has to ask in turn. The row shows the icon
        // when it arrives, with nothing done to the list meanwhile.
        let shows_a_picture = |icon: &gtk::Image| icon.storage_type() == gtk::ImageType::Paintable;
        let deadline = Instant::now() + Duration::from_secs(90);
        while !opened
            .icon_in_list("With a Website")
            .is_some_and(|(_, icon)| shows_a_picture(&icon))
        {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the website's icon in the list"
            );
            turn();
        }
        // It is in the same square as the symbol of an item that has no website: one cut
        // to the square's rounded corners, which the icon fills and the symbol does not.
        // The row that was drawn again takes a frame to be given its place.
        let squares = || {
            opened
                .icon_in_list("With a Website")
                .zip(opened.icon_in_list("Without One"))
        };
        opened.wait("the rows to be laid out", || {
            squares().is_some_and(|((with, _), (without, _))| {
                [with, without]
                    .iter()
                    .all(|square| (square.width(), square.height()) == (32, 32))
            })
        });
        opened.picture("live-website-icon");
        let ((with, picture), (without, symbol)) = squares().unwrap();
        assert!(shows_a_picture(&picture));
        assert_eq!(symbol.storage_type(), gtk::ImageType::IconName);
        for square in [&with, &without] {
            assert!(square.has_css_class("item-icon"));
            assert_eq!(square.overflow(), gtk::Overflow::Hidden);
        }
        assert_eq!((picture.pixel_size(), symbol.pixel_size()), (32, 16));

        // Above the item it is the same, larger.
        opened.choose("With a Website");
        opened.wait("the item", || opened.shows("item.icon"));
        let above: adw::Bin = opened.find("item.icon");
        opened.wait("the item's icon to be laid out", || {
            (above.width(), above.height()) == (48, 48)
        });
        let picture = above.child().and_downcast::<gtk::Image>().unwrap();
        assert!(shows_a_picture(&picture));
        assert!(above.has_css_class("item-icon"));
        assert_eq!(above.overflow(), gtk::Overflow::Hidden);
        assert_eq!(picture.pixel_size(), 48);
        opened.picture("live-website-icon-above");
    }

    fn an_item_is_created_changed_trashed_restored_and_deleted_on_the_server() {
        let account = registered();
        let opened = Opened::logged_in(&account);
        assert!(opened.listed().is_empty());

        // Created in the editor, from the core's draft for a login.
        opened
            .main
            .window
            .lookup_action("new-item")
            .unwrap()
            .activate(Some(&"login".to_variant()));
        opened.wait("the editor", || opened.shows("editor.name"));
        opened
            .find::<adw::EntryRow>("editor.name")
            .set_text("Made Here");
        let username = opened.draft_field(nw_core::FieldRole::Username);
        opened
            .find::<adw::EntryRow>(&format!("editor.field.{username}"))
            .set_text("someone@example.com");
        let password = opened.draft_field(nw_core::FieldRole::Password);
        opened
            .find::<adw::PasswordEntryRow>(&format!("editor.field.{password}"))
            .set_text("typed in the editor");
        opened.picture("live-editor");
        opened.save();
        assert_eq!(opened.listed(), ["Made Here"]);
        let made = opened
            .shell
            .view()
            .detail
            .clone()
            .expect("the new item is selected");
        assert_eq!(made.name, "Made Here");
        // The server has it, as the test kit sees for itself.
        assert!(now(account.item(&made.id))["deletedDate"].is_null());
        opened.click("item.field.1.reveal");
        assert_eq!(opened.field(1).1, "typed in the editor");

        // Changed in the editor.
        opened.act("edit");
        opened.wait("the editor", || opened.shows("editor.name"));
        opened
            .find::<adw::EntryRow>("editor.name")
            .set_text("Made Here, Renamed");
        let password = opened.draft_field(nw_core::FieldRole::Password);
        opened
            .find::<adw::PasswordEntryRow>(&format!("editor.field.{password}"))
            .set_text("typed later");
        opened.save();
        assert_eq!(opened.listed(), ["Made Here, Renamed"]);
        // The password it had before is kept with it, and is shown and copied the way the
        // current one is.
        opened.wait("the earlier password", || {
            opened.look::<adw::ExpanderRow>("item.history").is_some()
        });
        let history: adw::ExpanderRow = opened.find("item.history");
        assert_eq!(history.subtitle(), "1 earlier password");
        history.set_expanded(true);
        settle();
        let earlier: adw::ActionRow = opened.find("item.history.0");
        assert!(!said(&earlier).1.contains("typed"));
        opened.click("item.history.0.reveal");
        assert_eq!(said(&earlier).1, "typed in the editor");
        opened.picture("live-password-history");
        opened.click("item.history.0.copy");
        assert_eq!(opened.copied(), "typed in the editor");
        opened.shell.clipboard.clear();
        opened.click("item.history.0.reveal");
        assert!(!said(&earlier).1.contains("typed"));

        // A favorite, and not one again.
        opened.act("favorite");
        opened.wait("the favorite", || {
            opened
                .shell
                .view()
                .detail
                .as_ref()
                .is_some_and(|detail| detail.favorite)
        });
        opened.idle();
        opened.go_to(&nw_core::Scope::Favorites);
        assert_eq!(opened.listed(), ["Made Here, Renamed"]);
        opened.go_to(&nw_core::Scope::All);

        // To the trash, back out of it, and then gone for good, which is asked about.
        opened.choose("Made Here, Renamed");
        opened.act("trash");
        opened.wait("the item to leave the list", || opened.listed().is_empty());
        opened.idle();
        assert!(!now(account.item(&made.id))["deletedDate"].is_null());
        opened.go_to(&nw_core::Scope::Trash);
        assert_eq!(opened.listed(), ["Made Here, Renamed"]);
        opened.choose("Made Here, Renamed");
        assert!(!opened.can("edit"), "nothing in the trash is edited");
        opened.picture("live-trash");
        opened.act("restore");
        opened.wait("the item to leave the trash", || opened.listed().is_empty());
        opened.idle();
        opened.go_to(&nw_core::Scope::All);
        assert_eq!(opened.listed(), ["Made Here, Renamed"]);

        opened.choose("Made Here, Renamed");
        opened.act("trash");
        opened.wait("the item to leave the list", || opened.listed().is_empty());
        opened.idle();
        opened.go_to(&nw_core::Scope::Trash);
        opened.choose("Made Here, Renamed");
        opened.act("delete");
        opened.confirm();
        opened.wait("the trash to be empty", || opened.listed().is_empty());
    }

    fn a_folder_is_created_renamed_and_deleted_on_the_server() {
        let account = registered();
        let opened = Opened::logged_in(&account);
        let folders = || -> Vec<String> {
            opened
                .shell
                .view()
                .places
                .iter()
                .filter_map(|place| match &place.scope {
                    nw_core::Scope::Folder(name) => Some(name.clone()),
                    _ => None,
                })
                .collect()
        };
        let name_it = |name: &str| {
            opened.wait("the question for a name", || {
                opened.shows("ask.folder.name")
            });
            opened.find::<gtk::Entry>("ask.folder.name").set_text(name);
            opened.answer("ask.folder", "name");
        };
        assert!(!opened.can("rename-folder"), "no folder is shown yet");

        opened.act("new-folder");
        opened.picture("live-new-folder");
        name_it("Work");
        opened.wait("the folder", || folders() == ["Work"]);
        opened.idle();

        opened.go_to(&nw_core::Scope::Folder("Work".into()));
        opened.act("rename-folder");
        opened.wait("the question for a name", || {
            opened.shows("ask.folder.name")
        });
        assert_eq!(opened.find::<gtk::Entry>("ask.folder.name").text(), "Work");
        name_it("Play");
        opened.wait("the other name", || folders() == ["Play"]);
        opened.idle();
        assert_eq!(
            opened.shell.view().scope,
            nw_core::Scope::Folder("Play".into()),
            "the renamed folder is still the one shown"
        );

        opened.act("delete-folder");
        opened.confirm();
        opened.wait("the folder to be gone", || folders().is_empty());
    }

    fn an_attachment_is_shown_and_removed_on_the_server() {
        let account = registered();
        let item = now(account.create_login(&LoginSpec {
            name: "With a File",
            ..LoginSpec::default()
        }));
        now(account.attach(&item, "notes <1> & 2.txt", b"what the file holds"));
        let opened = Opened::logged_in(&account);
        opened.choose("With a File");
        // The file's name is shown as it is, whatever characters it has.
        let row: adw::ActionRow = opened.find("item.attachment.0");
        assert_eq!(row.title(), "notes <1> & 2.txt");
        assert!(opened.can("save-attachments") && opened.can("remove-attachments"));
        opened.picture("live-attachment");

        // Saving goes through the system's file chooser, which a test cannot work, so the
        // core is asked the way the chooser's answer would ask it.
        let folder = tempfile::tempdir().unwrap();
        let saved = folder.path().join("saved.txt");
        opened.shell.app().save_attachment(0, &saved);
        opened.wait("the file to be saved", || saved.exists());
        opened.idle();
        assert_eq!(std::fs::read(&saved).unwrap(), b"what the file holds");

        // A file dropped on the item is attached to it.
        let dropped = folder.path().join("dropped.txt");
        std::fs::write(&dropped, b"what was dropped").unwrap();
        let pane: gtk::Widget = opened.find("item");
        let target = pane
            .observe_controllers()
            .into_iter()
            .filter_map(|controller| controller.ok()?.downcast::<gtk::DropTarget>().ok())
            .next()
            .expect("the item takes drops");
        let files = gdk::FileList::from_array(&[gio::File::for_path(&dropped)]);
        let taken = target.emit_by_name::<bool>(
            "drop",
            &[&glib::BoxedValue(files.to_value()), &10_f64, &10_f64],
        );
        assert!(taken);
        opened.wait("the dropped file to be attached", || {
            opened
                .shell
                .view()
                .detail
                .as_ref()
                .is_some_and(|detail| detail.attachments.len() == 2)
        });
        opened.idle();
        assert_eq!(
            now(account.item(&item))["attachments"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        // Removing is asked about, by the core, and then done on the server.
        opened.click("item.attachment.0.remove");
        opened.confirm();
        opened.wait("the attachment to be gone", || {
            opened
                .shell
                .view()
                .detail
                .as_ref()
                .is_some_and(|detail| detail.attachments.len() == 1)
        });
        opened.idle();
        assert!(opened.look::<adw::ActionRow>("item.attachment.1").is_none());
        assert_eq!(
            opened.find::<adw::ActionRow>("item.attachment.0").title(),
            "dropped.txt"
        );
    }

    fn a_send_is_created_and_its_link_copied() {
        let account = registered();
        let opened = Opened::logged_in(&account);
        opened
            .main
            .window
            .lookup_action("new-send")
            .unwrap()
            .activate(Some(&"text".to_variant()));
        opened.wait("the editor", || opened.shows("editor.name"));
        opened
            .find::<adw::EntryRow>("editor.name")
            .set_text("Shared Once");
        let text = opened.draft_field(nw_core::FieldRole::SendText);
        opened
            .find::<gtk::TextView>(&format!("editor.field.{text}.text"))
            .buffer()
            .set_text("what is shared");
        opened.picture("live-send-editor");
        opened.save();
        assert_eq!(opened.shell.view().scope, nw_core::Scope::Sends);
        assert_eq!(opened.listed(), ["Shared Once"]);
        let send = opened
            .shell
            .view()
            .detail
            .clone()
            .expect("the new Send is selected");
        assert_eq!(send.send, Some(nw_core::SendKind::Text));
        opened.picture("live-send");

        // Its link is made by the core when asked for, and copied as a secret.
        opened.act("copy-send-link");
        let link = opened.copied();
        assert!(
            link.starts_with(&account.server) && link.contains("/send/"),
            "{link}"
        );
        // The link opens the Send for someone who has nothing but the link.
        let received = now(nw_testkit::receive_send(&account.server, &link, None)).unwrap();
        assert_eq!(received.text.as_deref(), Some("what is shared"));

        // A Send has no trash: deleting it is asked about and then final.
        opened.act("delete");
        opened.confirm();
        opened.wait("the Send to be gone", || opened.listed().is_empty());
    }

    fn two_step_login_asks_for_a_code_and_takes_it() {
        let account = registered();
        let key = now(account.enable_authenticator());
        let opened = Opened::empty();
        opened.submit_login(&account, &account.password);
        opened.wait("the question for a code", || opened.shows("login.code"));
        assert!(opened.shell.view().challenge.is_some());
        assert_eq!(
            opened.find::<gtk::Label>("login.instructions").label(),
            "Enter the 6-digit code from your authenticator app."
        );
        opened.picture("live-two-step");

        opened
            .find::<adw::EntryRow>("login.code")
            .set_text("000000");
        opened.click("login.answer");
        opened.wait("the wrong code to be refused", || {
            opened.shows("login.codeProblem")
        });
        assert_eq!(opened.shell.view().screen, Screen::LoggedOut);

        opened
            .find::<adw::EntryRow>("login.code")
            .set_text(&nw_testkit::next_authenticator_code(&key));
        opened.click("login.answer");
        // An empty vault shows no list, so the search field is what says the vault is open.
        opened.wait("the vault to open", || opened.shows("vault.search"));
    }

    impl Started {
        /// The app on a new profile, logged in to `account` through its window's login form.
        fn logged_in(account: &TestAccount) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let application = test_application();
            let running = Running::start(&application, Some(folder.path())).unwrap();
            let started = Self {
                running,
                _application: application,
                password: account.password.clone(),
                folder,
            };
            started.running.open(false, false);
            started.wait("the login form", || shows("login.email"));
            look::<adw::EntryRow>("login.server")
                .unwrap()
                .set_text(&account.server);
            look::<adw::EntryRow>("login.email")
                .unwrap()
                .set_text(&account.email);
            look::<adw::PasswordEntryRow>("login.password")
                .unwrap()
                .set_text(&account.password);
            look::<gtk::Button>("login.submit").unwrap().emit_clicked();
            started.wait("the vault to open", || {
                let view = started.shell().view();
                view.screen == Screen::Unlocked && view.activity == nw_core::Activity::Idle
            });
            started
        }
    }

    fn a_typed_login_is_saved_on_the_server_and_its_password_updated() {
        let account = registered();
        let _notes = FakeNotifications::start();
        let started = Started::logged_in(&account);
        started.allow_the_browser();
        let saved = || {
            let view = started.shell().view();
            view.save.is_none() && view.activity == nw_core::Activity::Idle
        };

        // A login typed into a page is offered for saving, and saved it is on the server.
        started.type_a_login("https://shop.example/signin", "someone", "typed in a page");
        started.wait("the offer in the window", || shows("offer.save"));
        assert_eq!(
            started.shell().view().save.as_ref().unwrap().kind,
            nw_core::SaveKind::New
        );
        look::<gtk::Button>("offer.save.save")
            .unwrap()
            .emit_clicked();
        started.wait("the login to be saved", saved);
        assert!(!shows("offer.save"));
        let row = started
            .shell()
            .view()
            .items
            .iter()
            .find(|row| row.subtitle == "someone")
            .cloned()
            .expect("the saved login is listed");
        assert!(now(account.item(&row.id))["login"]["password"].is_string());
        let password = |item: &str| {
            let app = started.shell().app();
            app.select(Some(item));
            started.wait("the item to be shown", || {
                started
                    .shell()
                    .view()
                    .detail
                    .as_ref()
                    .is_some_and(|detail| detail.id == item)
            });
            let detail = started.shell().view().detail.clone().unwrap();
            let field = detail
                .fields
                .iter()
                .position(|field| field.role == FieldRole::Password)
                .unwrap();
            app.reveal(item, field).unwrap()
        };
        assert_eq!(password(&row.id), "typed in a page");

        // Typed with another password, the same login is offered for an update, and no
        // second login is made of it.
        let revised = now(account.item(&row.id))["revisionDate"].clone();
        started.type_a_login("https://shop.example/signin", "someone", "typed anew");
        started.wait("the offer in the window", || shows("offer.save"));
        assert_eq!(
            started.shell().view().save.as_ref().unwrap().kind,
            nw_core::SaveKind::Update
        );
        look::<gtk::Button>("offer.save.save")
            .unwrap()
            .emit_clicked();
        started.wait("the password to be updated", saved);
        let logins = started
            .shell()
            .view()
            .items
            .iter()
            .filter(|row| row.subtitle == "someone")
            .count();
        assert_eq!(logins, 1);
        assert_eq!(password(&row.id), "typed anew");
        assert_ne!(now(account.item(&row.id))["revisionDate"], revised);
    }

    fn two_step_login_by_email_takes_the_emailed_code() {
        let Some(mailbox) = nw_testkit::Mailbox::shared() else {
            println!("skipped: no mailbox to read the emailed code from (NW_TEST_MAIL_PORT)");
            return;
        };
        let account = registered();
        now(account.enable_email_two_factor(mailbox));
        let opened = Opened::empty();
        opened.submit_login(&account, &account.password);
        opened.wait("the question for a code", || opened.shows("login.code"));
        assert_eq!(
            opened.find::<gtk::Label>("login.instructions").label(),
            "Enter the verification code sent to your email address."
        );
        // The code is sent when the person asks for it, which is the only time this server
        // sends one.
        assert!(opened.shows("login.emailCode"));
        opened.picture("live-two-step-email");
        opened.click("login.emailCode");
        let sent = mailbox.next_code(&account.email);
        opened.idle();
        assert!(opened.shell.view().problem.is_none());
        opened.find::<adw::EntryRow>("login.code").set_text(&sent);
        opened.click("login.answer");
        // An empty vault shows no list, so the search field is what says the vault is open.
        opened.wait("the vault to open", || opened.shows("vault.search"));
    }

    fn a_file_send_is_created_and_its_file_received() {
        let account = registered();
        let opened = Opened::logged_in(&account);
        opened
            .main
            .window
            .lookup_action("new-send")
            .unwrap()
            .activate(Some(&"file".to_variant()));
        opened.wait("the editor", || opened.shows("editor.name"));
        opened
            .find::<adw::EntryRow>("editor.name")
            .set_text("A File for You");
        // The file is chosen in the system's file chooser, which a test cannot work, so the
        // core is told of the choice the way the chooser's answer tells it.
        let folder = tempfile::tempdir().unwrap();
        let chosen = folder.path().join("report & <figures>.txt");
        std::fs::write(&chosen, b"what the file holds").unwrap();
        let file = opened.draft_field(FieldRole::SendFile);
        assert!(
            opened
                .look::<gtk::Button>(&format!("editor.field.{file}.choose"))
                .is_some()
        );
        opened
            .shell
            .app()
            .set_draft_value(file, &chosen.to_string_lossy());
        opened.save();
        assert_eq!(opened.listed(), ["A File for You"]);
        let send = opened
            .shell
            .view()
            .detail
            .clone()
            .expect("the new Send is selected");
        assert_eq!(send.send, Some(nw_core::SendKind::File));
        // The file's name is shown as it is, whatever characters it has.
        let named = send
            .fields
            .iter()
            .position(|field| field.role == FieldRole::SendFile)
            .unwrap();
        assert_eq!(opened.field(named).1, "report & <figures>.txt");
        opened.picture("live-send-file");

        opened.act("copy-send-link");
        let link = opened.copied();
        let received = now(nw_testkit::receive_send(&account.server, &link, None)).unwrap();
        assert_eq!(
            received.file,
            Some((
                "report & <figures>.txt".to_owned(),
                b"what the file holds".to_vec()
            ))
        );
    }

    fn an_organizations_item_shows_where_it_is_shared() {
        let account = registered();
        let organization = now(account.create_organization("Example & Co"));
        now(account.create_organization_login(
            &organization,
            &LoginSpec {
                name: "Shared Login",
                username: Some("team"),
                password: Some("shared with the team"),
                ..LoginSpec::default()
            },
        ));
        let opened = Opened::logged_in(&account);
        opened.choose("Shared Login");
        let detail = opened.shell.view().detail.clone().unwrap();
        // The organization is named beside the item's kind, and its collections are listed.
        assert_eq!(detail.organization.as_deref(), Some("Example & Co"));
        assert_eq!(
            opened.find::<gtk::Label>("item.about").label(),
            "Login · Example & Co"
        );
        assert_eq!(detail.collections, ["Default collection"]);
        opened.picture("live-organization");

        // The collection is a place in the sidebar, which lists what is in it.
        let collection = nw_core::Scope::Collection(organization.collection_id.clone());
        opened.go_to(&collection);
        assert_eq!(opened.listed(), ["Shared Login"]);
        let place = opened
            .shell
            .view()
            .places
            .iter()
            .find(|place| place.scope == collection)
            .cloned()
            .unwrap();
        assert_eq!(place.name, "Default collection");
    }

    fn a_passkey_is_shown_and_removed_in_the_editor() {
        let account = registered();
        let passkey = nw_testkit::passkey::ForeignPasskey::generate();
        let item = now(account.create_item(serde_json::json!({
            "type": 1,
            "name": "With a Passkey",
            "login": {
                "username": "someone",
                "fido2Credentials": [{
                    "credentialId": "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b",
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": passkey.stored(),
                    "rpId": "passkey.example",
                    "userHandle": nw_testkit::passkey::base64url(b"user-1"),
                    "userName": "someone",
                    "counter": "0",
                    "discoverable": "true",
                    "creationDate": "2026-03-04T05:06:07.000Z",
                }],
            },
        })));
        let opened = Opened::logged_in(&account);
        opened.choose("With a Passkey");
        let detail = opened.shell.view().detail.clone().unwrap();
        let shown = detail
            .fields
            .iter()
            .position(|field| field.role == FieldRole::Passkey)
            .expect("the passkey is one of the login's fields");
        // A passkey is shown by when it was made: there is nothing of it to see or copy.
        let (title, made) = opened.field(shown);
        assert_eq!(title, "Passkey");
        assert!(made.contains("2026"), "{made}");
        assert!(
            opened
                .look::<gtk::Button>(&format!("item.field.{shown}.reveal"))
                .is_none()
                && opened
                    .look::<gtk::Button>(&format!("item.field.{shown}.copy"))
                    .is_none()
        );
        opened.picture("live-passkey");

        // It can be removed in the editor, and nothing else about it can be changed there.
        opened.act("edit");
        opened.wait("the editor", || opened.shows("editor.name"));
        let field = opened.draft_field(FieldRole::Passkey);
        assert!(
            opened
                .look::<adw::EntryRow>(&format!("editor.field.{field}"))
                .is_none(),
            "a passkey is not typed"
        );
        opened.click(&format!("editor.field.{field}.remove"));
        opened.wait("the passkey to leave the draft", || {
            opened
                .shell
                .app()
                .draft()
                .unwrap()
                .fields
                .iter()
                .all(|field| field.role != FieldRole::Passkey)
        });
        opened.save();
        assert!(
            now(account.item(&item))["login"]["fido2Credentials"]
                .as_array()
                .is_none_or(|passkeys| passkeys.is_empty())
        );
        let detail = opened.shell.view().detail.clone().unwrap();
        assert!(
            detail
                .fields
                .iter()
                .all(|field| field.role != FieldRole::Passkey)
        );
        assert_eq!(opened.field(0).1, "someone", "the rest of the login stays");
    }

    /// Every widget of type `W` under `root`.
    fn collect<W: IsA<gtk::Widget>>(root: &gtk::Widget, found: &mut Vec<W>) {
        if let Some(widget) = root.downcast_ref::<W>() {
            found.push(widget.clone());
        }
        let mut child = root.first_child();
        while let Some(widget) = child {
            collect(&widget, found);
            child = widget.next_sibling();
        }
    }
}
