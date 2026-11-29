//! End-to-end tests: the real `nw` binary, a real agent, and (for most of them) a real server.
//!
//! Each test gets its own data directory, and therefore its own agent, through `NW_DATA_DIR`.
//! The tests that need a server are ignored by default; see the README for how to run them.
//!
//! Every invocation passes `--no-prompt` or `--password-stdin`, so nothing can block on a
//! terminal.

use std::{
    io::Write,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use nw_testkit::{LoginSpec, Mailbox, TestAccount, TestKdf, TlsFront, next_authenticator_code};
use serde_json::Value;

/// One isolated installation: a data directory and whatever agent gets started in it.
struct Profile {
    dir: tempfile::TempDir,
}

impl Profile {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("temporary directory"),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nw"));
        command
            .args(args)
            .env("NW_DATA_DIR", self.dir.path())
            .stdin(Stdio::null());
        command
    }

    /// Runs `nw --no-prompt ARGS`.
    fn nw(&self, args: &[&str]) -> Run {
        let mut all = vec!["--no-prompt"];
        all.extend_from_slice(args);
        Run::from(self.command(&all).output().expect("run nw"))
    }

    /// Runs `nw ARGS` with `input` on standard input.
    fn nw_with_input(&self, args: &[&str], input: &str) -> Run {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run nw");
        let written = child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes());
        // A command that refuses its input may be gone before any of it is written. That is
        // the command's to decide, and its exit code tells the rest.
        if let Err(error) = written {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe,
                "write stdin: {error}"
            );
        }
        Run::from(child.wait_with_output().expect("wait for nw"))
    }

    fn login(&self, account: &TestAccount) -> Run {
        self.nw_with_input(
            &[
                "login",
                "--server",
                &account.server,
                "--email",
                &account.email,
                "--password-stdin",
            ],
            &format!("{}\n", account.password),
        )
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // Do not leave an agent behind for every test.
        let _ = self.command(&["agent", "stop"]).output();
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

impl Run {
    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(
            self.code, 0,
            "stdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
        self
    }

    #[track_caller]
    fn failed_with(self, code: i32) -> Self {
        assert_eq!(
            self.code, code,
            "stdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
        assert_eq!(
            self.stdout, "",
            "a failed command must print nothing on standard output"
        );
        self
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).expect("JSON on standard output")
    }
}

fn server() -> String {
    nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server")
}

async fn account_with_github() -> TestAccount {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("octocat"),
            password: Some("p@ss word'\"$HOME"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://github.com/login"],
            notes: Some("first line\nsecond line"),
            fields: &[("API key", "s3cr3t", true)],
            ..LoginSpec::default()
        })
        .await;
    account
}

// ---------------------------------------------------------------------------------------------
// Without a server
// ---------------------------------------------------------------------------------------------

#[test]
fn help_and_version_need_no_agent() {
    let profile = Profile::new();
    let help = profile.nw(&["--help"]).ok();
    assert!(help.stdout.contains("Exit codes:"));
    assert!(help.stdout.contains("get"));
    let version = profile.nw(&["--version"]).ok();
    assert_eq!(
        version.stdout.trim(),
        format!("nw {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(
        !profile.dir.path().join("agent.sock").exists(),
        "no agent was started"
    );
}

#[test]
fn a_fresh_profile_is_logged_out() {
    let profile = Profile::new();
    let status = profile.nw(&["status", "--json"]).ok().json();
    assert_eq!(status["state"], "logged_out");
    assert!(
        profile
            .nw(&["status"])
            .ok()
            .stdout
            .contains("not logged in")
    );

    let get = profile.nw(&["get", "anything"]).failed_with(6);
    assert!(get.stderr.contains("not logged in"));
    assert!(get.stderr.contains("nw login"));
    profile.nw(&["list"]).failed_with(6);
    profile.nw(&["sync"]).failed_with(6);
    profile.nw(&["unlock"]).failed_with(6);
}

#[test]
fn the_agent_starts_on_demand_and_stops_when_asked() {
    let profile = Profile::new();
    let stop = || profile.nw(&["agent", "stop"]).ok().stdout;
    assert!(stop().contains("No agent is running"));

    profile.nw(&["status"]).ok();
    // On Unix the agent is a socket file that can be looked at directly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&profile.dir.path().join("agent.sock")), 0o600);
        assert_eq!(mode(&profile.dir.path().join("agent.log")), 0o600);
    }
    assert!(
        stop().contains("stopped"),
        "the first command had started an agent"
    );
    #[cfg(unix)]
    assert!(
        !profile.dir.path().join("agent.sock").exists(),
        "a stopped agent removes its socket"
    );

    // Locking needs no agent: with none running there is nothing in memory to forget.
    profile.nw(&["lock"]).ok();
    assert!(
        stop().contains("No agent is running"),
        "locking did not start an agent"
    );
}

/// The background agent is a process of its own, so unlike the agent inside an app it answers
/// to signals, and takes its socket with it when it goes.
#[cfg(unix)]
#[test]
fn the_agent_tidies_up_when_its_process_is_told_to_end() {
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixStream,
    };

    let profile = Profile::new();
    profile.nw(&["status"]).ok();
    let socket = profile.dir.path().join("agent.sock");
    // The agent tells whoever connects which process it is.
    let mut greeting = String::new();
    BufReader::new(UnixStream::connect(&socket).expect("connect to the agent"))
        .read_line(&mut greeting)
        .expect("read the greeting");
    let pid = serde_json::from_str::<Value>(&greeting).expect("a greeting")["pid"]
        .as_u64()
        .expect("a process id");

    let pid = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .expect("a process id that makes sense");
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("signal the agent");

    let deadline = Instant::now() + Duration::from_secs(10);
    while socket.exists() {
        assert!(
            Instant::now() < deadline,
            "the agent did not remove its socket"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let stop = profile.nw(&["agent", "stop"]).ok().stdout;
    assert!(stop.contains("No agent is running"), "{stop}");
}

#[test]
fn commands_that_race_to_start_the_agent_all_succeed() {
    let profile = Profile::new();
    let children: Vec<_> = (0..8)
        .map(|_| {
            profile
                .command(&["--no-prompt", "status", "--json"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("run nw")
        })
        .collect();
    for child in children {
        let run = Run::from(child.wait_with_output().expect("wait")).ok();
        assert_eq!(run.json()["state"], "logged_out");
    }
}

#[test]
fn a_background_agent_does_not_hold_the_callers_pipes_open() {
    let profile = Profile::new();
    // On Unix, the shell copies its standard output, a pipe, to descriptor 3, and `nw` inherits
    // it. The command's own output goes nowhere, so the only thing that can keep the pipe open
    // once the command has finished is the agent it started.
    #[cfg(unix)]
    let mut command = {
        let mut command = Command::new("sh");
        command
            .args([
                "-c",
                r#"exec 3>&1; "$NW" --no-prompt status >/dev/null 2>&1"#,
            ])
            .env("NW", env!("CARGO_BIN_EXE_nw"));
        command
    };
    // On Windows no trick is needed: a child inherits every inheritable handle its parent has,
    // and the pipe that is this command's standard output is one of them.
    #[cfg(windows)]
    let mut command = profile.command(&["--no-prompt", "status"]);

    let mut child = command
        .env("NW_DATA_DIR", profile.dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run the command");
    let mut stdout = child.stdout.take().expect("stdout");
    let (finished, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut sink);
        let _ = finished.send(());
    });
    assert!(
        wait.recv_timeout(Duration::from_secs(10)).is_ok(),
        "the pipe never closed: the agent is holding something it inherited"
    );
    assert!(child.wait().expect("wait for the command").success());
    assert!(
        profile
            .nw(&["agent", "stop"])
            .ok()
            .stdout
            .contains("stopped"),
        "the agent was running all along"
    );
}

#[cfg(unix)]
#[test]
fn an_agent_from_another_version_is_reported_and_can_still_be_stopped() {
    use std::{
        os::unix::net::UnixListener,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    let profile = Profile::new();
    let socket = profile.dir.path().join("agent.sock");
    // A stand-in for an agent from some other release: a process to be stopped, and a socket
    // that greets every connection with a protocol number this client does not speak.
    let mut stand_in = Command::new("sleep").arg("60").spawn().expect("run sleep");
    let greeting = format!(
        "{{\"version\":\"9.9.9\",\"protocol\":999,\"pid\":{}}}\n",
        stand_in.id()
    );
    let listener = UnixListener::bind(&socket).expect("bind the stand-in socket");
    listener.set_nonblocking(true).expect("non-blocking");
    let closing = Arc::new(AtomicBool::new(false));
    let greeter = {
        let closing = closing.clone();
        std::thread::spawn(move || {
            while !closing.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.write_all(greeting.as_bytes());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        })
    };

    // An ordinary command refuses to talk to it and says how to get out of the situation.
    let run = profile.nw(&["status"]).failed_with(1);
    assert!(run.stderr.contains("9.9.9"), "{}", run.stderr);
    assert!(run.stderr.contains("agent stop"), "{}", run.stderr);

    // `agent stop` cannot ask this agent to stop, so it signals the process it named.
    let stopping = profile
        .command(&["agent", "stop"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run nw");
    let deadline = Instant::now() + Duration::from_secs(10);
    while stand_in.try_wait().expect("poll the stand-in").is_none() {
        assert!(
            Instant::now() < deadline,
            "the stand-in agent was never signalled"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // A real agent takes its socket with it when it dies.
    closing.store(true, Ordering::SeqCst);
    greeter.join().expect("join the greeter");
    std::fs::remove_file(&socket).expect("remove the stand-in socket");
    let run = Run::from(stopping.wait_with_output().expect("wait for nw")).ok();
    assert!(run.stdout.contains("stopped"), "{}", run.stdout);
}

#[cfg(unix)]
#[test]
fn a_reader_that_stops_reading_ends_the_command_without_a_complaint() {
    use std::os::unix::process::ExitStatusExt;

    let profile = Profile::new();
    // Close our end of the pipe before the command has written anything, as `head` does once
    // it has what it wants. Repeat it, because whether the command loses that race is timing.
    let mut cut_short = 0;
    for _ in 0..20 {
        let mut child = profile
            .command(&["generate", "--length", "128"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run nw");
        drop(child.stdout.take());
        let output = child.wait_with_output().expect("wait for nw");
        let complaint = String::from_utf8_lossy(&output.stderr);
        assert!(!complaint.contains("panicked"), "{complaint}");
        assert_eq!(complaint, "", "nothing should be said about a closed pipe");
        if output.status.signal() == Some(13) {
            cut_short += 1;
        }
    }
    assert!(
        cut_short > 0,
        "the pipe was never closed in time to test anything"
    );
}

#[test]
fn input_that_cannot_be_asked_for_is_a_usage_error() {
    let profile = Profile::new();
    // No email, and prompting is off.
    let run = profile
        .nw(&["login", "--server", "http://127.0.0.1:9"])
        .failed_with(2);
    assert!(run.stderr.contains("--email"), "{}", run.stderr);
    // No password, and prompting is off.
    let run = profile
        .nw(&[
            "login",
            "--server",
            "http://127.0.0.1:9",
            "--email",
            "a@example.com",
        ])
        .failed_with(2);
    assert!(run.stderr.contains("--password-stdin"), "{}", run.stderr);
    // A nonsense address is rejected before anything else happens.
    profile
        .nw_with_input(
            &[
                "login",
                "--server",
                "ftp://x",
                "--email",
                "a@example.com",
                "--password-stdin",
            ],
            "pw\n",
        )
        .failed_with(2);
    // Empty standard input is not a password.
    profile
        .nw_with_input(
            &[
                "login",
                "--server",
                "http://127.0.0.1:9",
                "--email",
                "a@example.com",
                "--password-stdin",
            ],
            "",
        )
        .failed_with(2);
}

#[test]
fn an_unreachable_server_exits_with_the_network_code() {
    let profile = Profile::new();
    let run = profile
        .nw_with_input(
            &[
                "login",
                "--server",
                "http://127.0.0.1:9",
                "--email",
                "a@example.com",
                "--password-stdin",
            ],
            "pw\n",
        )
        .failed_with(8);
    assert!(
        run.stderr.contains("could not reach the server"),
        "{}",
        run.stderr
    );
}

/// An account on Bitwarden's newer encryption, the way it would be found on this machine
/// after logging in and syncing: one of Bitwarden's own test accounts, which is in an
/// organisation, written into a profile by hand. No server can be asked to hold such an
/// account for a test, so this is as near as the real program gets to one. Nothing here
/// needs a server: unlocking and reading work from what is on disk.
#[test]
fn an_account_on_the_newer_encryption_is_read_and_not_written() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../core/crates/nw-core/tests/vectors/bitwarden/users/v2-argon2id-blob.json"
    ))
    .unwrap();
    let organization: Value = serde_json::from_str(include_str!(
        "../../core/crates/nw-core/tests/vectors/bitwarden/organizations/example-org.json"
    ))
    .unwrap();
    let account = &vector["account"];
    let (email, password) = (
        account["email"].as_str().unwrap(),
        account["password"].as_str().unwrap(),
    );
    let user_key = vector["unlockMethods"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|method| method.get("masterPasswordUnlock"))
        .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
        .expect("a user key wrapped with the master key");
    let private_key = &account["accountCryptographicState"]["V2"]["private_key"];
    assert!(private_key.as_str().unwrap().starts_with("7."));
    let kdf = &account["kdf"]["argon2id"];
    let organizations: Vec<Value> = account["organizationKeys"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, key)| serde_json::json!({ "id": id, "name": "Example", "key": key }))
        .collect();
    let items: Vec<&Value> = vector["vault"]["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .chain(organization["vault"]["ciphers"].as_array().unwrap())
        .collect();
    let encrypted = |things: &[&Value]| -> Vec<Value> {
        things
            .iter()
            .map(|thing| thing["encrypted"].clone())
            .collect()
    };
    let folders: Vec<&Value> = vector["vault"]["folders"]
        .as_array()
        .unwrap()
        .iter()
        .collect();

    // What a login and a sync leave behind. The server is one that is not there.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let stored_account = serde_json::json!({
        "server": {
            "base": "http://127.0.0.1:9",
            "api": "http://127.0.0.1:9/api",
            "identity": "http://127.0.0.1:9/identity",
        },
        "email": email,
        "kdf": {
            "kind": "argon2id",
            "iterations": kdf["iterations"],
            "memory_mib": kdf["memory"],
            "parallelism": kdf["parallelism"],
        },
        "protected_user_key": user_key,
        "protected_private_key": private_key,
        "refresh_token": null,
        "access_token": "not a token",
        "access_token_expires_at": now + 86_400,
    });
    let stored_vault = serde_json::json!({
        "synced_at": now,
        "data": {
            "profile": {
                "id": account["userId"],
                "email": email,
                "key": user_key,
                "privateKey": private_key,
                "organizations": organizations,
            },
            "folders": encrypted(&folders),
            "ciphers": encrypted(&items),
        },
    });
    let profile = Profile::new();
    for (name, contents) in [
        ("account.json", stored_account),
        ("vault.json", stored_vault),
    ] {
        std::fs::write(profile.dir.path().join(name), contents.to_string()).unwrap();
    }

    assert!(
        profile.nw(&["status"]).ok().stdout.contains("locked"),
        "the account is there, and locked"
    );
    profile
        .nw_with_input(&["unlock", "--password-stdin"], "not the password\n")
        .failed_with(7);
    profile
        .nw_with_input(&["unlock", "--password-stdin"], &format!("{password}\n"))
        .ok();

    // Everything is listed: the account's own items, whose contents are sealed, and the
    // organisation's, whose key comes by way of the account's private key.
    let listed = profile.nw(&["list", "--json"]).ok().json();
    let mut names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    let mut expected: Vec<&str> = items
        .iter()
        .map(|item| item["decrypted"]["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    expected.sort_unstable();
    assert_eq!(names, expected);
    assert_eq!(names.len(), 4);

    // And everything in them is read.
    for item in &items {
        let decrypted = &item["decrypted"];
        let name = decrypted["name"].as_str().unwrap();
        let read = profile.nw(&["get", name, "--json"]).ok().json();
        assert_eq!(read["name"], decrypted["name"], "{name}");
        assert_eq!(read["notes"], decrypted["notes"], "{name}");
        assert_eq!(
            read["login"]["username"], decrypted["login"]["username"],
            "{name}"
        );
        assert_eq!(
            read["login"]["password"], decrypted["login"]["password"],
            "{name}"
        );
        assert_eq!(
            read["organization"].is_null(),
            decrypted["organizationId"].is_null(),
            "{name}"
        );
        let password = profile.nw(&["get", name]).ok().stdout;
        assert_eq!(
            password.trim_end(),
            decrypted["login"]["password"].as_str().unwrap(),
            "{name}"
        );
    }
    let with_a_file = profile.nw(&["get", "Attachment v2", "--json"]).ok().json();
    assert_eq!(with_a_file["attachments"][0]["file_name"], "secret.txt");

    // Nothing is written, and that is said before any server is asked: there is none.
    for change in [
        &["add", "New", "--username", "someone", "--generate"][..],
        &["edit", "Keyed Login", "--notes", "changed"],
        &["edit", "Shared Login", "--notes", "changed"],
    ] {
        let refused = profile.nw(change).failed_with(1);
        assert!(
            refused.stderr.contains("newer encryption"),
            "{change:?}: {}",
            refused.stderr
        );
    }
    assert!(profile.nw(&["status"]).ok().stdout.contains("unlocked"));
}

// ---------------------------------------------------------------------------------------------
// With a server
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn log_in_and_read_values() {
    let account = account_with_github().await;
    let profile = Profile::new();
    let login = profile.login(&account).ok();
    assert!(login.stdout.contains(&account.email), "{}", login.stdout);
    assert!(login.stdout.contains("1 items"), "{}", login.stdout);

    // The value, one newline, nothing else.
    assert_eq!(
        profile.nw(&["get", "GitHub"]).ok().stdout,
        "p@ss word'\"$HOME\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "GitHub", "--field", "username"])
            .ok()
            .stdout,
        "octocat\n"
    );
    assert_eq!(
        profile.nw(&["get", "github", "-f", "uri"]).ok().stdout,
        "https://github.com/login\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "github.com", "-f", "API key"])
            .ok()
            .stdout,
        "s3cr3t\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "GitHub", "--field", "notes"])
            .ok()
            .stdout,
        "first line\nsecond line\n"
    );
    let code = profile
        .nw(&["get", "GitHub", "--field", "totp"])
        .ok()
        .stdout;
    assert!(
        code.trim().len() == 6 && code.trim().bytes().all(|b| b.is_ascii_digit()),
        "{code}"
    );

    let item = profile.nw(&["get", "GitHub", "--json"]).ok().json();
    assert_eq!(item["name"], "GitHub");
    assert_eq!(item["type"], "login");
    assert_eq!(item["login"]["username"], "octocat");
    assert_eq!(item["login"]["password"], "p@ss word'\"$HOME");
    assert_eq!(item["fields"][0]["name"], "API key");
    assert_eq!(item["fields"][0]["type"], "hidden");

    assert_eq!(profile.nw(&["list"]).ok().stdout, "GitHub\toctocat\t\n");
    let listed = profile.nw(&["list", "--json"]).ok().json();
    assert_eq!(listed[0]["name"], "GitHub");
    assert!(
        listed[0].get("password").is_none(),
        "a listing carries no secrets"
    );

    let status = profile.nw(&["status", "--json"]).ok().json();
    assert_eq!(status["state"], "unlocked");
    assert_eq!(status["email"], account.email.as_str());
    assert_eq!(status["items"], 1);
    let text = profile.nw(&["status"]).ok().stdout;
    assert!(
        text.contains("unlocked") && text.contains("Locks in:"),
        "{text}"
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn the_value_survives_a_shell_substitution() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();

    // The use this client was first asked for: a secret exported from a shell start-up file.
    #[cfg(unix)]
    let mut shell = {
        let mut shell = Command::new("sh");
        shell.args([
            "-c",
            r#"export KEY=$("$NW" --no-prompt get GitHub) && printf '%s' "$KEY""#,
        ]);
        shell
    };
    #[cfg(windows)]
    let mut shell = {
        let mut shell = Command::new("powershell");
        shell.args([
            "-NoProfile",
            "-Command",
            "$env:KEY = & $env:NW --no-prompt get GitHub; [Console]::Out.Write($env:KEY)",
        ]);
        shell
    };
    let output = shell
        .env("NW", env!("CARGO_BIN_EXE_nw"))
        .env("NW_DATA_DIR", profile.dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("run the shell");
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "p@ss word'\"$HOME");
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_locked_vault_fails_fast_and_silently_without_a_prompt() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();

    profile.nw(&["lock"]).ok();
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["state"],
        "locked"
    );
    let started = Instant::now();
    let run = profile.nw(&["get", "GitHub"]).failed_with(5);
    assert!(run.stderr.contains("locked"), "{}", run.stderr);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "it must not hang in a shell start-up file"
    );
    profile.nw(&["list"]).failed_with(5);

    profile
        .nw_with_input(&["unlock", "--password-stdin"], "not the password\n")
        .failed_with(7);
    profile
        .nw_with_input(
            &["unlock", "--password-stdin"],
            &format!("{}\n", account.password),
        )
        .ok();
    assert_eq!(
        profile.nw(&["get", "GitHub", "-f", "username"]).ok().stdout,
        "octocat\n"
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn lookups_that_do_not_resolve_to_one_item_have_their_own_exit_codes() {
    let account = account_with_github().await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("work"),
            password: Some("other"),
            ..LoginSpec::default()
        })
        .await;
    let profile = Profile::new();
    profile.login(&account).ok();

    let ambiguous = profile.nw(&["get", "GitHub"]).failed_with(4);
    assert!(ambiguous.stderr.contains("octocat") && ambiguous.stderr.contains("work"));
    assert!(ambiguous.stderr.contains("--username"));
    assert_eq!(
        profile
            .nw(&["get", "GitHub", "--username", "work"])
            .ok()
            .stdout,
        "other\n"
    );

    profile.nw(&["get", "No such item"]).failed_with(3);
    profile.nw(&["get", "Git"]).failed_with(3);
    let field = profile
        .nw(&["get", "GitHub", "--username", "work", "--field", "totp"])
        .failed_with(3);
    assert!(field.stderr.contains("authenticator"), "{}", field.stderr);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn wrong_passwords_and_two_step_login() {
    let account = account_with_github().await;
    let profile = Profile::new();

    let args = [
        "login",
        "--server",
        &account.server,
        "--email",
        &account.email,
        "--password-stdin",
    ];
    profile
        .nw_with_input(&args, "not the password\n")
        .failed_with(7);
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["state"],
        "logged_out"
    );

    let key = account.enable_authenticator().await;
    // With nobody to ask and no --code, the command says a code is needed.
    let run = profile
        .nw_with_input(&args, &format!("{}\n", account.password))
        .failed_with(7);
    assert!(run.stderr.contains("two-step"), "{}", run.stderr);

    // A wrong code is said to be that, and not confused with a wrong password.
    let mut with_wrong_code = args.to_vec();
    with_wrong_code.extend(["--code", "000000"]);
    let run = profile
        .nw_with_input(&with_wrong_code, &format!("{}\n", account.password))
        .failed_with(7);
    assert!(
        run.stderr.contains("the code was not accepted"),
        "{}",
        run.stderr
    );

    let code = next_authenticator_code(&key);
    let mut with_code = args.to_vec();
    with_code.extend(["--code", &code]);
    profile
        .nw_with_input(&with_code, &format!("{}\n", account.password))
        .ok();
    assert_eq!(
        profile.nw(&["get", "GitHub", "-f", "username"]).ok().stdout,
        "octocat\n"
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn the_vault_outlives_the_command_but_not_the_agent() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();
    profile.nw(&["get", "GitHub"]).ok();

    // Stopping the agent is the same as locking: the keys only ever lived in its memory.
    profile.nw(&["agent", "stop"]).ok();
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["state"],
        "locked"
    );
    profile.nw(&["get", "GitHub"]).failed_with(5);

    // The account is still logged in, so unlocking needs only the password, not the server.
    profile
        .nw_with_input(
            &["unlock", "--password-stdin"],
            &format!("{}\n", account.password),
        )
        .ok();
    profile.nw(&["get", "GitHub"]).ok();

    profile.nw(&["logout"]).ok();
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["state"],
        "logged_out"
    );
    assert!(!profile.dir.path().join("vault.json").exists());
    profile.nw(&["get", "GitHub"]).failed_with(6);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn sync_and_the_trash() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();

    let added = account
        .create_login(&LoginSpec {
            name: "Added later",
            password: Some("new"),
            ..LoginSpec::default()
        })
        .await;
    profile.nw(&["get", "Added later"]).failed_with(3);
    profile.nw(&["sync"]).ok();
    assert_eq!(profile.nw(&["get", "Added later"]).ok().stdout, "new\n");

    account.trash(&added).await;
    profile.nw(&["sync"]).ok();
    profile.nw(&["get", "Added later"]).failed_with(3);
    assert!(!profile.nw(&["list"]).ok().stdout.contains("Added later"));
    assert!(
        profile
            .nw(&["list", "--trash"])
            .ok()
            .stdout
            .contains("Added later")
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_lookup_is_fast_enough_for_a_shell_start_up_file() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();

    const RUNS: u32 = 20;
    let started = Instant::now();
    for _ in 0..RUNS {
        profile.nw(&["get", "GitHub"]).ok();
    }
    let each = started.elapsed() / RUNS;
    println!("one lookup takes {each:?} on average");
    // Generous, because test machines vary; the point is that there is no key derivation and
    // no network on this path.
    assert!(
        each < Duration::from_millis(250),
        "one lookup took {each:?}"
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn the_vault_locks_itself_when_it_has_not_been_used() {
    let account = account_with_github().await;
    let profile = Profile::new();
    std::fs::write(
        profile.dir.path().join("settings.json"),
        r#"{ "lock_timeout_secs": 2 }"#,
    )
    .unwrap();
    profile.login(&account).ok();

    let status = profile.nw(&["status", "--json"]).ok().json();
    assert_eq!(status["state"], "unlocked");
    assert!(status["locks_in_secs"].as_u64().unwrap() <= 2, "{status}");

    // Using the vault restarts the clock; merely asking for the status does not.
    std::thread::sleep(Duration::from_millis(1200));
    profile.nw(&["get", "GitHub"]).ok();
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["state"],
        "unlocked"
    );

    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["state"],
        "locked"
    );
    profile.nw(&["get", "GitHub"]).failed_with(5);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_stale_vault_is_refreshed_in_the_background() {
    let account = account_with_github().await;
    let profile = Profile::new();
    std::fs::write(
        profile.dir.path().join("settings.json"),
        r#"{ "sync_interval_secs": 1 }"#,
    )
    .unwrap();
    profile.login(&account).ok();

    account
        .create_login(&LoginSpec {
            name: "Appeared",
            password: Some("later"),
            ..LoginSpec::default()
        })
        .await;
    std::thread::sleep(Duration::from_millis(1500));

    // No `sync` is run. The next command finds the copy stale and the agent refreshes it; the
    // command itself is answered from the copy it has, without waiting for the network.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let run = profile.nw(&["get", "Appeared"]);
        if run.code == 0 {
            assert_eq!(run.stdout, "later\n");
            break;
        }
        assert_eq!(run.code, 3, "{}", run.stderr);
        assert!(Instant::now() < deadline, "the vault was never refreshed");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn two_step_login_by_email_and_choosing_between_methods() {
    let Some(mailbox) = Mailbox::shared() else {
        eprintln!(
            "skipped: set {} to test email",
            nw_testkit::MAIL_PORT_VARIABLE
        );
        return;
    };
    let account = account_with_github().await;
    account.enable_email_two_factor(mailbox).await;
    let key = account.enable_authenticator().await;
    let profile = Profile::new();
    let password = format!("{}\n", account.password);
    let base = [
        "login",
        "--server",
        &account.server,
        "--email",
        &account.email,
        "--password-stdin",
    ];
    let with = |extra: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        profile.nw_with_input(&args, &password)
    };

    // Asked for email with nobody to prompt: the code is sent and the command says what to do.
    let run = with(&["--method", "email"]).failed_with(7);
    assert!(run.stderr.contains("emailed"), "{}", run.stderr);
    let code = mailbox.next_code(&account.email);
    // Bringing the code must not make the server send, and so replace, another one.
    with(&["--method", "email", "--code", &code]).ok();
    assert_eq!(
        profile.nw(&["get", "GitHub", "-f", "username"]).ok().stdout,
        "octocat\n"
    );

    // With no method named, the authenticator app is preferred.
    profile.nw(&["logout"]).ok();
    let run = with(&[]).failed_with(7);
    assert!(run.stderr.contains("authenticator"), "{}", run.stderr);
    with(&["--code", &next_authenticator_code(&key)]).ok();

    // A method the account does not have is a usage error that names the ones it does.
    profile.nw(&["logout"]).ok();
    let run = with(&["--method", "yubikey"]).failed_with(2);
    assert!(
        run.stderr.contains("authenticator, email"),
        "{}",
        run.stderr
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn add_edit_remove_and_restore() {
    let account = account_with_github().await;
    account.create_folder("Work").await;
    let profile = Profile::new();
    profile.login(&account).ok();

    // A generated password is stored, not shown.
    let added = profile
        .nw(&[
            "add",
            "Mail",
            "--username",
            "me@example.com",
            "--generate",
            "--length",
            "32",
            "--no-symbols",
            "--uri",
            "https://mail.example",
            "--folder",
            "Work",
            "--notes",
            "hello",
            "--field",
            "Plan=free",
            "--hidden-field",
            "PIN=12=34",
        ])
        .ok();
    assert!(
        added
            .stdout
            .starts_with("Added Mail (me@example.com) in Work"),
        "{}",
        added.stdout
    );
    let password = profile.nw(&["get", "Mail"]).ok().stdout;
    assert_eq!(password.trim_end().len(), 32);
    assert!(
        password
            .trim_end()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric()),
        "{password}"
    );
    assert!(!added.stdout.contains(password.trim_end()));
    assert_eq!(
        profile
            .nw(&["get", "mail.example", "-f", "PIN"])
            .ok()
            .stdout,
        "12=34\n"
    );
    assert_eq!(
        profile.nw(&["get", "Mail", "-f", "Plan"]).ok().stdout,
        "free\n"
    );

    // A password from standard input, and several other changes at once.
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "edit",
                "Mail",
                "--password-stdin",
                "--name",
                "Work mail",
                "--no-folder",
                "--no-notes",
                "--add-uri",
                "https://webmail.example",
                "--remove-field",
                "Plan",
                "--favorite",
            ],
            "typed by hand\n",
        )
        .ok();
    profile.nw(&["get", "Mail"]).failed_with(3);
    assert_eq!(
        profile.nw(&["get", "Work mail"]).ok().stdout,
        "typed by hand\n"
    );
    let item = profile.nw(&["get", "Work mail", "--json"]).ok().json();
    assert_eq!(item["folder"], Value::Null);
    assert_eq!(item["notes"], Value::Null);
    assert_eq!(item["favorite"], true);
    assert_eq!(item["login"]["username"], "me@example.com");
    assert_eq!(item["login"]["uris"].as_array().unwrap().len(), 2);
    assert_eq!(item["fields"].as_array().unwrap().len(), 1);
    profile.nw(&["edit", "Work mail", "--no-password"]).ok();
    profile.nw(&["get", "Work mail"]).failed_with(3);

    // Mistakes are refused with the usual exit codes.
    profile.nw(&["edit", "Work mail"]).failed_with(2);
    profile
        .nw(&["edit", "Work mail", "--field", "no-equals-sign"])
        .failed_with(2);
    profile
        .nw(&["edit", "Nothing by this name", "--favorite"])
        .failed_with(3);
    profile
        .nw(&["add", "X", "--folder", "No such folder"])
        .failed_with(3);

    // To the trash and back, and then gone for good.
    assert!(
        profile
            .nw(&["rm", "Work mail"])
            .ok()
            .stdout
            .contains("trash")
    );
    profile
        .nw(&["get", "Work mail", "-f", "username"])
        .failed_with(3);
    profile.nw(&["rm", "Work mail"]).failed_with(3);
    profile.nw(&["restore", "Work mail"]).ok();
    assert_eq!(
        profile
            .nw(&["get", "Work mail", "-f", "username"])
            .ok()
            .stdout,
        "me@example.com\n"
    );
    assert!(
        profile
            .nw(&["rm", "Work mail", "--permanent"])
            .ok()
            .stdout
            .starts_with("Deleted")
    );
    profile.nw(&["restore", "Work mail"]).failed_with(3);
    assert!(
        !profile
            .nw(&["list", "--trash"])
            .ok()
            .stdout
            .contains("Work mail")
    );

    // The item that was there all along is untouched.
    assert_eq!(
        profile.nw(&["get", "GitHub", "-f", "username"]).ok().stdout,
        "octocat\n"
    );
}

#[test]
fn generated_passwords_follow_the_options() {
    let profile = Profile::new();
    let default = profile.nw(&["generate"]).ok().stdout;
    assert_eq!(default.trim_end().len(), 20);
    let digits = profile
        .nw(&[
            "generate",
            "--length",
            "40",
            "--no-lowercase",
            "--no-uppercase",
            "--no-symbols",
        ])
        .ok()
        .stdout;
    assert_eq!(digits.trim_end().len(), 40);
    assert!(
        digits.trim_end().bytes().all(|byte| byte.is_ascii_digit()),
        "{digits}"
    );
    assert_ne!(profile.nw(&["generate"]).ok().stdout, default);
    profile.nw(&["generate", "--length", "2"]).failed_with(2);
    // Generating needs neither an account nor an agent.
    assert!(
        profile
            .nw(&["agent", "stop"])
            .ok()
            .stdout
            .contains("No agent is running")
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn attachments_from_the_command_line() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let item = account
        .create_login(&LoginSpec {
            name: "Papers",
            password: Some("p"),
            ..LoginSpec::default()
        })
        .await;
    account.attach(&item, "letter.txt", b"Dear reader,\n").await;
    let profile = Profile::new();
    profile.login(&account).ok();

    let listing = profile.nw(&["attachment", "Papers"]).ok().stdout;
    assert!(listing.starts_with("letter.txt\t"), "{listing}");
    assert_eq!(
        profile.nw(&["get", "Papers", "--json"]).ok().json()["attachments"][0]["file_name"],
        "letter.txt"
    );

    // Saved into the directory the command runs in, and the path is what it prints.
    let downloads = tempfile::tempdir().unwrap();
    let run = Run::from(
        profile
            .command(&["--no-prompt", "attachment", "Papers", "letter.txt"])
            .current_dir(downloads.path())
            .output()
            .expect("run nw"),
    )
    .ok();
    let saved = std::path::PathBuf::from(run.stdout.trim_end());
    assert_eq!(saved.file_name().unwrap(), "letter.txt");
    assert_eq!(
        std::fs::read_to_string(downloads.path().join("letter.txt")).unwrap(),
        "Dear reader,\n"
    );

    // It will not overwrite, unless told to, and it can save under another name.
    let target = downloads.path().join("letter.txt");
    let target = target.to_str().unwrap();
    profile
        .nw(&["attachment", "Papers", "letter.txt", "--output", target])
        .failed_with(2);
    profile
        .nw(&[
            "attachment",
            "Papers",
            "letter.txt",
            "--output",
            target,
            "--force",
        ])
        .ok();
    let other = downloads.path().join("copy.txt");
    profile
        .nw(&[
            "attachment",
            "Papers",
            "letter.txt",
            "-o",
            other.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "Dear reader,\n");
    profile
        .nw(&["attachment", "Papers", "missing.txt"])
        .failed_with(3);
}

// ---------------------------------------------------------------------------------------------
// Against Bitwarden's own client
// ---------------------------------------------------------------------------------------------

/// Bitwarden's official command-line client, `bw`, logged in to the test server.
///
/// It is the independent check on everything this client writes: another implementation, the
/// reference one, reading the same vault. It keeps its state in a directory of its own, so it
/// never touches whatever the person running the tests uses `bw` for.
struct Official {
    dir: tempfile::TempDir,
    front: TlsFront,
    session: String,
}

impl Official {
    /// Logs in, or returns `None` (with a note) when `bw` is not installed.
    fn log_in(account: &TestAccount) -> Option<Self> {
        let mut official = Self {
            dir: tempfile::tempdir().expect("temporary directory"),
            // `bw` insists on HTTPS, which the test server does not speak.
            front: TlsFront::start(&account.server),
            session: String::new(),
        };
        if official.command(&["--version"]).output().is_err() {
            // Where the official client is known to be installed, its absence is a fault.
            assert!(
                std::env::var_os("NW_TEST_REQUIRE_OFFICIAL").is_none(),
                "NW_TEST_REQUIRE_OFFICIAL is set, but `bw` cannot be run"
            );
            eprintln!("skipped: the official Bitwarden CLI, `bw`, is not installed");
            return None;
        }
        official.run(&["config", "server", official.front.url()]);
        let login = official
            .command(&[
                "login",
                &account.email,
                "--passwordenv",
                "BW_PASSWORD",
                "--raw",
            ])
            .env("BW_PASSWORD", &account.password)
            .output()
            .expect("run bw");
        assert!(
            login.status.success(),
            "bw login failed: {}",
            String::from_utf8_lossy(&login.stderr)
        );
        official.session = String::from_utf8_lossy(&login.stdout).trim().to_owned();
        Some(official)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new("bw");
        command
            .args(args)
            .env("BITWARDENCLI_APPDATA_DIR", self.dir.path())
            .env("NODE_EXTRA_CA_CERTS", self.front.certificate())
            .env("BW_NOINTERACTION", "true")
            .env("BW_SESSION", &self.session)
            .stdin(Stdio::null());
        // The front is on this machine; a proxy configured for the outside world is no use.
        for variable in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            command.env_remove(variable);
        }
        command
    }

    #[track_caller]
    fn run(&self, args: &[&str]) -> String {
        let output = self.command(args).output().expect("run bw");
        assert!(
            output.status.success(),
            "bw {} failed: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[track_caller]
    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.run(args)).expect("JSON from bw")
    }

    /// Downloads the vault again and returns the item with exactly this name, decrypted, from
    /// the vault or from the trash.
    #[track_caller]
    fn item(&self, name: &str, in_trash: bool) -> Value {
        self.run(&["sync"]);
        let mut args = vec!["list", "items", "--search", name];
        if in_trash {
            args.push("--trash");
        }
        let items = self.json(&args);
        let mut matching = items
            .as_array()
            .expect("a list of items")
            .iter()
            .filter(|item| item["name"] == name);
        match (matching.next(), matching.next()) {
            (Some(item), None) => item.clone(),
            (None, _) => panic!("the official client sees no item named {name:?}"),
            _ => panic!("the official client sees more than one item named {name:?}"),
        }
    }

    /// Creates an item from its decrypted JSON and returns it as stored.
    #[track_caller]
    fn create(&self, item: &Value) -> Value {
        self.json(&["create", "item", &encoded(item)])
    }

    /// Replaces an item with this decrypted JSON.
    #[track_caller]
    fn replace(&self, id: &str, item: &Value) -> Value {
        self.json(&["edit", "item", id, &encoded(item)])
    }
}

/// `bw` takes whole items as base64-encoded JSON.
fn encoded(item: &Value) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = serde_json::to_vec(item).expect("JSON");
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let block = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let number = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for position in 0..4 {
            if position <= chunk.len() {
                text.push(char::from(
                    ALPHABET[(number >> (18 - 6 * position) & 63) as usize],
                ));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// What the official client shows for an item's addresses and custom fields, in a form that is
/// easy to compare.
fn addresses(item: &Value) -> Vec<String> {
    item["login"]["uris"]
        .as_array()
        .map(|uris| {
            uris.iter()
                .filter_map(|uri| uri["uri"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn custom_fields(item: &Value) -> Vec<(String, String, u64)> {
    item["fields"]
        .as_array()
        .map(|fields| {
            fields
                .iter()
                .map(|field| {
                    (
                        field["name"].as_str().unwrap_or_default().to_owned(),
                        field["value"].as_str().unwrap_or_default().to_owned(),
                        field["type"].as_u64().unwrap_or(99),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn the_official_client_reads_what_this_one_writes() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.create_folder("Work").await;
    let Some(official) = Official::log_in(&account) else {
        return;
    };
    let profile = Profile::new();
    profile.login(&account).ok();

    // An item this client creates.
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "add",
                "Made by nw",
                "--username",
                "me@example.com",
                "--password-stdin",
                "--uri",
                "https://one.example/login",
                "--uri",
                "https://two.example",
                "--totp",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "--notes",
                "some notes",
                "--folder",
                "Work",
                "--favorite",
                "--field",
                "Plan=free",
                "--hidden-field",
                "PIN=1234",
            ],
            "first password\n",
        )
        .ok();
    let item = official.item("Made by nw", false);
    assert_eq!(item["type"], 1);
    assert_eq!(item["login"]["username"], "me@example.com");
    assert_eq!(item["login"]["password"], "first password");
    assert_eq!(item["login"]["totp"], "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    // The official client drops an address whose checksum does not hold, so both being here
    // says the checksums this client writes are right.
    assert_eq!(
        addresses(&item),
        ["https://one.example/login", "https://two.example"]
    );
    assert_eq!(item["notes"], "some notes");
    assert_eq!(item["favorite"], true);
    assert!(item["folderId"].is_string());
    assert_eq!(
        custom_fields(&item),
        [
            ("Plan".into(), "free".into(), 0),
            ("PIN".into(), "1234".into(), 1)
        ]
    );
    assert_eq!(official.run(&["get", "totp", "Made by nw"]).trim().len(), 6);

    // The same item after this client has changed it.
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "edit",
                "Made by nw",
                "--password-stdin",
                "--name",
                "Renamed by nw",
                "--remove-uri",
                "https://two.example",
                "--add-uri",
                "https://three.example",
                "--no-notes",
                "--field",
                "Plan=paid",
                "--remove-field",
                "PIN",
                "--no-folder",
                "--no-favorite",
            ],
            "second password\n",
        )
        .ok();
    let item = official.item("Renamed by nw", false);
    assert_eq!(item["login"]["password"], "second password");
    assert_eq!(item["login"]["username"], "me@example.com");
    assert_eq!(item["login"]["totp"], "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(
        addresses(&item),
        ["https://one.example/login", "https://three.example"]
    );
    assert_eq!(item["notes"], Value::Null);
    assert_eq!(item["folderId"], Value::Null);
    assert_eq!(item["favorite"], false);
    assert_eq!(custom_fields(&item), [("Plan".into(), "paid".into(), 0)]);
    // The official client shows the old password in the item's history.
    assert_eq!(item["passwordHistory"][0]["password"], "first password");
    assert!(item["login"]["passwordRevisionDate"].is_string());

    // The trash, as the official client sees it.
    profile.nw(&["rm", "Renamed by nw"]).ok();
    assert!(official.item("Renamed by nw", true)["deletedDate"].is_string());
    profile.nw(&["restore", "Renamed by nw"]).ok();
    assert_eq!(
        official.item("Renamed by nw", false)["deletedDate"],
        Value::Null
    );
    profile.nw(&["rm", "Renamed by nw", "--permanent"]).ok();
    official.run(&["sync"]);
    let left = official.json(&["list", "items", "--search", "Renamed by nw"]);
    assert_eq!(left.as_array().unwrap().len(), 0);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn this_client_reads_and_changes_what_the_official_client_writes() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let Some(official) = Official::log_in(&account) else {
        return;
    };

    // Items as the reference client makes them, of every kind this client shows.
    let login = official.create(&serde_json::json!({
        "type": 1, "name": "From bw", "notes": "official notes", "favorite": false, "reprompt": 0,
        "organizationId": null, "folderId": null, "collectionIds": null,
        "fields": [
            { "name": "Text", "value": "plain", "type": 0 },
            { "name": "Secret", "value": "concealed", "type": 1 },
            { "name": "Flag", "value": "true", "type": 2 },
        ],
        "login": {
            "username": "official@example.com", "password": "official password",
            "totp": "otpauth://totp/Example:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
            "uris": [{ "match": null, "uri": "https://bw.example/login" }, { "match": 1, "uri": "bw2.example" }],
        },
    }));
    official.create(&serde_json::json!({
        "type": 3, "name": "Card from bw", "notes": null, "favorite": false, "reprompt": 0,
        "organizationId": null, "folderId": null, "collectionIds": null, "fields": [],
        "card": { "cardholderName": "A Person", "brand": "Visa", "number": "4111111111111111",
                  "expMonth": "12", "expYear": "2031", "code": "987" },
    }));
    official.create(&serde_json::json!({
        "type": 4, "name": "Identity from bw", "notes": null, "favorite": false, "reprompt": 0,
        "organizationId": null, "folderId": null, "collectionIds": null, "fields": [],
        "identity": { "firstName": "Ada", "lastName": "Lovelace", "email": "ada@example.com",
                      "city": "London", "postalCode": "N1" },
    }));
    official.create(&serde_json::json!({
        "type": 2, "name": "Note from bw", "notes": "written by the official client",
        "favorite": true, "reprompt": 0, "organizationId": null, "folderId": null,
        "collectionIds": null, "fields": [], "secureNote": { "type": 0 },
    }));
    let login_id = login["id"].as_str().unwrap();
    // Whether the reference client gave the item a key of its own depends on the server; say
    // which case this run covered.
    let stored = account.item(login_id).await;
    eprintln!(
        "the official client's item has its own key: {}",
        stored["key"].is_string()
    );

    // The official client attaches a file.
    let file_dir = tempfile::tempdir().unwrap();
    let file = file_dir.path().join("from-bw.bin");
    let contents: Vec<u8> = (0..3000u32).map(|n| (n * 13 % 251) as u8).collect();
    std::fs::write(&file, &contents).unwrap();
    official.run(&[
        "create",
        "attachment",
        "--file",
        file.to_str().unwrap(),
        "--itemid",
        login_id,
    ]);

    let profile = Profile::new();
    profile.login(&account).ok();
    assert_eq!(
        profile.nw(&["status", "--json"]).ok().json()["unreadable_items"],
        0
    );

    // Reading.
    assert_eq!(
        profile.nw(&["get", "From bw"]).ok().stdout,
        "official password\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "bw.example", "-f", "username"])
            .ok()
            .stdout,
        "official@example.com\n"
    );
    assert_eq!(
        profile.nw(&["get", "From bw", "-f", "Secret"]).ok().stdout,
        "concealed\n"
    );
    assert_eq!(
        profile.nw(&["get", "From bw", "-f", "notes"]).ok().stdout,
        "official notes\n"
    );
    // Both clients compute the same authenticator code from the same key. A code is only
    // good for half a minute, and the official client takes a moment to answer, so ours is
    // asked for on either side of theirs: if a new code began in between, theirs is the
    // second of ours and not the first.
    let code = || profile.nw(&["get", "From bw", "-f", "totp"]).ok().stdout;
    let before = code();
    let theirs = official.run(&["get", "totp", login_id]);
    let after = code();
    assert_eq!(before.trim().len(), 8);
    assert!(
        theirs.trim() == before.trim() || theirs.trim() == after.trim(),
        "the two clients disagree on the code: {} from the official one, {} and then {} from this one",
        theirs.trim(),
        before.trim(),
        after.trim()
    );
    let read = profile.nw(&["get", "From bw", "--json"]).ok().json();
    assert_eq!(read["fields"][2]["type"], "boolean");
    assert_eq!(read["login"]["uris"].as_array().unwrap().len(), 2);
    assert_eq!(
        profile
            .nw(&["get", "Card from bw", "-f", "number"])
            .ok()
            .stdout,
        "4111111111111111\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "Card from bw", "-f", "cvv"])
            .ok()
            .stdout,
        "987\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "Identity from bw", "-f", "last name"])
            .ok()
            .stdout,
        "Lovelace\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "Note from bw", "-f", "notes"])
            .ok()
            .stdout,
        "written by the official client\n"
    );
    // The attachment the official client uploaded.
    let saved = file_dir.path().join("downloaded.bin");
    profile
        .nw(&[
            "attachment",
            "From bw",
            "from-bw.bin",
            "--output",
            saved.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(std::fs::read(&saved).unwrap(), contents);

    // Changing the official client's item, and having the official client read it back. What
    // was not changed has to come through intact: the other fields, both addresses with their
    // matching rules, the authenticator key and the attachment.
    profile
        .nw(&[
            "edit",
            "From bw",
            "--username",
            "changed@example.com",
            "--field",
            "Text=edited",
        ])
        .ok();
    let after = official.item("From bw", false);
    assert_eq!(after["login"]["username"], "changed@example.com");
    assert_eq!(after["login"]["password"], "official password");
    assert_eq!(after["login"]["totp"], login["login"]["totp"]);
    assert_eq!(after["login"]["uris"], login["login"]["uris"]);
    assert_eq!(after["notes"], "official notes");
    assert_eq!(
        custom_fields(&after),
        [
            ("Text".into(), "edited".into(), 0),
            ("Secret".into(), "concealed".into(), 1),
            ("Flag".into(), "true".into(), 2),
        ]
    );
    assert_eq!(after["attachments"][0]["fileName"], "from-bw.bin");

    // The official client can still change the item afterwards, and this client reads that.
    let mut again = after.clone();
    again["notes"] = serde_json::json!("changed once more by the official client");
    official.replace(login_id, &again);
    profile.nw(&["sync"]).ok();
    assert_eq!(
        profile.nw(&["get", "From bw", "-f", "notes"]).ok().stdout,
        "changed once more by the official client\n"
    );
    assert_eq!(
        profile
            .nw(&["get", "From bw", "-f", "username"])
            .ok()
            .stdout,
        "changed@example.com\n"
    );
}
