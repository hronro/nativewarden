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
                // The test server is wherever the tests were told it is, over plain HTTP.
                "--allow-unencrypted",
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

    // Nor is a setting changed with nobody logged in: whoever logs in next would find it
    // made. How things stand is still said.
    let agent = profile
        .nw(&["ssh-agent", "on", "--ask", "never"])
        .failed_with(6);
    assert!(agent.stderr.contains("not logged in"), "{}", agent.stderr);
    let stands = profile.nw(&["ssh-agent", "--json"]).ok().json();
    assert_eq!(stands["enabled"], false);
    assert_eq!(stands["ask"], "always");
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
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    let profile = Profile::new();
    let socket = profile.dir.path().join("agent.sock");
    // A stand-in for an agent from some other release: a socket that greets every connection
    // with a protocol number this client does not speak, and says which process it is.
    let greeting = Arc::new(Mutex::new(String::new()));
    let says = |process: u32, in_app: bool| {
        *greeting.lock().unwrap() = format!(
            "{{\"version\":\"9.9.9\",\"protocol\":999,\"pid\":{process},\"in_app\":{in_app}}}\n"
        );
    };
    let listener = UnixListener::bind(&socket).expect("bind the stand-in socket");
    listener.set_nonblocking(true).expect("non-blocking");
    let closing = Arc::new(AtomicBool::new(false));
    let greeter = {
        let (closing, greeting) = (closing.clone(), greeting.clone());
        std::thread::spawn(move || {
            while !closing.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let line = greeting.lock().unwrap().clone();
                        let _ = stream.write_all(line.as_bytes());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        })
    };
    // What an agent from another release is: this same program, started as the agent, here
    // for a profile of its own so that it does not get in the way of the stand-in.
    let elsewhere = Profile::new();
    let mut agent = elsewhere
        .command(&["agent"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run nw agent");
    // And something that is not: whatever else might be the process a greeting names.
    let mut bystander = Command::new("sleep").arg("60").spawn().expect("run sleep");

    // An ordinary command refuses to talk to it and says how to get out of the situation.
    says(agent.id(), false);
    let run = profile.nw(&["status"]).failed_with(1);
    assert!(run.stderr.contains("9.9.9"), "{}", run.stderr);
    assert!(run.stderr.contains("agent stop"), "{}", run.stderr);

    // `agent stop` cannot ask such an agent to stop, so it ends the process. Not any
    // process, though. One that is an app is the app, with whatever was being typed into
    // it: that is said, the way out is to quit the app, and nothing is ended.
    says(agent.id(), true);
    let run = profile.nw(&["status"]).failed_with(1);
    assert!(run.stderr.contains("quit that app"), "{}", run.stderr);
    assert!(!run.stderr.contains("agent stop"), "{}", run.stderr);
    let run = profile.nw(&["agent", "stop"]).failed_with(1);
    assert!(run.stderr.contains("quit that app"), "{}", run.stderr);
    // Nor one that is some other program, as an app from before apps said what they are
    // would be.
    says(bystander.id(), false);
    let run = profile.nw(&["agent", "stop"]).failed_with(1);
    assert!(
        run.stderr.contains("could not be asked to stop"),
        "{}",
        run.stderr
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(agent.try_wait().expect("poll the agent").is_none());
    assert!(bystander.try_wait().expect("poll the bystander").is_none());

    // This same program, started as the agent, is what it ends.
    says(agent.id(), false);
    let stopping = profile
        .command(&["agent", "stop"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run nw");
    let deadline = Instant::now() + Duration::from_secs(10);
    while agent.try_wait().expect("poll the agent").is_none() {
        assert!(
            Instant::now() < deadline,
            "the agent of another version was never ended"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // A real agent takes its socket with it when it dies.
    closing.store(true, Ordering::SeqCst);
    greeter.join().expect("join the greeter");
    std::fs::remove_file(&socket).expect("remove the stand-in socket");
    let run = Run::from(stopping.wait_with_output().expect("wait for nw")).ok();
    assert!(run.stdout.contains("stopped"), "{}", run.stdout);
    let _ = bystander.kill();
    let _ = bystander.wait();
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
    // An address that would take the login across the network unencrypted is refused before
    // a password is read, and the refusal says how to say that it is meant. 192.0.2.0/24 is
    // set aside for examples: nothing is there, and nothing is asked of it.
    let run = profile
        .nw_with_input(
            &[
                "login",
                "--server",
                "http://192.0.2.10",
                "--email",
                "a@example.com",
                "--password-stdin",
            ],
            "pw\n",
        )
        .failed_with(2);
    assert!(run.stderr.contains("plain HTTP"), "{}", run.stderr);
    assert!(run.stderr.contains("--allow-unencrypted"), "{}", run.stderr);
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
fn an_item_that_cannot_be_made_is_a_usage_error() {
    let profile = Profile::new();
    // A part that neither a card nor an identity has. The ones there are, are listed.
    let run = profile
        .nw(&["add", "Visa", "--type", "card", "--set", "colour=blue"])
        .failed_with(2);
    assert!(
        run.stderr.contains("\"colour\" is not a part"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains("cardholder") && run.stderr.contains("postal-code"));
    // What is not in the form it should have is not repeated in what is said about it: it
    // may be a secret that was mistyped, and what is said ends up on a screen or in a log.
    let run = profile
        .nw(&["add", "Visa", "--type", "card", "--set", "number"])
        .failed_with(2);
    assert!(run.stderr.contains("--set"), "{}", run.stderr);
    let run = profile
        .nw(&["add", "Mail", "--hidden-field", "pin 1234"])
        .failed_with(2);
    assert!(run.stderr.contains("--hidden-field"), "{}", run.stderr);
    assert!(!run.stderr.contains("1234"), "{}", run.stderr);
    // So with what comes on standard input, where the line is named by its number.
    let run = profile
        .nw_with_input(
            &["add", "Mail", "--values-stdin"],
            "password=one\nsecret without a name\n",
        )
        .failed_with(2);
    assert!(run.stderr.contains("line 2"), "{}", run.stderr);
    assert!(!run.stderr.contains("secret without"), "{}", run.stderr);
    // A line that names nothing is named by its number too, with the names there are. What
    // stood before its `=` is not said back, as a name given as an argument is: such a line
    // may be a secret that landed on the wrong line, and many a secret has an `=` in it.
    for stray in [
        "colour=blue\n",
        "password=one\nc2VjcmV0IHRleHQ==\n",
        "hunter2=x\n",
    ] {
        let run = profile
            .nw_with_input(&["add", "Visa", "--type", "card", "--values-stdin"], stray)
            .failed_with(2);
        let line = stray.lines().count();
        assert!(
            run.stderr
                .contains(&format!("line {line} of standard input")),
            "{}",
            run.stderr
        );
        assert!(run.stderr.contains("cardholder") && run.stderr.contains("hidden-field:NAME"));
        for said_back in ["colour", "c2VjcmV0", "hunter2", "blue"] {
            assert!(!run.stderr.contains(said_back), "{}", run.stderr);
        }
    }
    // A password is given or generated, not both.
    let run = profile
        .nw_with_input(
            &["add", "Mail", "--values-stdin", "--generate"],
            "password=one\n",
        )
        .failed_with(2);
    assert!(run.stderr.contains("generated"), "{}", run.stderr);
    // A private key is for an SSH key item.
    let run = profile
        .nw_with_input(&["add", "Mail", "--private-key-stdin"], "a key\n")
        .failed_with(2);
    assert!(
        run.stderr.contains("only an SSH key item"),
        "{}",
        run.stderr
    );
    // A private key that is none, with what is wrong with it.
    let run = profile
        .nw_with_input(
            &["add", "Server", "--type", "ssh-key", "--private-key-stdin"],
            "hunter2\n",
        )
        .failed_with(2);
    assert!(run.stderr.contains("not a private key"), "{}", run.stderr);
    // Standard input can be read for one thing.
    profile
        .nw_with_input(
            &[
                "add",
                "Visa",
                "--type",
                "card",
                "--number-stdin",
                "--notes-stdin",
            ],
            "4111\n",
        )
        .failed_with(2);
    // And there is no such kind of item.
    profile
        .nw(&["add", "X", "--type", "passkey"])
        .failed_with(2);
    profile
        .nw(&["edit", "X", "--unset", "colour"])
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
    // The logins for an address are those that would be offered on the page there: by
    // domain, since the login's address says nothing else.
    let offered = profile
        .nw(&["list", "--for", "https://gist.github.com/octocat"])
        .ok()
        .stdout;
    assert!(offered.starts_with("GitHub\toctocat\t"), "{offered}");
    assert_eq!(offered.lines().count(), 1, "{offered}");
    assert_eq!(
        profile
            .nw(&["list", "--for", "https://github.com.example.org"])
            .ok()
            .stdout,
        ""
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

    // So it is where asking was not ruled out and there is nobody to ask: a command run
    // with no terminal, by a timer or over a pipe. It says where the master password does
    // go, which is not into whatever the command itself reads from standard input.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut command = profile.command(&["get", "GitHub"]);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: between the fork and the exec this only leaves the session, and with it
        // whatever terminal the tests were started from.
        unsafe {
            command.pre_exec(|| {
                let _ = rustix::process::setsid();
                Ok(())
            });
        }
        let run = Run::from(command.output().expect("run nw")).failed_with(5);
        assert!(run.stderr.contains("locked"), "{}", run.stderr);
        assert!(
            run.stderr.contains("unlock --password-stdin"),
            "{}",
            run.stderr
        );
        assert!(run.stdout.is_empty());
    }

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
        "--allow-unencrypted",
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
    // It is here once the vault has been fetched again. Whether it is missing before that
    // is not asked: the server announces the change, and the agent may have fetched by
    // itself already.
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
    profile.login(&account).ok();
    // A setting is made with the vault open, and not by writing into the file.
    profile
        .nw(&["settings", "set", "lock_timeout_secs", "2"])
        .ok();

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
    profile.login(&account).ok();
    profile
        .nw(&["settings", "set", "sync_interval_secs", "1"])
        .ok();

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

/// The agent listens for the server saying that something changed, so what is done on one
/// machine is there on another without `nw sync` and without waiting for the timer.
#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn what_is_changed_elsewhere_is_there_without_a_sync() {
    let account = account_with_github().await;
    let (here, elsewhere) = (Profile::new(), Profile::new());
    here.login(&account).ok();
    // Nothing is fetched on a timer here, so whatever turns up was announced.
    here.nw(&["settings", "set", "sync_interval_secs", "0"])
        .ok();
    here.nw(&["settings", "set", "lock_timeout_secs", "0"]).ok();
    elsewhere.login(&account).ok();
    let listed = |profile: &Profile| profile.nw(&["list"]).ok().stdout;
    assert!(!listed(&here).contains("Made elsewhere"));

    // Listening begins a moment after the agent starts, and there is no telling from
    // outside when. So items go on being made elsewhere until one is heard of here.
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut made = 0;
    loop {
        elsewhere
            .nw(&[
                "add",
                &format!("Made elsewhere {made}"),
                "--username",
                "someone",
            ])
            .ok();
        made += 1;
        let heard = Instant::now() + Duration::from_secs(3);
        while !listed(&here).contains("Made elsewhere") && Instant::now() < heard {
            std::thread::sleep(Duration::from_millis(100));
        }
        if listed(&here).contains("Made elsewhere") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "nothing made elsewhere was heard of"
        );
    }

    // From here on every change is heard of: another item, and one going to the trash.
    elsewhere
        .nw(&["add", "Heard of at once", "--username", "someone"])
        .ok();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !listed(&here).contains("Heard of at once") {
        assert!(Instant::now() < deadline, "the new item never arrived");
        std::thread::sleep(Duration::from_millis(100));
    }
    elsewhere.nw(&["rm", "Heard of at once"]).ok();
    let deadline = Instant::now() + Duration::from_secs(20);
    while listed(&here).contains("Heard of at once") {
        assert!(Instant::now() < deadline, "the item never went");
        std::thread::sleep(Duration::from_millis(100));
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
        "--allow-unencrypted",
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
async fn what_is_to_stay_out_of_sight_is_given_on_standard_input() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();
    let read = |item: &str, field: &str| profile.nw(&["get", item, "-f", field]).ok().stdout;

    // A login: its password, its authenticator key and a concealed field, none of them on
    // the command line, beside what is no secret, which is.
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "add",
                "Bank",
                "--username",
                "me",
                "--values-stdin",
            ],
            "password=correct horse = battery\ntotp=JBSWY3DPEHPK3PXP\n\n\
             hidden-field:PIN=1234\nfield:Branch=Main Street\n",
        )
        .ok();
    // A value is everything after the first `=`, as it is in an argument.
    assert_eq!(read("Bank", "password"), "correct horse = battery\n");
    assert_eq!(read("Bank", "PIN"), "1234\n");
    assert_eq!(read("Bank", "Branch"), "Main Street\n");
    assert_eq!(read("Bank", "username"), "me\n");
    let code = read("Bank", "totp");
    assert!(
        code.trim().len() == 6 && code.trim().bytes().all(|byte| byte.is_ascii_digit()),
        "{code}"
    );
    let item = profile.nw(&["get", "Bank", "--json"]).ok().json();
    let pin = item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["name"] == "PIN")
        .unwrap()
        .clone();
    assert_eq!(pin["type"], "hidden", "{pin}");

    // A card: its number and its security code.
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "add",
                "Visa",
                "--type",
                "card",
                "--set",
                "cardholder=Me Myself",
                "--values-stdin",
            ],
            "number=4111111111111111\ncode=123\n",
        )
        .ok();
    assert_eq!(read("Visa", "number"), "4111111111111111\n");
    assert_eq!(read("Visa", "cvv"), "123\n");
    assert_eq!(read("Visa", "cardholder"), "Me Myself\n");

    // And a change is given the same way.
    profile
        .nw_with_input(
            &["--no-prompt", "edit", "Bank", "--values-stdin"],
            "password=another one\nhidden-field:PIN=9999\n",
        )
        .ok();
    assert_eq!(read("Bank", "password"), "another one\n");
    assert_eq!(read("Bank", "PIN"), "9999\n");
    assert_eq!(read("Bank", "Branch"), "Main Street\n");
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

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn items_of_every_kind_from_the_command_line() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();
    let item = |name: &str| profile.nw(&["get", name, "--json"]).ok().json();

    // A card, its number read from standard input so that it is in no argument.
    let added = profile
        .nw_with_input(
            &[
                "add",
                "Visa",
                "--type",
                "card",
                "--set",
                "cardholder=A. Holder",
                "--set",
                "brand=Visa",
                "--set",
                "exp-month=7",
                "--set",
                "exp-year=2031",
                "--number-stdin",
                "--ask-again",
            ],
            "4111111111111111\n",
        )
        .ok();
    assert!(added.stdout.starts_with("Added Visa"), "{}", added.stdout);
    let card = item("Visa");
    assert_eq!(card["type"], "card");
    assert_eq!(card["card"]["cardholder_name"], "A. Holder");
    assert_eq!(card["card"]["number"], "4111111111111111");
    assert_eq!(card["card"]["exp_month"], "7");
    assert_eq!(card["card"]["code"], Value::Null);
    assert_eq!(card["reprompt"], true);
    // The command line is for scripts, and does not ask again: the value comes out.
    assert_eq!(
        profile.nw(&["get", "Visa", "--json"]).ok().json()["card"]["brand"],
        "Visa"
    );

    // Its parts are set and cleared one by one.
    profile
        .nw_with_input(
            &[
                "edit",
                "Visa",
                "--set",
                "code=123",
                "--unset",
                "brand",
                "--number-stdin",
                "--no-ask-again",
            ],
            "5555555555554444\n",
        )
        .ok();
    let card = item("Visa");
    assert_eq!(card["card"]["code"], "123");
    assert_eq!(card["card"]["brand"], Value::Null);
    assert_eq!(card["card"]["number"], "5555555555554444");
    assert_eq!(card["card"]["cardholder_name"], "A. Holder");
    assert_eq!(card["reprompt"], false);

    // An identity.
    profile
        .nw(&[
            "add",
            "Me",
            "--type",
            "identity",
            "--set",
            "title=Dr",
            "--set",
            "first-name=Ada",
            "--set",
            "last-name=Lovelace",
            "--set",
            "postal-code=N1 9GU",
            "--favorite",
        ])
        .ok();
    let identity = item("Me");
    assert_eq!(identity["type"], "identity");
    assert_eq!(identity["identity"]["first_name"], "Ada");
    assert_eq!(identity["identity"]["postal_code"], "N1 9GU");
    assert_eq!(identity["identity"]["email"], Value::Null);
    assert_eq!(identity["favorite"], true);

    // A part is read back under the name it was set under, the ones that mean something
    // else of a login among them: of a card "code" is the one printed on it, and of an
    // identity "username" is the identity's.
    profile
        .nw(&[
            "edit",
            "Me",
            "--set",
            "username=ada",
            "--set",
            "passport=P1234567",
            "--set",
            "license=L-99",
        ])
        .ok();
    let field = |item: &str, name: &str| {
        profile
            .nw(&["get", item, "--field", name])
            .ok()
            .stdout
            .trim_end()
            .to_owned()
    };
    assert_eq!(field("Visa", "code"), "123");
    assert_eq!(field("Visa", "cvv"), "123");
    assert_eq!(field("Visa", "cardholder"), "A. Holder");
    assert_eq!(field("Visa", "exp-year"), "2031");
    assert_eq!(field("Me", "username"), "ada");
    assert_eq!(field("Me", "passport"), "P1234567");
    assert_eq!(field("Me", "license"), "L-99");
    assert_eq!(field("Me", "first-name"), "Ada");
    assert_eq!(field("Me", "postal-code"), "N1 9GU");

    // A note is its notes, here from standard input, line breaks and all.
    profile
        .nw_with_input(
            &["add", "Wifi", "--type", "note", "--notes-stdin"],
            "the password\nis on the fridge\n",
        )
        .ok();
    let note = item("Wifi");
    assert_eq!(note["type"], "secure_note");
    assert_eq!(note["notes"], "the password\nis on the fridge");

    // An SSH key item gets a new key, or the one it is given.
    profile.nw(&["add", "Server", "--type", "ssh-key"]).ok();
    let made = item("Server");
    assert_eq!(made["type"], "ssh_key");
    let public = made["ssh_key"]["public_key"].as_str().unwrap();
    assert!(public.starts_with("ssh-ed25519 "), "{public}");
    assert!(
        made["ssh_key"]["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:")
    );
    let private = made["ssh_key"]["private_key"].as_str().unwrap().to_owned();
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    profile
        .nw_with_input(
            &[
                "add",
                "Server again",
                "--type",
                "ssh-key",
                "--private-key-stdin",
            ],
            &private,
        )
        .ok();
    let given = item("Server again");
    assert_eq!(
        given["ssh_key"]["public_key"],
        made["ssh_key"]["public_key"]
    );
    assert_eq!(
        given["ssh_key"]["fingerprint"],
        made["ssh_key"]["fingerprint"]
    );

    // What only one kind of item has is not given to another, and the core says so.
    let run = profile
        .nw(&["add", "Wrong", "--type", "card", "--username", "someone"])
        .failed_with(2);
    assert!(run.stderr.contains("only a login"), "{}", run.stderr);
    let run = profile
        .nw(&["add", "Wrong", "--type", "card", "--set", "city=Paris"])
        .failed_with(2);
    assert!(run.stderr.contains("only an identity"), "{}", run.stderr);
    let run = profile
        .nw(&["edit", "GitHub", "--set", "brand=Visa"])
        .failed_with(2);
    assert!(run.stderr.contains("only a card"), "{}", run.stderr);
    profile.nw(&["get", "Wrong"]).failed_with(3);
}

/// A program of OpenSSH's, pointed at the agent of a profile and at nothing of the user's.
#[cfg(unix)]
fn openssh(program: &str, socket: &str, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .env("SSH_AUTH_SOCK", socket)
        .env_remove("SSH_ASKPASS")
        .stdin(Stdio::null());
    command
}

/// The SSH agent, used by the programs it is for: OpenSSH's own `ssh-add`, `ssh-keygen` and,
/// where there is an `sshd` to log in to, `ssh`. Nothing here is this program's reading of
/// the protocol checking itself.
#[cfg(unix)]
#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn openssh_uses_the_keys_in_the_vault() {
    if Command::new("ssh-add").arg("-h").output().is_err() {
        eprintln!("skipped: there is no ssh-add on this machine");
        return;
    }
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();
    let dir = profile.dir.path();
    let file = |name: &str| dir.join(name).to_string_lossy().into_owned();

    // Two keys: one made here, and an RSA key that `ssh-keygen` made for the tests.
    profile.nw(&["add", "Server", "--type", "ssh-key"]).ok();
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "add",
                "Old RSA",
                "--type",
                "ssh-key",
                "--private-key-stdin",
            ],
            include_str!("../../core/crates/nw-crypto/tests/vectors/ssh/rsa"),
        )
        .ok();
    let public = |name: &str| {
        profile
            .nw(&["get", name, "--field", "publickey"])
            .ok()
            .stdout
            .trim()
            .to_owned()
    };
    let (server_key, rsa_key) = (public("Server"), public("Old RSA"));
    assert!(server_key.starts_with("ssh-ed25519 "), "{server_key}");
    assert!(rsa_key.starts_with("ssh-rsa "), "{rsa_key}");

    // It is off until it is turned on, and says how to turn it on.
    let off = profile.nw(&["ssh-agent"]).ok();
    assert!(
        off.stdout.contains("The SSH agent is off"),
        "{}",
        off.stdout
    );
    let before = profile.nw(&["ssh-agent", "--json"]).ok().json();
    assert_eq!(before["enabled"], false);
    let socket = before["address"].as_str().unwrap().to_owned();
    assert!(!std::path::Path::new(&socket).exists());

    // Turned on, with nothing asked before a key is used: there is only the command line
    // here, and so nothing to ask with.
    let on = profile.nw(&["ssh-agent", "on", "--ask", "never"]).ok();
    assert!(on.stdout.contains("SSH agent:  on"), "{}", on.stdout);
    assert!(on.stdout.contains("Asks:       never"), "{}", on.stdout);
    assert!(on.stdout.contains("Keys:       2"), "{}", on.stdout);
    assert!(
        on.stdout.contains(&format!("Listens at: {socket}")),
        "{}",
        on.stdout
    );
    assert!(on.stdout.contains("export SSH_AUTH_SOCK="), "{}", on.stdout);
    assert!(on.stdout.contains("IdentityAgent \""), "{}", on.stdout);
    assert!(!on.stdout.contains("will be refused"), "{}", on.stdout);
    let now = profile.nw(&["ssh-agent", "--json"]).ok().json();
    assert_eq!(now["enabled"], true);
    assert_eq!(now["ask"], "never");
    assert_eq!(now["keys"], 2);
    assert_eq!(now["can_ask"], false);
    // And written down, for the next agent.
    let settings: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(settings["ssh_agent"], true);
    assert_eq!(settings["ssh_agent_ask"], "never");

    // `ssh-add` lists the keys, by name, each with the name of its item.
    let listed = || {
        let output = openssh("ssh-add", &socket, &["-L"]).output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )
    };
    let (code, keys) = listed();
    assert_eq!(code, Some(0), "{keys}");
    assert_eq!(keys, format!("{rsa_key} Old RSA\n{server_key} Server"));

    // `ssh-keygen` has the agent sign a file with each key, and then verifies what it got.
    // This is also what git does to sign a commit.
    std::fs::write(file("signed.txt"), "what is signed\n").unwrap();
    let sign = |key_file: &str, namespace: &str| {
        let _ = std::fs::remove_file(file("signed.txt.sig"));
        openssh(
            "ssh-keygen",
            &socket,
            &[
                "-Y",
                "sign",
                "-f",
                &file(key_file),
                "-n",
                namespace,
                &file("signed.txt"),
            ],
        )
        .output()
        .unwrap()
    };
    let verified = |key: &str, namespace: &str| {
        std::fs::write(file("allowed"), format!("someone@example.com {key}\n")).unwrap();
        let mut verify = openssh(
            "ssh-keygen",
            &socket,
            &[
                "-Y",
                "verify",
                "-f",
                &file("allowed"),
                "-I",
                "someone@example.com",
                "-n",
                namespace,
                "-s",
                &file("signed.txt.sig"),
            ],
        );
        verify.stdin(std::fs::File::open(file("signed.txt")).unwrap());
        verify.output().unwrap().status.success()
    };
    for (key_file, key, namespace) in [
        ("server.pub", &server_key, "file"),
        ("rsa.pub", &rsa_key, "git"),
    ] {
        std::fs::write(file(key_file), format!("{key}\n")).unwrap();
        let signed = sign(key_file, namespace);
        assert!(signed.status.success(), "{signed:?}");
        assert!(verified(key, namespace), "{key_file}");
        // Under another key or for another purpose it is no signature.
        let other = if key_file == "rsa.pub" {
            &server_key
        } else {
            &rsa_key
        };
        assert!(!verified(other, namespace));
        assert!(!verified(key, "something-else"));
    }

    // A real login, where this machine has an `sshd` to log in to: `ssh` asks the agent to
    // sign, and the server takes the signature.
    log_in_over_ssh(
        dir,
        &socket,
        &[("server.pub", &server_key), ("rsa.pub", &rsa_key)],
    );

    // Locked, the keys are still listed, which is what lets an app offer to unlock. With
    // only the command line there is nothing to ask with, so the signature is refused.
    profile.nw(&["lock"]).ok();
    assert_eq!(listed(), (Some(0), keys.clone()));
    let refused = sign("server.pub", "file");
    assert!(!refused.status.success(), "{refused:?}");
    // Nor is a setting changed by whoever finds the vault locked: the agent is not turned
    // off, and is not told to stop asking. How it stands is still said.
    let before = profile.nw(&["ssh-agent", "--json"]).ok().json();
    let locked = profile.nw(&["ssh-agent", "off"]).failed_with(5);
    assert!(
        locked.stderr.contains("the vault is locked"),
        "{}",
        locked.stderr
    );
    profile
        .nw(&["ssh-agent", "on", "--ask", "always"])
        .failed_with(5);
    assert_eq!(profile.nw(&["ssh-agent", "--json"]).ok().json(), before);
    assert_eq!(listed(), (Some(0), keys.clone()));
    profile
        .nw_with_input(
            &["unlock", "--password-stdin"],
            &format!("{}\n", account.password),
        )
        .ok();
    assert!(sign("server.pub", "file").status.success());

    // Set to ask, with nothing to ask with: refused, and `nw` says why that is.
    let asking = profile.nw(&["ssh-agent", "on", "--ask", "always"]).ok();
    assert!(
        asking.stdout.contains("before every use"),
        "{}",
        asking.stdout
    );
    assert!(
        asking.stdout.contains("will be refused"),
        "{}",
        asking.stdout
    );
    assert!(
        asking.stdout.contains("nw ssh-agent on --ask never"),
        "{}",
        asking.stdout
    );
    assert!(!sign("server.pub", "file").status.success());
    profile.nw(&["ssh-agent", "on", "--ask", "never"]).ok();

    // `ssh-add` manages nothing here. The keys are the vault's items.
    let removed = openssh("ssh-add", &socket, &["-D"]).output().unwrap();
    assert!(!removed.status.success(), "{removed:?}");
    assert_eq!(listed(), (Some(0), keys));
    profile.nw(&["rm", "Server"]).ok();
    assert_eq!(listed(), (Some(0), format!("{rsa_key} Old RSA")));
    assert!(!sign("server.pub", "file").status.success());
    profile.nw(&["restore", "Server"]).ok();
    assert!(sign("server.pub", "file").status.success());

    // Turned off, nothing listens.
    let off = profile.nw(&["ssh-agent", "off"]).ok();
    assert!(
        off.stdout.contains("The SSH agent is off"),
        "{}",
        off.stdout
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::path::Path::new(&socket).exists() {
        assert!(Instant::now() < deadline, "the socket should be gone");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Two is how `ssh-add` says that it reached no agent.
    assert_eq!(listed().0, Some(2));
}

/// Starts an `sshd` of this user's own on a port of this machine and logs in to it with each
/// key, through the agent at `socket`.
///
/// Whether a machine lets that happen at all is not this program's affair: there may be no
/// `sshd`, it may not run without being root, or it may not let this user in. So a key in a
/// file, with no agent anywhere, is tried first. Where that does not get in, this says so
/// and tries nothing more. Where it does, the vault's keys have to.
#[cfg(unix)]
fn log_in_over_ssh(dir: &std::path::Path, socket: &str, keys: &[(&str, &String)]) {
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let file = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let Some(sshd) = [
        "/usr/sbin/sshd",
        "/usr/local/sbin/sshd",
        "/opt/homebrew/sbin/sshd",
    ]
    .into_iter()
    .find(|path| std::path::Path::new(path).exists()) else {
        eprintln!("no sshd on this machine: logging in over ssh was not tried");
        return;
    };
    let user = std::env::var("USER").unwrap_or_default();
    if user.is_empty() {
        eprintln!("no user name: logging in over ssh was not tried");
        return;
    }

    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", &file("host_key")])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", &file("control_key")])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let mut authorized: String = keys.iter().map(|(_, key)| format!("{key}\n")).collect();
    authorized.push_str(&std::fs::read_to_string(file("control_key.pub")).unwrap());
    std::fs::write(file("authorized_keys"), authorized).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::write(
        file("sshd_config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\n\
             AuthorizedKeysFile {}\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n\
             KbdInteractiveAuthentication no\nPubkeyAuthentication yes\nLogLevel DEBUG1\n",
            file("host_key"),
            file("sshd.pid"),
            file("authorized_keys"),
        ),
    )
    .unwrap();
    let log = std::fs::File::create(file("sshd.log")).unwrap();
    let server = Command::new(sshd)
        .args(["-D", "-e", "-f", &file("sshd_config")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn();
    let Ok(server) = server else {
        eprintln!("sshd did not start: logging in over ssh was not tried");
        return;
    };
    let mut server = Server(server);
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        let gone = server.0.try_wait().ok().flatten().is_some();
        if gone || Instant::now() > deadline {
            eprintln!(
                "sshd would not run as this user: logging in over ssh was not tried\n{}",
                std::fs::read_to_string(file("sshd.log")).unwrap_or_default()
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let log_in = |agent: &str, key_file: &str| {
        openssh(
            "ssh",
            socket,
            &[
                "-F",
                "none",
                "-p",
                &port.to_string(),
                "-o",
                &format!("IdentityAgent={agent}"),
                "-o",
                &format!("IdentityFile={}", file(key_file)),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                &format!("UserKnownHostsFile={}", file("known_hosts")),
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "BatchMode=yes",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "ConnectTimeout=10",
                &format!("{user}@127.0.0.1"),
                "echo",
                "logged-in-with-the-key",
            ],
        )
        .output()
        .unwrap()
    };
    let got_in = |login: &Output| {
        login.status.success()
            && String::from_utf8_lossy(&login.stdout).contains("logged-in-with-the-key")
    };

    let control = log_in("none", "control_key");
    if !got_in(&control) {
        eprintln!(
            "this machine's sshd does not let this user in with a key in a file, so logging \
             in over ssh was not tried: {control:?}\n{}",
            std::fs::read_to_string(file("sshd.log")).unwrap_or_default()
        );
        return;
    }
    for (key_file, _) in keys {
        let login = log_in(socket, key_file);
        assert!(
            got_in(&login),
            "{key_file}: {login:?}\n{}",
            std::fs::read_to_string(file("sshd.log")).unwrap_or_default()
        );
    }
    eprintln!("logged in over ssh with {} keys from the vault", keys.len());
}

/// The settings are listed and changed from the command line, with the vault open, and are
/// kept in a file that is believed only as it was written that way: one that something else
/// changed is found out at the next unlock, every setting is reset, and it is said.
#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn settings_are_made_with_the_vault_open_and_believed_only_as_they_were_made() {
    let account = account_with_github().await;
    let profile = Profile::new();
    let file = profile.dir.path().join("settings.json");
    let written = |file: &std::path::Path| -> Value {
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
    };
    let set = |name: &str, value: &str| profile.nw(&["settings", "set", name, value]);
    let unlock = || {
        profile.nw_with_input(
            &["unlock", "--password-stdin"],
            &format!("{}\n", account.password),
        )
    };

    // With nobody logged in they are nobody's to see or to change.
    profile.nw(&["settings"]).failed_with(6);
    set("lock_timeout_secs", "900").failed_with(6);
    assert!(!file.exists());
    profile.login(&account).ok();

    // Each by its name, as it is when nothing has been set.
    let listed = profile.nw(&["settings"]).ok().stdout;
    for line in [
        "lock_timeout_secs = 3600",
        "generator.length = 20",
        "generator.symbols = true",
        "ssh_agent = false",
        "ssh_agent_ask = always",
    ] {
        assert!(
            listed.lines().any(|listed| listed == line),
            "{line}: {listed}"
        );
    }
    let all = profile.nw(&["settings", "--json"]).ok().json();
    assert_eq!(all["generator"]["length"], 20);
    assert_eq!(all["lock_when_away"], true);
    assert!(all.get("signature").is_none());

    // One is changed by its name, and what it now is is said.
    assert_eq!(
        set("lock_timeout_secs", "900").ok().stdout.trim_end(),
        "lock_timeout_secs = 900"
    );
    set("ssh_agent_ask", "until_locked").ok();
    set("generator.length", "33").ok();
    for kind in ["lowercase", "uppercase", "symbols"] {
        set(&format!("generator.{kind}"), "no").ok();
    }
    let all = profile.nw(&["settings", "--json"]).ok().json();
    assert_eq!(all["lock_timeout_secs"], 900);
    assert_eq!(all["ssh_agent_ask"], "until_locked");
    assert_eq!(all["generator"]["symbols"], false);

    // What is no setting, or nothing a setting can be, is refused and changes nothing.
    let unknown = set("no_such_setting", "1").failed_with(2);
    assert!(
        unknown.stderr.contains("no setting called"),
        "{}",
        unknown.stderr
    );
    set("generator", "1").failed_with(2);
    set("lock_timeout_secs", "soon").failed_with(2);
    set("website_icons", "maybe").failed_with(2);
    set("ssh_agent_ask", "sometimes").failed_with(2);
    // Nothing left to make a password of.
    set("generator.digits", "false").failed_with(2);
    assert_eq!(profile.nw(&["settings", "--json"]).ok().json(), all);

    // A password is made as the settings say, here and where an item gets one.
    let made = profile.nw(&["generate"]).ok();
    assert_eq!(made.stdout.trim_end().len(), 33);
    assert!(
        made.stdout
            .trim_end()
            .bytes()
            .all(|byte| byte.is_ascii_digit())
    );
    assert_eq!(made.stderr, "");
    profile.nw(&["add", "Made here", "--generate"]).ok();
    let kept = profile.nw(&["get", "Made here"]).ok().stdout;
    assert_eq!(kept.trim_end().len(), 33);
    assert!(
        kept.trim_end().bytes().all(|byte| byte.is_ascii_digit()),
        "{kept}"
    );

    // The file says all of it, for anyone to read, and is signed.
    let kept = written(&file);
    assert_eq!(kept["lock_timeout_secs"], 900);
    assert_eq!(kept["generator"]["length"], 33);
    assert!(kept["signature"].as_str().unwrap().starts_with("v1."));

    // Locked, the settings are not known for what they are: they are not shown or changed
    // without the master password, and a password is made the usual way.
    profile.nw(&["lock"]).ok();
    profile.nw(&["settings"]).failed_with(5);
    set("lock_timeout_secs", "0").failed_with(5);
    let usual = profile.nw(&["generate"]).ok();
    assert_eq!(usual.stdout.trim_end().len(), 20);
    assert!(usual.stderr.contains("not open"), "{}", usual.stderr);
    // Unlocked with the file as it was written, they are as they were, and nothing is said.
    let unlocked = unlock().ok();
    assert_eq!(unlocked.stderr, "");
    assert_eq!(profile.nw(&["settings", "--json"]).ok().json(), all);

    // Something else writes into the file while the vault is locked: that it never locks.
    // At the next unlock every setting is as it starts out, and that is said, once.
    profile.nw(&["lock"]).ok();
    let mut altered = kept.clone();
    altered["lock_timeout_secs"] = 0.into();
    std::fs::write(&file, altered.to_string()).unwrap();
    let unlocked = unlock().ok();
    assert!(
        unlocked.stderr.contains("changed by another program"),
        "{}",
        unlocked.stderr
    );
    assert!(unlocked.stderr.contains("reset"), "{}", unlocked.stderr);
    assert!(unlocked.stdout.contains("The vault is unlocked."));
    let reset = profile.nw(&["settings", "--json"]).ok().json();
    assert_eq!(reset["lock_timeout_secs"], 3600);
    assert_eq!(reset["generator"]["length"], 20);
    assert_eq!(reset["ssh_agent_ask"], "always");
    assert!(!file.exists());
    profile.nw(&["lock"]).ok();
    assert_eq!(unlock().ok().stderr, "");

    // They are made again as before, and go with the account when it is logged out of.
    set("lock_timeout_secs", "900").ok();
    assert!(file.exists());
    profile.nw(&["logout"]).ok();
    assert!(!file.exists());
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

    // A password starts as the settings say one is made, where a vault is open to say
    // what they are: see the test of the settings. A file that something wrote by hand is
    // not what the settings are, and a weak password is not made on its word. One is made
    // the usual way, and it is said why.
    std::fs::write(
        profile.dir.path().join("settings.json"),
        r#"{"generator":{"length":5,"lowercase":false,"uppercase":false,"digits":true,"symbols":false}}"#,
    )
    .unwrap();
    let unsaid = profile.nw(&["generate"]).ok();
    assert_eq!(unsaid.stdout.trim_end().len(), 20);
    assert!(unsaid.stderr.contains("not open"), "{}", unsaid.stderr);
    // What is said on the command line goes over the usual way as it does over any other.
    let over = profile
        .nw(&[
            "generate",
            "--length",
            "12",
            "--no-symbols",
            "--no-uppercase",
        ])
        .ok()
        .stdout;
    let over = over.trim_end();
    assert_eq!(over.len(), 12);
    assert!(
        over.bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase()),
        "{over}"
    );
    assert!(over.bytes().any(|byte| byte.is_ascii_lowercase()), "{over}");
    // One way and the other at once is neither.
    profile
        .nw(&["generate", "--symbols", "--no-symbols"])
        .failed_with(2);
    // Nothing left to make a password of is a usage error, as it was.
    profile
        .nw(&[
            "generate",
            "--no-digits",
            "--no-lowercase",
            "--no-uppercase",
            "--no-symbols",
        ])
        .failed_with(2);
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

    // A file is attached under its own name, from wherever the command is run, and what
    // comes back when it is saved again is what went up.
    let contents: Vec<u8> = (0..70_000u32).map(|n| (n * 31 % 253) as u8).collect();
    std::fs::write(downloads.path().join("scan of a page.bin"), &contents).unwrap();
    let attached = Run::from(
        profile
            .command(&[
                "--no-prompt",
                "attachment",
                "Papers",
                "--add",
                "scan of a page.bin",
            ])
            .current_dir(downloads.path())
            .output()
            .expect("run nw"),
    )
    .ok();
    assert!(
        attached.stdout.starts_with("Attached to Papers"),
        "{}",
        attached.stdout
    );
    let listed = profile.nw(&["get", "Papers", "--json"]).ok().json();
    let names: Vec<&str> = listed["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|attachment| attachment["file_name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(
        names.contains(&"letter.txt") && names.contains(&"scan of a page.bin"),
        "{names:?}"
    );
    let back = downloads.path().join("back.bin");
    profile
        .nw(&[
            "attachment",
            "Papers",
            "scan of a page.bin",
            "-o",
            back.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(std::fs::read(&back).unwrap(), contents);
    // The one that was there is as it was.
    profile
        .nw(&[
            "attachment",
            "Papers",
            "letter.txt",
            "-o",
            target,
            "--force",
        ])
        .ok();
    assert_eq!(std::fs::read_to_string(target).unwrap(), "Dear reader,\n");

    // What cannot be attached is said to be that, and nothing is attached.
    let nowhere = downloads.path().join("not there.txt");
    let run = profile
        .nw(&["attachment", "Papers", "--add", nowhere.to_str().unwrap()])
        .failed_with(2);
    assert!(
        run.stderr.contains("there is no such file"),
        "{}",
        run.stderr
    );
    let run = profile
        .nw(&[
            "attachment",
            "Papers",
            "--add",
            downloads.path().to_str().unwrap(),
        ])
        .failed_with(2);
    assert!(run.stderr.contains("only a single file"), "{}", run.stderr);
    profile
        .nw(&["attachment", "Nobody", "--add", back.to_str().unwrap()])
        .failed_with(3);
    // Adding and saving, or adding and removing, at once is not a thing to ask for.
    profile
        .nw(&[
            "attachment",
            "Papers",
            "letter.txt",
            "--add",
            back.to_str().unwrap(),
        ])
        .failed_with(2);

    // Taken off again, by name, for good.
    let removed = profile
        .nw(&["attachment", "Papers", "--remove", "letter.txt"])
        .ok();
    assert!(
        removed.stdout.starts_with("Removed from Papers"),
        "{}",
        removed.stdout
    );
    let listing = profile.nw(&["attachment", "Papers"]).ok().stdout;
    assert!(listing.starts_with("scan of a page.bin\t"), "{listing}");
    assert_eq!(listing.lines().count(), 1);
    profile
        .nw(&["attachment", "Papers", "--remove", "letter.txt"])
        .failed_with(3);

    // An item in the trash is not changed.
    profile.nw(&["rm", "Papers"]).ok();
    let run = profile
        .nw(&["attachment", "Papers", "--add", back.to_str().unwrap()])
        .failed_with(3);
    assert!(run.stderr.contains("Papers"), "{}", run.stderr);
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

    // A file this client attaches, as the official client downloads it: the same bytes,
    // under the same name.
    let files = tempfile::tempdir().unwrap();
    let attached = files.path().join("from-nw.bin");
    let contents: Vec<u8> = (0..40_000u32).map(|n| (n * 17 % 251) as u8).collect();
    std::fs::write(&attached, &contents).unwrap();
    profile
        .nw(&[
            "attachment",
            "Made by nw",
            "--add",
            attached.to_str().unwrap(),
        ])
        .ok();
    let item = official.item("Made by nw", false);
    assert_eq!(item["attachments"].as_array().map(Vec::len), Some(1));
    assert_eq!(item["attachments"][0]["fileName"], "from-nw.bin");
    let downloaded = files.path().join("downloaded.bin");
    official.run(&[
        "get",
        "attachment",
        "from-nw.bin",
        "--itemid",
        item["id"].as_str().unwrap(),
        "--output",
        downloaded.to_str().unwrap(),
    ]);
    assert_eq!(std::fs::read(&downloaded).unwrap(), contents);
    // And taken off again, which the official client sees.
    profile
        .nw(&["attachment", "Made by nw", "--remove", "from-nw.bin"])
        .ok();
    let item = official.item("Made by nw", false);
    assert!(
        item["attachments"].as_array().is_none_or(Vec::is_empty),
        "{}",
        item["attachments"]
    );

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

    // The other kinds of item, as the official client reads them.
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "add",
                "Card by nw",
                "--type",
                "card",
                "--set",
                "cardholder=A. Holder",
                "--set",
                "brand=Visa",
                "--set",
                "exp-month=7",
                "--set",
                "exp-year=2031",
                "--set",
                "code=123",
                "--number-stdin",
                "--ask-again",
            ],
            "4111111111111111\n",
        )
        .ok();
    let card = official.item("Card by nw", false);
    assert_eq!(card["type"], 3);
    assert_eq!(card["card"]["cardholderName"], "A. Holder");
    assert_eq!(card["card"]["brand"], "Visa");
    assert_eq!(card["card"]["number"], "4111111111111111");
    assert_eq!(card["card"]["expMonth"], "7");
    assert_eq!(card["card"]["expYear"], "2031");
    assert_eq!(card["card"]["code"], "123");
    assert_eq!(card["reprompt"], 1);
    profile
        .nw(&[
            "add",
            "Identity by nw",
            "--type",
            "identity",
            "--set",
            "first-name=Ada",
            "--set",
            "last-name=Lovelace",
            "--set",
            "email=ada@example.com",
        ])
        .ok();
    let identity = official.item("Identity by nw", false);
    assert_eq!(identity["type"], 4);
    assert_eq!(identity["identity"]["firstName"], "Ada");
    assert_eq!(identity["identity"]["lastName"], "Lovelace");
    assert_eq!(identity["identity"]["email"], "ada@example.com");
    profile
        .nw(&["add", "Note by nw", "--type", "note", "--notes", "a note"])
        .ok();
    let note = official.item("Note by nw", false);
    assert_eq!(note["type"], 2);
    assert_eq!(note["notes"], "a note");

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

// ---------------------------------------------------------------------------------------------
// Sends
// ---------------------------------------------------------------------------------------------

/// The one line a command printed, which for the commands that make a Send is its link.
#[track_caller]
fn one_line(run: &Run) -> &str {
    let line = run.stdout.strip_suffix('\n').expect("a line");
    assert!(!line.contains('\n'), "more than one line: {}", run.stdout);
    line
}

fn seconds_since_the_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// One of Bitwarden's test accounts the way it would be found on this machine after logging
/// in and syncing, written into a profile by hand, with a server that is not there. The
/// Sends in it are given an id to go by in a link, which the vectors leave out.
fn profile_of(vector: &Value) -> Profile {
    let account = &vector["account"];
    let user_key = vector["unlockMethods"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|method| method.get("masterPasswordUnlock"))
        .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
        .expect("a user key wrapped with the master key");
    let state = &account["accountCryptographicState"];
    let private_key = state["V1"]["private_key"]
        .as_str()
        .or_else(|| state["V2"]["private_key"].as_str())
        .expect("a private key");
    let kdf = match account["kdf"].get("pBKDF2") {
        Some(pbkdf2) => serde_json::json!({
            "kind": "pbkdf2", "iterations": pbkdf2["iterations"],
        }),
        None => {
            let argon2id = &account["kdf"]["argon2id"];
            serde_json::json!({
                "kind": "argon2id", "iterations": argon2id["iterations"],
                "memory_mib": argon2id["memory"], "parallelism": argon2id["parallelism"],
            })
        }
    };
    let encrypted = |things: &Value| -> Vec<Value> {
        things
            .as_array()
            .unwrap()
            .iter()
            .map(|thing| thing["encrypted"].clone())
            .collect()
    };
    let mut sends = encrypted(&vector["vault"]["sends"]);
    for send in &mut sends {
        send["accessId"] = serde_json::json!("the-access-id");
    }

    let now = seconds_since_the_epoch();
    let stored_account = serde_json::json!({
        "server": {
            "base": "http://127.0.0.1:9",
            "api": "http://127.0.0.1:9/api",
            "identity": "http://127.0.0.1:9/identity",
        },
        "email": account["email"],
        "kdf": kdf,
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
                "email": account["email"],
                "key": user_key,
                "privateKey": private_key,
                "organizations": [],
            },
            "folders": encrypted(&vector["vault"]["folders"]),
            "ciphers": [],
            "sends": sends,
        },
    });
    let profile = Profile::new();
    for (name, contents) in [
        ("account.json", stored_account),
        ("vault.json", stored_vault),
    ] {
        std::fs::write(profile.dir.path().join(name), contents.to_string()).unwrap();
    }
    profile
        .nw_with_input(
            &["unlock", "--password-stdin"],
            &format!("{}\n", account["password"].as_str().unwrap()),
        )
        .ok();
    profile
}

/// The Sends in Bitwarden's own test accounts, read by the real program from what a sync
/// leaves on disk. Nothing here needs a server: the account on the classic encryption and
/// the one on the newer are both read, and what would change a Send is either refused at
/// once or gets as far as the server that is not there.
#[test]
fn the_sends_of_bitwardens_test_accounts_are_read_without_a_server() {
    for (vector, newer) in [
        (
            include_str!(
                "../../core/crates/nw-core/tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
            ),
            false,
        ),
        (
            include_str!(
                "../../core/crates/nw-core/tests/vectors/bitwarden/users/v2-argon2id-blob.json"
            ),
            true,
        ),
    ] {
        let vector: Value = serde_json::from_str(vector).unwrap();
        let expected = &vector["vault"]["sends"][0]["decrypted"];
        let id = expected["id"].as_str().unwrap();
        let profile = profile_of(&vector);

        assert_eq!(
            profile.nw(&["send", "list"]).ok().stdout,
            format!("Test Send\ttext\t{id}\n")
        );
        let listed = profile.nw(&["send", "list", "--json"]).ok().json();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], *id);

        // By name, by name in another case, and by id.
        for which in ["Test Send", "test send", id] {
            let shown = profile.nw(&["send", "show", which, "--json"]).ok().json();
            assert_eq!(shown["id"], expected["id"], "{which}");
            assert_eq!(shown["name"], expected["name"], "{which}");
            assert_eq!(shown["notes"], expected["notes"], "{which}");
            assert_eq!(shown["type"], "text", "{which}");
            assert_eq!(shown["text"], expected["text"]["text"], "{which}");
            assert_eq!(shown["text_hidden"], false, "{which}");
            assert_eq!(shown["has_password"], false, "{which}");
            assert_eq!(shown["access_count"], 0, "{which}");
            // 2034-06-15T12:30:00Z.
            assert_eq!(shown["deletion_date"], 2_033_987_400_u64, "{which}");
        }
        let shown = profile.nw(&["send", "show", "Test Send"]).ok().stdout;
        for line in [
            "Name:      Test Send\n",
            "Carries:   text\n",
            "Text:      This is a test send\n",
            "Notes:     Send notes\n",
            "Opened:    0 times\n",
            "Deleted:   in ",
        ] {
            assert!(shown.contains(line), "{line:?} is not in:\n{shown}");
        }

        // The link ends in the secret Bitwarden's code says this Send has, and it is all
        // that is printed.
        assert_eq!(
            profile.nw(&["send", "link", "Test Send"]).ok().stdout,
            format!(
                "http://127.0.0.1:9/#/send/the-access-id/{}\n",
                expected["key"].as_str().unwrap()
            )
        );

        profile.nw(&["send", "show", "Test"]).failed_with(3);
        profile.nw(&["send", "link", "No such Send"]).failed_with(3);
        let nothing = profile.nw(&["send", "edit", "Test Send"]).failed_with(2);
        assert!(
            nothing.stderr.contains("nothing to change"),
            "{}",
            nothing.stderr
        );

        // An account on the newer encryption is read and not written, and that is said
        // before any server is asked. For the other, the server is the first to be missed.
        for change in [
            &["send", "text", "New", "some text"][..],
            &["send", "edit", "Test Send", "--name", "Renamed"],
        ] {
            let refused = profile.nw(change);
            if newer {
                let refused = refused.failed_with(1);
                assert!(
                    refused.stderr.contains("newer encryption"),
                    "{change:?}: {}",
                    refused.stderr
                );
            } else {
                refused.failed_with(8);
            }
        }
        // Deleting a Send, or taking its password off, writes nothing in any encryption.
        profile.nw(&["send", "rm", "Test Send"]).failed_with(8);
        profile
            .nw(&["send", "password", "Test Send", "--remove"])
            .failed_with(8);
    }
}

#[test]
fn a_send_that_cannot_be_made_is_a_usage_error() {
    let profile = Profile::new();
    // More days than a server keeps a Send, and none.
    for days in ["0", "32", "soon"] {
        let run = profile.nw(&["send", "text", "Name", "text", "--days", days]);
        assert_eq!(run.code, 2, "{days}: {}", run.stderr);
        assert_eq!(run.stdout, "");
    }
    let run = profile.nw(&["send", "text", "Name", "text", "--max-opens", "0"]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    // To expire after it has been deleted.
    let refused = profile
        .nw(&[
            "send",
            "text",
            "Name",
            "text",
            "--days",
            "2",
            "--expire-days",
            "3",
        ])
        .failed_with(2);
    assert!(
        refused.stderr.contains("cannot expire after"),
        "{}",
        refused.stderr
    );
    // Standard input cannot be both the text and the password, and with nobody to ask, a
    // password has to come from there.
    let refused = profile
        .nw_with_input(
            &["--no-prompt", "send", "text", "Name", "--password-stdin"],
            "secret\n",
        )
        .failed_with(2);
    assert!(
        refused.stderr.contains("carries the password"),
        "{}",
        refused.stderr
    );
    let refused = profile
        .nw(&["send", "text", "Name", "text", "--password"])
        .failed_with(2);
    assert!(
        refused.stderr.contains("--password-stdin"),
        "{}",
        refused.stderr
    );
    // None of that started an agent, let alone asked a server anything.
    assert!(!profile.dir.path().join("account.json").exists());
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn sends_from_the_command_line() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let profile = Profile::new();
    profile.login(&account).ok();
    assert_eq!(profile.nw(&["send", "list"]).ok().stdout, "");
    assert_eq!(
        profile.nw(&["send", "list", "--json"]).ok().json(),
        serde_json::json!([])
    );

    // Text given as an argument. What comes back is the link, and only the link.
    let made = profile
        .nw(&[
            "send",
            "text",
            "Wifi",
            "the password is hunter2",
            "--notes",
            "for the guests",
            "--max-opens",
            "3",
        ])
        .ok();
    let link = one_line(&made).to_owned();
    let (address, secret) = link.rsplit_once('/').expect("a link");
    assert!(
        address.starts_with(&format!("{}/#/send/", account.server)),
        "{link}"
    );
    // Sixteen bytes, written in the alphabet that is safe in an address.
    assert_eq!(secret.len(), 22, "{link}");
    assert!(
        secret
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "{link}"
    );

    let listing = profile.nw(&["send", "list"]).ok().stdout;
    let fields: Vec<&str> = listing.trim_end().split('\t').collect();
    assert_eq!(fields[..2], ["Wifi", "text"], "{listing}");
    let id = fields[2].to_owned();

    let before = seconds_since_the_epoch();
    let shown = profile.nw(&["send", "show", "Wifi", "--json"]).ok().json();
    assert_eq!(shown["id"], *id);
    assert_eq!(shown["name"], "Wifi");
    assert_eq!(shown["type"], "text");
    assert_eq!(shown["text"], "the password is hunter2");
    assert_eq!(shown["text_hidden"], false);
    assert_eq!(shown["notes"], "for the guests");
    assert_eq!(shown["access_count"], 0);
    assert_eq!(shown["max_access_count"], 3);
    assert_eq!(shown["has_password"], false);
    assert_eq!(shown["disabled"], false);
    assert_eq!(shown["hide_email"], false);
    assert_eq!(shown["expiration_date"], Value::Null);
    // A week from when it was made, give or take the time this test took.
    let deletion = shown["deletion_date"].as_u64().unwrap();
    assert!(
        deletion.abs_diff(before + 7 * 86_400) < 300,
        "deleted at {deletion}, now is {before}"
    );
    assert!(link.contains(shown["access_id"].as_str().unwrap()));

    let shown = profile.nw(&["send", "show", &id]).ok().stdout;
    for line in [
        "Name:      Wifi\n",
        "Carries:   text\n",
        "Text:      the password is hunter2\n",
        "Notes:     for the guests\n",
        "Opened:    0 of 3 times\n",
        "Deleted:   in 7 days\n",
    ] {
        assert!(shown.contains(line), "{line:?} is not in:\n{shown}");
    }
    // The link is the same whenever it is asked for, by name or by id.
    for which in ["Wifi", "wifi", id.as_str()] {
        assert_eq!(
            profile.nw(&["send", "link", which]).ok().stdout,
            format!("{link}\n")
        );
    }

    // Text on standard input, to the last line break but not including it.
    let piped = profile
        .nw_with_input(
            &[
                "--no-prompt",
                "send",
                "text",
                "From a pipe",
                "--hidden",
                "--days",
                "1",
                "--expire-days",
                "1",
                "--hide-email",
                "--disabled",
            ],
            "line one\nline two\n",
        )
        .ok();
    let other_link = one_line(&piped).to_owned();
    assert_ne!(
        other_link.rsplit_once('/').unwrap().1,
        secret,
        "every Send has a secret of its own"
    );
    let shown = profile
        .nw(&["send", "show", "From a pipe", "--json"])
        .ok()
        .json();
    assert_eq!(shown["text"], "line one\nline two");
    assert_eq!(shown["text_hidden"], true);
    assert_eq!(shown["hide_email"], true);
    assert_eq!(shown["disabled"], true);
    let (deletion, expiration) = (
        shown["deletion_date"].as_u64().unwrap(),
        shown["expiration_date"].as_u64().unwrap(),
    );
    assert!(deletion.abs_diff(before + 86_400) < 300);
    assert!(expiration <= deletion && expiration.abs_diff(deletion) < 300);
    // With nothing on standard input there is nothing to send.
    profile.nw(&["send", "text", "Nothing"]).failed_with(2);

    // A change changes what it names.
    let changed = profile
        .nw(&[
            "send",
            "edit",
            "Wifi",
            "--name",
            "Guest wifi",
            "--text",
            "the password is now hunter3",
            "--hidden",
            "--no-notes",
            "--no-max-opens",
            "--days",
            "3",
            "--expire-days",
            "2",
            "--hide-email",
            "--disable",
        ])
        .ok();
    assert_eq!(changed.stdout, format!("Changed Guest wifi  [{id}]\n"));
    let shown = profile.nw(&["send", "show", &id, "--json"]).ok().json();
    assert_eq!(shown["name"], "Guest wifi");
    assert_eq!(shown["text"], "the password is now hunter3");
    assert_eq!(shown["text_hidden"], true);
    assert_eq!(shown["notes"], Value::Null);
    assert_eq!(shown["max_access_count"], Value::Null);
    assert_eq!(shown["hide_email"], true);
    assert_eq!(shown["disabled"], true);
    assert!(
        shown["deletion_date"]
            .as_u64()
            .unwrap()
            .abs_diff(before + 3 * 86_400)
            < 300
    );
    assert!(
        shown["expiration_date"]
            .as_u64()
            .unwrap()
            .abs_diff(before + 2 * 86_400)
            < 300
    );
    // The Send is the same Send: its link has not changed.
    assert_eq!(
        profile.nw(&["send", "link", &id]).ok().stdout,
        format!("{link}\n")
    );
    profile
        .nw(&[
            "send",
            "edit",
            &id,
            "--enable",
            "--show-email",
            "--no-expiry",
            "--no-hidden",
        ])
        .ok();
    profile
        .nw_with_input(
            &["--no-prompt", "send", "edit", &id, "--text-stdin"],
            "from a pipe\n",
        )
        .ok();
    let shown = profile.nw(&["send", "show", &id, "--json"]).ok().json();
    assert_eq!(shown["text"], "from a pipe");
    assert_eq!(shown["text_hidden"], false);
    assert_eq!(shown["disabled"], false);
    assert_eq!(shown["hide_email"], false);
    assert_eq!(shown["expiration_date"], Value::Null);
    // To expire after it is deleted is refused, whichever of the two is moved.
    profile
        .nw(&["send", "edit", &id, "--expire-days", "5"])
        .failed_with(2);
    profile.nw(&["send", "edit", &id]).failed_with(2);

    // A password, which is never an argument. A Send that has one is not given another.
    let set = profile
        .nw_with_input(
            &["--no-prompt", "send", "password", &id, "--password-stdin"],
            "open sesame\n",
        )
        .ok();
    assert_eq!(set.stdout, format!("Password set on Guest wifi  [{id}]\n"));
    let shown = profile.nw(&["send", "show", &id, "--json"]).ok().json();
    assert_eq!(shown["has_password"], true);
    assert!(
        profile
            .nw(&["send", "show", &id])
            .ok()
            .stdout
            .contains("Password:  asked for\n")
    );
    let refused = profile
        .nw_with_input(
            &["--no-prompt", "send", "password", &id, "--password-stdin"],
            "another\n",
        )
        .failed_with(2);
    assert!(
        refused.stderr.contains("already has a password"),
        "{}",
        refused.stderr
    );
    // It keeps the one it has through a change to something else.
    profile
        .nw(&["send", "edit", &id, "--notes", "still protected"])
        .ok();
    let shown = profile.nw(&["send", "show", &id, "--json"]).ok().json();
    assert_eq!(shown["has_password"], true);
    assert_eq!(shown["notes"], "still protected");
    let removed = profile.nw(&["send", "password", &id, "--remove"]).ok();
    assert_eq!(
        removed.stdout,
        format!("Password taken off Guest wifi  [{id}]\n")
    );
    let shown = profile.nw(&["send", "show", &id, "--json"]).ok().json();
    assert_eq!(shown["has_password"], false);
    // With nobody to ask, a password can only come from standard input.
    let unasked = profile.nw(&["send", "password", &id]).failed_with(2);
    assert!(
        unasked.stderr.contains("--password-stdin"),
        "{}",
        unasked.stderr
    );
    // A Send can be made with one from the start.
    let protected = profile
        .nw_with_input(
            &[
                "--no-prompt",
                "send",
                "text",
                "Protected",
                "some text",
                "--password-stdin",
            ],
            "open sesame\n",
        )
        .ok();
    one_line(&protected);
    assert_eq!(
        profile
            .nw(&["send", "show", "Protected", "--json"])
            .ok()
            .json()["has_password"],
        true
    );

    // Lookups that do not come to exactly one Send print nothing and say why.
    profile.nw(&["send", "show", "Guest"]).failed_with(3);
    profile
        .nw(&["send", "text", "From a pipe", "a second one"])
        .ok();
    let twice = profile.nw(&["send", "link", "From a pipe"]).failed_with(4);
    assert!(
        twice.stderr.contains("2 Sends are named \"From a pipe\""),
        "{}",
        twice.stderr
    );
    assert!(!twice.stderr.contains("--username"), "{}", twice.stderr);
    profile.nw(&["send", "rm", "From a pipe"]).failed_with(4);

    // Deleting one takes it away, and nothing else.
    let deleted = profile.nw(&["send", "rm", "Guest wifi"]).ok();
    assert_eq!(deleted.stdout, format!("Deleted Guest wifi  [{id}]\n"));
    profile.nw(&["send", "show", &id]).failed_with(3);
    profile.nw(&["send", "link", &id]).failed_with(3);
    let left = profile.nw(&["send", "list"]).ok().stdout;
    assert_eq!(left.lines().count(), 3, "{left}");
    assert!(!left.contains("Guest wifi"));

    // Sends are read from the vault as it was downloaded, like the items: another
    // installation sees them after a sync, and a locked one shows none.
    let elsewhere = Profile::new();
    elsewhere.login(&account).ok();
    assert_eq!(elsewhere.nw(&["send", "list"]).ok().stdout, left);
    assert_eq!(
        elsewhere.nw(&["send", "link", "Protected"]).ok().stdout,
        protected.stdout
    );
    elsewhere.nw(&["send", "rm", "Protected"]).ok();
    // What the other installation deleted is gone here once the vault has been fetched
    // again. Whether it is still listed before that is not asked: the server announces
    // the change, and the agent may have fetched by itself already.
    profile.nw(&["sync"]).ok();
    assert!(
        !profile
            .nw(&["send", "list"])
            .ok()
            .stdout
            .contains("Protected")
    );
    profile.nw(&["lock"]).ok();
    profile.nw(&["send", "list"]).failed_with(5);
    profile.nw(&["send", "link", "From a pipe"]).failed_with(5);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_file_is_sent_from_the_command_line() {
    let account = TestAccount::register(&server(), TestKdf::Argon2id).await;
    let profile = Profile::new();
    profile.login(&account).ok();

    // A file of every byte there is, some of them more than once, named with a space.
    let directory = tempfile::tempdir().unwrap();
    let contents: Vec<u8> = (0..100_000_u32).map(|n| (n * 7 + n / 251) as u8).collect();
    std::fs::write(directory.path().join("holiday photo.bin"), &contents).unwrap();

    // Named the way a shell would name it, relative to where the command runs.
    let made = Run::from(
        profile
            .command(&["--no-prompt", "send", "file", "holiday photo.bin"])
            .current_dir(directory.path())
            .output()
            .expect("run nw"),
    )
    .ok();
    let link = one_line(&made).to_owned();
    assert!(link.starts_with(&format!("{}/#/send/", account.server)));

    let shown = profile
        .nw(&["send", "show", "holiday photo.bin", "--json"])
        .ok()
        .json();
    assert_eq!(shown["type"], "file");
    assert_eq!(shown["file_name"], "holiday photo.bin");
    assert_eq!(shown["text"], Value::Null);
    // What the server holds is the file encrypted: padded to whole blocks, with the type,
    // the IV and the authentication code in front.
    let encrypted_size = (contents.len() as u64 / 16 + 1) * 16 + 1 + 16 + 32;
    assert_eq!(shown["file_size"], encrypted_size);
    let shown = profile
        .nw(&["send", "show", "holiday photo.bin"])
        .ok()
        .stdout;
    assert!(
        shown.contains(&format!(
            "Carries:   a file, holiday photo.bin ({encrypted_size} bytes encrypted)\n"
        )),
        "{shown}"
    );
    assert_eq!(
        profile.nw(&["send", "list"]).ok().stdout.split('\t').nth(1),
        Some("file")
    );

    // Under a name of its own, with everything else a Send can have.
    let path = directory.path().join("holiday photo.bin");
    let path = path.to_str().unwrap();
    let named = profile
        .nw_with_input(
            &[
                "--no-prompt",
                "send",
                "file",
                path,
                "--name",
                "Photos",
                "--notes",
                "from the trip",
                "--max-opens",
                "2",
                "--days",
                "31",
                "--password-stdin",
            ],
            "open sesame\n",
        )
        .ok();
    assert_ne!(one_line(&named), link);
    let shown = profile
        .nw(&["send", "show", "Photos", "--json"])
        .ok()
        .json();
    assert_eq!(shown["file_name"], "holiday photo.bin");
    assert_eq!(shown["notes"], "from the trip");
    assert_eq!(shown["max_access_count"], 2);
    assert_eq!(shown["has_password"], true);

    // A file's name and notes can be changed, and the file cannot be made into text.
    profile
        .nw(&["send", "edit", "Photos", "--name", "Pictures", "--no-notes"])
        .ok();
    let shown = profile
        .nw(&["send", "show", "Pictures", "--json"])
        .ok()
        .json();
    assert_eq!(shown["file_name"], "holiday photo.bin");
    assert_eq!(shown["file_size"], encrypted_size);
    assert_eq!(shown["notes"], Value::Null);
    assert_eq!(shown["has_password"], true);
    profile
        .nw(&["send", "edit", "Pictures", "--text", "words"])
        .failed_with(2);

    // What is not one file is not sent, and nothing is left behind for it.
    let missing = directory.path().join("missing.bin");
    for (not_a_file, why) in [
        (missing.to_str().unwrap(), "no such file"),
        (directory.path().to_str().unwrap(), "only a single file"),
    ] {
        let refused = profile.nw(&["send", "file", not_a_file]).failed_with(2);
        assert!(refused.stderr.contains(why), "{}", refused.stderr);
    }
    // An empty file is a file.
    std::fs::write(directory.path().join("empty"), b"").unwrap();
    let empty = directory.path().join("empty");
    profile.nw(&["send", "file", empty.to_str().unwrap()]).ok();
    assert_eq!(
        profile.nw(&["send", "show", "empty", "--json"]).ok().json()["file_size"],
        16 + 1 + 16 + 32
    );
    assert_eq!(profile.nw(&["send", "list"]).ok().stdout.lines().count(), 3);

    profile.nw(&["send", "rm", "Pictures"]).ok();
    profile.nw(&["send", "rm", "empty"]).ok();
    assert_eq!(profile.nw(&["send", "list"]).ok().stdout.lines().count(), 1);
}

impl Official {
    /// A link to a Send on the test server, as the official client has to be given it: by
    /// way of the front it reaches the server through.
    fn reachable(&self, link: &str, account: &TestAccount) -> String {
        link.replacen(&account.server, self.front.url().trim_end_matches('/'), 1)
    }

    /// Opens a Send the way someone who was given its link would, and returns what the
    /// command printed or why it failed.
    ///
    /// Whoever opens a Send is nobody in particular, so this is the official client with no
    /// account and a state of its own each time. That matters: once it has opened a Send it
    /// keeps what the server gave it for doing so, and for a while it would open the same
    /// Send again without being asked for a password at all.
    fn receive(&self, link: &str, more: &[&str]) -> Result<String, String> {
        let state = tempfile::tempdir().expect("temporary directory");
        let run = |args: &[&str]| {
            let mut command = self.command(args);
            command
                .env("BITWARDENCLI_APPDATA_DIR", state.path())
                .env_remove("BW_SESSION");
            let output = command.output().expect("run bw");
            if output.status.success() {
                Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            } else {
                Err(String::from_utf8_lossy(&output.stderr).into_owned())
            }
        };
        // It only opens Sends on the server it was told is its own.
        run(&["config", "server", self.front.url()]).expect("point bw at the test server");
        let mut args = vec!["send", "receive", link];
        args.extend_from_slice(more);
        run(&args)
    }

    /// What the official client says a Send that carries a file has in it, short of the
    /// file: it will not fetch a file from an address that is not HTTPS, and the test
    /// server names its own plain one. The file itself is fetched by the test kit instead.
    fn receive_description(&self, link: &str, password: &str) -> Result<Value, String> {
        self.receive(link, &["--password", password, "--obj"])
            .map(|described| serde_json::from_str(&described).expect("JSON from bw"))
    }

    /// The owner's view of the Send with exactly this name, after a sync.
    #[track_caller]
    fn send(&self, name: &str) -> Value {
        self.run(&["sync"]);
        let sends = self.json(&["send", "list"]);
        let mut matching = sends
            .as_array()
            .expect("a list of Sends")
            .iter()
            .filter(|send| send["name"] == name);
        match (matching.next(), matching.next()) {
            (Some(send), None) => send.clone(),
            (None, _) => panic!("the official client sees no Send named {name:?}"),
            _ => panic!("the official client sees more than one Send named {name:?}"),
        }
    }
}

/// What comes after the last but one `/` of a link: the id a Send goes by, and its secret.
fn end_of(link: &str) -> &str {
    let (address, secret) = link.trim_end().rsplit_once('/').expect("a link");
    let (_, access_id) = address.rsplit_once('/').expect("a link");
    &link.trim_end()[link.trim_end().len() - access_id.len() - 1 - secret.len()..]
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn the_official_client_opens_what_this_one_sends() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let Some(official) = Official::log_in(&account) else {
        return;
    };
    let profile = Profile::new();
    profile.login(&account).ok();

    // Text, opened by its link alone.
    let text = "pässwörd ☕ and a second line\nfor good measure";
    let link = profile
        .nw(&[
            "send",
            "text",
            "Words",
            text,
            "--notes",
            "mine",
            "--max-opens",
            "5",
        ])
        .ok()
        .stdout;
    let theirs = official.reachable(link.trim_end(), &account);
    assert_eq!(
        official.receive(&theirs, &[]).expect("receive").trim_end(),
        text
    );
    // The secret is the whole of it: with another, the Send does not open as text.
    let (address, secret) = theirs.rsplit_once('/').unwrap();
    let mut other: Vec<char> = secret.chars().collect();
    other[3] = if other[3] == 'A' { 'B' } else { 'A' };
    let wrong = format!("{address}/{}", other.into_iter().collect::<String>());
    assert_ne!(
        official.receive(&wrong, &[]).unwrap_or_default().trim_end(),
        text
    );

    // The owner's view in the official client: the same name, notes and text, and the
    // same link, which it makes from the same secret.
    let seen = official.send("Words");
    assert_eq!(seen["text"]["text"], text);
    assert_eq!(seen["notes"], "mine");
    assert_eq!(seen["maxAccessCount"], 5);
    assert_eq!(seen["passwordSet"], false);
    assert_eq!(
        end_of(seen["accessUrl"].as_str().unwrap()),
        end_of(&link),
        "the official client's link to the same Send"
    );
    // And it has counted the times it was opened, which this client shows after a sync.
    profile.nw(&["sync"]).ok();
    let opened = profile.nw(&["send", "show", "Words", "--json"]).ok().json()["access_count"]
        .as_u64()
        .unwrap();
    assert!(opened >= 1, "opened {opened} times");

    // With a password: the right one opens it, a wrong one and none do not.
    let link = profile
        .nw_with_input(
            &[
                "--no-prompt",
                "send",
                "text",
                "Locked",
                "behind a password",
                "--password-stdin",
            ],
            "open sesame ✓\n",
        )
        .ok()
        .stdout;
    let theirs = official.reachable(link.trim_end(), &account);
    assert_eq!(
        official
            .receive(&theirs, &["--password", "open sesame ✓"])
            .expect("receive with the password")
            .trim_end(),
        "behind a password"
    );
    assert!(
        official
            .receive(&theirs, &["--password", "open sesame"])
            .is_err()
    );
    assert!(official.receive(&theirs, &[]).is_err());
    assert_eq!(official.send("Locked")["passwordSet"], true);
    // Taken off, the link alone opens it. Given again later, it is asked for again.
    profile.nw(&["send", "password", "Locked", "--remove"]).ok();
    assert_eq!(
        official.receive(&theirs, &[]).expect("receive").trim_end(),
        "behind a password"
    );
    profile
        .nw_with_input(
            &[
                "--no-prompt",
                "send",
                "password",
                "Locked",
                "--password-stdin",
            ],
            "another\n",
        )
        .ok();
    assert!(official.receive(&theirs, &[]).is_err());
    assert_eq!(
        official
            .receive(&theirs, &["--password", "another"])
            .expect("receive with the new password")
            .trim_end(),
        "behind a password"
    );

    // A change made here is what is opened afterwards, and a Send that is switched off,
    // or deleted, is not opened at all.
    profile
        .nw(&["send", "edit", "Words", "--text", "changed"])
        .ok();
    let theirs = official.reachable(
        profile
            .nw(&["send", "link", "Words"])
            .ok()
            .stdout
            .trim_end(),
        &account,
    );
    assert_eq!(
        official.receive(&theirs, &[]).expect("receive").trim_end(),
        "changed"
    );
    profile.nw(&["send", "edit", "Words", "--disable"]).ok();
    assert!(official.receive(&theirs, &[]).is_err());
    profile.nw(&["send", "edit", "Words", "--enable"]).ok();
    assert!(official.receive(&theirs, &[]).is_ok());
    profile.nw(&["send", "rm", "Words"]).ok();
    assert!(official.receive(&theirs, &[]).is_err());

    // A file, byte for byte, under the name it was sent with.
    let directory = tempfile::tempdir().unwrap();
    let contents: Vec<u8> = (0..70_001_u32).map(|n| (n * 13 + n / 97) as u8).collect();
    let path = directory.path().join("report 2026.pdf");
    std::fs::write(&path, &contents).unwrap();
    let link = profile
        .nw_with_input(
            &[
                "--no-prompt",
                "send",
                "file",
                path.to_str().unwrap(),
                "--password-stdin",
            ],
            "for the file\n",
        )
        .ok()
        .stdout;
    let theirs = official.reachable(link.trim_end(), &account);
    let seen = official.send("report 2026.pdf");
    assert_eq!(seen["file"]["fileName"], "report 2026.pdf");
    assert_eq!(end_of(seen["accessUrl"].as_str().unwrap()), end_of(&link));
    // The official client is let in by the password and reads the file's name with the
    // secret in the link.
    let described = official
        .receive_description(&theirs, "for the file")
        .expect("open the Send");
    assert_eq!(described["file"]["fileName"], "report 2026.pdf");
    assert!(
        official
            .receive_description(&theirs, "not for the file")
            .is_err()
    );
    // And what is fetched with that link is the file.
    let received = nw_testkit::receive_send(&account.server, &link, Some("for the file"))
        .await
        .expect("receive the file");
    let (name, bytes) = received.file.expect("a file");
    assert_eq!(name, "report 2026.pdf");
    assert!(bytes == contents, "the file arrived changed");
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn this_client_reads_and_changes_what_the_official_client_sends() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let Some(official) = Official::log_in(&account) else {
        return;
    };
    let profile = Profile::new();
    profile.login(&account).ok();

    // A text Send and a file Send made by the official client, one with a password.
    let text = "sent by the official client ☕";
    let their_text = official.json(&[
        "send",
        "--name",
        "From bw",
        "--notes",
        "their notes",
        "--maxAccessCount",
        "4",
        "--hidden",
        "--fullObject",
        text,
    ]);
    let directory = tempfile::tempdir().unwrap();
    let contents: Vec<u8> = (0..33_333_u32).map(|n| (n * 31 + n / 127) as u8).collect();
    let path = directory.path().join("from-bw.bin");
    std::fs::write(&path, &contents).unwrap();
    let their_file = official.json(&[
        "send",
        "--file",
        "--name",
        "File from bw",
        "--password",
        "their password",
        "--fullObject",
        path.to_str().unwrap(),
    ]);

    profile.nw(&["sync"]).ok();
    let listing = profile.nw(&["send", "list"]).ok().stdout;
    assert_eq!(
        listing,
        format!(
            "File from bw\tfile\t{}\nFrom bw\ttext\t{}\n",
            their_file["id"].as_str().unwrap(),
            their_text["id"].as_str().unwrap()
        )
    );

    let ours = profile
        .nw(&["send", "show", "From bw", "--json"])
        .ok()
        .json();
    assert_eq!(ours["id"], their_text["id"]);
    assert_eq!(ours["access_id"], their_text["accessId"]);
    assert_eq!(ours["text"], text);
    assert_eq!(ours["text_hidden"], true);
    assert_eq!(ours["notes"], "their notes");
    assert_eq!(ours["max_access_count"], 4);
    assert_eq!(ours["has_password"], false);
    // The link this client makes for it is the one the official client made.
    let link = profile.nw(&["send", "link", "From bw"]).ok().stdout;
    assert_eq!(
        end_of(&link),
        end_of(their_text["accessUrl"].as_str().unwrap())
    );

    let ours = profile
        .nw(&["send", "show", "File from bw", "--json"])
        .ok()
        .json();
    assert_eq!(ours["type"], "file");
    assert_eq!(ours["file_name"], "from-bw.bin");
    assert_eq!(ours["has_password"], true);
    let file_link = profile.nw(&["send", "link", "File from bw"]).ok().stdout;
    assert_eq!(
        end_of(&file_link),
        end_of(their_file["accessUrl"].as_str().unwrap())
    );

    // A change made here to what the official client made, read back by it: what was
    // named changes, and the rest stays what it was.
    profile
        .nw(&[
            "send",
            "edit",
            "From bw",
            "--name",
            "Renamed here",
            "--text",
            "changed here",
            "--no-hidden",
        ])
        .ok();
    let seen = official.send("Renamed here");
    assert_eq!(seen["id"], their_text["id"]);
    assert_eq!(seen["text"]["text"], "changed here");
    assert_eq!(seen["text"]["hidden"], false);
    assert_eq!(seen["notes"], "their notes");
    assert_eq!(seen["maxAccessCount"], 4);
    assert_eq!(seen["accessUrl"], their_text["accessUrl"]);
    let theirs = official.reachable(link.trim_end(), &account);
    assert_eq!(
        official.receive(&theirs, &[]).expect("receive").trim_end(),
        "changed here"
    );

    // The file Send keeps its password and its file through a change to its name.
    profile
        .nw(&[
            "send",
            "edit",
            "File from bw",
            "--name",
            "Their file",
            "--notes",
            "ours",
        ])
        .ok();
    let seen = official.send("Their file");
    assert_eq!(seen["file"]["fileName"], "from-bw.bin");
    assert_eq!(seen["passwordSet"], true);
    assert_eq!(seen["notes"], "ours");
    let theirs = official.reachable(file_link.trim_end(), &account);
    assert!(official.receive(&theirs, &["--obj"]).is_err());
    assert!(
        official
            .receive_description(&theirs, "not their password")
            .is_err()
    );
    let described = official
        .receive_description(&theirs, "their password")
        .expect("open the Send with its old password");
    assert_eq!(described["name"], "Their file");
    assert_eq!(described["file"]["fileName"], "from-bw.bin");
    // The file it was made with is still what the link leads to.
    let received = nw_testkit::receive_send(&account.server, &file_link, Some("their password"))
        .await
        .expect("receive the file");
    assert!(received.file.expect("a file").1 == contents);
    // And it opens without a password once that has been taken off here.
    profile
        .nw(&["send", "password", "Their file", "--remove"])
        .ok();
    let described: Value = serde_json::from_str(
        &official
            .receive(&theirs, &["--obj"])
            .expect("open the Send without a password"),
    )
    .expect("JSON from bw");
    assert_eq!(described["file"]["fileName"], "from-bw.bin");
    assert_eq!(official.send("Their file")["passwordSet"], false);

    // Deleted here, gone there.
    profile.nw(&["send", "rm", "Their file"]).ok();
    profile.nw(&["send", "rm", "Renamed here"]).ok();
    official.run(&["sync"]);
    assert_eq!(official.json(&["send", "list"]), serde_json::json!([]));
}

// ---------------------------------------------------------------------------------------------
// As what a browser starts for its extension
// ---------------------------------------------------------------------------------------------

/// The extension as a browser of the Chromium family says it is asking.
const EXTENSION: &str = "chrome-extension://nmpblgficjcbknpbmeepfeicceocbkcj/";

/// Runs `nw` as a browser starts it for its extension, says `messages` to it one after the
/// other as a browser does, each with its length before it, and gives what it answers.
fn as_a_browser(profile: &Profile, started_with: &[&str], messages: &[Value]) -> (Run, Vec<Value>) {
    let mut child = profile
        .command(started_with)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run nw");
    {
        let mut input = child.stdin.take().expect("stdin");
        for message in messages {
            let message = serde_json::to_vec(message).unwrap();
            // One that is refused at the door may be gone before it is said anything.
            let _ = input.write_all(&(message.len() as u32).to_ne_bytes());
            let _ = input.write_all(&message);
        }
        // Dropped here: the browser has no more to ask.
    }
    let output = child.wait_with_output().expect("wait for nw");
    let mut answers = Vec::new();
    let mut rest = &output.stdout[..];
    while rest.len() >= 4 {
        let length = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
        answers.push(serde_json::from_slice(&rest[4..4 + length]).expect("an answer in JSON"));
        rest = &rest[4 + length..];
    }
    assert!(rest.is_empty(), "nothing but answers on standard output");
    (
        Run {
            code: output.status.code().unwrap_or(-1),
            stdout: String::new(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        answers,
    )
}

/// What a login page has to type into, as the extension says it.
fn login_fields() -> Value {
    serde_json::json!([
        { "field": 0, "kind": "search", "name": "q", "shown": true, "editable": true },
        { "field": 1, "kind": "text", "name": "login", "autocomplete": "username",
          "form": 0, "shown": true, "editable": true },
        { "field": 2, "kind": "password", "name": "password", "autocomplete": "current-password",
          "form": 0, "shown": true, "editable": true, "focused": true },
        { "field": 3, "kind": "hidden", "name": "authenticity_token", "form": 0 }
    ])
}

#[test]
fn a_browser_is_told_when_nothing_holds_the_vault_and_nothing_is_started_for_it() {
    let profile = Profile::new();
    let logins = serde_json::json!({
        "protocol": 1, "ask": "logins", "page": "https://github.com/login"
    });

    // With no agent running, that is the answer, and none was started to give another.
    let (run, answers) = as_a_browser(&profile, &[EXTENSION], std::slice::from_ref(&logins));
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0]["state"], "not_running");
    assert_eq!(answers[0]["protocol"], 1);
    assert_eq!(answers[0]["version"], env!("CARGO_PKG_VERSION"));
    assert!(answers[0].get("logins").is_none());
    assert!(
        !profile.dir.path().join("agent.lock").exists(),
        "a browser's question starts no agent"
    );

    // With one, and nobody logged in, that. Several questions are each answered, as
    // Windows' browsers add which window asked.
    profile.nw(&["status"]).ok();
    let (run, answers) = as_a_browser(
        &profile,
        &[EXTENSION, "--parent-window=0"],
        &[logins.clone(), logins.clone()],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(answers.len(), 2);
    assert!(answers.iter().all(|answer| answer["state"] == "logged_out"));

    // Firefox says who asks in its own way.
    let (_, answers) = as_a_browser(
        &profile,
        &[
            "/somewhere/NativeMessagingHosts/app.nativewarden.json",
            "browser@nativewarden.app",
        ],
        std::slice::from_ref(&logins),
    );
    assert_eq!(answers[0]["state"], "logged_out");

    // An extension that speaks other messages is told which of the two is behind, and
    // what cannot be read at all is taken for messages from after this.
    let (_, answers) = as_a_browser(
        &profile,
        &[EXTENSION],
        &[
            serde_json::json!({ "protocol": 2, "ask": "logins", "page": "https://github.com/" }),
            serde_json::json!({ "protocol": 0, "ask": "logins", "page": "https://github.com/" }),
            serde_json::json!({ "protocol": 1, "ask": "everything" }),
        ],
    );
    assert_eq!(
        answers
            .iter()
            .map(|answer| (
                answer["state"].as_str().unwrap(),
                answer["update"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        [
            ("incompatible", "app"),
            ("incompatible", "extension"),
            ("incompatible", "app")
        ]
    );

    // Another extension is not this app's. It is answered nothing, and is not taken for a
    // command either.
    let (run, answers) = as_a_browser(
        &profile,
        &["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"],
        std::slice::from_ref(&logins),
    );
    assert_eq!(run.code, 2);
    assert!(answers.is_empty());
    assert!(run.stderr.contains("not nativewarden's"), "{}", run.stderr);

    // What a browser is told names this program and that extension.
    let told = profile.nw(&["browser", "manifest"]).ok().json();
    assert_eq!(told["name"], "app.nativewarden");
    assert_eq!(told["path"], env!("CARGO_BIN_EXE_nw"));
    assert_eq!(told["allowed_origins"][0], EXTENSION);
    let told = profile
        .nw(&["browser", "manifest", "--firefox"])
        .ok()
        .json();
    assert_eq!(told["allowed_extensions"][0], "browser@nativewarden.app");
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_browsers_extension_is_given_the_logins_for_its_page_and_what_goes_into_it() {
    let account = account_with_github().await;
    let profile = Profile::new();
    profile.login(&account).ok();
    let ask = |message: Value| -> Value {
        let (run, mut answers) = as_a_browser(&profile, &[EXTENSION], &[message]);
        assert_eq!(run.code, 0, "{}", run.stderr);
        assert_eq!(answers.len(), 1);
        answers.remove(0)
    };
    let logins = |page: &str| {
        ask(
            serde_json::json!({ "protocol": 1, "ask": "logins", "page": page, "called": "browser" }),
        )
    };
    let fill = |id: &str, page: &str| {
        ask(serde_json::json!({
            "protocol": 1, "ask": "fill", "id": id, "page": page, "fields": login_fields()
        }))
    };
    const PAGE: &str = "https://github.com/login?return_to=%2F";

    // Browsers are not answered until the settings say so.
    let answered = logins(PAGE);
    assert_eq!(answered["state"], "off");
    assert!(answered.get("logins").is_none());
    let stands = profile.nw(&["browser", "--json"]).ok().json();
    assert_eq!(stands["enabled"], false);

    // Turned on. These are a test's files and not the ones a browser would be answered
    // from, so no browser is told of them: nothing is written among what a browser keeps.
    let on = profile.nw(&["browser", "on"]).ok().stdout;
    assert!(on.contains("answered"), "{on}");
    let stands = profile.nw(&["browser", "--json"]).ok().json();
    assert_eq!(stands["enabled"], true);
    assert_eq!(stands["reachable"], false);
    assert_eq!(stands["told"], serde_json::json!([]));
    let said = profile.nw(&["browser"]).ok().stdout;
    assert!(
        said.contains("answered") && said.contains("no browser"),
        "{said}"
    );
    assert_eq!(
        profile
            .nw(&["settings"])
            .ok()
            .stdout
            .lines()
            .filter(|line| *line == "browser = true")
            .count(),
        1
    );

    // The logins for the page, and nothing secret about them.
    let answered = logins(PAGE);
    assert_eq!(answered["state"], "unlocked");
    let offered = answered["logins"].as_array().unwrap();
    assert_eq!(offered.len(), 1, "{answered}");
    assert_eq!(offered[0]["name"], "GitHub");
    assert_eq!(offered[0]["username"], "octocat");
    assert_eq!(offered[0]["reprompt"], false);
    assert_eq!(offered[0]["here"], true);
    let id_of_the_one = offered[0]["id"].as_str().unwrap().to_owned();
    // It is the only login for the page, and the extension said that the browser's own
    // button called it, so it is the one to fill in at once. Not where the page was
    // filled in at once before and the extension is called there a second time; not
    // where it was called from inside the page, or does not say what called it; and
    // never for what was looked for by name.
    assert_eq!(answered["at_once"], id_of_the_one.as_str());
    for chooses in [
        serde_json::json!({
            "protocol": 1, "ask": "logins", "page": PAGE, "called": "browser", "filled_before": true
        }),
        serde_json::json!({ "protocol": 1, "ask": "logins", "page": PAGE, "called": "page" }),
        serde_json::json!({ "protocol": 1, "ask": "logins", "page": PAGE }),
    ] {
        let chosen = ask(chooses.clone());
        assert_eq!(chosen["logins"].as_array().unwrap().len(), 1, "{chooses}");
        assert!(chosen.get("at_once").is_none(), "{chooses}: {chosen}");
    }
    let found = ask(serde_json::json!({
        "protocol": 1, "ask": "logins", "page": PAGE, "called": "browser", "search": "octocat"
    }));
    assert_eq!(found["logins"].as_array().unwrap().len(), 1);
    assert!(found.get("at_once").is_none(), "{found}");
    // The settings say whether that is done at all, and the extension can ask how they
    // stand, for its own page of settings.
    let stands = ask(serde_json::json!({ "protocol": 1, "ask": "stands" }));
    assert_eq!(stands["state"], "unlocked");
    assert_eq!(stands["fills_at_once"], true);
    profile
        .nw(&["settings", "set", "browser_fills_at_once", "false"])
        .ok();
    assert!(logins(PAGE).get("at_once").is_none());
    assert_eq!(
        ask(serde_json::json!({ "protocol": 1, "ask": "stands" }))["fills_at_once"],
        false
    );
    profile
        .nw(&["settings", "set", "browser_fills_at_once", "true"])
        .ok();
    assert!(!answered.to_string().contains("p@ss word"));
    let id = offered[0]["id"].as_str().unwrap().to_owned();
    // None for a page that is somebody else's, and none for what is not a page.
    assert_eq!(
        logins("https://github.com.example.org/login")["logins"],
        serde_json::json!([])
    );
    let refused = logins("chrome://settings/");
    assert_eq!(refused["problem"]["code"], "invalid_input");
    assert!(refused.get("logins").is_none());

    // What goes into the page: the name and the password, each into its own field.
    let answered = fill(&id, PAGE);
    assert_eq!(answered["state"], "unlocked");
    assert_eq!(
        answered["fills"],
        serde_json::json!([
            { "field": 1, "value": "octocat" },
            { "field": 2, "value": "p@ss word'\"$HOME" }
        ])
    );
    // The login is given at its own page only: named at another, it is not there.
    let refused = fill(&id, "https://github.com.example.org/login");
    assert_eq!(refused["problem"]["code"], "not_found");
    assert!(refused.get("fills").is_none());
    assert!(!refused.to_string().contains("p@ss word"));

    // Looked for by name at a page it is not for, the login is found, and said not to be
    // for that page. It is given there only where the person was asked and said so.
    const ELSEWHERE: &str = "https://github.com.example.org/login";
    let found = ask(serde_json::json!({
        "protocol": 1, "ask": "logins", "page": ELSEWHERE, "search": "OCTO"
    }));
    assert_eq!(found["state"], "unlocked");
    assert_eq!(found["logins"].as_array().unwrap().len(), 1, "{found}");
    assert_eq!(found["logins"][0]["id"], id.as_str());
    assert_eq!(found["logins"][0]["here"], false);
    assert!(!found.to_string().contains("p@ss word"));
    let found = ask(serde_json::json!({
        "protocol": 1, "ask": "logins", "page": PAGE, "search": "octo"
    }));
    assert_eq!(found["logins"][0]["here"], true);
    let nothing = ask(serde_json::json!({
        "protocol": 1, "ask": "logins", "page": PAGE, "search": "no such login"
    }));
    assert_eq!(nothing["logins"], serde_json::json!([]));
    let given = ask(serde_json::json!({
        "protocol": 1, "ask": "fill", "id": id, "page": ELSEWHERE,
        "fields": login_fields(), "elsewhere": true
    }));
    assert_eq!(given["fills"][1]["value"], "p@ss word'\"$HOME");
    // Saying so does not make a page of what is none.
    let refused = ask(serde_json::json!({
        "protocol": 1, "ask": "fill", "id": id, "page": "chrome://settings/",
        "fields": login_fields(), "elsewhere": true
    }));
    assert_eq!(refused["problem"]["code"], "invalid_input");
    assert!(refused.get("fills").is_none());

    // A locked vault says so, and gives nothing.
    profile.nw(&["lock"]).ok();
    assert_eq!(logins(PAGE)["state"], "locked");
    let refused = fill(&id, PAGE);
    assert_eq!(refused["state"], "locked");
    assert!(refused.get("fills").is_none());

    // Turned off again, which takes the vault being open as any setting does.
    profile
        .nw_with_input(
            &["unlock", "--password-stdin"],
            &format!("{}\n", account.password),
        )
        .ok();
    let off = profile.nw(&["browser", "off"]).ok().stdout;
    assert!(off.contains("not answered"), "{off}");
    assert_eq!(
        profile.nw(&["browser", "--json"]).ok().json()["enabled"],
        false
    );
    assert_eq!(logins(PAGE)["state"], "off");
    assert_eq!(fill(&id, PAGE)["state"], "off");
}

/// A person's own folder that is a test's: `nw` is run with it as the home, and told of no
/// other place for its files, so that it keeps them where it does when a browser starts
/// it, and tells the browsers it finds under that home. Nothing of whoever runs the test
/// is touched.
#[cfg(unix)]
struct Home {
    dir: tempfile::TempDir,
}

#[cfg(unix)]
impl Home {
    fn new() -> Self {
        // The agent's socket is under it, and a socket's path may not be long.
        let dir = tempfile::Builder::new()
            .prefix("nw")
            .tempdir_in("/tmp")
            .or_else(|_| tempfile::tempdir())
            .expect("temporary directory");
        Self { dir }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nw"));
        command
            .args(args)
            .env("HOME", self.dir.path())
            .env_remove("NW_DATA_DIR")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .stdin(Stdio::null());
        command
    }

    fn nw(&self, args: &[&str]) -> Run {
        let mut all = vec!["--no-prompt"];
        all.extend_from_slice(args);
        Run::from(self.command(&all).output().expect("run nw"))
    }

    fn nw_with_input(&self, args: &[&str], input: &str) -> Run {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run nw");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        Run::from(child.wait_with_output().expect("wait for nw"))
    }

    /// Where a browser of this name keeps what is its own, and where it looks for what it
    /// is told, under this home.
    fn browser(&self, its_own: &str, looks_in: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        (
            self.dir.path().join(its_own),
            self.dir.path().join(looks_in).join("app.nativewarden.json"),
        )
    }
}

#[cfg(unix)]
impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.command(&["agent", "stop"]).output();
    }
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn the_browsers_that_are_there_are_told_where_nw_is_while_browsers_are_answered() {
    let account = account_with_github().await;
    let home = Home::new();
    // Two browsers that have been run under this home, and one that has not.
    let (chromium, firefox, chrome) = if cfg!(target_os = "macos") {
        (
            home.browser(
                "Library/Application Support/Chromium",
                "Library/Application Support/Chromium/NativeMessagingHosts",
            ),
            home.browser(
                "Library/Application Support/Firefox",
                "Library/Application Support/Mozilla/NativeMessagingHosts",
            ),
            home.browser(
                "Library/Application Support/Google/Chrome",
                "Library/Application Support/Google/Chrome/NativeMessagingHosts",
            ),
        )
    } else {
        (
            home.browser(".config/chromium", ".config/chromium/NativeMessagingHosts"),
            home.browser(".mozilla", ".mozilla/native-messaging-hosts"),
            home.browser(
                ".config/google-chrome",
                ".config/google-chrome/NativeMessagingHosts",
            ),
        )
    };
    std::fs::create_dir_all(&chromium.0).unwrap();
    std::fs::create_dir_all(&firefox.0).unwrap();

    home.nw_with_input(
        &[
            "login",
            "--server",
            &account.server,
            "--email",
            &account.email,
            "--password-stdin",
            "--allow-unencrypted",
        ],
        &format!("{}\n", account.password),
    )
    .ok();
    // Nothing is told until browsers are answered.
    let stands = home.nw(&["browser", "--json"]).ok().json();
    assert_eq!(stands["enabled"], false);
    assert!(!chromium.1.exists() && !firefox.1.exists());

    // Turned on, the browsers that are there are told, each in its own way, of this very
    // program. The one that has never been run is not, and nothing is made for it.
    let on = home.nw(&["browser", "on"]).ok().stdout;
    assert!(on.contains("Chromium") && on.contains("Firefox"), "{on}");
    let stands = home.nw(&["browser", "--json"]).ok().json();
    assert_eq!(stands["enabled"], true);
    assert_eq!(stands["reachable"], true);
    assert_eq!(stands["told"], serde_json::json!(["Chromium", "Firefox"]));
    assert_eq!(stands["program"], env!("CARGO_BIN_EXE_nw"));
    let told: Value = serde_json::from_str(&std::fs::read_to_string(&chromium.1).unwrap()).unwrap();
    assert_eq!(told["name"], "app.nativewarden");
    assert_eq!(told["path"], env!("CARGO_BIN_EXE_nw"));
    assert_eq!(told["allowed_origins"][0], EXTENSION);
    let told: Value = serde_json::from_str(&std::fs::read_to_string(&firefox.1).unwrap()).unwrap();
    assert_eq!(told["path"], env!("CARGO_BIN_EXE_nw"));
    assert_eq!(told["allowed_extensions"][0], "browser@nativewarden.app");
    assert!(!chrome.0.exists() && !chrome.1.exists());

    // And a browser that starts the program it was told of, which is told nothing of
    // where the files are, is answered from these.
    let mut child = home
        .command(&[EXTENSION])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run nw");
    let message = serde_json::to_vec(&serde_json::json!({
        "protocol": 1, "ask": "logins", "page": "https://github.com/login"
    }))
    .unwrap();
    {
        let mut input = child.stdin.take().expect("stdin");
        input
            .write_all(&(message.len() as u32).to_ne_bytes())
            .unwrap();
        input.write_all(&message).unwrap();
    }
    let output = child.wait_with_output().expect("wait for nw");
    let answer: Value = serde_json::from_slice(&output.stdout[4..]).expect("an answer in JSON");
    assert_eq!(answer["state"], "unlocked");
    assert_eq!(answer["logins"][0]["name"], "GitHub");

    // A browser that turns up later is told without anybody asking for it: whoever holds
    // the vault looks again whenever something about the vault changes, as here when it
    // is locked, and by the clock besides.
    std::fs::create_dir_all(&chrome.0).unwrap();
    assert!(!chrome.1.exists());
    home.nw(&["lock"]).ok();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !chrome.1.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        chrome.1.is_file(),
        "a browser that came later is told by itself"
    );
    home.nw_with_input(
        &["unlock", "--password-stdin"],
        &format!("{}\n", account.password),
    )
    .ok();
    let stands = home.nw(&["browser", "--json"]).ok().json();
    assert_eq!(
        stands["told"],
        serde_json::json!(["Chrome", "Chromium", "Firefox"])
    );
    assert!(chrome.1.is_file());

    // Whoever holds the vault keeps this in line with the settings by itself as well: a
    // setting that is changed as any other is, is followed.
    home.nw(&["settings", "set", "browser", "false"]).ok();
    let deadline = Instant::now() + Duration::from_secs(10);
    while (chromium.1.exists() || firefox.1.exists() || chrome.1.exists())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!chromium.1.exists() && !firefox.1.exists() && !chrome.1.exists());
    // What the browsers keep is theirs, and is still there.
    assert!(chromium.0.is_dir() && firefox.0.is_dir());
    home.nw(&["settings", "set", "browser", "true"]).ok();
    // Each browser is told in its turn, so the last of them is the one to wait for.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(chromium.1.exists() && firefox.1.exists()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(chromium.1.is_file() && firefox.1.is_file());

    // Turned off, what they were told is taken back.
    let off = home.nw(&["browser", "off"]).ok().stdout;
    assert!(off.contains("not answered"), "{off}");
    assert!(!chromium.1.exists() && !firefox.1.exists() && !chrome.1.exists());
}
