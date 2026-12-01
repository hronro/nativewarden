//! The SSH agent as `ssh` meets it: something listening where it was told to look, that
//! answers in SSH's own agent protocol.
//!
//! There are no keys here: nobody is logged in, or the vault that is open has none. What
//! is tried is the listening, that it starts and stops with the setting, and that what this
//! agent does not do is refused rather than misunderstood. Signing with a key is tried
//! where there is a vault with keys in it: in the core's own tests, and from the command
//! line against a server.

use std::{
    fs,
    io::{self, Read, Write},
    sync::Arc,
    time::{Duration, Instant},
};

use nw_core::{Core, Paths, Settings};

/// A profile nobody is logged in to, with the SSH agent turned on or off in its settings,
/// and an agent serving it.
struct Served {
    core: Arc<Core>,
    paths: Paths,
    _runtime: tokio::runtime::Runtime,
    _directory: tempfile::TempDir,
}

fn serve(ssh_agent: bool) -> Served {
    serve_whose(ssh_agent, false)
}

/// The same, on a profile whose vault is open if `open`: an account of one of Bitwarden's
/// vectors, with no server anywhere and no SSH key in it. A setting is changed with the
/// vault open, and at no other time.
fn serve_whose(ssh_agent: bool, open: bool) -> Served {
    let directory = tempfile::tempdir().unwrap();
    let paths = Paths::in_dir(directory.path());
    fs::write(
        directory.path().join("settings.json"),
        serde_json::json!({ "ssh_agent": ssh_agent }).to_string(),
    )
    .unwrap();
    let password =
        open.then(|| nw_core::testing::account_on_disk(nw_core::testing::CLASSIC, &paths));
    let core = Arc::new(Core::open(paths.clone()).unwrap());
    assert_eq!(core.settings().ssh_agent, ssh_agent);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    if let Some(password) = password {
        runtime.block_on(core.unlock(&password)).unwrap();
    }
    runtime.spawn(nw_agent::serve(core.clone()));
    Served {
        core,
        paths,
        _runtime: runtime,
        _directory: directory,
    }
}

/// A connection to the SSH agent, as `ssh` makes one.
#[cfg(unix)]
fn connect(paths: &Paths) -> io::Result<impl Read + Write> {
    let stream = std::os::unix::net::UnixStream::connect(paths.ssh_socket_file())?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(stream)
}

#[cfg(windows)]
fn connect(paths: &Paths) -> io::Result<impl Read + Write> {
    /// What Windows answers while every instance of a pipe is taken by another client.
    const PIPE_BUSY: i32 = 231;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(paths.ssh_pipe_name());
        match opened {
            // A client waits its turn, as `ssh` does, and does not give up at once.
            Err(error) if error.raw_os_error() == Some(PIPE_BUSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            opened => return opened,
        }
    }
}

/// Waits for the agent to be listening, or to have stopped. On Windows a pipe is gone only
/// once the last connection to it is, so whoever waits for it to stop holds none.
fn wait_until_listening(paths: &Paths, listening: bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while connect(paths).is_ok() != listening {
        assert!(
            Instant::now() < deadline,
            "the SSH agent should {} listening",
            if listening { "be" } else { "have stopped" }
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sends one message and reads the answer, both without the length that frames them.
fn ask(stream: &mut (impl Read + Write), message: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(&(message.len() as u32).to_be_bytes())?;
    stream.write_all(message)?;
    stream.flush()?;
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0_u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut answer)?;
    Ok(answer)
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut string = (bytes.len() as u32).to_be_bytes().to_vec();
    string.extend_from_slice(bytes);
    string
}

const FAILURE: &[u8] = &[5];
const SUCCESS: &[u8] = &[6];
/// The answer to a request for the keys when there are none: its kind, and a count of zero.
const NO_KEYS: &[u8] = &[12, 0, 0, 0, 0];

#[test]
fn the_agent_lists_and_signs_and_does_nothing_else() {
    let served = serve(true);
    wait_until_listening(&served.paths, true);
    let mut stream = connect(&served.paths).unwrap();

    // Which keys are there: none, with nobody logged in.
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);
    // And again on the same connection, as `ssh` does.
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);

    // A signature with a key that is not there.
    let mut sign = vec![13];
    sign.extend(string(b"a key nobody has"));
    sign.extend(string(b"something to sign"));
    sign.extend(0_u32.to_be_bytes());
    assert_eq!(ask(&mut stream, &sign).unwrap(), FAILURE);

    // `ssh` saying which connection to a server this is for is taken note of.
    let mut bind = vec![27];
    for part in [
        &b"session-bind@openssh.com"[..],
        b"a host key",
        b"what names the connection",
        b"a signature",
    ] {
        bind.extend(string(part));
    }
    bind.push(0);
    assert_eq!(ask(&mut stream, &bind).unwrap(), SUCCESS);

    // Everything `ssh-add` can ask for but the list is refused: adding a key, with limits
    // and without, removing one, removing all, locking, unlocking, and a smartcard.
    for kind in [17_u8, 25, 18, 19, 22, 23, 20] {
        let mut message = vec![kind];
        message.extend(string(b"whatever goes with it"));
        assert_eq!(ask(&mut stream, &message).unwrap(), FAILURE, "{kind}");
    }
    // So is an extension this agent has not heard of, and a message that is cut short.
    let mut extension = vec![27];
    extension.extend(string(b"query"));
    assert_eq!(ask(&mut stream, &extension).unwrap(), FAILURE);
    assert_eq!(ask(&mut stream, &[13, 0, 0]).unwrap(), FAILURE);
    // After all that it still answers.
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);

    // A message that claims to be longer than any request this agent answers ends the
    // conversation, without the agent waiting for the rest or setting memory aside for it.
    stream.write_all(&u32::MAX.to_be_bytes()).unwrap();
    stream.write_all(&[11]).unwrap();
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert!(rest.is_empty());
    // Others are served as before.
    let mut stream = connect(&served.paths).unwrap();
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);
}

#[test]
fn the_agent_listens_while_the_setting_says_so() {
    // Off is how it starts out, and then nothing listens.
    let served = serve_whose(false, true);
    // The agent for `nw` listens either way; when it does, the SSH agent would by now.
    let deadline = Instant::now() + Duration::from_secs(20);
    while nw_agent::Client::connect(&served.paths).is_err() {
        assert!(Instant::now() < deadline, "the agent should be listening");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(connect(&served.paths).is_err());

    // Turned on while it runs, it starts listening, without being started again.
    let turn = |on: bool| {
        served
            .core
            .set_settings(Settings {
                ssh_agent: on,
                ..served.core.settings()
            })
            .unwrap();
    };
    turn(true);
    wait_until_listening(&served.paths, true);
    let mut stream = connect(&served.paths).unwrap();
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);

    // Turned off, it stops, and on Unix takes its socket away with it.
    drop(stream);
    turn(false);
    wait_until_listening(&served.paths, false);
    #[cfg(unix)]
    assert!(!served.paths.ssh_socket_file().exists());

    // And on again.
    turn(true);
    wait_until_listening(&served.paths, true);
}

/// OpenSSH's own `ssh-add` asks the agent which keys it has, and is told none. That it
/// understands the answer is the point: it is not this program's reading of the protocol
/// checking itself.
#[cfg(unix)]
#[test]
fn openssh_talks_to_the_agent() {
    use std::process::Command;

    if Command::new("ssh-add").arg("-h").output().is_err() {
        eprintln!("skipped: there is no ssh-add on this machine");
        return;
    }
    let served = serve(true);
    wait_until_listening(&served.paths, true);
    let ssh_add = |arguments: &[&str]| {
        Command::new("ssh-add")
            .args(arguments)
            .env("SSH_AUTH_SOCK", served.paths.ssh_socket_file())
            .output()
            .unwrap()
    };

    let listed = ssh_add(&["-l"]);
    let said = String::from_utf8_lossy(&listed.stdout).to_lowercase();
    // One is how `ssh-add` says that it reached an agent that has no keys. Two would be
    // that it reached none.
    assert_eq!(listed.status.code(), Some(1), "{listed:?}");
    assert!(said.contains("no identities"), "{listed:?}");

    // Removing every key is not something this agent does, and `ssh-add` is told so.
    let removed = ssh_add(&["-D"]);
    assert!(!removed.status.success(), "{removed:?}");
    // Nor is locking it.
    assert_eq!(ssh_add(&["-l"]).status.code(), Some(1));
}
