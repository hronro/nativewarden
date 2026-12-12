//! Integration tests for the SSH agent listener and OpenSSH agent wire protocol.
//!
//! Tests listener lifecycle (toggling via settings), protocol framing, unsupported-request
//! rejection, and `ssh-add` interoperability. Signing with vault SSH keys is tested in
//! `nw-core` and CLI live tests.

use std::{
    fs,
    io::{self, Read, Write},
    sync::Arc,
    time::{Duration, Instant},
};

use nw_core::{Core, Paths, Settings};

/// Running test agent with `ssh_agent` initially enabled or disabled.
struct Served {
    core: Arc<Core>,
    paths: Paths,
    _runtime: tokio::runtime::Runtime,
    _directory: tempfile::TempDir,
}

fn serve(ssh_agent: bool) -> Served {
    serve_whose(ssh_agent, false)
}

/// Like [`serve`], optionally seeding and unlocking an offline test account (needed when a
/// test modifies settings via `Core::set_settings`).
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

/// Connects to the SSH agent socket/pipe just as `ssh` does.
#[cfg(unix)]
fn connect(paths: &Paths) -> io::Result<impl Read + Write> {
    let stream = std::os::unix::net::UnixStream::connect(paths.ssh_socket_file())?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(stream)
}

#[cfg(windows)]
fn connect(paths: &Paths) -> io::Result<impl Read + Write> {
    /// Win32 `ERROR_PIPE_BUSY`: all pipe instances are currently occupied.
    const PIPE_BUSY: i32 = 231;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(paths.ssh_pipe_name());
        match opened {
            // Retry briefly while pipe instances are busy, matching `ssh`.
            Err(error) if error.raw_os_error() == Some(PIPE_BUSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            opened => return opened,
        }
    }
}

/// Polls until the SSH agent starts or stops listening. On Windows, a named pipe stays alive
/// until all open client handles are closed, so drop connections before waiting for shutdown.
fn wait_until_listening(paths: &Paths, listening: bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while connect(paths).is_ok() != listening {
        assert!(
            Instant::now() < deadline,
            "SSH agent should {} listening",
            if listening { "be" } else { "have stopped" }
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sends one length-prefixed SSH agent request and returns the unframed response body.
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
/// `SSH_AGENT_IDENTITIES_ANSWER` with count = 0.
const NO_KEYS: &[u8] = &[12, 0, 0, 0, 0];

#[test]
fn the_agent_lists_and_signs_and_does_nothing_else() {
    let served = serve(true);
    wait_until_listening(&served.paths, true);
    let mut stream = connect(&served.paths).unwrap();

    // Request identities twice over the same connection (none when logged out).
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);

    // Sign request for an unknown key fails cleanly.
    let mut sign = vec![13];
    sign.extend(string(b"a key nobody has"));
    sign.extend(string(b"something to sign"));
    sign.extend(0_u32.to_be_bytes());
    assert_eq!(ask(&mut stream, &sign).unwrap(), FAILURE);

    // `session-bind@openssh.com` extension is accepted.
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

    // Unsupported mutating/smartcard requests (add, remove, lock, unlock, smartcard) fail.
    for kind in [17_u8, 25, 18, 19, 22, 23, 20] {
        let mut message = vec![kind];
        message.extend(string(b"whatever goes with it"));
        assert_eq!(ask(&mut stream, &message).unwrap(), FAILURE, "{kind}");
    }
    // Unknown extensions and truncated messages fail cleanly without breaking the connection.
    let mut extension = vec![27];
    extension.extend(string(b"query"));
    assert_eq!(ask(&mut stream, &extension).unwrap(), FAILURE);
    assert_eq!(ask(&mut stream, &[13, 0, 0]).unwrap(), FAILURE);
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);

    // Oversized message length drops that connection immediately without allocating; other
    // connections continue to work.
    stream.write_all(&u32::MAX.to_be_bytes()).unwrap();
    stream.write_all(&[11]).unwrap();
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert!(rest.is_empty());
    let mut stream = connect(&served.paths).unwrap();
    assert_eq!(ask(&mut stream, &[11]).unwrap(), NO_KEYS);
}

#[test]
fn the_agent_listens_while_the_setting_says_so() {
    // Starts disabled: SSH socket/pipe is not listening.
    let served = serve_whose(false, true);
    // Wait for the main agent socket to come up first.
    let deadline = Instant::now() + Duration::from_secs(20);
    while nw_agent::Client::connect(&served.paths).is_err() {
        assert!(Instant::now() < deadline, "agent should be listening");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(connect(&served.paths).is_err());

    // Enabling `ssh_agent` dynamically starts the SSH listener without restart.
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

    // Disabling `ssh_agent` stops the listener and removes the Unix socket file.
    drop(stream);
    turn(false);
    wait_until_listening(&served.paths, false);
    #[cfg(unix)]
    assert!(!served.paths.ssh_socket_file().exists());

    // Re-enabling starts it again.
    turn(true);
    wait_until_listening(&served.paths, true);
}

/// Verifies wire-protocol compatibility using OpenSSH's `ssh-add` binary when available.
#[cfg(unix)]
#[test]
fn openssh_talks_to_the_agent() {
    use std::process::Command;

    if Command::new("ssh-add").arg("-h").output().is_err() {
        eprintln!("ssh-add not found; skipping");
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
    // Exit code 1 means connected with no identities (exit code 2 means unreachable agent).
    assert_eq!(listed.status.code(), Some(1), "{listed:?}");
    assert!(said.contains("no identities"), "{listed:?}");

    // Mutating commands like `ssh-add -D` are rejected.
    let removed = ssh_add(&["-D"]);
    assert!(!removed.status.success(), "{removed:?}");
    assert_eq!(ssh_add(&["-l"]).status.code(), Some(1));
}
