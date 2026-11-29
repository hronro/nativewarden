//! The socket for whatever fills logins in: a second one, at a path of the host's
//! choosing, that answers only what filling in takes.
//!
//! Nobody is logged in here, so there are no logins: what is tried is the listening and
//! what is refused. The logins themselves are tried where there is a vault: in the core's
//! own tests, and through the C library against a server.
#![cfg(unix)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use nw_agent::{
    Client,
    protocol::{PROTOCOL, Reply, Request},
};
use nw_core::{Core, ErrorCode, FillTarget, Paths, VaultState};

struct Served {
    socket: PathBuf,
    runtime: tokio::runtime::Runtime,
    core: Arc<Core>,
    _directory: tempfile::TempDir,
}

fn serve() -> Served {
    let directory = tempfile::tempdir().unwrap();
    let core = Arc::new(Core::open(Paths::in_dir(directory.path().join("profile"))).unwrap());
    // Somewhere else than the profile, as the place an app shares with its extension is.
    let socket = directory.path().join("fills.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.spawn(nw_agent::serve_fills(core.clone(), socket.clone()));
    Served {
        socket,
        runtime,
        core,
        _directory: directory,
    }
}

/// Connects once something listens, which is a moment after it was asked to.
fn connect(socket: &Path) -> Client {
    let started = Instant::now();
    loop {
        match Client::connect_at(socket) {
            Ok(client) => return client,
            Err(error) if started.elapsed() > Duration::from_secs(10) => {
                panic!("nothing listens at {}: {error}", socket.display())
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn refusal(reply: Reply) -> (ErrorCode, String) {
    match reply {
        Reply::Failure(failure) => (failure.code, failure.message),
        _ => panic!("it was answered"),
    }
}

#[test]
fn the_socket_for_filling_in_answers_what_filling_in_takes_and_nothing_else() {
    let served = serve();
    let mut client = connect(&served.socket);
    assert_eq!(client.greeting().protocol, PROTOCOL);
    assert!(client.is_compatible());
    // The socket is the user's alone.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&served.socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // How things stand is said.
    match client.call(Request::Status).unwrap() {
        Reply::Status(status) => assert_eq!(status.state, VaultState::LoggedOut),
        _ => panic!("no status"),
    }
    // What filling in takes is asked of the core, which has its own answer for someone
    // who is not logged in.
    let asked = client
        .call(Request::FillCandidates {
            targets: vec![FillTarget::Domain("example.com".into())],
            search: String::new(),
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client
        .call(Request::FillCredential {
            id: "an id".into(),
            password: None,
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client
        .call(Request::Unlock {
            password: "a password".into(),
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client.call(Request::AskDeviceUnlock).unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);

    // Anything else is not for this socket: not reading the vault, not changing it, not
    // locking it, and not stopping whoever serves.
    for request in [
        Request::List,
        Request::Sync,
        Request::Lock,
        Request::Logout,
        Request::Stop,
        Request::Sends,
    ] {
        let (code, message) = refusal(client.call(request).unwrap());
        assert_eq!(code, ErrorCode::InvalidInput);
        assert!(message.contains("for filling logins in"), "{message}");
    }
    // And the connection is still good for what it is for.
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
}

#[test]
fn a_socket_that_something_answers_on_is_left_alone_and_one_left_behind_is_taken() {
    let served = serve();
    let first = connect(&served.socket);

    // Someone else who wants the same place is told it is taken, and the first goes on.
    let again = served.runtime.block_on(nw_agent::serve_fills(
        served.core.clone(),
        served.socket.clone(),
    ));
    assert_eq!(again.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    drop(first);
    let mut client = connect(&served.socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // A file that nothing answers on is what a process left behind, and is no obstacle.
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("left-behind.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    served
        .runtime
        .spawn(nw_agent::serve_fills(served.core.clone(), socket.clone()));
    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
}
