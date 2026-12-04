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
    Client, FillClient, FillPeer, FillPeerCheck, FillState, Unanswered,
    protocol::{PROTOCOL, Reply, Request},
};
use nw_core::{Core, ErrorCode, FillTarget, FillWanted, Paths, VaultState};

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
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    runtime.spawn(nw_agent::serve_fills(core.clone(), listener, None));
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
        match Client::connect_for_fills(socket, None) {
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
            wanted: None,
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client
        .call(Request::Unlock {
            password: "a password".to_owned().into(),
        })
        .unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);
    let asked = client.call(Request::AskDeviceUnlock).unwrap();
    assert_eq!(refusal(asked).0, ErrorCode::NotLoggedIn);

    // Anything else is not for this socket: not reading the vault, not changing it, not
    // locking it, and not stopping whoever serves.
    for request in [
        Request::List {
            trash: true,
            address: None,
        },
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
fn the_client_for_filling_in_says_how_things_stand_and_why_it_got_nothing() {
    // Nothing listens yet: that is said, and nothing is waited for that was not asked.
    let nowhere = tempfile::tempdir().unwrap();
    let mut alone = FillClient::new(nowhere.path().join("fills.sock"), None);
    assert_eq!(alone.state(), FillState::Unreachable);
    assert_eq!(alone.unlock("anything"), Err(Unanswered::Unreachable));
    assert_eq!(alone.account(), None);

    // An app that is there is not waited for, and says that nobody is logged in.
    let served = serve();
    drop(connect(&served.socket));
    let mut client = FillClient::new(&served.socket, None);
    client.add_target(FillTarget::Domain("example.com".into()));
    assert_eq!(client.wait_for_app(), FillState::LoggedOut);
    assert_eq!(client.account(), None);
    assert!(!client.offers_device_unlock());
    // What the core refuses comes back as its reason, with what it said about it.
    assert_eq!(
        client.candidates("", false).map(|logins| logins.len()),
        Err(Unanswered::Failed(ErrorCode::NotLoggedIn))
    );
    assert!(client.message().is_some());
    assert_eq!(
        client
            .credential("an id", None, FillWanted::Password)
            .map(|_| ()),
        Err(Unanswered::Failed(ErrorCode::NotLoggedIn))
    );
    assert_eq!(
        client.ask_device_unlock(),
        Err(Unanswered::Failed(ErrorCode::NotLoggedIn))
    );
    // A question that is answered leaves nothing said about the one before.
    assert_eq!(client.state(), FillState::LoggedOut);
    assert_eq!(client.message(), None);

    // What is not the app is told nothing, and that is what is said about it.
    let nobody: FillPeerCheck = Arc::new(|_: &FillPeer| false);
    let mut wary = FillClient::new(&served.socket, Some(nobody));
    assert_eq!(wary.state(), FillState::Untrusted);
    assert_eq!(
        wary.unlock("the master password"),
        Err(Unanswered::Untrusted)
    );

    // An app that has gone is unreachable, and one that comes back is found again.
    drop(served);
    assert_eq!(client.state(), FillState::Unreachable);
}

#[test]
fn whatever_is_where_the_host_listens_makes_way_for_it() {
    // A file that nothing answers on is what a process left behind, and is no obstacle.
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("fills.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let served = serve();
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    let first = served
        .runtime
        .spawn(nw_agent::serve_fills(served.core.clone(), listener, None));
    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // Nor is something that got there first and answers: the place is the host's, and
    // what looks for the host there is to find the host. A squatter that stays in the way
    // would be handed what is typed into whatever fills logins in.
    let squatter = std::os::unix::net::UnixListener::bind(directory.path().join("other.sock"));
    drop(squatter);
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    let second = served
        .runtime
        .spawn(nw_agent::serve_fills(served.core.clone(), listener, None));
    // The one that was there goes, and does not take the newcomer's socket with it.
    first.abort();
    let _ = served.runtime.block_on(first);
    assert!(
        socket.exists(),
        "the socket of the one that took over is still there"
    );
    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // When the last one goes, so does the socket.
    second.abort();
    let _ = served.runtime.block_on(second);
    assert!(!socket.exists());
    // A place that cannot be listened at is said to be that, at once.
    let nowhere = directory.path().join("no such folder").join("fills.sock");
    assert!(nw_agent::listen_for_fills(&nowhere).is_err());
}

#[test]
fn each_end_asks_whether_the_other_is_its_own_before_a_word_is_said() {
    use std::sync::Mutex;

    let directory = tempfile::tempdir().unwrap();
    let core = Arc::new(Core::open(Paths::in_dir(directory.path().join("profile"))).unwrap());
    let socket = directory.path().join("fills.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // The host is asked about whoever connects, and told what the system knows of it.
    let seen: Arc<Mutex<Vec<FillPeer>>> = Arc::default();
    let welcome = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let check: FillPeerCheck = {
        let (seen, welcome) = (seen.clone(), welcome.clone());
        Arc::new(move |peer: &FillPeer| {
            seen.lock().unwrap().push(peer.clone());
            welcome.load(std::sync::atomic::Ordering::SeqCst)
        })
    };
    let listener = nw_agent::listen_for_fills(&socket).unwrap();
    runtime.spawn(nw_agent::serve_fills(core.clone(), listener, Some(check)));

    let mut client = connect(&socket);
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
    let peer = seen.lock().unwrap().last().cloned().expect("it was asked");
    #[cfg(target_os = "macos")]
    {
        // The peer is this very process, and the system says so both ways.
        assert_eq!(peer.process_id, Some(std::process::id()));
        assert_eq!(peer.audit_token.as_ref().map(Vec::len), Some(32));
    }
    #[cfg(not(target_os = "macos"))]
    assert_eq!(peer.audit_token, None);

    // One that is refused gets nothing: not even the line that says who is answering.
    welcome.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(Client::connect_for_fills(&socket, None).is_err());
    welcome.store(true, std::sync::atomic::Ordering::SeqCst);

    // The other end asks the same of whoever answers, and sends nothing to a stranger.
    let stranger = |_: &FillPeer| false;
    let refused = Client::connect_for_fills(&socket, Some(&stranger))
        .err()
        .unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    let asked: Mutex<Option<FillPeer>> = Mutex::default();
    let own = |peer: &FillPeer| {
        *asked.lock().unwrap() = Some(peer.clone());
        true
    };
    let mut client = Client::connect_for_fills(&socket, Some(&own)).unwrap();
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
    #[cfg(target_os = "macos")]
    assert_eq!(
        asked
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|peer| peer.process_id),
        Some(std::process::id())
    );
}

#[test]
fn the_agents_own_socket_says_it_is_in_an_app_and_does_not_ask_the_device_for_anyone() {
    use std::io::{BufRead, BufReader, Write};

    let directory = tempfile::tempdir().unwrap();
    let paths = Paths::in_dir(directory.path());
    let core = Arc::new(Core::open(paths.clone()).unwrap());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    // As an app hosts it: one of the things the process does.
    runtime.spawn(nw_agent::serve(core));
    let started = Instant::now();
    let mut client = loop {
        match Client::connect(&paths) {
            Ok(client) => break client,
            Err(error) if started.elapsed() > Duration::from_secs(10) => {
                panic!("no agent answers: {error}")
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    // A client that cannot talk to such an agent is not to end its process to stop it.
    assert!(client.greeting().in_app);

    // To have the vault unlocked by the device puts a question to whoever is at the
    // machine, in the host's name. Only what fills logins in asks for that, on the socket
    // where the host can tell who is asking; anything the user runs can reach this one.
    let (code, message) = refusal(client.call(Request::AskDeviceUnlock).unwrap());
    assert_eq!(code, ErrorCode::InvalidInput);
    assert!(message.contains("only what fills logins in"), "{message}");
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));

    // A request that goes on and on is not read to its end: the connection is closed on
    // it, and the agent is there for the next one.
    let mut raw = std::os::unix::net::UnixStream::connect(paths.socket_file()).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut answers = BufReader::new(raw.try_clone().unwrap());
    let mut greeting = String::new();
    answers.read_line(&mut greeting).unwrap();
    assert!(greeting.contains("\"protocol\""), "{greeting}");
    let chunk = vec![b'x'; 1024 * 1024];
    let mut closed = false;
    for _ in 0..16 {
        if raw.write_all(&chunk).is_err() {
            closed = true;
            break;
        }
    }
    let mut rest = String::new();
    let answered = answers.read_line(&mut rest);
    assert!(
        closed || matches!(answered, Ok(0) | Err(_)),
        "sixteen megabytes with no end were read as a request: {rest}"
    );
    assert!(matches!(
        client.call(Request::Status).unwrap(),
        Reply::Status(_)
    ));
}
