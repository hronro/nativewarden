//! The agent's transport on Unix: a socket file.
//!
//! The socket lives in a directory only the user can enter and is itself readable and writable
//! only by the user. As a second line of defence, each peer's user id is checked.

use std::{
    fs, io,
    os::{
        fd::{AsRawFd, RawFd},
        unix::{fs::PermissionsExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use nw_core::{Core, Paths};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::Notify,
};

use crate::{
    process,
    server::{FillPeer, FillPeerCheck, Host, Scope, connection},
    ssh,
};

/// The agent answers most requests at once, but a login or a sync waits on the server.
const REPLY_TIMEOUT: Duration = Duration::from_secs(180);

/// What a client reads from and writes to.
pub(crate) type Stream = UnixStream;

/// Connects to the agent serving `paths`. Fails if none is listening.
/// The family name of the package this program is part of. Only Windows has such
/// packages.
pub(crate) fn package_family() -> Option<String> {
    None
}

pub(crate) fn connect(paths: &Paths) -> io::Result<Stream> {
    connect_at(&paths.socket_file())
}

/// Connects to an agent's socket, wherever it is. Fails if nothing is listening there.
pub(crate) fn connect_at(socket: &Path) -> io::Result<Stream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

/// Connects to the socket for filling logins in, and has `peers`, if there is one, say
/// whether what answers there is to be talked to. Nothing is sent before it has.
pub(crate) fn connect_for_fills(
    socket: &Path,
    peers: Option<&(dyn Fn(&FillPeer) -> bool + Send + Sync)>,
) -> io::Result<Stream> {
    let stream = connect_at(socket)?;
    if let Some(is_wanted) = peers
        && !is_wanted(&peer_of(stream.as_raw_fd()))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "what answers where logins are asked for is not what was expected there",
        ));
    }
    Ok(stream)
}

/// What the system says about whoever is at the other end of a connected socket.
fn peer_of(socket: RawFd) -> FillPeer {
    FillPeer {
        process_id: peer_process(socket),
        audit_token: audit_token(socket),
    }
}

/// The token by which macOS knows the process at the other end: what its frameworks take
/// to say whose code that process is running. A process id would not do for that, since a
/// number can be another process's a moment later.
#[cfg(target_os = "macos")]
fn audit_token(socket: RawFd) -> Option<Vec<u8>> {
    // From <sys/un.h>, which the `libc` crate does not carry yet.
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;
    // An `audit_token_t`: eight 32-bit numbers.
    let mut token = [0_u8; 32];
    let mut length = token.len() as libc::socklen_t;
    // SAFETY: the buffer is as long as `length` says, and the call writes no more than that
    // and says how much it wrote. A descriptor that is no connected socket gives an error.
    let done = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut length,
        )
    };
    (done == 0 && length as usize == token.len()).then(|| token.to_vec())
}

#[cfg(not(target_os = "macos"))]
fn audit_token(_socket: RawFd) -> Option<Vec<u8>> {
    None
}

#[cfg(target_os = "macos")]
fn peer_process(socket: RawFd) -> Option<u32> {
    let mut process_id: libc::pid_t = 0;
    let mut length = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: as above, with a `pid_t` for the buffer.
    let done = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut process_id).cast(),
            &mut length,
        )
    };
    (done == 0)
        .then(|| u32::try_from(process_id).ok())
        .flatten()
}

#[cfg(not(target_os = "macos"))]
fn peer_process(_socket: RawFd) -> Option<u32> {
    // Nothing fills logins in through this socket on another system yet. When something
    // does, what its host needs to know about a peer is to be found out here.
    None
}

/// Completes when the process is sent `SIGTERM` or `SIGINT`.
///
/// Asking for this takes both signals over, and Tokio never hands a signal back: from here on
/// neither ends the process by itself.
pub(crate) fn asked_to_end() -> io::Result<impl Future<Output = ()> + Send> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// The socket file, removed when serving ends, whether by returning or by being dropped.
///
/// Only if it is still the file that was made: where one listener takes the place of another
/// at the same path, the one that goes must not take the newcomer's socket with it.
struct SocketFile {
    path: PathBuf,
    /// The file as the system knows it: the device it is on and its number there.
    made: Option<(u64, u64)>,
}

impl SocketFile {
    /// Notes the socket that was just bound at `path`.
    fn at(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            made: Self::now_at(path),
        }
    }

    fn now_at(path: &Path) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let file = fs::symlink_metadata(path).ok()?;
        Some((file.dev(), file.ino()))
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if self.made.is_some() && Self::now_at(&self.path) == self.made {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Listens on the profile's socket until a client asks it to stop. The caller holds the agent
/// lock.
pub(crate) async fn serve(core: Arc<Core>, host: Host) -> io::Result<()> {
    // We hold the lock, so a socket file left here belongs to an agent that is gone.
    let socket = core.paths().socket_file();
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    let _socket = SocketFile::at(&socket);
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    let stop = Arc::new(Notify::new());
    let own_user = rustix::process::getuid().as_raw();

    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    // The directory permissions already keep other users out. This catches a
                    // socket that ended up somewhere more open than intended.
                    if stream.peer_cred().is_ok_and(|peer| peer.uid() == own_user) {
                        let core = core.clone();
                        let stop = stop.clone();
                        tokio::spawn(async move {
                            // A client that goes away mid-request is not worth reporting.
                            let _ = connection(stream, core, stop, Scope::Everything, host).await;
                        });
                    }
                }
                Err(error) => {
                    eprintln!("could not accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = stop.notified() => break,
        }
    }
    Ok(())
}

/// The socket for filling logins in, listening, with nobody answering on it yet.
pub(crate) struct FillListener {
    listener: std::os::unix::net::UnixListener,
    socket: SocketFile,
}

/// Starts listening where whatever fills logins in looks for the host. See
/// [`crate::listen_for_fills`].
pub(crate) fn listen_for_fills(socket: &Path) -> io::Result<FillListener> {
    // The place is the host's own, shared with nothing but what it ships. Whatever is
    // there, a file a process left behind or something that got there first and answers in
    // the host's place, makes way: what fills logins in is to reach this process.
    let _ = fs::remove_file(socket);
    let listener = std::os::unix::net::UnixListener::bind(socket)?;
    let file = SocketFile::at(socket);
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(FillListener {
        listener,
        socket: file,
    })
}

/// Answers on the socket for filling logins in, until the future is dropped. See
/// [`crate::serve_fills`].
pub(crate) async fn serve_fills(
    core: Arc<Core>,
    listener: FillListener,
    peers: Option<FillPeerCheck>,
) -> io::Result<()> {
    let FillListener {
        listener,
        socket: _socket,
    } = listener;
    let listener = UnixListener::from_std(listener)?;
    let own_user = rustix::process::getuid().as_raw();
    // Nothing that is asked for here stops anything.
    let never = Arc::new(Notify::new());

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if !stream.peer_cred().is_ok_and(|peer| peer.uid() == own_user) {
                    continue;
                }
                let peer = peer_of(stream.as_raw_fd());
                let core = core.clone();
                let never = never.clone();
                let peers = peers.clone();
                tokio::spawn(async move {
                    // Asking the system whose code a process runs can take a moment, and is
                    // not for a thread that other connections are waiting on.
                    if let Some(is_wanted) = peers {
                        let wanted = tokio::task::spawn_blocking(move || is_wanted(&peer)).await;
                        if !wanted.unwrap_or(false) {
                            return;
                        }
                    }
                    // A client that goes away mid-request is not worth reporting.
                    let _ = connection(stream, core, never, Scope::Filling, Host::App).await;
                });
            }
            Err(error) => {
                eprintln!("could not accept a connection: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Listens on the SSH agent's socket, which `SSH_AUTH_SOCK` names, until the future is
/// dropped. The socket is as private as the agent's own: in a directory only the user can
/// enter, for the user alone, and each peer's user is checked.
pub(crate) async fn serve_ssh(core: Arc<Core>) -> io::Result<()> {
    // Whoever serves holds the agent lock, so a socket file left here is nobody's.
    let socket = core.paths().ssh_socket_file();
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    let _socket = SocketFile::at(&socket);
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let own_user = rustix::process::getuid().as_raw();

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(credentials) = stream.peer_cred() else {
                    continue;
                };
                if credentials.uid() != own_user {
                    continue;
                }
                let peer = credentials
                    .pid()
                    .and_then(|process_id| u32::try_from(process_id).ok())
                    .map(process::peer)
                    .unwrap_or_default();
                let core = core.clone();
                tokio::spawn(async move {
                    // A client that goes away mid-request is not worth reporting.
                    let _ = ssh::connection(stream, core, peer).await;
                });
            }
            Err(error) => {
                eprintln!("could not accept a connection: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}
