//! Unix domain socket transport for the local agent, AutoFill, and SSH agent.
//!
//! Sockets live inside a `0700` runtime directory and are created with mode `0600`. As
//! defense in depth, each accepted connection's peer UID is also verified.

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

/// Read/write timeout for client calls (long enough for network login/sync requests).
const REPLY_TIMEOUT: Duration = Duration::from_secs(180);

/// Underlying stream type for [`crate::Client`].
pub(crate) type Stream = UnixStream;

/// MSIX package family name (Windows-only; always `None` on Unix).
pub(crate) fn package_family() -> Option<String> {
    None
}

/// Connects to the agent serving `paths`. Fails if no agent is listening.
pub(crate) fn connect(paths: &Paths) -> io::Result<Stream> {
    connect_at(&paths.socket_file())
}

/// Connects to an agent Unix domain socket at `socket`. Fails if nothing is listening.
pub(crate) fn connect_at(socket: &Path) -> io::Result<Stream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

/// Connects to the AutoFill socket and, if `peers` is provided, verifies the peer identity
/// before returning the stream.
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
            "AutoFill socket peer failed trust verification",
        ));
    }
    Ok(stream)
}

/// Queries OS peer identity metadata for a connected Unix domain socket.
fn peer_of(socket: RawFd) -> FillPeer {
    FillPeer {
        process_id: peer_process(socket),
        audit_token: audit_token(socket),
    }
}

/// Retrieves the macOS `audit_token_t` of the connected socket peer for code-signature
/// verification (unlike PIDs, audit tokens are not subject to reuse races).
#[cfg(target_os = "macos")]
fn audit_token(socket: RawFd) -> Option<Vec<u8>> {
    // Defined in <sys/un.h>, not yet exposed by the `libc` crate.
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;
    // `audit_token_t` is 8 × u32 (32 bytes).
    let mut token = [0_u8; 32];
    let mut length = token.len() as libc::socklen_t;
    // SAFETY: `token` is `length` bytes long; `getsockopt` writes at most `length` bytes and
    // updates `length` with the written size.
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
    // SAFETY: `process_id` is a valid `pid_t` of size `length` for `LOCAL_PEERPID`.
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
    // AutoFill socket peer checks are currently only used on macOS.
    None
}

/// Resolves when the process receives `SIGTERM` or `SIGINT`.
///
/// Installing Tokio signal handlers overrides default termination behavior for the lifetime
/// of the process.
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

/// Guard that unlinks a socket file on drop, but only if the path still points to the same
/// `(dev, ino)` created by this listener (so a newer listener's socket is never deleted).
struct SocketFile {
    path: PathBuf,
    /// `(st_dev, st_ino)` captured right after binding.
    made: Option<(u64, u64)>,
}

impl SocketFile {
    /// Captures the identity of the socket file just bound at `path`.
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

/// Listens on the profile's agent socket until a client sends `Request::Stop`. Caller must
/// hold the agent lock file.
pub(crate) async fn serve(core: Arc<Core>, host: Host) -> io::Result<()> {
    // Safe to unlink any leftover socket because we hold the exclusive agent lock.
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
                    // Defense in depth in case the socket directory has broader permissions.
                    if stream.peer_cred().is_ok_and(|peer| peer.uid() == own_user) {
                        let core = core.clone();
                        let stop = stop.clone();
                        tokio::spawn(async move {
                            // Ignore abrupt client disconnects.
                            let _ = connection(stream, core, stop, Scope::Everything, host).await;
                        });
                    }
                }
                Err(error) => {
                    eprintln!("failed to accept connection: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = stop.notified() => break,
        }
    }
    Ok(())
}

/// Bound Unix domain socket listener for AutoFill connections.
pub(crate) struct FillListener {
    listener: std::os::unix::net::UnixListener,
    socket: SocketFile,
}

/// Binds the AutoFill socket at `socket`, replacing any stale or squatting file. See
/// [`crate::listen_for_fills`].
pub(crate) fn listen_for_fills(socket: &Path) -> io::Result<FillListener> {
    // Always replace any pre-existing file so AutoFill extensions connect to this host.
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

/// Accepts and serves AutoFill connections on `listener` until dropped. See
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
    // AutoFill connections are never permitted to stop the agent.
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
                    // Run code-signature peer verification off the async worker thread.
                    if let Some(is_wanted) = peers {
                        let wanted = tokio::task::spawn_blocking(move || is_wanted(&peer)).await;
                        if !wanted.unwrap_or(false) {
                            return;
                        }
                    }
                    // Ignore abrupt client disconnects.
                    let _ = connection(stream, core, never, Scope::Filling, Host::App).await;
                });
            }
            Err(error) => {
                eprintln!("failed to accept connection: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Listens on the SSH agent Unix socket (`SSH_AUTH_SOCK`) until dropped, enforcing mode
/// `0600` and same-user peer credentials.
pub(crate) async fn serve_ssh(core: Arc<Core>) -> io::Result<()> {
    // Safe to unlink any leftover socket because we hold the exclusive agent lock.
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
                    // Ignore abrupt client disconnects.
                    let _ = ssh::connection(stream, core, peer).await;
                });
            }
            Err(error) => {
                eprintln!("failed to accept connection: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}
