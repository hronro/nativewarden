//! The agent's transport on Unix: a socket file.
//!
//! The socket lives in a directory only the user can enter and is itself readable and writable
//! only by the user. As a second line of defence, each peer's user id is checked.

use std::{
    fs, io,
    os::unix::{fs::PermissionsExt, net::UnixStream},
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
    server::{Scope, connection},
    ssh,
};

/// The agent answers most requests at once, but a login or a sync waits on the server.
const REPLY_TIMEOUT: Duration = Duration::from_secs(180);

/// What a client reads from and writes to.
pub(crate) type Stream = UnixStream;

/// Connects to the agent serving `paths`. Fails if none is listening.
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
struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Listens on the profile's socket until a client asks it to stop. The caller holds the agent
/// lock.
pub(crate) async fn serve(core: Arc<Core>) -> io::Result<()> {
    // We hold the lock, so a socket file left here belongs to an agent that is gone.
    let socket = core.paths().socket_file();
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    let _socket = SocketFile(socket.clone());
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
                            let _ = connection(stream, core, stop, Scope::Everything).await;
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

/// Listens on a socket of the caller's choosing for whatever fills logins in, until the
/// future is dropped. See [`crate::serve_fills`].
pub(crate) async fn serve_fills(core: Arc<Core>, socket: PathBuf) -> io::Result<()> {
    // Nobody holds a lock for this socket, so a file that is there may be somebody's. One
    // that answers is, and is left alone. One that does not is what a process left behind.
    if UnixStream::connect(&socket).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "something already answers on the socket for filling logins in",
        ));
    }
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    let _socket = SocketFile(socket.clone());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let own_user = rustix::process::getuid().as_raw();
    // Nothing that is asked for here stops anything.
    let never = Arc::new(Notify::new());

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if stream.peer_cred().is_ok_and(|peer| peer.uid() == own_user) {
                    let core = core.clone();
                    let never = never.clone();
                    tokio::spawn(async move {
                        // A client that goes away mid-request is not worth reporting.
                        let _ = connection(stream, core, never, Scope::Filling).await;
                    });
                }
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
    let _socket = SocketFile(socket.clone());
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
