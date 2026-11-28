//! The agent's transport on Unix: a socket file.
//!
//! The socket lives in a directory only the user can enter and is itself readable and writable
//! only by the user. As a second line of defence, each peer's user id is checked.

use std::{
    fs, io,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    sync::Arc,
    time::Duration,
};

use nw_core::{Core, Paths};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::Notify,
};

use crate::server::{Housekeeper, connection};

/// The agent answers most requests at once, but a login or a sync waits on the server.
const REPLY_TIMEOUT: Duration = Duration::from_secs(180);

/// What a client reads from and writes to.
pub(crate) type Stream = UnixStream;

/// Connects to the agent serving `paths`. Fails if none is listening.
pub(crate) fn connect(paths: &Paths) -> io::Result<Stream> {
    let stream = UnixStream::connect(paths.socket_file())?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

/// Listens on the profile's socket until told to stop. The caller holds the agent lock.
pub(crate) async fn serve(core: Arc<Core>) -> io::Result<()> {
    // We hold the lock, so a socket file left here belongs to an agent that is gone.
    let socket = core.paths().socket_file();
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    let stop = Arc::new(Notify::new());
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut housekeeper = Housekeeper::new();
    let own_user = rustix::process::getuid().as_raw();

    loop {
        let tick = housekeeper.tick(&core);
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
                            let _ = connection(stream, core, stop).await;
                        });
                    }
                }
                Err(error) => {
                    eprintln!("could not accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = stop.notified() => break,
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = tokio::time::sleep(tick) => {}
        }
    }

    let _ = fs::remove_file(&socket);
    Ok(())
}
