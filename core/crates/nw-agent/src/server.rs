//! The agent's side of the conversation: run requests against the core.
//!
//! This file is the part that is the same on every platform. Listening for connections is in
//! `unix.rs` (a Unix socket) and `windows.rs` (a named pipe).

use std::{
    fs, io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use nw_core::{Core, ErrorCode, Paths, VERSION, create_private_dir};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Notify,
    time::Instant,
};

use crate::{
    platform,
    protocol::{Envelope, Failure, Greeting, PROTOCOL, Reply, Request},
};

/// The longest the agent sleeps before it re-checks whether to lock or sync.
const MAX_TICK: Duration = Duration::from_secs(60);

/// How long to wait before trying again after a background sync failed, so that being offline
/// does not turn into a request to the server every minute.
const SYNC_RETRY: Duration = Duration::from_secs(5 * 60);

/// Why the agent could not serve.
#[derive(Debug)]
pub enum ServeError {
    /// Another agent already serves this profile. This is not a fault: the caller can use it.
    AlreadyRunning,
    /// Setting up or running the transport failed.
    Io(io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeError::AlreadyRunning => write!(f, "an agent is already running"),
            ServeError::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ServeError {}

impl From<io::Error> for ServeError {
    fn from(error: io::Error) -> Self {
        ServeError::Io(error)
    }
}

/// Serves `core` until it is told to stop.
///
/// Only one agent serves a profile at a time; that is enforced with a lock file, which the
/// operating system releases if the agent dies. The agent is reachable only by the user who
/// runs it: see the platform modules for how each transport is restricted.
pub async fn serve(core: Arc<Core>) -> Result<(), ServeError> {
    let paths = core.paths().clone();
    create_private_dir(&paths.runtime_dir).map_err(io::Error::other)?;
    let _lock = lock(&paths)?;
    platform::serve(core).await?;
    Ok(())
}

/// Takes the lock that marks this process as the profile's agent. It is held for as long as
/// the returned file is open.
fn lock(paths: &Paths) -> Result<fs::File, ServeError> {
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(paths.agent_lock_file())?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(fs::TryLockError::WouldBlock) => Err(ServeError::AlreadyRunning),
        Err(fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

/// The agent's periodic duties: locking an unused vault and refreshing a stale one.
pub(crate) struct Housekeeper {
    syncing: Arc<AtomicBool>,
    next_sync_attempt: Instant,
}

impl Housekeeper {
    pub(crate) fn new() -> Self {
        Self {
            syncing: Arc::new(AtomicBool::new(false)),
            next_sync_attempt: Instant::now(),
        }
    }

    /// Does whatever is due and says how long the caller may sleep before calling again. The
    /// listening loop calls this on every pass, so also after every connection.
    pub(crate) fn tick(&mut self, core: &Arc<Core>) -> Duration {
        core.lock_if_idle();
        if core.sync_is_due()
            && Instant::now() >= self.next_sync_attempt
            && !self.syncing.swap(true, Ordering::SeqCst)
        {
            self.next_sync_attempt = Instant::now() + SYNC_RETRY;
            let core = core.clone();
            let syncing = self.syncing.clone();
            tokio::spawn(async move {
                if let Err(error) = core.sync().await {
                    eprintln!("background sync failed: {error}");
                }
                syncing.store(false, Ordering::SeqCst);
            });
        }
        core.locks_in()
            .map_or(MAX_TICK, |left| left.min(MAX_TICK))
            .max(Duration::from_secs(1))
    }
}

/// Talks to one client until it hangs up: a greeting, then a reply for every request.
pub(crate) async fn connection<S>(stream: S, core: Arc<Core>, stop: Arc<Notify>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let greeting = Greeting {
        version: VERSION.to_owned(),
        protocol: PROTOCOL,
        pid: std::process::id(),
    };
    send(&mut write, &greeting).await?;

    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        let reply = match serde_json::from_str::<Envelope>(&line) {
            Ok(envelope) if envelope.protocol == PROTOCOL => {
                handle(envelope.request, &core, &stop).await
            }
            Ok(envelope) => Failure::new(
                ErrorCode::InvalidInput,
                format!(
                    "the agent speaks protocol {PROTOCOL} and the client protocol {}",
                    envelope.protocol
                ),
            )
            .into(),
            Err(error) => Failure::new(
                ErrorCode::InvalidInput,
                format!("the agent could not read the request: {error}"),
            )
            .into(),
        };
        send(&mut write, &reply).await?;
    }
    Ok(())
}

async fn handle(request: Request, core: &Core, stop: &Notify) -> Reply {
    let result = match request {
        Request::Status => Ok(Reply::Status(core.status())),
        Request::Login(login) => core.login(login).await.map(Reply::Status),
        Request::RequestEmailCode {
            server,
            email,
            password,
        } => core
            .request_email_code(&server, &email, &password)
            .await
            .map(|()| Reply::Done),
        Request::Unlock { password } => core.unlock(&password).await.map(Reply::Status),
        Request::Lock => {
            core.lock();
            Ok(Reply::Done)
        }
        Request::Sync => core.sync().await.map(Reply::Status),
        Request::List => core.list().map(Reply::Items),
        Request::Get(query) => core.get(&query).map(|item| Reply::Item(Box::new(item))),
        Request::GetField { query, field } => core.get_field(&query, &field).map(Reply::Value),
        Request::CreateLogin(new) => core.create_login(new).await.map(Reply::Summary),
        Request::Edit { query, changes } => core.edit(&query, changes).await.map(Reply::Summary),
        Request::Trash(query) => core.trash(&query).await.map(Reply::Summary),
        Request::Restore(query) => core.restore(&query).await.map(Reply::Summary),
        Request::Delete(query) => core.delete(&query).await.map(Reply::Summary),
        Request::SaveAttachment {
            query,
            attachment,
            destination,
            overwrite,
        } => core
            .save_attachment(
                &query,
                &attachment,
                std::path::Path::new(&destination),
                overwrite,
            )
            .await
            .map(Reply::Saved),
        Request::Logout => core.logout().map(|()| Reply::Done),
        Request::Stop => {
            stop.notify_one();
            Ok(Reply::Done)
        }
    };
    result.unwrap_or_else(|error| Failure::from(error).into())
}

async fn send<T: serde::Serialize>(
    write: &mut (impl AsyncWriteExt + Unpin),
    message: &T,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(message).map_err(io::Error::other)?;
    line.push(b'\n');
    write.write_all(&line).await?;
    write.flush().await
}
