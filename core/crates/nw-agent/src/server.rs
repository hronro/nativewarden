//! The agent's side of the conversation: run requests against the core.
//!
//! This file is the part that is the same on every platform. Listening for connections is in
//! `unix.rs` (a Unix socket) and `windows.rs` (a named pipe).

use std::{fs, io, sync::Arc};

use nw_core::{Core, ErrorCode, Paths, VERSION, create_private_dir};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Notify,
};

use crate::{
    platform,
    protocol::{Envelope, Failure, Greeting, PROTOCOL, Reply, Request},
};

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

/// Serves `core` until a client asks it to stop.
///
/// Only one agent serves a profile at a time; that is enforced with a lock file, which the
/// operating system releases if the agent dies. The agent is reachable only by the user who
/// runs it: see the platform modules for how each transport is restricted.
///
/// This is for a process that hosts the agent as one of the things it does, a graphical app
/// above all, so it leaves the process's signals alone. Dropping the future stops serving and
/// tidies up. A process that exists only to be the agent uses [`serve_standalone`].
pub async fn serve(core: Arc<Core>) -> Result<(), ServeError> {
    serve_until(core, std::future::pending()).await
}

/// As [`serve`], and also stops when the process is asked to end: by `SIGTERM` or `SIGINT` on
/// Unix, by Ctrl-C on Windows.
///
/// This takes those signals over for the rest of the process's life, so that the agent can
/// remove its socket before it goes. That is right for a process that is nothing but the
/// agent, and wrong inside an app, which would then no longer end when told to.
pub async fn serve_standalone(core: Arc<Core>) -> Result<(), ServeError> {
    let asked_to_end = platform::asked_to_end()?;
    serve_until(core, asked_to_end).await
}

async fn serve_until(
    core: Arc<Core>,
    ended: impl Future<Output = ()> + Send,
) -> Result<(), ServeError> {
    let paths = core.paths().clone();
    create_private_dir(&paths.runtime_dir).map_err(io::Error::other)?;
    let _lock = lock(&paths)?;
    // Whoever hosts a core keeps its house: locking it when unused, refreshing it when stale.
    let _housekeeping = AbortOnDrop(tokio::spawn(nw_core::keep_house(core.clone())));
    // And is its SSH agent, while the settings say so.
    let _ssh_agent = AbortOnDrop(tokio::spawn(serve_ssh_while_wanted(core.clone())));
    tokio::select! {
        served = platform::serve(core) => served?,
        () = ended => {}
    }
    Ok(())
}

/// Is the SSH agent for as long as the settings say to be one: it starts listening when the
/// agent is turned on and stops when it is turned off, without the process being started
/// again. Runs until the future is dropped.
async fn serve_ssh_while_wanted(core: Arc<Core>) {
    let mut changes = core.subscribe();
    loop {
        if core.settings().ssh_agent {
            let turned_off = async {
                loop {
                    if changes.changed().await.is_err() {
                        return false;
                    }
                    if !core.settings().ssh_agent {
                        return true;
                    }
                }
            };
            tokio::select! {
                served = platform::serve_ssh(core.clone()) => {
                    if let Err(error) = served {
                        eprintln!("the SSH agent could not listen: {error}");
                    }
                    // Not tried again until something has changed: a setting, or the
                    // state of the vault. Trying at once would only fail the same way.
                    if changes.changed().await.is_err() {
                        return;
                    }
                }
                turned_off = turned_off => {
                    if !turned_off {
                        return;
                    }
                }
            }
        } else if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Stops a background task when what it belongs to ends, however that comes about.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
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
        Request::CreateItem(new) => core.create_item(new).await.map(Reply::Summary),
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
        Request::Attach { query, path } => core
            .attach(&query, std::path::Path::new(&path))
            .await
            .map(Reply::Summary),
        Request::RemoveAttachment { query, attachment } => core
            .remove_attachment(&query, &attachment)
            .await
            .map(Reply::Summary),
        Request::Sends => core.sends().map(Reply::Sends),
        Request::GetSend(which) => core.get_send(&which).map(one_send),
        Request::SendLink(which) => core.send_link(&which).map(Reply::Value),
        Request::CreateSend(new) => core.create_send(new).await.map(one_send),
        Request::EditSend { send, changes } => core.edit_send(&send, changes).await.map(one_send),
        Request::RemoveSendPassword(which) => core.remove_send_password(&which).await.map(one_send),
        Request::DeleteSend(which) => core.delete_send(&which).await.map(one_send),
        Request::SshAgent { enabled, ask } => core.set_ssh_agent(enabled, ask).map(Reply::SshAgent),
        Request::Logout => core.logout().map(|()| Reply::Done),
        Request::Stop => {
            stop.notify_one();
            Ok(Reply::Done)
        }
    };
    result.unwrap_or_else(|error| Failure::from(error).into())
}

fn one_send(send: nw_core::SendView) -> Reply {
    Reply::Send(Box::new(send))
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
