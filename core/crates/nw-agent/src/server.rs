//! The agent's side of the conversation: run requests against the core.
//!
//! This file is the part that is the same on every platform. Listening for connections is in
//! `unix.rs` (a Unix socket) and `windows.rs` (a named pipe).

use std::{fs, io, sync::Arc};

use nw_core::{Core, ErrorCode, Paths, VERSION, create_private_dir};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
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

/// Who is at the other end of a connection for filling logins in, as far as the system
/// says. What a host makes of it is the host's: see [`FillPeerCheck`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FillPeer {
    /// The id of its process, where the system says.
    pub process_id: Option<u32>,
    /// On macOS, the audit token of its process: what the system's frameworks take to say
    /// whose code a process is running.
    pub audit_token: Option<Vec<u8>>,
}

/// Says whether a peer is to be talked to.
///
/// That a peer runs as the same user is checked before this is asked. It is not all there
/// is to know: on a Mac, anything the user runs is the same user, and what is asked for
/// on this socket is passwords, and the master password is typed into what asks. So a host
/// that can tell its own code from other code says here whether the peer is its own, and
/// the two ends each ask it of the other. Telling is the platform's business, which is why
/// it is the host's to do and not done here.
pub type FillPeerCheck = Arc<dyn Fn(&FillPeer) -> bool + Send + Sync>;

/// The socket for filling logins in, listening, with nobody answering on it yet. Dropping
/// it stops the listening and removes the socket.
pub struct FillListener(#[cfg(unix)] platform::FillListener);

/// Starts listening for whatever fills logins in, on a socket of the caller's choosing.
///
/// What fills logins in may be a process that cannot reach the agent's own socket: on a
/// Mac it is an extension of the app that the system keeps in a sandbox, and the one place
/// the two share is a directory the system gives them. So whoever hosts the agent listens
/// there as well, and says where.
///
/// The listening is begun here, where failing is an answer the caller gets, and the
/// answering is [`serve_fills`]'s. Whatever was at the path makes way: the place is the
/// host's, and what fills logins in is to reach the host and nothing that got there first.
///
/// There are such sockets on Unix only.
pub fn listen_for_fills(socket: &std::path::Path) -> io::Result<FillListener> {
    #[cfg(unix)]
    {
        platform::listen_for_fills(socket).map(FillListener)
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "there are no socket files on this system",
        ))
    }
}

/// Answers whatever fills logins in, on a socket that is listening, until the future is
/// dropped.
///
/// The socket is the user's alone and each peer's user is checked. A peer that `peers`
/// refuses, where there is such a check, is hung up on without a word. The rest are
/// answered only what filling in takes: see [`Request::is_for_filling`].
pub async fn serve_fills(
    core: Arc<Core>,
    listener: FillListener,
    peers: Option<FillPeerCheck>,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        platform::serve_fills(core, listener.0, peers).await
    }
    #[cfg(not(unix))]
    {
        let _ = (core, listener, peers);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "there are no socket files on this system",
        ))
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
    serve_until(core, std::future::pending(), Host::App).await
}

/// As [`serve`], and also stops when the process is asked to end: by `SIGTERM` or `SIGINT` on
/// Unix, by Ctrl-C on Windows.
///
/// This takes those signals over for the rest of the process's life, so that the agent can
/// remove its socket before it goes. That is right for a process that is nothing but the
/// agent, and wrong inside an app, which would then no longer end when told to.
pub async fn serve_standalone(core: Arc<Core>) -> Result<(), ServeError> {
    let asked_to_end = platform::asked_to_end()?;
    serve_until(core, asked_to_end, Host::Agent).await
}

async fn serve_until(
    core: Arc<Core>,
    ended: impl Future<Output = ()> + Send,
    host: Host,
) -> Result<(), ServeError> {
    let paths = core.paths().clone();
    create_private_dir(&paths.runtime_dir).map_err(io::Error::other)?;
    let _lock = lock(&paths)?;
    // Whoever hosts a core keeps its house: locking it when unused, refreshing it when stale.
    let _housekeeping = AbortOnDrop(tokio::spawn(nw_core::keep_house(core.clone())));
    // And is its SSH agent, while the settings say so.
    let _ssh_agent = AbortOnDrop(tokio::spawn(serve_ssh_while_wanted(core.clone())));
    tokio::select! {
        served = platform::serve(core, host) => served?,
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

/// What a connection may ask for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Anything the command line asks: the agent's own socket.
    Everything,
    /// Only what filling logins in takes. See [`Request::is_for_filling`].
    #[cfg_attr(not(unix), allow(dead_code))]
    Filling,
}

/// What kind of process the agent is in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Host {
    /// A process that is nothing but the agent, and is stopped by ending it.
    Agent,
    /// An app that is the agent among other things, and is not ended for that.
    App,
}

/// The longest request that is read. The longest that is ever sent is an item with all its
/// notes, some tens of kilobytes; a line that goes on past this is not a request.
const LONGEST_REQUEST: u64 = 4 * 1024 * 1024;

/// Reads one line of no more than `longest` bytes. Gives nothing at the end of the stream,
/// and an error for a line that is longer.
async fn line_of<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    longest: u64,
) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(longest + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') && line.len() as u64 > longest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a request longer than any request is",
        ));
    }
    String::from_utf8(line).map(Some).map_err(io::Error::other)
}

/// Talks to one client until it hangs up: a greeting, then a reply for every request.
pub(crate) async fn connection<S>(
    stream: S,
    core: Arc<Core>,
    stop: Arc<Notify>,
    scope: Scope,
    host: Host,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let greeting = Greeting {
        version: VERSION.to_owned(),
        protocol: PROTOCOL,
        pid: std::process::id(),
        in_app: host == Host::App,
    };
    send(&mut write, &greeting).await?;

    let mut reader = BufReader::new(read);
    while let Some(line) = line_of(&mut reader, LONGEST_REQUEST).await? {
        // A request may carry the master password. The line it came as is written over as
        // soon as it has been read, whatever comes of it.
        let line = zeroize::Zeroizing::new(line);
        let reply = match serde_json::from_str::<Envelope>(&line) {
            Ok(envelope)
                if envelope.protocol == PROTOCOL
                    && scope == Scope::Filling
                    && !envelope.request.is_for_filling() =>
            {
                Failure::new(
                    ErrorCode::InvalidInput,
                    "this connection is for filling logins in, and answers nothing else",
                )
                .into()
            }
            Ok(envelope)
                if envelope.protocol == PROTOCOL
                    && scope != Scope::Filling
                    && envelope.request.is_for_filling_only() =>
            {
                Failure::new(
                    ErrorCode::InvalidInput,
                    "only what fills logins in asks for that, where it is listened for",
                )
                .into()
            }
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
        Request::List { trash, address } => core
            .list_matching(trash, address.as_deref())
            .map(Reply::Items),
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
        Request::FillCandidates { targets, search } => core
            .fill_candidates(&targets, &search)
            .map(Reply::Candidates),
        Request::FillCredential {
            id,
            password,
            copy_code,
        } => core
            .fill_credential(&id, password.as_ref().map(|password| password.as_str()))
            .await
            .map(|credential| {
                // Whoever holds the vault has the clipboard, and puts the code there as it
                // puts its own secrets: nothing that fills logins in touches it.
                if let Some(code) = credential.code.as_deref().filter(|_| copy_code) {
                    core.hand_to_clipboard(code);
                }
                Reply::Credential(credential)
            }),
        Request::AskDeviceUnlock => core.ask_device_unlock().map(Reply::Status),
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
