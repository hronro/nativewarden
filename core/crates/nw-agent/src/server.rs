//! The agent's side of the conversation: run requests against the core.
//!
//! This file is the part that is the same on every platform. Listening for connections is in
//! `unix.rs` (a Unix socket) and `windows.rs` (a named pipe).

use std::{fs, io, sync::Arc};

use nw_core::{Core, ErrorCode, Paths, VERSION, create_private_dir};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
};
use zeroize::{Zeroize, Zeroizing};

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
    // And tells browsers where the command line is, while the settings say so.
    let _browsers = AbortOnDrop(tokio::spawn(crate::browsers::keep_browsers_told(
        core.clone(),
    )));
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

/// Reads requests a line at a time, and writes over what it has read once a line has been
/// taken from it, as the client's reader does for answers. A request may carry the master
/// password, and this is the process that goes on running: the standard library's reader
/// would keep whatever was last read in its buffer for as long as the connection lasts,
/// and hand the buffer back as it is when the connection ends.
struct Requests<R> {
    stream: R,
    /// What was read and not yet taken as a line.
    pending: Zeroizing<Vec<u8>>,
    /// How much of that, from its start, is known to have no newline in it.
    searched: usize,
}

impl<R: AsyncRead + Unpin> Requests<R> {
    fn new(stream: R) -> Self {
        Self {
            stream,
            pending: Zeroizing::new(Vec::new()),
            searched: 0,
        }
    }

    /// The next line of no more than `longest` bytes, without the newline that ends it.
    /// Gives nothing at the end of the stream, and an error for a line that is longer.
    async fn next(&mut self, longest: u64) -> io::Result<Option<Zeroizing<String>>> {
        let mut chunk = Zeroizing::new([0_u8; 8 * 1024]);
        loop {
            let ends = self.pending[self.searched..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|found| self.searched + found);
            self.searched = self.pending.len();
            if ends.unwrap_or(self.pending.len()) as u64 > longest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a request longer than any request is",
                ));
            }
            if let Some(end) = ends {
                let line = self.pending[..end].to_vec();
                // What follows the line moves to the front, and where it was is cleared.
                let rest = self.pending.len() - (end + 1);
                self.pending.copy_within(end + 1.., 0);
                self.pending[rest..].zeroize();
                self.pending.truncate(rest);
                self.searched = 0;
                return text(line).map(Some);
            }
            let read = self.stream.read(&mut chunk[..]).await?;
            if read == 0 {
                // The stream has ended. What was sent last without a newline is a line too.
                if self.pending.is_empty() {
                    return Ok(None);
                }
                let line = self.pending.to_vec();
                self.pending.zeroize();
                self.searched = 0;
                return text(line).map(Some);
            }
            // Room is made by hand, in a new buffer, so that the old one is written over
            // and not just handed back as it is, which is what growing a vector does.
            if self.pending.capacity() - self.pending.len() < read {
                let wanted = (self.pending.len() + read).next_power_of_two();
                let mut larger = Zeroizing::new(Vec::with_capacity(wanted));
                larger.extend_from_slice(&self.pending);
                self.pending = larger;
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }
}

/// A line as text, to be written over when it is let go of. Bytes that are no text are
/// written over here: the error says only that they were none.
fn text(line: Vec<u8>) -> io::Result<Zeroizing<String>> {
    String::from_utf8(line)
        .map(Zeroizing::new)
        .map_err(|error| {
            error.into_bytes().zeroize();
            io::Error::new(io::ErrorKind::InvalidData, "a request that is not text")
        })
}

/// Bytes on their way out, written over when they are let go of and wherever they were
/// while there got to be more of them. An answer may be a password that was asked for.
struct Outgoing(Zeroizing<Vec<u8>>);

impl io::Write for Outgoing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.capacity() - self.0.len() < bytes.len() {
            let wanted = (self.0.len() + bytes.len()).next_power_of_two().max(1024);
            let mut larger = Zeroizing::new(Vec::with_capacity(wanted));
            larger.extend_from_slice(&self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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

    let mut requests = Requests::new(read);
    // A request may carry the master password. The line it came as is written over as soon
    // as it has been read, whatever comes of it, and so is where it was read into.
    while let Some(line) = requests.next(LONGEST_REQUEST).await? {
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
        Request::Settings => Ok(Reply::Settings(Box::new(core.settings()))),
        Request::SetSettings(settings) => core
            .set_settings(*settings)
            .map(|()| Reply::Settings(Box::new(core.settings()))),
        Request::SettingsResetTold => {
            core.settings_reset_was_told();
            Ok(Reply::Done)
        }
        Request::FillCandidates { targets, search } => core
            .fill_candidates(&targets, &search)
            .map(Reply::Candidates),
        Request::FillCredential {
            id,
            password,
            wanted,
        } => core
            .fill_credential(&id, password.as_ref().map(|password| password.as_str()))
            .await
            .map(|credential| {
                // What becomes of the login's code is the core's to say, once it knows
                // what the login was filled in for: nothing that fills logins in shows
                // anything to the person afterwards, and whoever holds the vault can.
                if let Some(wanted) = wanted {
                    core.note_filled(&id, wanted);
                }
                Reply::Credential(credential)
            }),
        Request::BrowserLogins {
            page,
            search,
            called,
            filled_before,
        } => core
            .browser_logins(&page, &search, called, filled_before)
            .map(Reply::PageLogins),
        Request::BrowserFill {
            id,
            page,
            fields,
            elsewhere,
        } => core
            .browser_fill(&id, &page, &fields, elsewhere)
            .await
            .map(Reply::PageFills),
        Request::Browser { enabled } => browser(core, enabled),
        Request::AskDeviceUnlock => core.ask_device_unlock().map(Reply::Status),
        Request::Logout => core.logout().map(|()| Reply::Done),
        Request::Stop => {
            stop.notify_one();
            Ok(Reply::Done)
        }
    };
    result.unwrap_or_else(|error| Failure::from(error).into())
}

/// Turns the answering of browsers on or off, if either is asked for, brings what browsers
/// are told in line with it at once, and says how things then stand. What keeps them in
/// line for as long as this runs would get to it too; whoever asked is not to be told how
/// things stood a moment before.
fn browser(core: &Core, enabled: Option<bool>) -> nw_core::Result<Reply> {
    use crate::browsers;

    let paths = core.paths();
    let reachable = browsers::is_what_browsers_reach(paths);
    let told = |error: io::Error| {
        nw_core::Error::Storage(format!(
            "browsers could not be told where the command line is: {error}"
        ))
    };
    if let Some(enabled) = enabled {
        // Not turned on where no browser could be told: it would be on, and do nothing.
        if enabled && reachable {
            browsers::can_tell_browsers(paths).map_err(told)?;
        }
        let mut settings = core.settings();
        settings.browser = enabled;
        core.set_settings(settings)?;
    }
    let enabled = core.settings().browser;
    let program = browsers::browser_program();
    // Where no browser can be told, there is nothing to bring in line, and how things
    // stand is still an answer.
    if reachable && browsers::can_tell_browsers(paths).is_ok() {
        let done = match (&program, enabled) {
            (Some(program), true) => browsers::tell_browsers(paths, program).map(|_| ()),
            (None, true) => Ok(()),
            (_, false) => browsers::untell_browsers(paths),
        };
        done.map_err(told)?;
    }
    Ok(Reply::Browser(crate::protocol::BrowserStatus {
        enabled,
        reachable,
        program: program.map(|program| program.to_string_lossy().into_owned()),
        told: if reachable {
            browsers::browsers_told(paths)
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        },
    }))
}

fn one_send(send: nw_core::SendView) -> Reply {
    Reply::Send(Box::new(send))
}

async fn send<T: serde::Serialize>(
    write: &mut (impl AsyncWriteExt + Unpin),
    message: &T,
) -> io::Result<()> {
    let mut line = Outgoing(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut line, message).map_err(io::Error::other)?;
    io::Write::write_all(&mut line, b"\n")?;
    write.write_all(&line.0).await?;
    write.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn requests_are_read_a_line_at_a_time_and_nothing_of_them_is_left_behind() {
        // Two lines and a last one that no newline ends, as a client that goes away
        // mid-word leaves one.
        let sent = b"{\"unlock\":\"the master password\"}\nsecond\nlast".to_vec();
        let mut requests = Requests::new(&sent[..]);
        let mut read = Vec::new();
        while let Some(line) = requests.next(LONGEST_REQUEST).await.unwrap() {
            read.push(line.to_string());
            // What is still waiting to be taken is the rest and nothing before it: the
            // line that was taken is not kept where it was read into.
            let kept = String::from_utf8_lossy(&requests.pending).into_owned();
            assert!(!kept.contains("master password"), "{kept}");
        }
        assert_eq!(
            read,
            ["{\"unlock\":\"the master password\"}", "second", "last"]
        );
        assert!(requests.pending.is_empty());
        assert!(requests.next(LONGEST_REQUEST).await.unwrap().is_none());

        // A line that comes in pieces is one line.
        let (mut far, near) = tokio::io::duplex(8);
        let writing = tokio::spawn(async move {
            for piece in [&b"a line in "[..], b"three ", b"pieces\nand the next\n"] {
                far.write_all(piece).await.unwrap();
            }
        });
        let mut requests = Requests::new(near);
        assert_eq!(
            requests.next(64).await.unwrap().unwrap().as_str(),
            "a line in three pieces"
        );
        assert_eq!(
            requests.next(64).await.unwrap().unwrap().as_str(),
            "and the next"
        );
        writing.await.unwrap();
        assert!(requests.next(64).await.unwrap().is_none());

        // One that goes on past the longest there is, is no request, and neither is one
        // that is not text. Neither is said back in the error.
        let endless = [b'x'; 100];
        let refused = Requests::new(&endless[..]).next(16).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let mut requests = Requests::new(&b"sixteen of them.\nseventeen of them\n"[..]);
        assert_eq!(requests.next(16).await.unwrap().unwrap().len(), 16);
        let refused = requests.next(16).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let not_text = b"a secret \xff\xfe\n".to_vec();
        let refused = Requests::new(&not_text[..]).next(64).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert!(!refused.to_string().contains("secret"));
    }

    #[test]
    fn what_goes_out_is_written_whole_however_it_grows() {
        let mut outgoing = Outgoing(Zeroizing::new(Vec::new()));
        let message: Vec<String> = (0..500).map(|number| format!("value {number}")).collect();
        serde_json::to_writer(&mut outgoing, &message).unwrap();
        io::Write::write_all(&mut outgoing, b"\n").unwrap();
        assert_eq!(
            outgoing.0.as_slice(),
            [serde_json::to_vec(&message).unwrap(), b"\n".to_vec()].concat()
        );
    }
}
