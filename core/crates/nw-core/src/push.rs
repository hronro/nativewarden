//! Hearing from the server that something changed, so that the vault here follows what is
//! done to it elsewhere without waiting for the next time it is fetched.
//!
//! A Bitwarden server keeps a connection open to each client and says over it when an item,
//! a folder or a Send was changed, and by which device. This module holds that connection
//! and, when something was changed by another device, fetches the vault again. That is all
//! it does with what it is told: the announcement names what changed, and is not taken as
//! saying how. A full fetch is what every other way of getting up to date does, so there is
//! one path to keep right.
//!
//! The connection is a WebSocket speaking SignalR's hub protocol with MessagePack, of which
//! this reads the little it needs: the greeting, and which kind of thing each announcement
//! is about. It is a convenience and never the only way: the vault is still fetched on its
//! timer, and a connection that cannot be made, as through a proxy this does not speak to,
//! is tried again later and otherwise does no harm.

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

use crate::{
    error::{Error, Result},
    session::Core,
};

/// How long to wait for a connection, and for the greeting to be answered.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// How often to say that this end is still here. The server gives up on a client it has
/// not heard from for twice as long.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// How long without a word from the server before the connection is taken for dead. The
/// server says something at least every fifteen seconds.
const SILENCE: Duration = Duration::from_secs(75);
/// After an announcement, how long to wait for more before fetching, so that a change that
/// is announced in several parts is fetched once.
const SETTLE: Duration = Duration::from_millis(400);
/// The most the server may send in one message, and so the most that is unpacked.
const MOST_OF_A_MESSAGE: usize = 256 * 1024;
/// The shortest and the longest wait before connecting again.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_LAST: Duration = Duration::from_secs(5 * 60);

/// What ends each message of the greeting.
const RECORD_SEPARATOR: u8 = 0x1e;
/// The greeting: which of SignalR's protocols is spoken from here on.
const GREETING: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";
/// "I am still here", as a framed message: a length, and an array holding the number six.
const PING: [u8; 3] = [0x02, 0x91, 0x06];

/// Where to listen, and as whom.
pub(crate) struct Target {
    /// The address of the hub, with the access token in it.
    pub(crate) url: String,
    /// This device's id, by which its own changes are told from everyone else's.
    pub(crate) device: String,
    /// Which account this is for, so that a connection is not kept for one that is gone.
    pub(crate) account: String,
}

/// The address of a server's notification hub. Bitwarden's own service has it on a host of
/// its own; every other server has it under its own address.
pub(crate) fn hub_url(server: &str, access_token: &str) -> Result<String> {
    let server = server.trim_end_matches('/');
    let base = match server {
        "https://vault.bitwarden.com" => "https://notifications.bitwarden.com".to_owned(),
        "https://vault.bitwarden.eu" => "https://notifications.bitwarden.eu".to_owned(),
        other => format!("{other}/notifications"),
    };
    let socket = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(Error::InvalidInput(format!(
            "\"{server}\" is not a usable server address"
        )));
    };
    Ok(format!("{socket}/hub?access_token={access_token}"))
}

/// What the server said, as far as this cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Said {
    /// Something in the vault was changed, by the device with this id if the server said.
    Changed { by: Option<String> },
    /// The account was logged out everywhere.
    LoggedOut,
    /// The server is ending the connection.
    Closing,
    /// Anything else: that it is still there, or something this client has no use for.
    Other,
}

/// Reads what arrived in one WebSocket message, which can be several of the server's.
/// Each is a length and then that many bytes of MessagePack. What cannot be read is passed
/// over, and so is the rest of the message it is in.
pub(crate) fn read(mut bytes: &[u8]) -> Vec<Said> {
    let mut said = Vec::new();
    while !bytes.is_empty() {
        let Some(length) = take_length(&mut bytes) else {
            break;
        };
        let Some((mut body, rest)) = bytes.split_at_checked(length) else {
            break;
        };
        bytes = rest;
        said.push(match Pack::decode(&mut body, 0) {
            Some(message) => meaning(&message),
            None => Said::Other,
        });
    }
    said
}

/// The kinds of announcement that mean the vault here is behind: an item, a folder or a
/// Send made, changed or removed, the whole vault or the settings changed, and the
/// organisations and their keys. The numbers are the server's.
const CHANGES: [u64; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 17, 18, 19];
/// The announcement that the account was logged out.
const LOG_OUT: u64 = 11;

fn meaning(message: &Pack) -> Said {
    let Pack::Array(parts) = message else {
        return Said::Other;
    };
    match parts.first() {
        // An invocation: what it is for, and with what.
        Some(Pack::Int(1)) => {}
        Some(Pack::Int(7)) => return Said::Closing,
        _ => return Said::Other,
    }
    let (Some(Pack::Str(target)), Some(Pack::Array(arguments))) = (parts.get(3), parts.get(4))
    else {
        return Said::Other;
    };
    if target != "ReceiveMessage" {
        return Said::Other;
    }
    let Some(Pack::Map(announcement)) = arguments.first() else {
        return Said::Other;
    };
    let named = |name: &str| {
        announcement
            .iter()
            .find(|(key, _)| matches!(key, Pack::Str(key) if key == name))
            .map(|(_, value)| value)
    };
    let kind = match named("Type") {
        Some(Pack::Int(kind)) => u64::try_from(*kind).ok(),
        _ => None,
    };
    match kind {
        Some(LOG_OUT) => Said::LoggedOut,
        Some(kind) if CHANGES.contains(&kind) => Said::Changed {
            by: match named("ContextId") {
                Some(Pack::Str(device)) if !device.is_empty() => Some(device.clone()),
                _ => None,
            },
        },
        _ => Said::Other,
    }
}

/// The length that begins each of the server's messages: seven bits to a byte, the lowest
/// first, with the top bit saying that more follow.
fn take_length(bytes: &mut &[u8]) -> Option<usize> {
    let mut length = 0_usize;
    for position in 0..5 {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        length |= usize::from(byte & 0x7f) << (7 * position);
        if byte & 0x80 == 0 {
            return Some(length);
        }
    }
    None
}

/// A MessagePack value, as far as an announcement is made of them.
#[derive(Clone, Debug, PartialEq)]
enum Pack {
    Nil,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<Pack>),
    Map(Vec<(Pack, Pack)>),
    /// A float, a run of bytes or an extension: read past, and of no use here.
    Opaque,
}

impl Pack {
    /// Reads one value from the front of `bytes`. A value nested deeper than anything a
    /// server sends is not read, and neither is one that says it is longer than what is
    /// there.
    fn decode(bytes: &mut &[u8], depth: usize) -> Option<Pack> {
        if depth > 16 {
            return None;
        }
        let (&first, rest) = bytes.split_first()?;
        *bytes = rest;
        let mut take = |count: usize| -> Option<&[u8]> {
            let (taken, rest) = bytes.split_at_checked(count)?;
            *bytes = rest;
            Some(taken)
        };
        let mut number = |width: usize| -> Option<u64> {
            Some(
                take(width)?
                    .iter()
                    .fold(0_u64, |number, byte| number << 8 | u64::from(*byte)),
            )
        };
        let length = match first {
            0xc4 | 0xc7 | 0xd9 => number(1)?,
            0xc5 | 0xc8 | 0xda | 0xdc | 0xde => number(2)?,
            0xc6 | 0xc9 | 0xdb | 0xdd | 0xdf => number(4)?,
            _ => 0,
        } as usize;
        Some(match first {
            0x00..=0x7f => Pack::Int(i128::from(first)),
            0xe0..=0xff => Pack::Int(i128::from(first as i8)),
            0xc0 => Pack::Nil,
            0xc2 => Pack::Bool(false),
            0xc3 => Pack::Bool(true),
            0xcc => Pack::Int(i128::from(number(1)?)),
            0xcd => Pack::Int(i128::from(number(2)?)),
            0xce => Pack::Int(i128::from(number(4)?)),
            0xcf => Pack::Int(i128::from(number(8)?)),
            0xd0 => Pack::Int(i128::from(number(1)? as u8 as i8)),
            0xd1 => Pack::Int(i128::from(number(2)? as u16 as i16)),
            0xd2 => Pack::Int(i128::from(number(4)? as u32 as i32)),
            0xd3 => Pack::Int(i128::from(number(8)? as i64)),
            0xa0..=0xbf => Pack::text(take(usize::from(first & 0x1f))?),
            0xd9..=0xdb => Pack::text(take(length)?),
            0x90..=0x9f => Pack::array(bytes, usize::from(first & 0x0f), depth)?,
            0xdc | 0xdd => Pack::array(bytes, length, depth)?,
            0x80..=0x8f => Pack::map(bytes, usize::from(first & 0x0f), depth)?,
            0xde | 0xdf => Pack::map(bytes, length, depth)?,
            // Floats, bytes, and extensions with their one byte of type.
            0xca => take(4).map(|_| Pack::Opaque)?,
            0xcb => take(8).map(|_| Pack::Opaque)?,
            0xc4..=0xc6 => take(length).map(|_| Pack::Opaque)?,
            0xc7..=0xc9 => take(length + 1).map(|_| Pack::Opaque)?,
            0xd4..=0xd8 => take((1 << (first - 0xd4)) + 1).map(|_| Pack::Opaque)?,
            // The one byte the format leaves unused.
            0xc1 => return None,
        })
    }

    fn text(bytes: &[u8]) -> Pack {
        Pack::Str(String::from_utf8_lossy(bytes).into_owned())
    }

    fn array(bytes: &mut &[u8], count: usize, depth: usize) -> Option<Pack> {
        // Every value is a byte at least, so more of them than bytes is a lie.
        if count > bytes.len() {
            return None;
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(Pack::decode(bytes, depth + 1)?);
        }
        Some(Pack::Array(values))
    }

    fn map(bytes: &mut &[u8], count: usize, depth: usize) -> Option<Pack> {
        if count > bytes.len() / 2 {
            return None;
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let key = Pack::decode(bytes, depth + 1)?;
            entries.push((key, Pack::decode(bytes, depth + 1)?));
        }
        Some(Pack::Map(entries))
    }
}

/// What a connection is made over: plain, or encrypted.
trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

type Socket = tokio_tungstenite::WebSocketStream<Box<dyn Wire>>;

/// Connects to the hub and exchanges greetings.
async fn connect(url: &str) -> Result<Socket> {
    let unreachable = |what: String| Error::Network(format!("no live updates: {what}"));
    let parsed = reqwest::Url::parse(url).map_err(|error| unreachable(error.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| unreachable("the address names no host".into()))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| unreachable("the address names no port".into()))?;
    let request = url
        .into_client_request()
        .map_err(|error| unreachable(error.to_string()))?;

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|error| unreachable(error.to_string()))?;
    let wire: Box<dyn Wire> = if parsed.scheme() == "wss" {
        // The same trust as every other request: the system's, by way of rustls.
        let _ = rustls::crypto::ring::default_provider().install_default();
        use rustls_platform_verifier::ConfigVerifierExt;
        let config = rustls::ClientConfig::with_platform_verifier()
            .map_err(|error| unreachable(error.to_string()))?;
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|error| unreachable(error.to_string()))?;
        let encrypted = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|error| unreachable(error.to_string()))?;
        Box::new(encrypted)
    } else {
        Box::new(tcp)
    };
    // All that is ever said on this connection is that something changed, in a few hundred
    // bytes. A server that sends megabytes is not saying that, and what it sends would be
    // unpacked into many times its size.
    let limits = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MOST_OF_A_MESSAGE))
        .max_frame_size(Some(MOST_OF_A_MESSAGE));
    let (mut socket, _) = tokio_tungstenite::client_async_with_config(request, wire, Some(limits))
        .await
        .map_err(|error| unreachable(error.to_string()))?;

    socket
        .send(Message::text(GREETING))
        .await
        .map_err(|error| unreachable(error.to_string()))?;
    // The answer is an empty object if all is well, and says what is wrong if not.
    loop {
        let answer = match socket.next().await {
            Some(Ok(Message::Text(text))) => text.as_bytes().to_vec(),
            Some(Ok(Message::Binary(bytes))) => bytes.to_vec(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(_)) | None => return Err(unreachable("the server hung up".into())),
            Some(Err(error)) => return Err(unreachable(error.to_string())),
        };
        let answer = answer.split(|byte| *byte == RECORD_SEPARATOR).next();
        let answer: serde_json::Value = answer
            .and_then(|answer| serde_json::from_slice(answer).ok())
            .unwrap_or_default();
        return match answer.get("error").and_then(|error| error.as_str()) {
            Some(error) => Err(unreachable(error.to_owned())),
            None => Ok(socket),
        };
    }
}

/// How listening ended.
enum Ended {
    /// It never began: the connection could not be made.
    Unreachable,
    /// It was connected, and then was not.
    Dropped,
    /// The account it was for is gone.
    AccountGone,
}

/// Listens on one connection until it ends, fetching the vault whenever another device has
/// changed it.
async fn listen(core: &Core, target: &Target) -> Ended {
    match tokio::time::timeout(CONNECT_TIMEOUT, connect(&target.url)).await {
        Ok(Ok(socket)) => hear(socket, core, target).await,
        _ => Ended::Unreachable,
    }
}

/// Listens on a connection that has been made, until it ends.
async fn hear(mut socket: Socket, core: &Core, target: &Target) -> Ended {
    use tokio::time::Instant;

    let mut changes = core.subscribe();
    let mut keep_alive = tokio::time::interval(KEEP_ALIVE);
    keep_alive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Whether the vault here is known to be behind.
    let mut behind = false;
    // When the server last said anything. How long it has been quiet is counted from here,
    // and not from when this last began to wait: this end says that it is still here every
    // few seconds, and a wait that began again each time it did would never be over.
    let mut heard = Instant::now();
    loop {
        // With something to fetch, wait only until the announcements stop coming.
        let patience = if behind { SETTLE } else { SILENCE };
        tokio::select! {
            () = tokio::time::sleep_until(heard + patience) => {
                if !behind {
                    // Not a word for so long: nobody is there.
                    return Ended::Dropped;
                }
                behind = false;
                // A failure is the next fetch's to report. If the session has ended, this
                // fetch is what finds that out.
                let _ = core.sync().await;
                // Nothing was listened for meanwhile, so nothing is missing either.
                heard = Instant::now();
            }
            arrived = socket.next() => {
                heard = Instant::now();
                match arrived {
                    Some(Ok(Message::Binary(bytes))) => {
                        for said in read(&bytes) {
                            match said {
                                // What this device changed, it has fetched already.
                                Said::Changed { by } if by.as_deref() == Some(&target.device) => {}
                                Said::Changed { .. } | Said::LoggedOut => behind = true,
                                Said::Closing => return Ended::Dropped,
                                Said::Other => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return Ended::Dropped,
                    Some(Ok(_)) => {}
                }
            }
            _ = keep_alive.tick() => {
                if socket.send(Message::binary(PING.to_vec())).await.is_err() {
                    return Ended::Dropped;
                }
            }
            changed = changes.changed() => {
                if changed.is_err() || core.push_account().as_deref() != Some(&target.account) {
                    return Ended::AccountGone;
                }
            }
        }
    }
}

/// Keeps listening to the server for as long as an account is logged in, connecting again
/// when the connection is lost, at longer and longer intervals while it cannot be made.
/// Runs until the future is dropped.
pub(crate) async fn follow(core: Arc<Core>) {
    let mut changes = core.subscribe();
    let mut retry = RETRY_FIRST;
    loop {
        let ended = match core.push_target().await {
            Ok(target) => listen(&core, &target).await,
            // Nobody is logged in, or the server cannot be asked for a token just now.
            Err(Error::NotLoggedIn) => Ended::AccountGone,
            Err(_) => Ended::Unreachable,
        };
        match ended {
            // With nobody logged in there is nothing to do until that changes.
            Ended::AccountGone => {
                retry = RETRY_FIRST;
                if core.push_account().is_none() && changes.changed().await.is_err() {
                    return;
                }
            }
            Ended::Dropped => {
                retry = RETRY_FIRST;
                tokio::time::sleep(retry).await;
            }
            Ended::Unreachable => {
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(RETRY_LAST);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A string as MessagePack writes a short one.
    fn text(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xa0 | text.len() as u8];
        bytes.extend_from_slice(text.as_bytes());
        bytes
    }

    /// An announcement as a server frames one: that something of this kind was changed by
    /// this device.
    fn announcement(kind: u8, device: &str) -> Vec<u8> {
        // [1, {}, nil, "ReceiveMessage", [{ContextId, Type, Payload}]]
        let mut body = vec![0x95, 0x01, 0x80, 0xc0];
        body.extend(text("ReceiveMessage"));
        body.extend([0x91, 0x83]);
        body.extend(text("ContextId"));
        body.extend(text(device));
        body.extend(text("Type"));
        body.push(kind);
        body.extend(text("Payload"));
        // The payload says which item and when, which is not read: a map with an id in it
        // and a date as an extension.
        body.extend([0x82]);
        body.extend(text("Id"));
        body.extend(text("an-id"));
        body.extend(text("RevisionDate"));
        body.extend([0xd6, 0xff, 1, 2, 3, 4]);
        let mut framed = vec![body.len() as u8];
        framed.extend(body);
        framed
    }

    /// A connection as it is once it has been made, and the server's end of it.
    async fn connected() -> (
        Socket,
        tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
    ) {
        use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};
        let (near, far) = tokio::io::duplex(64 * 1024);
        let near: Box<dyn Wire> = Box::new(near);
        (
            WebSocketStream::from_raw_socket(near, Role::Client, None).await,
            WebSocketStream::from_raw_socket(far, Role::Server, None).await,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_goes_quiet_is_taken_to_be_gone_though_this_end_goes_on_speaking() {
        use tokio::time::Instant;

        let directory = tempfile::tempdir().unwrap();
        let core = Core::open(crate::Paths::in_dir(directory.path())).unwrap();
        let target = Target {
            url: String::new(),
            device: "this-device".into(),
            account: "somebody".into(),
        };
        let (socket, mut server) = connected().await;

        // A server that answers each "still here" with its own for five minutes, and then
        // says nothing more without hanging up: the far end of a connection that was cut
        // somewhere along the way.
        let began = Instant::now();
        let answers_for = Duration::from_secs(5 * 60);
        let serving = tokio::spawn(async move {
            let (mut heard, mut last_answer) = (0, Duration::ZERO);
            while let Some(Ok(message)) = server.next().await {
                if message == Message::binary(PING.to_vec()) {
                    heard += 1;
                    if began.elapsed() < answers_for {
                        last_answer = began.elapsed();
                        server.send(message).await.unwrap();
                    }
                }
            }
            (heard, last_answer)
        });

        // The clock is the test's, so this takes no time. Left to wait for ever, it fails
        // here and does not hang.
        let ended =
            tokio::time::timeout(Duration::from_secs(60 * 60), hear(socket, &core, &target))
                .await
                .expect("a connection nobody answers on was held for an hour");
        assert!(matches!(ended, Ended::Dropped));
        let lasted = began.elapsed();
        let (heard, last_answer) = serving.await.unwrap();

        // It was held for as long as the server answered, and given up once the server had
        // been quiet for as long as it may be, counted from its last word.
        assert!(last_answer + KEEP_ALIVE >= answers_for, "{last_answer:?}");
        assert!(lasted >= last_answer + SILENCE, "{lasted:?}");
        assert!(
            lasted < last_answer + SILENCE + Duration::from_secs(1),
            "{lasted:?}"
        );
        // All the while, this end went on saying that it was there.
        let said = (lasted.as_secs() / KEEP_ALIVE.as_secs()) as usize;
        assert!(heard >= said, "{heard} of {said}");
    }

    #[test]
    fn the_hub_is_where_each_kind_of_server_has_it() {
        assert_eq!(
            hub_url("https://vault.bitwarden.com", "t0ken").unwrap(),
            "wss://notifications.bitwarden.com/hub?access_token=t0ken"
        );
        assert_eq!(
            hub_url("https://vault.bitwarden.eu/", "t0ken").unwrap(),
            "wss://notifications.bitwarden.eu/hub?access_token=t0ken"
        );
        assert_eq!(
            hub_url("https://warden.example/base", "t0ken").unwrap(),
            "wss://warden.example/base/notifications/hub?access_token=t0ken"
        );
        assert_eq!(
            hub_url("http://127.0.0.1:8181", "t0ken").unwrap(),
            "ws://127.0.0.1:8181/notifications/hub?access_token=t0ken"
        );
        assert!(hub_url("ftp://warden.example", "t0ken").is_err());
    }

    #[test]
    fn an_announcement_says_that_something_changed_and_on_which_device() {
        let other = Said::Changed {
            by: Some("another-device".into()),
        };
        for kind in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 17, 18, 19] {
            assert_eq!(
                read(&announcement(kind, "another-device")),
                std::slice::from_ref(&other),
                "{kind}"
            );
        }
        assert_eq!(read(&announcement(11, "another-device")), [Said::LoggedOut]);
        // A request to approve a login, and kinds this client has not heard of.
        for kind in [15, 16, 20, 21, 99] {
            assert_eq!(
                read(&announcement(kind, "another-device")),
                [Said::Other],
                "{kind}"
            );
        }
        // With no device named, it was still changed.
        assert_eq!(read(&announcement(1, "")), [Said::Changed { by: None }]);

        // Several in one message, with the server saying it is still there in between.
        let mut several = announcement(0, "one");
        several.extend(PING);
        several.extend(announcement(13, "two"));
        assert_eq!(
            read(&several),
            [
                Said::Changed {
                    by: Some("one".into())
                },
                Said::Other,
                Said::Changed {
                    by: Some("two".into())
                },
            ]
        );
        // The server ending the connection: a message of the seventh kind.
        assert_eq!(read(&[0x02, 0x91, 0x07]), [Said::Closing]);
        assert_eq!(read(&[]), []);
    }

    #[test]
    fn what_cannot_be_read_is_passed_over_and_nothing_goes_wrong() {
        let whole = announcement(1, "another-device");
        // Cut short anywhere, there is no announcement in it, and nothing after it is read.
        for length in 1..whole.len() {
            let said = read(&whole[..length]);
            assert!(said.is_empty(), "{length}: {said:?}");
        }
        // Every byte in turn made into something else: read as whatever it now is, or not
        // at all, and never a reason to stop the program.
        for position in 0..whole.len() {
            for wrong in [0x00, 0x7f, 0x80, 0x9f, 0xc1, 0xdd, 0xdf, 0xff] {
                let mut meddled = whole.clone();
                meddled[position] = wrong;
                let _ = read(&meddled);
            }
        }
        // Counts that claim far more than is there.
        for lie in [
            &[0x05, 0xdd, 0xff, 0xff, 0xff, 0xff][..],
            &[0x05, 0xdf, 0xff, 0xff, 0xff, 0xff],
            &[0x05, 0xdb, 0xff, 0xff, 0xff, 0xff],
            &[0x05, 0xc6, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(read(lie), [Said::Other]);
        }
        // A length that never ends, and one that says more than there is.
        assert_eq!(read(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), []);
        assert_eq!(read(&[0x7f, 0x91, 0x06]), []);
        // Nested deeper than anything a server sends.
        let mut deep = vec![0x91; 40];
        deep.push(0x06);
        let mut framed = vec![deep.len() as u8];
        framed.extend(deep);
        assert_eq!(read(&framed), [Said::Other]);
    }

    #[test]
    fn every_kind_of_value_is_read_or_read_past() {
        let decode = |bytes: &[u8]| {
            let mut rest = bytes;
            let value = Pack::decode(&mut rest, 0);
            (value, rest.len())
        };
        assert_eq!(decode(&[0x2a]), (Some(Pack::Int(42)), 0));
        assert_eq!(decode(&[0xff]), (Some(Pack::Int(-1)), 0));
        assert_eq!(decode(&[0xcc, 0xc8]), (Some(Pack::Int(200)), 0));
        assert_eq!(decode(&[0xcd, 0x01, 0x00]), (Some(Pack::Int(256)), 0));
        assert_eq!(decode(&[0xd0, 0x80]), (Some(Pack::Int(-128)), 0));
        assert_eq!(decode(&[0xd1, 0xff, 0xfe]), (Some(Pack::Int(-2)), 0));
        assert_eq!(
            decode(&[0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            (Some(Pack::Int(i128::from(u64::MAX))), 0)
        );
        assert_eq!(decode(&[0xc0, 0x01]), (Some(Pack::Nil), 1));
        assert_eq!(decode(&[0xc3]), (Some(Pack::Bool(true)), 0));
        assert_eq!(
            decode(&[0xd9, 0x02, b'h', b'i']),
            (Some(Pack::Str("hi".into())), 0)
        );
        assert_eq!(decode(&[0xca, 0, 0, 0, 0, 0x01]), (Some(Pack::Opaque), 1));
        assert_eq!(decode(&[0xc4, 0x02, 9, 9, 0x01]), (Some(Pack::Opaque), 1));
        assert_eq!(decode(&[0xd4, 0x05, 9, 0x01]), (Some(Pack::Opaque), 1));
        assert_eq!(
            decode(&[0xc7, 0x02, 0x05, 9, 9, 0x01]),
            (Some(Pack::Opaque), 1)
        );
        assert_eq!(
            decode(&[0x92, 0x01, 0x81, 0xa1, b'k', 0xc2]),
            (
                Some(Pack::Array(vec![
                    Pack::Int(1),
                    Pack::Map(vec![(Pack::Str("k".into()), Pack::Bool(false))]),
                ])),
                0
            )
        );
        assert_eq!(decode(&[0xc1]).0, None);
        assert_eq!(decode(&[]).0, None);
    }
}
