//! Live sync notifications from the server over WebSocket.
//!
//! Bitwarden servers push change notifications over a SignalR hub using MessagePack framing.
//! This module maintains that connection and triggers a full vault sync whenever another device
//! modifies an item, folder, or Send—keeping one unified sync path instead of applying partial
//! deltas.
//!
//! Live push is best-effort: scheduled background sync continues independently, and connection
//! failures back off and retry without affecting normal usage.

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use reqwest::{StatusCode, header};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

use crate::{
    error::{Error, Result},
    proxy::Route,
    session::Core,
};

/// Timeout for connecting and completing the SignalR handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Interval for sending SignalR ping frames (server timeout is twice this).
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Maximum time without any incoming frame before treating the connection as dead.
const SILENCE: Duration = Duration::from_secs(75);
/// Debounce window after a notification so rapid multi-event changes trigger a single sync.
const SETTLE: Duration = Duration::from_millis(400);
/// Maximum incoming WebSocket message size (256 KiB).
const MOST_OF_A_MESSAGE: usize = 256 * 1024;
/// Initial and maximum reconnect backoff durations.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_LAST: Duration = Duration::from_secs(5 * 60);

/// SignalR JSON handshake record separator (`0x1e`).
const RECORD_SEPARATOR: u8 = 0x1e;
/// SignalR handshake selecting the MessagePack hub protocol v1.
const GREETING: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";
/// Framed SignalR MessagePack ping (`[6]`).
const PING: [u8; 3] = [0x02, 0x91, 0x06];

/// Connection parameters for a logged-in account's push session.
pub(crate) struct Target {
    /// Hub URL including the access token query parameter.
    pub(crate) url: String,
    /// This device's ID, used to ignore notifications triggered by our own writes.
    pub(crate) device: String,
    /// Account identifier used to stop listening if the account logs out or changes.
    pub(crate) account: String,
}

/// Builds the SignalR notification hub URL for `server`, with the `http` or `https` scheme that
/// the WebSocket handshake starts out as.
/// Hosted Bitwarden serves notifications on a separate subdomain; self-hosted servers mount
/// them under `/notifications`.
pub(crate) fn hub_url(server: &str, access_token: &str) -> Result<String> {
    let server = server.trim_end_matches('/');
    let base = match server {
        "https://vault.bitwarden.com" => "https://notifications.bitwarden.com".to_owned(),
        "https://vault.bitwarden.eu" => "https://notifications.bitwarden.eu".to_owned(),
        other => format!("{other}/notifications"),
    };
    if !base.starts_with("https://") && !base.starts_with("http://") {
        return Err(Error::InvalidInput(format!(
            "\"{server}\" is not a valid server URL"
        )));
    }
    Ok(format!("{base}/hub?access_token={access_token}"))
}

/// Relevant events decoded from a server push frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Said {
    /// Vault state changed, optionally naming the originating device ID.
    Changed { by: Option<String> },
    /// The account was logged out remotely.
    LoggedOut,
    /// The server is closing the SignalR connection.
    Closing,
    /// Keep-alive ping or notification type we don't act on.
    Other,
}

/// Decodes one or more length-prefixed MessagePack SignalR frames from a WebSocket payload.
/// Stops parsing the remaining bytes if a frame header is malformed.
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

/// Bitwarden PushType values that require re-syncing the vault (cipher, folder, Send,
/// organization, and full-vault sync events).
const CHANGES: [u64; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 17, 18, 19];
/// Bitwarden PushType value for remote logout (`LogOut`).
const LOG_OUT: u64 = 11;

fn meaning(message: &Pack) -> Said {
    let Pack::Array(parts) = message else {
        return Said::Other;
    };
    match parts.first() {
        // SignalR Invocation (1) or Close (7).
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

/// Reads an unsigned LEB128 varint frame length prefix (7 bits per byte, MSB continuation flag).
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

/// Minimal MessagePack value representation for SignalR notification frames.
#[derive(Clone, Debug, PartialEq)]
enum Pack {
    Nil,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<Pack>),
    Map(Vec<(Pack, Pack)>),
    /// Floats, binary blobs, and extensions: skipped without interpreting.
    Opaque,
}

impl Pack {
    /// Decodes a single MessagePack value from `bytes`, rejecting nesting deeper than 16 levels
    /// or lengths exceeding the remaining buffer.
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
            // Floats, binary data, and extension types (including their 1-byte type tag).
            0xca => take(4).map(|_| Pack::Opaque)?,
            0xcb => take(8).map(|_| Pack::Opaque)?,
            0xc4..=0xc6 => take(length).map(|_| Pack::Opaque)?,
            0xc7..=0xc9 => take(length + 1).map(|_| Pack::Opaque)?,
            0xd4..=0xd8 => take((1 << (first - 0xd4)) + 1).map(|_| Pack::Opaque)?,
            // Reserved/never-used MessagePack marker byte.
            0xc1 => return None,
        })
    }

    fn text(bytes: &[u8]) -> Pack {
        Pack::Str(String::from_utf8_lossy(bytes).into_owned())
    }

    fn array(bytes: &mut &[u8], count: usize, depth: usize) -> Option<Pack> {
        // Every element requires at least 1 byte; reject bogus counts before allocating.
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

/// Connects to the notification hub and completes the SignalR handshake.
///
/// The WebSocket starts as a request by the same HTTP client as every other one, so it goes
/// through the same proxy and has its certificate checked the same way.
async fn connect(route: &Arc<Route>, url: &str) -> Result<WebSocketStream<reqwest::Upgraded>> {
    let unreachable = |what: String| Error::Network(format!("push connection failed: {what}"));
    // The URL carries the access token: keep it out of messages and out of other hosts' hands.
    let failed = |error: reqwest::Error| unreachable(error.without_url().to_string());

    let key = generate_key();
    let response = crate::proxy::client(route)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(failed)?
        .get(url)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, &key)
        .send()
        .await
        .map_err(failed)?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(unreachable(format!("HTTP {}", response.status())));
    }
    // Shows that a WebSocket server answered this request, and not a cache in between.
    let accepted = response.headers().get(header::SEC_WEBSOCKET_ACCEPT);
    if accepted.is_none_or(|accepted| *accepted != derive_accept_key(key.as_bytes())) {
        return Err(unreachable("not answered by a WebSocket server".into()));
    }
    let wire = response.upgrade().await.map_err(failed)?;
    // Cap incoming frame size; push notifications are tiny and unbounded unpacking risks OOM.
    let limits = WebSocketConfig::default()
        .max_message_size(Some(MOST_OF_A_MESSAGE))
        .max_frame_size(Some(MOST_OF_A_MESSAGE));
    let mut socket = WebSocketStream::from_raw_socket(wire, Role::Client, Some(limits)).await;

    socket
        .send(Message::text(GREETING))
        .await
        .map_err(|error| unreachable(error.to_string()))?;
    // Handshake response is `{}` on success or `{"error": "..."}` on failure.
    loop {
        let answer = match socket.next().await {
            Some(Ok(Message::Text(text))) => text.as_bytes().to_vec(),
            Some(Ok(Message::Binary(bytes))) => bytes.to_vec(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(_)) | None => return Err(unreachable("server closed the connection".into())),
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

/// Reason a push listening session ended.
enum Ended {
    /// Failed to establish a connection.
    Unreachable,
    /// Established connection was closed or timed out.
    Dropped,
    /// Account logged out or switched.
    AccountGone,
    /// Another proxy was chosen, for this connection to go through as well.
    Rerouted,
}

/// Connects and listens for push notifications until the session ends.
async fn listen(core: &Core, target: &Target, choices: &mut watch::Receiver<u64>) -> Ended {
    choices.mark_unchanged();
    let Ok(route) = core.route().await else {
        return Ended::Unreachable;
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, connect(&route, &target.url)).await {
        Ok(Ok(socket)) => hear(socket, core, target, choices).await,
        _ => Ended::Unreachable,
    }
}

/// Event loop for an active push WebSocket connection.
async fn hear(
    mut socket: WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>,
    core: &Core,
    target: &Target,
    choices: &mut watch::Receiver<u64>,
) -> Ended {
    use tokio::time::Instant;

    let mut changes = core.subscribe();
    let mut keep_alive = tokio::time::interval(KEEP_ALIVE);
    keep_alive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // True when one or more remote change notifications are pending a sync.
    let mut behind = false;
    // Timestamp of the last received server frame. Tracked explicitly so outgoing keep-alive
    // ticks do not reset the silence timeout.
    let mut heard = Instant::now();
    loop {
        // When a sync is pending, wait only the debounce interval before syncing.
        let patience = if behind { SETTLE } else { SILENCE };
        if choices.has_changed().unwrap_or(false) {
            return Ended::Rerouted;
        }
        tokio::select! {
            _ = choices.changed() => return Ended::Rerouted,
            () = tokio::time::sleep_until(heard + patience) => {
                if !behind {
                    // No server traffic within the silence window: assume dead connection.
                    return Ended::Dropped;
                }
                behind = false;
                // Sync errors are surfaced on the next explicit sync; if the session was
                // revoked, `core.sync()` detects it and clears local state.
                let _ = core.sync().await;
                // Reset the silence timer after the sync completes.
                heard = Instant::now();
            }
            arrived = socket.next() => {
                heard = Instant::now();
                match arrived {
                    Some(Ok(Message::Binary(bytes))) => {
                        for said in read(&bytes) {
                            match said {
                                // Ignore notifications caused by this device's own writes.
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

/// Continuously maintains the push notification connection while an account is logged in,
/// reconnecting with exponential backoff on failures. Runs until dropped.
pub(crate) async fn follow(core: Arc<Core>) {
    let mut changes = core.subscribe();
    let mut choices = core.proxy_choices();
    let mut retry = RETRY_FIRST;
    loop {
        let ended = match core.push_target().await {
            Ok(target) => listen(&core, &target, &mut choices).await,
            // Not logged in, or temporarily unable to refresh the access token.
            Err(Error::NotLoggedIn) => Ended::AccountGone,
            Err(_) => Ended::Unreachable,
        };
        match ended {
            // Wait until an account logs in.
            Ended::AccountGone => {
                retry = RETRY_FIRST;
                if core.push_account().is_none() && changes.changed().await.is_err() {
                    return;
                }
            }
            Ended::Rerouted => retry = RETRY_FIRST,
            Ended::Dropped => {
                retry = RETRY_FIRST;
                tokio::time::sleep(retry).await;
            }
            // Another proxy may be what was missing, so choosing one ends the wait.
            Ended::Unreachable => match tokio::time::timeout(retry, choices.changed()).await {
                Ok(_) => retry = RETRY_FIRST,
                Err(_) => retry = (retry * 2).min(RETRY_LAST),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes a short string as a MessagePack fixstr.
    fn text(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xa0 | text.len() as u8];
        bytes.extend_from_slice(text.as_bytes());
        bytes
    }

    /// Builds a length-prefixed SignalR MessagePack notification frame.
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
        // Payload carries item ID and revision date (MessagePack ext); ignored by our decoder.
        body.extend([0x82]);
        body.extend(text("Id"));
        body.extend(text("an-id"));
        body.extend(text("RevisionDate"));
        body.extend([0xd6, 0xff, 1, 2, 3, 4]);
        let mut framed = vec![body.len() as u8];
        framed.extend(body);
        framed
    }

    /// Creates an in-memory client/server WebSocket pair for testing.
    async fn connected() -> (
        WebSocketStream<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (near, far) = tokio::io::duplex(64 * 1024);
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

        // Echo pings for 5 minutes, then go silent without closing (simulating a dropped link).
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

        // Uses Tokio's paused virtual clock so this finishes instantly unless the loop hangs.
        let mut choices = core.proxy_choices();
        let hearing = hear(socket, &core, &target, &mut choices);
        let ended = tokio::time::timeout(Duration::from_secs(60 * 60), hearing)
            .await
            .expect("silent connection was not dropped within timeout");
        assert!(matches!(ended, Ended::Dropped));
        let lasted = began.elapsed();
        let (heard, last_answer) = serving.await.unwrap();

        // Connection stays alive while pings are answered, then drops after SILENCE elapses
        // from the last received frame.
        assert!(last_answer + KEEP_ALIVE >= answers_for, "{last_answer:?}");
        assert!(lasted >= last_answer + SILENCE, "{lasted:?}");
        assert!(
            lasted < last_answer + SILENCE + Duration::from_secs(1),
            "{lasted:?}"
        );
        // Client continued sending keep-alive pings throughout.
        let said = (lasted.as_secs() / KEEP_ALIVE.as_secs()) as usize;
        assert!(heard >= said, "{heard} of {said}");
    }

    #[tokio::test]
    async fn choosing_another_proxy_ends_the_connection_through_this_one() {
        let directory = tempfile::tempdir().unwrap();
        let core = Core::open(crate::Paths::in_dir(directory.path())).unwrap();
        let target = Target {
            url: String::new(),
            device: "this-device".into(),
            account: "somebody".into(),
        };
        let (socket, _server) = connected().await;
        let mut choices = core.proxy_choices();
        // Chosen before the connection is listened to, as while it is still being made.
        core.set_proxy_mode(crate::ProxyMode::Off).unwrap();
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            hear(socket, &core, &target, &mut choices),
        );
        assert!(matches!(ended.await, Ok(Ended::Rerouted)));
    }

    #[test]
    fn the_hub_is_where_each_kind_of_server_has_it() {
        assert_eq!(
            hub_url("https://vault.bitwarden.com", "t0ken").unwrap(),
            "https://notifications.bitwarden.com/hub?access_token=t0ken"
        );
        assert_eq!(
            hub_url("https://vault.bitwarden.eu/", "t0ken").unwrap(),
            "https://notifications.bitwarden.eu/hub?access_token=t0ken"
        );
        assert_eq!(
            hub_url("https://warden.example/base", "t0ken").unwrap(),
            "https://warden.example/base/notifications/hub?access_token=t0ken"
        );
        assert_eq!(
            hub_url("http://127.0.0.1:8181", "t0ken").unwrap(),
            "http://127.0.0.1:8181/notifications/hub?access_token=t0ken"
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
        // Login-approval and unknown PushType values map to Other.
        for kind in [15, 16, 20, 21, 99] {
            assert_eq!(
                read(&announcement(kind, "another-device")),
                [Said::Other],
                "{kind}"
            );
        }
        // Empty ContextId still registers as a change with no device ID.
        assert_eq!(read(&announcement(1, "")), [Said::Changed { by: None }]);

        // Multiple frames in one WebSocket message with a ping in between.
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
        // SignalR Close frame (type 7).
        assert_eq!(read(&[0x02, 0x91, 0x07]), [Said::Closing]);
        assert_eq!(read(&[]), []);
    }

    #[test]
    fn what_cannot_be_read_is_passed_over_and_nothing_goes_wrong() {
        let whole = announcement(1, "another-device");
        // Any truncated prefix produces no events.
        for length in 1..whole.len() {
            let said = read(&whole[..length]);
            assert!(said.is_empty(), "{length}: {said:?}");
        }
        // Corrupted bytes at any offset must never panic.
        for position in 0..whole.len() {
            for wrong in [0x00, 0x7f, 0x80, 0x9f, 0xc1, 0xdd, 0xdf, 0xff] {
                let mut meddled = whole.clone();
                meddled[position] = wrong;
                let _ = read(&meddled);
            }
        }
        // Absurdly large declared element/byte counts are safely rejected.
        for lie in [
            &[0x05, 0xdd, 0xff, 0xff, 0xff, 0xff][..],
            &[0x05, 0xdf, 0xff, 0xff, 0xff, 0xff],
            &[0x05, 0xdb, 0xff, 0xff, 0xff, 0xff],
            &[0x05, 0xc6, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(read(lie), [Said::Other]);
        }
        // Unterminated varint length and length exceeding the buffer.
        assert_eq!(read(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), []);
        assert_eq!(read(&[0x7f, 0x91, 0x06]), []);
        // Nesting deeper than the decoder limit.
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
