//! Cross-platform SSH agent connection handler.
//!
//! Platform listeners live in `unix.rs` (`SSH_AUTH_SOCK`) and `windows.rs` (named pipes).
//! Protocol parsing, encoding, and signing approval logic live in `nw_core::ssh_agent` and
//! `Core::ssh_sign`.

use std::{io, sync::Arc};

use nw_core::{
    Core, SshPeer,
    ssh_agent::{self, SshMessage},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Serves one SSH agent client connection until disconnect.
pub(crate) async fn connection<S>(stream: S, core: Arc<Core>, mut peer: SshPeer) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut read = BufReader::new(read);
    loop {
        let mut length = [0_u8; 4];
        match read.read_exact(&mut length).await {
            Ok(_) => {}
            // Clean client disconnect between messages.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > ssh_agent::MAX_MESSAGE {
            // Invalid or oversized message framing; drop the connection.
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut message = vec![0_u8; length];
        read.read_exact(&mut message).await?;

        let reply = match ssh_agent::read_message(&message) {
            SshMessage::List => {
                let keys = core.ssh_identities();
                ssh_agent::identities_answer(
                    keys.iter()
                        .map(|key| (key.blob.as_slice(), key.name.as_str())),
                )
            }
            SshMessage::Sign { key, data, flags } => {
                let signing = core.ssh_sign(peer.clone(), &key, &data, flags);
                tokio::pin!(signing);
                // Cancel the pending approval prompt if the client disconnects while waiting.
                let signed = tokio::select! {
                    signed = &mut signing => signed,
                    more = read.fill_buf() => match more {
                        // Client pipelined another request; finish signing before reading it.
                        Ok(more) if !more.is_empty() => signing.await,
                        _ => return Ok(()),
                    },
                };
                match signed {
                    Ok(signature) => ssh_agent::sign_response(&signature),
                    Err(_) => ssh_agent::failure(),
                }
            }
            SshMessage::Bind { forwarded } => {
                // Once marked forwarded, never downgrade back to local on this connection.
                peer.forwarded |= forwarded;
                ssh_agent::success()
            }
            SshMessage::Other => ssh_agent::failure(),
        };
        write.write_all(&reply).await?;
        write.flush().await?;
    }
}
