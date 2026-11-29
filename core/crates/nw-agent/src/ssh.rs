//! The SSH agent's side of a connection: `ssh` or `git` asks, and the core answers.
//!
//! This file is the part that is the same on every platform. Listening is in `unix.rs` (a
//! socket, which `SSH_AUTH_SOCK` names) and `windows.rs` (a named pipe). What is said over
//! the connection is the core's to read and to write, and whether a key may be used is the
//! core's to decide: see `nw_core::ssh_agent` and `Core::ssh_sign`.

use std::{io, sync::Arc};

use nw_core::{
    Core, SshPeer,
    ssh_agent::{self, SshMessage},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Talks to one client until it hangs up. `peer` is who it is, as far as the transport
/// could tell.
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
            // Between two requests is where a client hangs up.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > ssh_agent::MAX_MESSAGE {
            // Not a client this agent can follow any further.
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
                // A signature can wait on the user for a long while. If the client gives
                // up in the meantime, so does the request, and the user is no longer asked
                // about something nobody is waiting for.
                let signed = tokio::select! {
                    signed = &mut signing => signed,
                    more = read.fill_buf() => match more {
                        // The client has said more instead of waiting. That is its affair;
                        // it is read when this request has been answered.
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
                // Once what comes over this connection has come from another machine, it
                // is not taken for local again.
                peer.forwarded |= forwarded;
                ssh_agent::success()
            }
            SshMessage::Other => ssh_agent::failure(),
        };
        write.write_all(&reply).await?;
        write.flush().await?;
    }
}
