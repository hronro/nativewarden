//! The client's side of the conversation.
//!
//! This is deliberately small and synchronous. A command-line client runs for a few milliseconds
//! and must not pay for an async runtime to send one line and read one back.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
};

use nw_core::Paths;

use crate::{
    platform::{self, Stream},
    protocol::{Envelope, Greeting, PROTOCOL, Reply, Request},
};

/// A connection to a running agent.
pub struct Client {
    reader: BufReader<Stream>,
    greeting: Greeting,
}

impl Client {
    /// Connects to the agent serving `paths`. Fails if none is listening.
    pub fn connect(paths: &Paths) -> io::Result<Self> {
        Self::greeted(platform::connect(paths)?)
    }

    /// Connects to the socket for filling logins in, by its path: for a client that is
    /// told where to find it and knows nothing of the profile. See [`crate::serve_fills`].
    ///
    /// `peers`, where there is one, is asked whether what answers at the path is to be
    /// talked to, before a word is sent: the master password is among what is sent there.
    /// A refusal is [`io::ErrorKind::PermissionDenied`]. See [`crate::FillPeerCheck`].
    ///
    /// There are such sockets on Unix only.
    pub fn connect_for_fills(
        socket: &Path,
        peers: Option<&(dyn Fn(&crate::FillPeer) -> bool + Send + Sync)>,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Self::greeted(platform::connect_for_fills(socket, peers)?)
        }
        #[cfg(not(unix))]
        {
            let _ = (socket, peers);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "there are no socket files on this system",
            ))
        }
    }

    fn greeted(stream: Stream) -> io::Result<Self> {
        let mut reader = BufReader::new(stream);
        let greeting = serde_json::from_str(&read_line(&mut reader)?).map_err(io::Error::other)?;
        Ok(Self { reader, greeting })
    }

    /// What the agent said about itself when the connection opened.
    pub fn greeting(&self) -> &Greeting {
        &self.greeting
    }

    /// Whether the agent understands this client's requests.
    pub fn is_compatible(&self) -> bool {
        self.greeting.protocol == PROTOCOL
    }

    /// Sends one request and waits for its reply.
    pub fn call(&mut self, request: Request) -> io::Result<Reply> {
        let mut line = serde_json::to_vec(&Envelope {
            protocol: PROTOCOL,
            request,
        })
        .map_err(io::Error::other)?;
        line.push(b'\n');
        let stream = self.reader.get_mut();
        stream.write_all(&line)?;
        stream.flush()?;
        serde_json::from_str(&read_line(&mut self.reader)?).map_err(io::Error::other)
    }
}

/// The longest answer that is read: a list of every item in a very large vault is a few
/// megabytes, and what goes on past this is not an answer.
const LONGEST_REPLY: u64 = 256 * 1024 * 1024;

fn read_line(reader: &mut BufReader<Stream>) -> io::Result<String> {
    let mut line = Vec::new();
    let read = reader
        .by_ref()
        .take(LONGEST_REPLY + 1)
        .read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the agent closed the connection",
        ));
    }
    if line.last() != Some(&b'\n') && line.len() as u64 > LONGEST_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the agent's answer is longer than any answer is",
        ));
    }
    String::from_utf8(line).map_err(io::Error::other)
}
