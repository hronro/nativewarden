//! The client's side of the conversation.
//!
//! This is deliberately small and synchronous. A command-line client runs for a few milliseconds
//! and must not pay for an async runtime to send one line and read one back.

use std::{
    io::{self, Read, Write},
    path::Path,
};

use nw_core::Paths;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    platform::{self, Stream},
    protocol::{Envelope, Greeting, PROTOCOL, Reply, Request},
};

/// A connection to a running agent.
pub struct Client {
    reader: Lines,
    greeting: Greeting,
}

/// Reads the agent's answers a line at a time, and writes over what it has read once a line
/// has been taken from it. An answer may be a password that was asked for, and whatever
/// asks may be a process that is to keep nothing: so nothing of an answer is left lying in
/// a buffer after it was used, as it would be in the standard library's reader.
struct Lines {
    stream: Stream,
    /// What was read and not yet taken as a line.
    pending: Zeroizing<Vec<u8>>,
}

impl Lines {
    fn new(stream: Stream) -> Self {
        Self {
            stream,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// The next line, without the newline that ends it.
    fn next(&mut self) -> io::Result<Zeroizing<String>> {
        let mut chunk = Zeroizing::new([0_u8; 16 * 1024]);
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line = Zeroizing::new(self.pending[..end].to_vec());
                // What follows the line moves to the front, and where it was is cleared.
                let rest = self.pending.len() - (end + 1);
                self.pending.copy_within(end + 1.., 0);
                self.pending[rest..].zeroize();
                self.pending.truncate(rest);
                return String::from_utf8(line.to_vec())
                    .map(Zeroizing::new)
                    .map_err(io::Error::other);
            }
            if self.pending.len() as u64 > LONGEST_REPLY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the agent's answer is longer than any answer is",
                ));
            }
            let read = self.stream.read(&mut chunk[..])?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the agent closed the connection",
                ));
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
        let mut reader = Lines::new(stream);
        let greeting = serde_json::from_str(&reader.next()?).map_err(io::Error::other)?;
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
        // A request may carry the master password, and an answer a password that was
        // asked for. Each line is written over once it has been sent or read.
        let mut line = Zeroizing::new(
            serde_json::to_vec(&Envelope {
                protocol: PROTOCOL,
                request,
            })
            .map_err(io::Error::other)?,
        );
        line.push(b'\n');
        self.reader.stream.write_all(&line)?;
        self.reader.stream.flush()?;
        serde_json::from_str(&self.reader.next()?).map_err(io::Error::other)
    }
}

/// The longest answer that is read: a list of every item in a very large vault is a few
/// megabytes, and what goes on past this is not an answer.
const LONGEST_REPLY: u64 = 256 * 1024 * 1024;
