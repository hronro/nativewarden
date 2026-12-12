//! Synchronous IPC client for communicating with a running agent.
//!
//! Kept minimal and synchronous so short-lived CLI commands avoid spawning an async runtime.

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

/// Line-oriented stream reader that zeroizes consumed bytes and old buffers on growth so
/// passwords returned in replies do not linger in heap memory.
struct Lines {
    stream: Stream,
    /// Buffered bytes not yet returned as a complete line.
    pending: Zeroizing<Vec<u8>>,
}

impl Lines {
    fn new(stream: Stream) -> Self {
        Self {
            stream,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Reads the next newline-delimited line (excluding the trailing `\n`).
    fn next(&mut self) -> io::Result<Zeroizing<String>> {
        let mut chunk = Zeroizing::new([0_u8; 16 * 1024]);
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line = Zeroizing::new(self.pending[..end].to_vec());
                // Shift remaining bytes forward and zeroize the vacated tail.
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
                    "agent reply exceeds maximum allowed size",
                ));
            }
            let read = self.stream.read(&mut chunk[..])?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "agent closed the connection",
                ));
            }
            // Reallocate explicitly into a fresh `Zeroizing` buffer so the old buffer is
            // zeroized before being freed.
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
    /// Connects to the agent serving `paths`. Fails if no agent is listening.
    pub fn connect(paths: &Paths) -> io::Result<Self> {
        Self::greeted(platform::connect(paths)?)
    }

    /// Connects to an AutoFill socket at an explicit `socket` path (see [`crate::serve_fills`]).
    ///
    /// If `peers` is provided, verifies the listening peer before sending any data (returning
    /// [`io::ErrorKind::PermissionDenied`] on rejection). Only supported on Unix.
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
                "Unix domain sockets are not supported on this platform",
            ))
        }
    }

    fn greeted(stream: Stream) -> io::Result<Self> {
        let mut reader = Lines::new(stream);
        let greeting = serde_json::from_str(&reader.next()?).map_err(io::Error::other)?;
        Ok(Self { reader, greeting })
    }

    /// Returns the [`Greeting`] received when connecting to the agent.
    pub fn greeting(&self) -> &Greeting {
        &self.greeting
    }

    /// Returns whether the agent speaks this client's protocol version.
    pub fn is_compatible(&self) -> bool {
        self.greeting.protocol == PROTOCOL
    }

    /// Sends one request and waits for its reply.
    pub fn call(&mut self, request: Request) -> io::Result<Reply> {
        // Zeroize serialized request bytes after writing since requests may carry passwords.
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

/// Upper bound on a single agent reply line to guard against unbounded reads.
const LONGEST_REPLY: u64 = 256 * 1024 * 1024;
