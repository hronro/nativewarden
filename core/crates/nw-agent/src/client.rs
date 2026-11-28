//! The client's side of the conversation.
//!
//! This is deliberately small and synchronous. A command-line client runs for a few milliseconds
//! and must not pay for an async runtime to send one line and read one back.

use std::io::{self, BufRead, BufReader, Write};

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
        let mut reader = BufReader::new(platform::connect(paths)?);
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

fn read_line(reader: &mut BufReader<Stream>) -> io::Result<String> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the agent closed the connection",
        ));
    }
    Ok(line)
}
