//! The local agent: the long-lived process side of the CLI.
//!
//! The agent keeps the vault unlocked and answers requests from the command line client over a
//! local connection: a Unix socket, or a named pipe on Windows. It is hosted by a GUI app while
//! one is running and by a headless process started from the CLI otherwise, which is why it
//! lives here rather than in `cli/`.
//!
//! - [`protocol`] is the wire format, shared by both sides.
//! - [`serve`] is the agent's side, for an app that hosts it, and [`serve_standalone`] the
//!   same for a process that is nothing but the agent. Both need a Tokio runtime.
//! - [`Client`] is the client's side. It is synchronous and needs none.

#![warn(missing_docs)]

mod client;
pub mod protocol;
mod server;

#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

pub use client::Client;
pub use server::{ServeError, serve, serve_standalone};
