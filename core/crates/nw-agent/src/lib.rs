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
//! - [`stop_serving`] has whoever serves a profile make way.
//! - [`listen_for_fills`] and [`serve_fills`] are a second, narrower socket, for whatever
//!   fills logins in, and [`FillClient`] is the client's side of that.
//!
//! Whoever serves the agent is also the SSH agent, for as long as the settings say so: a
//! second socket or pipe, on which `ssh` and `git` ask for the vault's SSH keys to be used.
//! That speaks SSH's own agent protocol, which is the core's to read (`nw_core::ssh_agent`);
//! here is only the listening.

#![warn(missing_docs)]

mod client;
mod fill_client;
mod process;
pub mod protocol;
mod server;
mod ssh;
mod stop;

#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

pub use client::Client;
pub use fill_client::{FillClient, FillState, Unanswered};
pub use process::keep_memory_out_of_core_files;
pub use server::{
    FillListener, FillPeer, FillPeerCheck, ServeError, listen_for_fills, serve, serve_fills,
    serve_standalone,
};
pub use stop::{StopError, Stopped, runs_this_program, stop_serving};
