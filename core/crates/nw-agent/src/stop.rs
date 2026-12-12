//! Stopping an existing agent serving a profile (used by `nw agent stop` and by GUI apps
//! taking over from a background CLI agent).
//!
//! Compatible agents are asked gracefully via [`Request::Stop`]. Incompatible agents cannot
//! understand `Request::Stop`, so callers provide a predicate deciding whether to terminate
//! their PID directly (typically allowing standalone agents to be killed while refusing to
//! kill an incompatible GUI app).

use std::{
    io, thread,
    time::{Duration, Instant},
};

use nw_core::Paths;

use crate::{
    Client,
    protocol::{Greeting, Request},
};

/// Timeout while waiting for a stopped agent to exit.
const GONE_TIMEOUT: Duration = Duration::from_secs(10);

/// Result of [`stop_serving`].
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// No agent was running for this profile.
    Nothing,
    /// A running agent was stopped.
    Agent,
}

/// Error returned when an existing agent could not be stopped.
#[derive(Debug)]
pub enum StopError {
    /// The running agent uses an incompatible protocol version and `may_end` declined to
    /// terminate its process. Carries the agent's [`Greeting`].
    NotEnded(Greeting),
    /// The agent was still accepting connections after the shutdown timeout elapsed.
    StillThere,
    /// Communicating with or terminating the agent failed.
    Io(io::Error),
}

impl std::fmt::Display for StopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopError::NotEnded(greeting) if greeting.in_app => write!(
                f,
                "this profile is being served by a different version of NativeWarden \
                 ({}, PID {}); quit or update that app and try again",
                greeting.version, greeting.pid
            ),
            StopError::NotEnded(greeting) => write!(
                f,
                "this profile is being served by an incompatible version of NativeWarden \
                 ({}, PID {}) that could not be stopped automatically",
                greeting.version, greeting.pid
            ),
            StopError::StillThere => write!(f, "timed out waiting for the agent to stop"),
            StopError::Io(error) => write!(f, "failed to stop the agent: {error}"),
        }
    }
}

impl std::error::Error for StopError {}

/// Stops any agent currently serving `paths` and waits until it stops accepting connections.
///
/// `may_end` is only consulted for incompatible agents that cannot handle `Request::Stop`,
/// and determines whether to terminate their process by PID.
pub fn stop_serving(
    paths: &Paths,
    may_end: impl FnOnce(&Greeting) -> bool,
) -> Result<Stopped, StopError> {
    let Ok(mut client) = Client::connect(paths) else {
        return Ok(Stopped::Nothing);
    };
    if client.is_compatible() {
        client.call(Request::Stop).map_err(StopError::Io)?;
    } else if may_end(client.greeting()) {
        end(client.greeting().pid).map_err(StopError::Io)?;
    } else {
        return Err(StopError::NotEnded(client.greeting().clone()));
    }
    drop(client);

    let deadline = Instant::now() + GONE_TIMEOUT;
    while Client::connect(paths).is_ok() {
        if Instant::now() >= deadline {
            return Err(StopError::StillThere);
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(Stopped::Agent)
}

/// Returns whether `process_id` is running the same executable name as this process, used to
/// verify an agent's reported PID before terminating it.
pub fn runs_this_program(process_id: u32) -> Option<bool> {
    crate::process::runs_this_program(process_id)
}

#[cfg(unix)]
fn end(process_id: u32) -> io::Result<()> {
    let process = i32::try_from(process_id)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "agent reported an invalid process ID",
            )
        })?;
    rustix::process::kill_process(process, rustix::process::Signal::TERM).map_err(io::Error::from)
}

#[cfg(windows)]
fn end(process_id: u32) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess},
    };
    // SAFETY: Win32 FFI calls; null handle is checked before use and closed afterward.
    let ended = unsafe {
        let process = OpenProcess(PROCESS_TERMINATE, 0, process_id);
        if process.is_null() {
            false
        } else {
            let terminated = TerminateProcess(process, 1) != 0;
            CloseHandle(process);
            terminated
        }
    };
    if ended {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
