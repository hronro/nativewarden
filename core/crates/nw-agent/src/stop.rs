//! Having whoever serves a profile make way: for the command line's `agent stop`, and for
//! an app that is to serve the profile itself from here on.
//!
//! An agent that speaks this version's protocol is asked to stop, and does. One of another
//! version may not understand the request, but it has said which process it is, and a
//! process can be ended. Not every one should be: an agent that is in an app is the app,
//! and ending it would take with it whatever was being typed there. So who is ended is
//! decided by the caller, who knows what it is and what it would be ending, and where the
//! answer is no, the agent is left alone and that is the outcome.

use std::{
    io, thread,
    time::{Duration, Instant},
};

use nw_core::Paths;

use crate::{
    Client,
    protocol::{Greeting, Request},
};

/// How long to wait for an agent that was told to stop to be gone.
const GONE_TIMEOUT: Duration = Duration::from_secs(10);

/// What came of asking for the way to be made.
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// Nothing was serving.
    Nothing,
    /// An agent was serving, and no longer is.
    Agent,
}

/// Why whoever serves is still serving.
#[derive(Debug)]
pub enum StopError {
    /// It is of another version, so it could not be asked, and it is not a process to end.
    /// What it said of itself comes along.
    NotEnded(Greeting),
    /// It was told to stop, and was still answering when the waiting ended.
    StillThere,
    /// Asking it, or ending it, failed.
    Io(io::Error),
}

impl std::fmt::Display for StopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopError::NotEnded(greeting) if greeting.in_app => write!(
                f,
                "this profile is being served by an app of another version of nativewarden \
                 ({}, process {}); quit that app, or update it, and try again",
                greeting.version, greeting.pid
            ),
            StopError::NotEnded(greeting) => write!(
                f,
                "this profile is being served by another version of nativewarden ({}, \
                 process {}), which could not be asked to stop",
                greeting.version, greeting.pid
            ),
            StopError::StillThere => write!(f, "the agent did not stop"),
            StopError::Io(error) => write!(f, "cannot stop the agent: {error}"),
        }
    }
}

impl std::error::Error for StopError {}

/// Has whoever serves `paths` stop serving, and returns once it has.
///
/// `may_end` is asked only about an agent that cannot be asked to stop, one of another
/// version, and says whether its process is to be ended instead.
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

/// Whether a process runs the program this one does, where the system says what each runs:
/// for telling whether a process is the one it is taken for before it is ended.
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
                "the agent reported a process id that makes no sense",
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
    // SAFETY: plain calls on a handle that is checked before use and closed afterwards.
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
