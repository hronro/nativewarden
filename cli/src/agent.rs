//! Finding, starting, running and stopping the agent.

use std::{
    fs,
    process::{Command, ExitCode, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use nw_agent::{Client, ServeError, protocol::Request};
use nw_core::{Core, Paths, create_private_dir};

use crate::{Problem, internal};

/// How long to wait for an agent we just started to begin listening. Starting takes a few
/// milliseconds; the margin is for a machine that is busy.
const START_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to the agent, starting one in the background first if none is running.
pub(crate) fn connect(paths: &Paths) -> Result<Client, Problem> {
    if let Ok(client) = Client::connect(paths) {
        return compatible(client);
    }
    start_in_background(paths)?;

    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match Client::connect(paths) {
            Ok(client) => return compatible(client),
            Err(error) if Instant::now() >= deadline => {
                return Err(internal(format!(
                    "the agent did not start ({error}); its log is {}",
                    paths.agent_log_file().display()
                )));
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Connects to the agent only if one is already running.
pub(crate) fn connect_if_running(paths: &Paths) -> Result<Option<Client>, Problem> {
    match Client::connect(paths) {
        Ok(client) => compatible(client).map(Some),
        Err(_) => Ok(None),
    }
}

fn compatible(client: Client) -> Result<Client, Problem> {
    if client.is_compatible() {
        return Ok(client);
    }
    Err(internal(format!(
        "the running agent is version {} and cannot be used by this version; \
         stop it with `{} agent stop` and try again",
        client.greeting().version,
        crate::NAME
    )))
}

fn start_in_background(paths: &Paths) -> Result<(), Problem> {
    create_private_dir(&paths.data_dir)?;
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let log = options
        .open(paths.agent_log_file())
        .map_err(|error| internal(format!("cannot open the agent's log: {error}")))?;
    let log_copy = log
        .try_clone()
        .map_err(|error| internal(format!("cannot open the agent's log: {error}")))?;
    let program = std::env::current_exe()
        .map_err(|error| internal(format!("cannot find this program: {error}")))?;

    let mut command = Command::new(program);
    command
        .args(["agent", "--detach"])
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(log_copy);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console of its own, and out of reach of a Ctrl-C typed in the one that started it.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        keep_standard_handles_from_the_agent();
    }
    command
        .spawn()
        .map_err(|error| internal(format!("cannot start the agent: {error}")))?;
    Ok(())
}

/// Stops this process's standard handles from being inherited by the agent it is about to start.
///
/// A child process on Windows receives every inheritable handle its parent holds, not only the
/// three it is given as its own standard handles. Ours include whatever this command's output
/// was redirected into, and an agent holding the write end of that pipe would keep whoever reads
/// it waiting for as long as the agent runs. The agent gets its own standard handles, so it has
/// no use for ours.
#[cfg(windows)]
fn keep_standard_handles_from_the_agent() {
    use windows_sys::Win32::{
        Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation},
        System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
    };
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: both calls take a handle by value and accept an invalid or missing one,
        // in which case they fail and change nothing.
        unsafe {
            SetHandleInformation(GetStdHandle(which), HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// Runs the agent in this process until it is stopped.
pub(crate) fn run(detach: bool) -> Result<ExitCode, Problem> {
    // A command ends quietly when whoever reads its output goes away. The agent is the
    // opposite case: a client that hangs up mid-reply must only fail that one write.
    #[cfg(unix)]
    // SAFETY: called at start-up on the only thread; it only sets one signal to be ignored.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    #[cfg(unix)]
    if detach {
        close_inherited_descriptors();
        // Leave the terminal's session, so that closing the terminal that happened to start the
        // agent does not take the agent with it, and stop pinning whatever directory the
        // command was run from.
        let _ = rustix::process::setsid();
        let _ = std::env::set_current_dir("/");
    }

    // The agent's memory holds the vault's keys while it is unlocked. A crash must not write
    // that memory to a core file.
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        let _ = setrlimit(Resource::Core, none);
    }

    let core = Arc::new(Core::open(Paths::from_env()?)?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| internal(format!("cannot start the agent's runtime: {error}")))?;

    // This process is the agent and nothing else, so it also stops when signalled.
    match runtime.block_on(nw_agent::serve_standalone(core)) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        // Two commands can race to start the agent. The loser has nothing to do.
        Err(ServeError::AlreadyRunning) if detach => Ok(ExitCode::SUCCESS),
        Err(error) => Err(internal(format!("the agent cannot run: {error}"))),
    }
}

/// Closes every file descriptor above standard error.
///
/// A background agent outlives the command that started it. Anything it inherited from that
/// command, such as the write end of a pipe the command was run inside, would stay open for as
/// long as the agent runs, and whoever waits for that pipe to close would wait forever.
#[cfg(unix)]
fn close_inherited_descriptors() {
    use std::os::fd::RawFd;

    // Collect the numbers first. Listing the directory uses a descriptor of its own, which
    // appears in the listing and is closed again by the time the loop below runs.
    let Ok(entries) = fs::read_dir("/dev/fd") else {
        return;
    };
    let inherited: Vec<RawFd> = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|descriptor| *descriptor > 2)
        .collect();
    for descriptor in inherited {
        // SAFETY: this is the first thing a freshly started agent does, on its only thread and
        // before it has opened anything. Every descriptor above standard error was therefore
        // inherited, and nothing in this process owns it or will use it. A number that is no
        // longer open, like the listing's own, makes `close` fail harmlessly.
        unsafe { libc::close(descriptor) };
    }
}

/// Stops the running agent, whatever its version.
pub(crate) fn stop(paths: &Paths) -> Result<ExitCode, Problem> {
    let Ok(mut client) = Client::connect(paths) else {
        println!("No agent is running.");
        return Ok(ExitCode::SUCCESS);
    };

    if client.is_compatible() {
        client
            .call(Request::Stop)
            .map_err(|error| internal(format!("cannot reach the agent: {error}")))?;
    } else {
        // An agent from another version may not understand a stop request, but it always says
        // which process it is.
        terminate(client.greeting().pid)?;
    }
    drop(client);

    let deadline = Instant::now() + START_TIMEOUT;
    while Client::connect(paths).is_ok() {
        if Instant::now() >= deadline {
            return Err(internal("the agent did not stop".to_owned()));
        }
        thread::sleep(Duration::from_millis(20));
    }
    println!("The agent has stopped.");
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
fn terminate(pid: u32) -> Result<(), Problem> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| {
            internal("the agent reported a process id that makes no sense".to_owned())
        })?;
    rustix::process::kill_process(pid, rustix::process::Signal::TERM)
        .map_err(|error| internal(format!("cannot stop the agent: {error}")))
}

#[cfg(windows)]
fn terminate(pid: u32) -> Result<(), Problem> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess},
    };
    // SAFETY: plain calls on a handle that is checked before use and closed afterwards.
    let stopped = unsafe {
        let process = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if process.is_null() {
            false
        } else {
            let terminated = TerminateProcess(process, 1) != 0;
            CloseHandle(process);
            terminated
        }
    };
    if stopped {
        Ok(())
    } else {
        Err(internal(format!(
            "cannot stop the agent: {}",
            std::io::Error::last_os_error()
        )))
    }
}
