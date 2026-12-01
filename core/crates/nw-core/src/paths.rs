//! Where the core keeps its files.

use std::{
    env,
    path::{Path, PathBuf},
};

use crate::error::{Error, Result};

/// The environment variable that moves everything the core stores into one directory. Tests use
/// it to stay away from the real profile.
pub const DATA_DIR_VARIABLE: &str = "NW_DATA_DIR";

/// The pipe on which Windows' own `ssh` looks for an agent when it is told nothing else. The
/// system's OpenSSH agent service serves it where that is running, which it is not unless
/// someone turned it on.
pub const OPENSSH_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// The person's own folder, as the system says where it is: what `~` stands for in a path
/// given to `ssh`. Nothing where the system does not say.
pub fn home_dir() -> Option<PathBuf> {
    env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// The directories the core uses.
#[derive(Clone, Debug)]
pub struct Paths {
    /// Durable state: the account, the cached vault, settings.
    pub data_dir: PathBuf,
    /// State that should not outlive the session: the agent's socket.
    pub runtime_dir: PathBuf,
}

impl Paths {
    /// Uses one directory for everything.
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            runtime_dir: dir.clone(),
            data_dir: dir,
        }
    }

    /// The platform's conventional locations, or [`DATA_DIR_VARIABLE`] if it is set.
    pub fn from_env() -> Result<Self> {
        if let Some(dir) = env::var_os(DATA_DIR_VARIABLE).filter(|dir| !dir.is_empty()) {
            return Ok(Self::in_dir(dir));
        }
        let home =
            || home_dir().ok_or_else(|| Error::Storage("cannot find the home directory".into()));
        let set = |name: &str| {
            env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        const NAME: &str = "nativewarden";

        if cfg!(target_os = "macos") {
            return Ok(Self::in_dir(
                home()?.join("Library/Application Support").join(NAME),
            ));
        }
        if cfg!(windows) {
            let base = match set("LOCALAPPDATA") {
                Some(dir) => dir,
                None => home()?.join("AppData").join("Local"),
            };
            return Ok(Self::in_dir(base.join(NAME)));
        }
        let data_dir = match set("XDG_DATA_HOME") {
            Some(dir) => dir,
            None => home()?.join(".local/share"),
        }
        .join(NAME);
        let runtime_dir = match set("XDG_RUNTIME_DIR") {
            Some(dir) => dir.join(NAME),
            None => data_dir.clone(),
        };
        Ok(Self {
            data_dir,
            runtime_dir,
        })
    }

    pub(crate) fn account_file(&self) -> PathBuf {
        self.data_dir.join("account.json")
    }

    pub(crate) fn vault_file(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }

    pub(crate) fn device_file(&self) -> PathBuf {
        self.data_dir.join("device-id")
    }

    pub(crate) fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    /// Where the user key is kept for unlocking with this device, wrapped under a key that
    /// only the device can have made. See `Core::enable_device_unlock`.
    pub(crate) fn device_unlock_file(&self) -> PathBuf {
        self.data_dir.join("device-unlock.json")
    }

    /// Where the icons of websites are kept, encrypted. See the `icons` module.
    pub(crate) fn icons_dir(&self) -> PathBuf {
        self.data_dir.join("icons")
    }

    /// The agent's listening socket, on platforms that have Unix sockets.
    pub fn socket_file(&self) -> PathBuf {
        self.runtime_dir.join("agent.sock")
    }

    /// The name of the agent's pipe on Windows.
    ///
    /// Pipe names live in one namespace for the whole machine, so the name is derived from the
    /// data directory: each profile, and so each user, gets its own.
    pub fn pipe_name(&self) -> String {
        format!(r"\\.\pipe\nativewarden-{}", self.pipe_tag())
    }

    /// What tells this profile's pipes from every other's.
    fn pipe_tag(&self) -> String {
        use sha2::{Digest, Sha256};
        let directory = self.data_dir.to_string_lossy().to_lowercase();
        let digest = Sha256::digest(directory.as_bytes());
        digest
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Where the SSH agent listens, on platforms that have Unix sockets: what `SSH_AUTH_SOCK`
    /// is set to.
    pub fn ssh_socket_file(&self) -> PathBuf {
        self.runtime_dir.join("ssh-agent.sock")
    }

    /// The name of the SSH agent's own pipe on Windows, which no other program lays claim
    /// to. See [`OPENSSH_PIPE`] for the one every program does.
    pub fn ssh_pipe_name(&self) -> String {
        format!(r"\\.\pipe\nativewarden-ssh-{}", self.pipe_tag())
    }

    /// Where `ssh` is to look for the SSH agent on this platform: the socket's path, or on
    /// Windows the pipe's name.
    pub fn ssh_agent_address(&self) -> String {
        if cfg!(windows) {
            self.ssh_pipe_name()
        } else {
            self.ssh_socket_file().to_string_lossy().into_owned()
        }
    }

    /// The file the agent holds a lock on while it runs, so that only one agent serves a profile.
    pub fn agent_lock_file(&self) -> PathBuf {
        self.runtime_dir.join("agent.lock")
    }

    /// Where a background agent writes its diagnostics.
    pub fn agent_log_file(&self) -> PathBuf {
        self.data_dir.join("agent.log")
    }
}

/// Creates a directory that only the current user can enter.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|error| Error::Storage(format!("cannot create {}: {error}", dir.display())))
}
