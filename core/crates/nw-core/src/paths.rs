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
        Self::from_env_as(None)
    }

    /// The same, for a program that may be one Windows runs as part of a package, as it runs
    /// one from the Microsoft Store: `package` is then the package's family name, which the
    /// system says and this crate cannot ask it for. A package keeps its files in the folder
    /// Windows gives it. Nothing else, and no other platform, is any different for it.
    pub fn from_env_as(package: Option<&str>) -> Result<Self> {
        if let Some(dir) = env::var_os(DATA_DIR_VARIABLE).filter(|dir| !dir.is_empty()) {
            return Ok(Self::in_dir(dir));
        }
        Self::usual_as(package)
    }

    /// The platform's conventional locations, whatever [`DATA_DIR_VARIABLE`] says: where a
    /// program finds the files that is started by something that tells it nothing, as a
    /// browser starts the command line for its extension. `package` is as for
    /// [`Paths::from_env_as`].
    pub fn usual_as(package: Option<&str>) -> Result<Self> {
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
            return Ok(Self::in_dir(windows_dir(base, NAME, package)));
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

/// Where the files are kept on Windows, under the folder the system has for what a user's
/// programs keep on this machine.
///
/// A program that is not a package keeps them in a folder of the app's name. A program that
/// is installed as a package has a folder of its own there, which Windows makes with the
/// package and takes away with it, and that is where a package keeps them. It could not
/// keep them where the other does: what a package writes anywhere else under the system's
/// folder, Windows quietly keeps apart for it, where only the package sees it, while a
/// folder that was there already, from a copy of the app that was no package, is read where
/// it is. The files of one account would then be in two places, some in each.
fn windows_dir(local_app_data: PathBuf, name: &str, package: Option<&str>) -> PathBuf {
    match package.filter(|family| !family.is_empty()) {
        Some(family) => local_app_data
            .join("Packages")
            .join(family)
            .join("LocalState"),
        None => local_app_data.join(name),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_package_on_windows_keeps_its_files_in_the_folder_windows_gives_it() {
        let local = PathBuf::from("C:/Users/someone/AppData/Local");
        // A program in a folder, or set up by an installer: a folder of the app's name.
        assert_eq!(
            windows_dir(local.clone(), "nativewarden", None),
            local.join("nativewarden")
        );
        // A package: the folder Windows made for it, named by its family.
        assert_eq!(
            windows_dir(
                local.clone(),
                "nativewarden",
                Some("12345Someone.NativeWarden_abcdefghjkmnp")
            ),
            local
                .join("Packages")
                .join("12345Someone.NativeWarden_abcdefghjkmnp")
                .join("LocalState")
        );
        // A family name that says nothing is no package.
        assert_eq!(
            windows_dir(local.clone(), "nativewarden", Some("")),
            local.join("nativewarden")
        );
    }
}
