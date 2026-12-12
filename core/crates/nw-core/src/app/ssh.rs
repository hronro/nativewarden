//! Presentation layer support for the SSH agent: handling approval prompts and generating
//! copy-ready setup snippets for `ssh`.
//!
//! Both shell exports and `~/.ssh/config` entries are easy to misquote when paths contain
//! spaces, so the core formats platform-appropriate snippets for clients to display.

use std::path::Path;

use super::{App, Problem, Screen};
use crate::error::{Error, Result};
use crate::paths::home_dir;
use crate::session::{SshRequest, VaultState};

/// Snippets for pointing `ssh` at the built-in SSH agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshSetup {
    /// Agent listen address: Unix socket path, or Windows named pipe path.
    pub address: String,
    /// Shell command that sets `SSH_AUTH_SOCK` for programs launched from that shell.
    pub shell: String,
    /// `~/.ssh/config` snippet configuring `ssh` to use this agent for all hosts.
    pub config: String,
}

/// Snippets for configuring `ssh` to use a single vault key for a specific host.
///
/// `ssh` selects the key via a public key file on disk (not secret) while the agent keeps the
/// private key and produces signatures on demand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHostSetup {
    /// Suggested filename for the public key inside `~/.ssh`.
    pub file_name: String,
    /// Resolved `~/.ssh` directory path for the current user, used as the default save folder
    /// (`None` if the home directory is unknown).
    pub folder: Option<String>,
    /// Public key file contents (single line with trailing newline).
    pub public_key: String,
    /// `~/.ssh/config` snippet using `example.com` as a placeholder host.
    pub config: String,
}

/// How a client should prompt the user for the currently queued SSH signing request.
///
/// Clients with biometric or device unlock support two prompt styles. The core decides which
/// style to use, when to fall back, and how to interpret the result so clients stay consistent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SshQuestion {
    /// Do not prompt. Either no request is queued, or it only needs the vault unlocked via the
    /// lock screen.
    #[default]
    None,
    /// Prompt with device verification (e.g. Touch ID or Windows Hello) and report the outcome
    /// via [`App::device_answered`], including when device verification is unavailable.
    ///
    /// While locked, verification unlocks the vault and also approves the request when biometric
    /// approval is allowed (see [`SshRequest::in_words`]).
    Device,
    /// Prompt with a dialog showing the requester and purpose, then call [`App::answer_ssh_request`].
    Words,
}

/// Outcome of a device verification prompt (e.g. Touch ID or Windows Hello).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAnswer<'a> {
    /// Verification succeeded and returned the device-backed secret (may be empty if the vault
    /// is already unlocked).
    Proved(&'a [u8]),
    /// The user canceled the prompt.
    Declined,
    /// Verification was attempted and failed.
    Failed,
    /// Device verification could not be attempted (e.g. sensor unavailable or lid closed).
    Unavailable,
}

/// Determines how the next queued SSH request should be prompted (see [`SshQuestion`]).
pub(super) fn question(
    request: Option<&SshRequest>,
    screen: Screen,
    device_unlock: bool,
    device_asked: Option<u64>,
) -> SshQuestion {
    let Some(request) = request else {
        return SshQuestion::None;
    };
    // Only prompt the device once per request; afterward, the user acts manually or sees a dialog.
    let device = device_unlock && device_asked != Some(request.id);
    match screen {
        Screen::LoggedOut => SshQuestion::None,
        // Offer device unlock when a request is waiting on a locked vault.
        Screen::Locked if device => SshQuestion::Device,
        Screen::Locked => SshQuestion::None,
        Screen::Unlocked if !request.needs_approval => SshQuestion::None,
        Screen::Unlocked if device && !request.in_words => SshQuestion::Device,
        Screen::Unlocked => SshQuestion::Words,
    }
}

impl SshSetup {
    /// Builds setup snippets for an agent listening at `address` on the current platform.
    pub fn at(address: &str) -> Self {
        setup(address, cfg!(windows))
    }
}

impl App {
    /// Responds to the active SSH signing request. Approval is only accepted while the vault is
    /// unlocked.
    pub fn answer_ssh_request(&self, id: u64, allow: bool) {
        self.core.answer_ssh_request(id, allow);
        self.refresh();
    }

    /// Reports the outcome of a device verification prompt triggered by
    /// [`View::ssh_question`](super::View::ssh_question),
    /// [`View::asks_device`](super::View::asks_device), or the user on the lock screen.
    /// `about` is the SSH request ID the prompt was shown for, if any.
    ///
    /// The core decides how to apply the result: a valid proof unlocks a locked vault and
    /// approves `about` if device approval is permitted; declining while unlocked denies
    /// `about`, while declining on the lock screen leaves queued requests waiting. If
    /// verification fails or is unavailable, the request falls back to a confirmation dialog
    /// once unlocked.
    ///
    /// A non-empty `secret` is required to unlock a locked vault. When already unlocked, only
    /// the device confirmation matters and `secret` is ignored.
    pub fn device_answered(&self, about: Option<u64>, answer: DeviceAnswer<'_>) {
        let locked = self.core.status().state == VaultState::Locked;
        // Mark the automatic lock-screen prompt as handled unless the device was unavailable,
        // in which case we can retry on the next visit.
        {
            let mut ui = self.ui();
            ui.device_wanted = false;
            if answer != DeviceAnswer::Unavailable {
                ui.device_asked = true;
            }
        }
        // Returns the request ID if device verification is allowed to approve it.
        let answers = |app: &App| {
            about.filter(|id| {
                app.core.ssh_requests().first().is_some_and(|request| {
                    request.id == *id && request.needs_approval && !request.in_words
                })
            })
        };
        // Avoid re-prompting the device for the same request unless it was unavailable while
        // locked.
        if about.is_some() && !(locked && answer == DeviceAnswer::Unavailable) {
            self.ui().ssh_device_asked = about;
        }
        match answer {
            DeviceAnswer::Proved(secret) => {
                if locked {
                    if secret.is_empty() {
                        return self.refresh();
                    }
                    let opened = self.core.unlock_with_device(secret);
                    self.ui().problem = opened.as_ref().err().map(Problem::from);
                    if opened.is_err() {
                        return self.refresh();
                    }
                }
                if let Some(id) = answers(self) {
                    self.core.answer_ssh_request(id, true);
                }
            }
            DeviceAnswer::Declined if !locked => {
                if let Some(id) = answers(self) {
                    self.core.answer_ssh_request(id, false);
                }
            }
            DeviceAnswer::Declined | DeviceAnswer::Failed | DeviceAnswer::Unavailable => {}
        }
        self.refresh();
    }

    /// Returns setup snippets for pointing `ssh` at the agent.
    pub fn ssh_setup(&self) -> SshSetup {
        SshSetup::at(&self.core.ssh_agent_address())
    }

    /// Returns host-specific setup snippets for a single SSH key item.
    pub fn ssh_host_setup(&self, item_id: &str) -> Result<SshHostSetup> {
        let item = self.core.peek_item(item_id)?;
        let public_key = item
            .ssh_key
            .as_ref()
            .and_then(|key| key.public_key.as_deref())
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .ok_or_else(|| Error::NoSuchField("public key".into()))?;
        Ok(host_setup(
            &item.name,
            public_key,
            &self.core.ssh_agent_address(),
            home_dir().as_deref(),
            cfg!(windows),
        ))
    }
}

fn setup(address: &str, windows: bool) -> SshSetup {
    let shell = if windows {
        // Persist at the user scope in PowerShell so it survives past the current terminal.
        format!(
            "[Environment]::SetEnvironmentVariable('SSH_AUTH_SOCK', '{}', 'User')",
            address.replace('\'', "''")
        )
    } else {
        format!("export SSH_AUTH_SOCK={}", shell_quoted(address))
    };
    SshSetup {
        shell,
        config: format!(
            "Host *\n    IdentityAgent {}\n",
            config_quoted(address, windows)
        ),
        address: address.to_owned(),
    }
}

fn host_setup(
    name: &str,
    public_key: &str,
    address: &str,
    home: Option<&Path>,
    windows: bool,
) -> SshHostSetup {
    let file_name = format!("{}.pub", file_stem(name));
    // Keep algorithm and key data, replacing any existing comment with the item name.
    let mut parts = public_key.split_whitespace();
    let mut line = [parts.next(), parts.next()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let comment: String = name.chars().filter(|c| !c.is_control()).collect();
    if !comment.trim().is_empty() {
        line.push(' ');
        line.push_str(comment.trim());
    }
    line.push('\n');
    SshHostSetup {
        config: format!(
            "Host example.com\n    IdentityAgent {}\n    IdentityFile ~/.ssh/{file_name}\n    IdentitiesOnly yes\n",
            config_quoted(address, windows)
        ),
        file_name,
        // Matches `~/.ssh` in the config snippet.
        folder: home.map(|home| home.join(".ssh").to_string_lossy().into_owned()),
        public_key: line,
    }
}

/// Converts an item name into a safe lowercase filename stem requiring no shell or SSH quoting.
fn file_stem(name: &str) -> String {
    let mut stem = String::new();
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            stem.push(character.to_ascii_lowercase());
        } else if !stem.is_empty() && !stem.ends_with('-') {
            stem.push('-');
        }
    }
    let stem = stem.trim_end_matches('-');
    if stem.is_empty() {
        "nativewarden".to_owned()
    } else {
        stem.chars().take(48).collect()
    }
}

/// Quotes a value for POSIX shells, leaving safe plain paths unquoted.
fn shell_quoted(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// Quotes an address for `~/.ssh/config`. Converts Windows pipe backslashes to forward slashes
/// because OpenSSH treats backslashes as escapes.
fn config_quoted(address: &str, windows: bool) -> String {
    let address = if windows {
        address.replace('\\', "/")
    } else {
        address.to_owned()
    };
    format!("\"{}\"", address.replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SshUse;
    use crate::session::SshPeer;

    #[test]
    fn how_a_request_is_put_follows_from_the_vault_the_device_and_the_request() {
        let request = |needs_approval: bool, in_words: bool| SshRequest {
            id: 7,
            item_id: "item".into(),
            key_name: "Deploy key".into(),
            fingerprint: "SHA256:".into(),
            purpose: SshUse::Git,
            peer: SshPeer::default(),
            needs_approval,
            in_words,
        };
        let put = |request: &SshRequest, screen, device_unlock, device_asked| {
            question(Some(request), screen, device_unlock, device_asked)
        };
        use SshQuestion::{Device, None as Nothing, Words};
        let (plain, forwarded, free) = (
            request(true, false),
            request(true, true),
            request(false, false),
        );

        // No waiting request.
        assert_eq!(question(None, Screen::Unlocked, true, None), Nothing);

        // Unlocked: prompt with device once if enabled and permitted.
        assert_eq!(put(&plain, Screen::Unlocked, true, None), Device);
        assert_eq!(put(&plain, Screen::Unlocked, true, Some(6)), Device);
        assert_eq!(put(&plain, Screen::Unlocked, true, Some(7)), Words);
        assert_eq!(put(&plain, Screen::Unlocked, false, None), Words);
        // Forwarded requests from remote machines always require an explicit dialog.
        assert_eq!(put(&forwarded, Screen::Unlocked, true, None), Words);
        // Requests that don't require approval need no prompt.
        assert_eq!(put(&free, Screen::Unlocked, true, None), Nothing);

        // Locked: any waiting request triggers a one-time device prompt; no dialog until unlocked.
        for request in [&plain, &forwarded, &free] {
            assert_eq!(put(request, Screen::Locked, true, None), Device);
            assert_eq!(put(request, Screen::Locked, true, Some(7)), Nothing);
            assert_eq!(put(request, Screen::Locked, false, None), Nothing);
            assert_eq!(put(request, Screen::LoggedOut, true, None), Nothing);
        }
    }

    #[test]
    fn ssh_is_pointed_at_the_agent_in_words_its_readers_take() {
        let plain = setup("/run/user/1000/nativewarden/ssh-agent.sock", false);
        assert_eq!(plain.address, "/run/user/1000/nativewarden/ssh-agent.sock");
        assert_eq!(
            plain.shell,
            "export SSH_AUTH_SOCK=/run/user/1000/nativewarden/ssh-agent.sock"
        );
        assert_eq!(
            plain.config,
            "Host *\n    IdentityAgent \"/run/user/1000/nativewarden/ssh-agent.sock\"\n"
        );

        // macOS Application Support paths contain spaces.
        let spaced = setup(
            "/Users/someone/Library/Application Support/nativewarden/ssh-agent.sock",
            false,
        );
        assert_eq!(
            spaced.shell,
            "export SSH_AUTH_SOCK='/Users/someone/Library/Application Support/nativewarden/ssh-agent.sock'"
        );
        assert_eq!(
            spaced.config,
            "Host *\n    IdentityAgent \"/Users/someone/Library/Application Support/nativewarden/ssh-agent.sock\"\n"
        );
        // Home directories may contain quotes or shell metacharacters.
        let awkward = setup("/home/o'brien \"the\" $USER/ssh-agent.sock", false);
        assert_eq!(
            awkward.shell,
            r#"export SSH_AUTH_SOCK='/home/o'\''brien "the" $USER/ssh-agent.sock'"#
        );
        assert_eq!(
            awkward.config,
            "Host *\n    IdentityAgent \"/home/o'brien \\\"the\\\" $USER/ssh-agent.sock\"\n"
        );

        let pipe = setup(r"\\.\pipe\nativewarden-ssh-0123456789abcdef", true);
        assert_eq!(pipe.address, r"\\.\pipe\nativewarden-ssh-0123456789abcdef");
        assert_eq!(
            pipe.shell,
            r"[Environment]::SetEnvironmentVariable('SSH_AUTH_SOCK', '\\.\pipe\nativewarden-ssh-0123456789abcdef', 'User')"
        );
        assert_eq!(
            pipe.config,
            "Host *\n    IdentityAgent \"//./pipe/nativewarden-ssh-0123456789abcdef\"\n"
        );
    }

    #[test]
    fn one_key_is_set_up_for_one_server() {
        let made = host_setup(
            "GitHub (work)",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample someone@laptop",
            "/home/someone/.local/share/nativewarden/ssh-agent.sock",
            Some(Path::new("/home/someone")),
            false,
        );
        assert_eq!(made.file_name, "github-work.pub");
        // Suggested save folder matches `~/.ssh` in the config.
        assert_eq!(
            made.folder.as_deref().map(Path::new),
            Some(Path::new("/home/someone/.ssh"))
        );
        // Original key comment is replaced with the item's name.
        assert_eq!(
            made.public_key,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample GitHub (work)\n"
        );
        assert_eq!(
            made.config,
            "Host example.com\n    IdentityAgent \"/home/someone/.local/share/nativewarden/ssh-agent.sock\"\n    IdentityFile ~/.ssh/github-work.pub\n    IdentitiesOnly yes\n"
        );

        for (name, stem) in [
            ("deploy", "deploy"),
            ("  Deploy  KEY #2 ", "deploy-key-2"),
            ("../../etc/passwd", "etc-passwd"),
            ("ключ", "nativewarden"),
            ("", "nativewarden"),
            ("a\nb", "a-b"),
        ] {
            assert_eq!(file_stem(name), stem, "{name:?}");
        }
        assert_eq!(file_stem(&"x".repeat(200)).len(), 48);

        // Control characters such as newlines are stripped from the key comment.
        let made = host_setup("two\nlines", "ssh-rsa AAAA", "/s", None, false);
        assert_eq!(made.public_key, "ssh-rsa AAAA twolines\n");
        // Omit folder suggestion when home directory is unavailable.
        assert_eq!(made.folder, None);
        let made = host_setup(" ", "ssh-rsa AAAA", "/s", None, false);
        assert_eq!(made.public_key, "ssh-rsa AAAA\n");
    }
}
