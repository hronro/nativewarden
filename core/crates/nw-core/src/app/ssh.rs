//! The presentation layer's part in the SSH agent: answering what waits for the user, and
//! the few lines of setting up that a shell offers to copy.
//!
//! `ssh` finds an agent where it is told to look, and offers a server every key the agent
//! lists unless it is told which one to use. Both are said in files the user owns, in a
//! syntax that is easy to get wrong where a path has a space in it. So the lines are written
//! here, once, for the platform the program runs on, and a shell shows them.

use std::path::Path;

use super::{App, Problem, Screen};
use crate::error::{Error, Result};
use crate::paths::home_dir;
use crate::session::{SshRequest, VaultState};

/// How to point `ssh` at the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshSetup {
    /// Where the agent listens: the path of a socket, or on Windows the name of a pipe.
    pub address: String,
    /// A line for a shell that makes every program started from it use the agent.
    pub shell: String,
    /// Lines for `~/.ssh/config` that make `ssh` use the agent for every server.
    pub config: String,
}

/// How to make `ssh` use one key of the vault for one server, and that key only.
///
/// `ssh` is told which key by a file that holds the public half, which is no secret. The
/// agent holds the private half, and `ssh` asks it for the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHostSetup {
    /// A name for the file the public key goes in, in `~/.ssh`.
    pub file_name: String,
    /// The folder the lines look for that file in: what `~/.ssh` comes to for the person
    /// who runs this. It is where a shell starts when it asks where to save the file, if
    /// the folder is there. Nothing where the system does not say where their own folder is.
    pub folder: Option<String>,
    /// What goes in that file: the public key, on a line of its own.
    pub public_key: String,
    /// Lines for `~/.ssh/config`. `example.com` stands for the server.
    pub config: String,
}

/// How a shell is to put the waiting request to use an SSH key to the person just now.
///
/// A shell that can have the device vouch for the person, with a fingerprint for one, has
/// two ways to ask. Which one it is to use, how often, and what each answer comes to is
/// said here, so that no shell works it out for itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SshQuestion {
    /// Not at all. Nothing is waiting, or what waits wants no answer but an open vault,
    /// which is for the lock screen to say.
    #[default]
    None,
    /// By having the device vouch for the person, and saying how that went with
    /// [`App::device_answered`], whichever way it went: also when the device cannot be
    /// asked at all just now.
    ///
    /// While the vault is locked the proof is what opens it, and is asked for in the name
    /// of the request where a proof will do as the yes to it: see [`SshRequest::in_words`].
    Device,
    /// In words: who asks, and what for. The answer goes to [`App::answer_ssh_request`].
    Words,
}

/// How it went when a shell asked the device to vouch for the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAnswer<'a> {
    /// The device vouched for them, and gave the secret it keeps for that. Empty where
    /// it gave none, which will do only while the vault is open.
    Proved(&'a [u8]),
    /// The person called it off.
    Declined,
    /// It was tried, and did not work.
    Failed,
    /// It was not tried: the device can give no proof just now. A watch is out of reach,
    /// a lid is closed.
    Unavailable,
}

/// How the request at the head of the queue is to be put: see [`SshQuestion`].
pub(super) fn question(
    request: Option<&SshRequest>,
    screen: Screen,
    device_unlock: bool,
    device_asked: Option<u64>,
) -> SshQuestion {
    let Some(request) = request else {
        return SshQuestion::None;
    };
    // The device is asked once about a request: whatever came of it, what follows is the
    // person's to start, or is asked in words.
    let device = device_unlock && device_asked != Some(request.id);
    match screen {
        Screen::LoggedOut => SshQuestion::None,
        // Something waiting for the vault is a reason to offer to open it with the device.
        Screen::Locked if device => SshQuestion::Device,
        Screen::Locked => SshQuestion::None,
        Screen::Unlocked if !request.needs_approval => SshQuestion::None,
        Screen::Unlocked if device && !request.in_words => SshQuestion::Device,
        Screen::Unlocked => SshQuestion::Words,
    }
}

impl SshSetup {
    /// How to point `ssh` at an agent that listens at `address`, on the platform this
    /// program was built for.
    pub fn at(address: &str) -> Self {
        setup(address, cfg!(windows))
    }
}

impl App {
    /// Answers the request to use an SSH key that the view is showing. Yes is taken only
    /// while the vault is open.
    pub fn answer_ssh_request(&self, id: u64, allow: bool) {
        self.core.answer_ssh_request(id, allow);
        self.refresh();
    }

    /// Says how it went when the device was asked to vouch for the person: because
    /// [`View::ssh_question`](super::View::ssh_question) or
    /// [`View::asks_device`](super::View::asks_device) said to, or because the person
    /// asked for it on the lock screen. `about` is the request to use an SSH key that the
    /// asking was for, if it was for one: the one the person was told the proof is for.
    ///
    /// What the answer comes to is decided here. A proof opens the vault if it is locked,
    /// and is the yes to the request where a proof will do for one. Calling it off is the
    /// no to a request it was asked for alone, with the vault open; on the lock screen it
    /// says nothing about what waits behind it. And where no proof came of it, the question
    /// is put in words once the vault is open: the view says so.
    ///
    /// The secret that comes with a proof is what opens a locked vault, and a proof that
    /// comes with none opens nothing. With the vault open the device's word is all that
    /// was asked for, and the secret is not looked at: a device that vouches for the
    /// person without giving one will do there.
    pub fn device_answered(&self, about: Option<u64>, answer: DeviceAnswer<'_>) {
        let locked = self.core.status().state == VaultState::Locked;
        // The device has been asked now, whatever came of it, and is not asked again
        // without the person saying so. Unless it could not be asked at all: then it is
        // asked when they next come to the app.
        {
            let mut ui = self.ui();
            ui.device_wanted = false;
            if answer != DeviceAnswer::Unavailable {
                ui.device_asked = true;
            }
        }
        // Whether a proof will do as the answer to the request it was asked about.
        let answers = |app: &App| {
            about.filter(|id| {
                app.core.ssh_requests().first().is_some_and(|request| {
                    request.id == *id && request.needs_approval && !request.in_words
                })
            })
        };
        // The device is not asked about the same request again, except where it was never
        // asked: locked, a proof that cannot be given now may be given later, and the
        // request waits either way.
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

    /// How to point `ssh` at the agent, for a shell to show and to copy from.
    pub fn ssh_setup(&self) -> SshSetup {
        SshSetup::at(&self.core.ssh_agent_address())
    }

    /// How to make `ssh` use the key of this SSH key item, and no other, for one server.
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
        // For PowerShell, and kept for the user: a variable set only in one window is gone
        // with it.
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
    // The type and the key, and after them what the key is called here, as `ssh-keygen`
    // puts a comment there.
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
        // The same folder the lines name, which is the one `ssh` keeps its own files in.
        folder: home.map(|home| home.join(".ssh").to_string_lossy().into_owned()),
        public_key: line,
    }
}

/// A name for a file, out of the name of an item: its letters and digits in lower case, with
/// a dash for whatever is between them. Nothing that a shell or `ssh` would have to quote.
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

/// A word for a POSIX shell: in single quotes, where nothing means anything, unless it has
/// nothing in it that would.
fn shell_quoted(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// An address for `ssh`'s configuration file, which takes a path with spaces in double
/// quotes. A pipe's name is written with forward slashes, which Windows takes for the
/// other kind, because a backslash means something to `ssh` when it reads the file.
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

        // Nothing waiting, nothing to ask.
        assert_eq!(question(None, Screen::Unlocked, true, None), Nothing);

        // Open: by the device where the vault is set up for it and a proof will do, once.
        assert_eq!(put(&plain, Screen::Unlocked, true, None), Device);
        assert_eq!(put(&plain, Screen::Unlocked, true, Some(6)), Device);
        assert_eq!(put(&plain, Screen::Unlocked, true, Some(7)), Words);
        assert_eq!(put(&plain, Screen::Unlocked, false, None), Words);
        // A request from another machine is always put in words.
        assert_eq!(put(&forwarded, Screen::Unlocked, true, None), Words);
        // One that needs no yes is not put at all.
        assert_eq!(put(&free, Screen::Unlocked, true, None), Nothing);

        // Locked: whatever waits is a reason to offer the device, once, and nothing else
        // is asked until the vault is open.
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

        // The Mac's own place for such things has a space in it.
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
        // And a home directory can have anything in it.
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
        // Where the lines look for the file is where it is offered to be saved.
        assert_eq!(
            made.folder.as_deref().map(Path::new),
            Some(Path::new("/home/someone/.ssh"))
        );
        // The comment a key came with is not kept: the item's name says which key it is.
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

        // A name with a line break in it does not become a second line of the file.
        let made = host_setup("two\nlines", "ssh-rsa AAAA", "/s", None, false);
        assert_eq!(made.public_key, "ssh-rsa AAAA twolines\n");
        // Where the system does not say whose folder to look in, no folder is named.
        assert_eq!(made.folder, None);
        let made = host_setup(" ", "ssh-rsa AAAA", "/s", None, false);
        assert_eq!(made.public_key, "ssh-rsa AAAA\n");
    }
}
