//! The presentation layer's part in the SSH agent: answering what waits for the user, and
//! the few lines of setting up that a shell offers to copy.
//!
//! `ssh` finds an agent where it is told to look, and offers a server every key the agent
//! lists unless it is told which one to use. Both are said in files the user owns, in a
//! syntax that is easy to get wrong where a path has a space in it. So the lines are written
//! here, once, for the platform the program runs on, and a shell shows them.

use super::App;
use crate::error::{Error, Result};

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
    /// What goes in that file: the public key, on a line of its own.
    pub public_key: String,
    /// Lines for `~/.ssh/config`. `example.com` stands for the server.
    pub config: String,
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

fn host_setup(name: &str, public_key: &str, address: &str, windows: bool) -> SshHostSetup {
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
            false,
        );
        assert_eq!(made.file_name, "github-work.pub");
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
        let made = host_setup("two\nlines", "ssh-rsa AAAA", "/s", false);
        assert_eq!(made.public_key, "ssh-rsa AAAA twolines\n");
        let made = host_setup(" ", "ssh-rsa AAAA", "/s", false);
        assert_eq!(made.public_key, "ssh-rsa AAAA\n");
    }
}
