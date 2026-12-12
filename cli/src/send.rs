//! `nw send`: share text or files via encrypted links.
//!
//! Like the rest of the CLI, this module only parses arguments and formats output. Send
//! encryption, validation, and server protocol handling live in `nw-core`.

use std::{
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::Subcommand;
use nw_agent::protocol::{Reply, Request};
use nw_core::{NewSend, SendChange, SendContent, SendKind};

use crate::{Problem, agent, call_unlocked, invalid, print_json, terminal};

const SECONDS_IN_A_DAY: u64 = 24 * 60 * 60;

#[derive(Subcommand)]
pub(crate) enum Action {
    /// List all Sends
    List {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show details for a Send
    Show {
        /// Send name or ID
        send: String,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the shareable link for a Send
    ///
    /// Anyone with the link can access the Send, so handle it as carefully as its contents.
    Link {
        /// Send name or ID
        send: String,
    },
    /// Create a text Send and print its link
    ///
    /// Text passed as a command-line argument may be visible to other local processes and saved
    /// in your shell history. Omit TEXT to read it from stdin instead.
    Text {
        /// Name for the Send (visible only to you)
        name: String,
        /// Text to share [default: read from stdin]
        text: Option<String>,
        /// Hide the text by default when opened (recipients must click to reveal)
        #[arg(long)]
        hidden: bool,
        #[command(flatten)]
        options: Options,
    },
    /// Create a file Send and print its link
    File {
        /// Path to the file to share
        path: PathBuf,
        /// Name for the Send (visible only to you) [default: filename]
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        options: Options,
    },
    /// Edit an existing Send
    ///
    /// Only the options you specify are updated. Text Sends can have their text replaced; file
    /// Sends keep their original file.
    Edit {
        /// Send name or ID
        send: String,
        /// Rename the Send
        #[arg(long)]
        name: Option<String>,
        /// Replace the text content
        #[arg(long, conflicts_with = "text_stdin")]
        text: Option<String>,
        /// Replace the text content from stdin
        #[arg(long)]
        text_stdin: bool,
        /// Hide the text by default when opened
        #[arg(long, conflicts_with = "no_hidden")]
        hidden: bool,
        /// Show the text immediately when opened
        #[arg(long)]
        no_hidden: bool,
        /// Set private notes
        #[arg(long, conflicts_with = "no_notes")]
        notes: Option<String>,
        /// Clear private notes
        #[arg(long)]
        no_notes: bool,
        /// Delete the Send after this many days from now
        #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
        days: Option<u32>,
        /// Expire the Send after this many days from now
        #[arg(long, value_name = "DAYS", conflicts_with = "no_expiry",
              value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
        expire_days: Option<u32>,
        /// Remove the expiration date
        #[arg(long)]
        no_expiry: bool,
        /// Maximum total access count (including existing accesses)
        #[arg(long, value_name = "TIMES", conflicts_with = "no_max_opens",
              value_parser = clap::value_parser!(u32).range(1..))]
        max_opens: Option<u32>,
        /// Remove the access limit
        #[arg(long)]
        no_max_opens: bool,
        /// Hide your email address from recipients
        #[arg(long, conflicts_with = "show_email")]
        hide_email: bool,
        /// Show your email address to recipients
        #[arg(long)]
        show_email: bool,
        /// Disable the Send so no one can access it
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Re-enable a disabled Send
        #[arg(long)]
        enable: bool,
    },
    /// Set or remove a Send's password
    ///
    /// Prompts for the password on the terminal or reads it from stdin. To change an existing
    /// password, remove it first with --remove.
    Password {
        /// Send name or ID
        send: String,
        /// Read the password from the first line of stdin
        #[arg(long, conflicts_with = "remove")]
        password_stdin: bool,
        /// Remove the password so the link alone grants access
        #[arg(long)]
        remove: bool,
    },
    /// Permanently delete a Send and invalidate its link
    Rm {
        /// Send name or ID
        send: String,
    },
}

/// Common options for creating a Send.
#[derive(clap::Args)]
pub(crate) struct Options {
    /// Delete the Send after this many days
    #[arg(long, value_name = "DAYS", default_value_t = USUAL_DAYS,
          value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
    days: u32,
    /// Expire the Send after this many days (must be before deletion)
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
    expire_days: Option<u32>,
    /// Maximum number of times the Send can be accessed
    #[arg(long, value_name = "TIMES", value_parser = clap::value_parser!(u32).range(1..))]
    max_opens: Option<u32>,
    /// Require a password to open the Send (prompts on the terminal; share the password
    /// separately from the link)
    #[arg(long, conflicts_with = "password_stdin")]
    password: bool,
    /// Require a password, read from the first line of stdin
    #[arg(long)]
    password_stdin: bool,
    /// Private notes (not shared with recipients)
    #[arg(long)]
    notes: Option<String>,
    /// Hide your email address from recipients
    #[arg(long)]
    hide_email: bool,
    /// Create the Send disabled (enable later with `nw send edit --enable`)
    #[arg(long)]
    disabled: bool,
}

impl Options {
    /// Reads the Send password from stdin or the terminal if requested.
    fn password(&self, prompting: bool) -> Result<Option<String>, Problem> {
        if self.password_stdin {
            terminal::line_from_stdin_as("the Send password").map(Some)
        } else if self.password {
            new_password(prompting).map(Some)
        } else {
            Ok(None)
        }
    }

    fn into_send(
        self,
        name: String,
        content: SendContent,
        password: Option<String>,
    ) -> Result<NewSend, Problem> {
        let now = now();
        let deletion_date = in_days(now, self.days);
        let expiration_date = self.expire_days.map(|days| in_days(now, days));
        // Validate deletion and expiration dates up front via nw-core before touching the vault.
        nw_core::check_send_times(deletion_date, expiration_date, now)?;
        Ok(NewSend {
            name,
            notes: self.notes,
            content,
            deletion_date,
            expiration_date,
            max_access_count: self.max_opens,
            password,
            hide_email: self.hide_email,
            disabled: self.disabled,
        })
    }
}

pub(crate) fn run(action: Action, prompting: bool) -> Result<ExitCode, Problem> {
    match action {
        Action::List { json } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::Sends)?;
            let sends = reply.sends()?;
            if json {
                print_json(&sends)?;
            } else {
                for send in &sends {
                    println!("{}\t{}\t{}", send.name, kind_word(send.kind), send.id);
                }
            }
        }
        Action::Show { send, json } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::GetSend(send.clone()))?;
            let send = reply.send()?;
            if json {
                print_json(&send)?;
            } else {
                terminal::print_send(&send, now());
            }
        }
        Action::Link { send } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            println!("{}", link(&mut client, prompting, &send)?);
        }
        Action::Text {
            name,
            text,
            hidden,
            options,
        } => {
            // Stdin cannot supply both the text and the password.
            let text = match text {
                Some(text) => text,
                None if options.password_stdin => {
                    return Err(invalid(
                        "cannot read both the text and --password-stdin from stdin; pass the \
                         text as an argument",
                    ));
                }
                None => terminal::all_of_stdin()?,
            };
            let password = options.password(prompting)?;
            let new = options.into_send(name, SendContent::Text { text, hidden }, password)?;
            create(new, prompting)?;
        }
        Action::File {
            path,
            name,
            options,
        } => {
            // Resolve to an absolute path because the agent runs in a different working directory.
            let path = std::path::absolute(&path)
                .map_err(|error| invalid(format!("cannot resolve file path: {error}")))?;
            let name = match name {
                Some(name) => name,
                None => path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        invalid(format!("{} does not have a valid filename", path.display()))
                    })?,
            };
            let password = options.password(prompting)?;
            let new = options.into_send(name, SendContent::File { path }, password)?;
            create(new, prompting)?;
        }
        Action::Edit {
            send,
            name,
            text,
            text_stdin,
            hidden,
            no_hidden,
            notes,
            no_notes,
            days,
            expire_days,
            no_expiry,
            max_opens,
            no_max_opens,
            hide_email,
            show_email,
            disable,
            enable,
        } => {
            let now = now();
            let text = if text_stdin {
                Some(terminal::all_of_stdin()?)
            } else {
                text
            };
            let mut changes = Vec::new();
            changes.extend(name.map(SendChange::Name));
            changes.extend(text.map(SendChange::Text));
            if hidden || no_hidden {
                changes.push(SendChange::TextHidden(hidden));
            }
            match (notes, no_notes) {
                (Some(notes), _) => changes.push(SendChange::Notes(Some(notes))),
                (None, true) => changes.push(SendChange::Notes(None)),
                (None, false) => {}
            }
            changes.extend(days.map(|days| SendChange::DeletionDate(in_days(now, days))));
            match (expire_days, no_expiry) {
                (Some(days), _) => {
                    changes.push(SendChange::ExpirationDate(Some(in_days(now, days))));
                }
                (None, true) => changes.push(SendChange::ExpirationDate(None)),
                (None, false) => {}
            }
            match (max_opens, no_max_opens) {
                (Some(times), _) => changes.push(SendChange::MaxAccessCount(Some(times))),
                (None, true) => changes.push(SendChange::MaxAccessCount(None)),
                (None, false) => {}
            }
            if hide_email || show_email {
                changes.push(SendChange::HideEmail(hide_email));
            }
            if disable || enable {
                changes.push(SendChange::Disabled(disable));
            }
            if changes.is_empty() {
                return Err(invalid(
                    "nothing to change; see `nw send edit --help` for available options",
                ));
            }
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::EditSend {
                send: send.clone(),
                changes: changes.clone(),
            })?;
            changed("Updated", reply)?;
        }
        Action::Password {
            send,
            password_stdin,
            remove,
        } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if remove {
                let reply = call_unlocked(&mut client, prompting, || {
                    Request::RemoveSendPassword(send.clone())
                })?;
                changed("Password removed from", reply)?;
            } else {
                // Check that the Send exists and has no password before prompting for a new one.
                let reply =
                    call_unlocked(&mut client, prompting, || Request::GetSend(send.clone()))?;
                let found = reply.send()?;
                if found.has_password {
                    return Err(invalid(format!(
                        "{} already has a password; remove it first with `nw send password \
                         --remove` before setting a new one",
                        found.name
                    )));
                }
                let password = if password_stdin {
                    terminal::line_from_stdin_as("the Send password")?
                } else {
                    new_password(prompting)?
                };
                let reply = call_unlocked(&mut client, prompting, || Request::EditSend {
                    send: found.id.clone(),
                    changes: vec![SendChange::Password(password.clone())],
                })?;
                changed("Password set for", reply)?;
            }
        }
        Action::Rm { send } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply =
                call_unlocked(&mut client, prompting, || Request::DeleteSend(send.clone()))?;
            changed("Deleted", reply)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Creates the Send and prints only its link for easy scripting.
fn create(new: NewSend, prompting: bool) -> Result<(), Problem> {
    let mut client = agent::connect(&nw_agent::default_paths()?)?;
    let reply = call_unlocked(&mut client, prompting, || Request::CreateSend(new.clone()))?;
    let created = reply.send()?;
    println!("{}", link(&mut client, prompting, &created.id)?);
    Ok(())
}

fn link(client: &mut nw_agent::Client, prompting: bool, send: &str) -> Result<String, Problem> {
    let reply = call_unlocked(client, prompting, || Request::SendLink(send.to_owned()))?;
    Ok(reply.value()?)
}

/// Prints a confirmation message for a modified Send.
fn changed(what: &str, reply: Reply) -> Result<(), Problem> {
    let send = reply.send()?;
    println!("{what} {}", terminal::describe_send(&send));
    Ok(())
}

/// Prompts twice for a new Send password to guard against typos.
fn new_password(prompting: bool) -> Result<String, Problem> {
    if !prompting {
        return Err(invalid(
            "a Send password is required; pass it with --password-stdin",
        ));
    }
    let password = terminal::secret("Send password: ", "the Send password")?;
    if password.is_empty() {
        return Err(invalid("Send password cannot be empty"));
    }
    let again = terminal::secret("Confirm password: ", "the Send password")?;
    if again != password {
        return Err(invalid("passwords do not match"));
    }
    Ok(password)
}

pub(crate) fn kind_word(kind: SendKind) -> &'static str {
    match kind {
        SendKind::Text => "text",
        SendKind::File => "file",
        SendKind::Other => "other",
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Default and maximum Send lifetimes in days, derived from `nw-core`'s limits.
const USUAL_DAYS: u32 = (nw_core::DEFAULT_SEND_LIFETIME_SECS / SECONDS_IN_A_DAY) as u32;
const MOST_DAYS: i64 = (nw_core::MAX_SEND_LIFETIME_SECS / SECONDS_IN_A_DAY) as i64;

fn in_days(now: u64, days: u32) -> u64 {
    now + u64::from(days) * SECONDS_IN_A_DAY
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_counted_from_now() {
        assert_eq!(in_days(1_000, 1), 1_000 + 86_400);
        assert_eq!(in_days(1_000, 31), 1_000 + 31 * 86_400);
    }
}
