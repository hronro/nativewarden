//! `nw send`: sharing a text or a file by a link.
//!
//! Like the rest of the command line this is arguments in and text out. What a Send is, how
//! it is encrypted and what a server will take are the core's business.

use std::{
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::Subcommand;
use nw_agent::protocol::{Reply, Request};
use nw_core::{NewSend, Paths, SendChange, SendContent, SendKind};

use crate::{Problem, agent, call_unlocked, invalid, print_json, terminal, unexpected};

const SECONDS_IN_A_DAY: u64 = 24 * 60 * 60;

#[derive(Subcommand)]
pub(crate) enum Action {
    /// List your Sends
    List {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Show one Send: what it carries, and how often it has been opened
    Show {
        /// The Send's name or id
        send: String,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the link a Send is shared by
    ///
    /// Whoever has the link can open the Send, so treat it as you would what the Send
    /// carries.
    Link {
        /// The Send's name or id
        send: String,
    },
    /// Share a piece of text, and print the link to it
    ///
    /// Text given as an argument is visible to other programs on this machine while the
    /// command runs and may be kept in your shell's history. Leave it out and the text is
    /// read from standard input instead.
    Text {
        /// A name for the Send, which only you see
        name: String,
        /// The text to share [default: read from standard input]
        text: Option<String>,
        /// Conceal the text, where the Send is opened, until it is asked for
        #[arg(long)]
        hidden: bool,
        #[command(flatten)]
        options: Options,
    },
    /// Share a file, and print the link to it
    File {
        /// The file to share
        path: PathBuf,
        /// A name for the Send, which only you see [default: the file's name]
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        options: Options,
    },
    /// Change a Send
    ///
    /// Only what is named on the command line changes. What a Send carries can be reworded
    /// if it is text; a file stays the file it is.
    Edit {
        /// The Send's name or id
        send: String,
        /// Rename the Send
        #[arg(long)]
        name: Option<String>,
        /// Replace the text
        #[arg(long, conflicts_with = "text_stdin")]
        text: Option<String>,
        /// Replace the text with what is read from standard input
        #[arg(long)]
        text_stdin: bool,
        /// Conceal the text, where the Send is opened, until it is asked for
        #[arg(long, conflicts_with = "no_hidden")]
        hidden: bool,
        /// Show the text at once
        #[arg(long)]
        no_hidden: bool,
        /// Set your notes
        #[arg(long, conflicts_with = "no_notes")]
        notes: Option<String>,
        /// Remove your notes
        #[arg(long)]
        no_notes: bool,
        /// Delete the Send this many days from now
        #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
        days: Option<u32>,
        /// Stop handing the Send out this many days from now
        #[arg(long, value_name = "DAYS", conflicts_with = "no_expiry",
              value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
        expire_days: Option<u32>,
        /// Hand the Send out for as long as it exists
        #[arg(long)]
        no_expiry: bool,
        /// How many times the Send can be opened, counting the times it has been
        #[arg(long, value_name = "TIMES", conflicts_with = "no_max_opens",
              value_parser = clap::value_parser!(u32).range(1..))]
        max_opens: Option<u32>,
        /// Let the Send be opened any number of times
        #[arg(long)]
        no_max_opens: bool,
        /// Do not show your email address to whoever opens the Send
        #[arg(long, conflicts_with = "show_email")]
        hide_email: bool,
        /// Show your email address to whoever opens the Send
        #[arg(long)]
        show_email: bool,
        /// Switch the Send off: it stays, and nobody can open it
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Switch the Send back on
        #[arg(long)]
        enable: bool,
    },
    /// Give a Send a password, or take its password off
    ///
    /// The password is asked for on the terminal, or read from standard input. A Send that
    /// has a password is not given another: take the old one off first.
    Password {
        /// The Send's name or id
        send: String,
        /// Read the password from the first line of standard input
        #[arg(long, conflicts_with = "remove")]
        password_stdin: bool,
        /// Take the password off, so that the link alone opens the Send
        #[arg(long)]
        remove: bool,
    },
    /// Delete a Send, at once and for good; its link stops working
    Rm {
        /// The Send's name or id
        send: String,
    },
}

/// What can be said about a Send when it is made.
#[derive(clap::Args)]
pub(crate) struct Options {
    /// Delete the Send after this many days
    #[arg(long, value_name = "DAYS", default_value_t = USUAL_DAYS,
          value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
    days: u32,
    /// Stop handing the Send out after this many days, before it is deleted
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=MOST_DAYS))]
    expire_days: Option<u32>,
    /// How many times the Send can be opened
    #[arg(long, value_name = "TIMES", value_parser = clap::value_parser!(u32).range(1..))]
    max_opens: Option<u32>,
    /// Ask for a password before the Send is handed over. The password is asked for now, on
    /// the terminal; give it to whoever gets the link some other way than the link
    #[arg(long, conflicts_with = "password_stdin")]
    password: bool,
    /// The same, with the password read from the first line of standard input
    #[arg(long)]
    password_stdin: bool,
    /// Notes for yourself, which are not shared
    #[arg(long)]
    notes: Option<String>,
    /// Do not show your email address to whoever opens the Send
    #[arg(long)]
    hide_email: bool,
    /// Make the Send switched off, to be switched on later with `send edit --enable`
    #[arg(long)]
    disabled: bool,
}

impl Options {
    /// The password the Send is to ask for, if any, from wherever it was said to come from.
    fn password(&self, prompting: bool) -> Result<Option<String>, Problem> {
        if self.password_stdin {
            terminal::line_from_stdin_as("the password for the Send").map(Some)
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
        // Whether those two go together is the core's to say, and it is asked here so that
        // the answer comes before anything is asked of the vault.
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
            let mut client = agent::connect(&Paths::from_env()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::Sends)?;
            let Reply::Sends(sends) = reply else {
                return Err(unexpected());
            };
            if json {
                print_json(&sends)?;
            } else {
                for send in &sends {
                    println!("{}\t{}\t{}", send.name, kind_word(send.kind), send.id);
                }
            }
        }
        Action::Show { send, json } => {
            let mut client = agent::connect(&Paths::from_env()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::GetSend(send.clone()))?;
            let Reply::Send(send) = reply else {
                return Err(unexpected());
            };
            if json {
                print_json(&send)?;
            } else {
                terminal::print_send(&send, now());
            }
        }
        Action::Link { send } => {
            let mut client = agent::connect(&Paths::from_env()?)?;
            println!("{}", link(&mut client, prompting, &send)?);
        }
        Action::Text {
            name,
            text,
            hidden,
            options,
        } => {
            // Standard input can carry the text or the password, and not both.
            let text = match text {
                Some(text) => text,
                None if options.password_stdin => {
                    return Err(invalid(
                        "with --password-stdin, standard input carries the password, so the \
                         text has to be given as an argument",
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
            // The agent reads the file and has its own working directory, so it is given an
            // absolute path.
            let path = std::path::absolute(&path)
                .map_err(|error| invalid(format!("cannot work out where the file is: {error}")))?;
            let name = match name {
                Some(name) => name,
                None => path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        invalid(format!("{} is not a file that can be sent", path.display()))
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
                    "nothing to change; see `send edit --help` for what can be",
                ));
            }
            let mut client = agent::connect(&Paths::from_env()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::EditSend {
                send: send.clone(),
                changes: changes.clone(),
            })?;
            changed("Changed", reply)?;
        }
        Action::Password {
            send,
            password_stdin,
            remove,
        } => {
            let mut client = agent::connect(&Paths::from_env()?)?;
            if remove {
                let reply = call_unlocked(&mut client, prompting, || {
                    Request::RemoveSendPassword(send.clone())
                })?;
                changed("Password taken off", reply)?;
            } else {
                // Whether there is such a Send, and whether it can be given a password, is
                // found out before anybody is asked to think of one.
                let reply =
                    call_unlocked(&mut client, prompting, || Request::GetSend(send.clone()))?;
                let Reply::Send(found) = reply else {
                    return Err(unexpected());
                };
                if found.has_password {
                    return Err(invalid(format!(
                        "{} already has a password; take it off first with `send password \
                         --remove`, and then give it the new one",
                        found.name
                    )));
                }
                let password = if password_stdin {
                    terminal::line_from_stdin_as("the password for the Send")?
                } else {
                    new_password(prompting)?
                };
                let reply = call_unlocked(&mut client, prompting, || Request::EditSend {
                    send: found.id.clone(),
                    changes: vec![SendChange::Password(password.clone())],
                })?;
                changed("Password set on", reply)?;
            }
        }
        Action::Rm { send } => {
            let mut client = agent::connect(&Paths::from_env()?)?;
            let reply =
                call_unlocked(&mut client, prompting, || Request::DeleteSend(send.clone()))?;
            changed("Deleted", reply)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Creates the Send and prints its link, which is the one thing a script wants of it.
fn create(new: NewSend, prompting: bool) -> Result<(), Problem> {
    let mut client = agent::connect(&Paths::from_env()?)?;
    let reply = call_unlocked(&mut client, prompting, || Request::CreateSend(new.clone()))?;
    let Reply::Send(created) = reply else {
        return Err(unexpected());
    };
    println!("{}", link(&mut client, prompting, &created.id)?);
    Ok(())
}

fn link(client: &mut nw_agent::Client, prompting: bool, send: &str) -> Result<String, Problem> {
    let reply = call_unlocked(client, prompting, || Request::SendLink(send.to_owned()))?;
    match reply {
        Reply::Value(link) => Ok(link),
        _ => Err(unexpected()),
    }
}

/// Reports the Send a change was made to.
fn changed(what: &str, reply: Reply) -> Result<(), Problem> {
    let Reply::Send(send) = reply else {
        return Err(unexpected());
    };
    println!("{what} {}", terminal::describe_send(&send));
    Ok(())
}

/// Asks for a password for a Send, twice, since nobody will be able to tell what was typed.
fn new_password(prompting: bool) -> Result<String, Problem> {
    if !prompting {
        return Err(invalid(
            "the password for the Send is needed; pass it with --password-stdin",
        ));
    }
    let password = terminal::secret("Password for the Send: ", "the password for the Send")?;
    if password.is_empty() {
        return Err(invalid("the password for the Send is empty"));
    }
    let again = terminal::secret("The same again: ", "the password for the Send")?;
    if again != password {
        return Err(invalid("the two passwords are not the same"));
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

/// How many days a Send lasts unless something else is said, and how many it can at the
/// most. Both are the core's to say, which counts in seconds.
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
