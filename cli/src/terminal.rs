//! Talking to the person at the terminal: prompts in, readable text out.

use std::{
    io::{self, BufRead, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use nw_core::{ErrorCode, ItemSummary, Status, VaultState};

use crate::Problem;

/// Reads the master password without echoing it.
///
/// The prompt and the answer go through the terminal itself, not through standard input and
/// output, so this works inside `$(...)` and with either stream redirected.
pub(crate) fn password(prompt: &str) -> Result<String, Problem> {
    rpassword::prompt_password(prompt).map_err(|error| Problem {
        code: ErrorCode::InvalidInput,
        message: format!(
            "cannot ask for the master password because there is no terminal ({error}); \
             pass it on standard input with --password-stdin"
        ),
        candidates: Vec::new(),
    })
}

/// Reads one line from standard input, for `--password-stdin`.
pub(crate) fn line_from_stdin() -> Result<String, Problem> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| crate::internal(format!("cannot read standard input: {error}")))?;
    let line = line.trim_end_matches(['\n', '\r']).to_owned();
    if line.is_empty() {
        return Err(Problem {
            code: ErrorCode::InvalidInput,
            message: "standard input was empty; expected the master password on its first line"
                .into(),
            candidates: Vec::new(),
        });
    }
    Ok(line)
}

/// Asks a question whose answer may be shown, such as an email address or a one-time code.
pub(crate) fn ask(prompt: &str) -> Result<String, Problem> {
    let answer = ask_terminal(prompt).map_err(|error| Problem {
        code: ErrorCode::InvalidInput,
        message: format!(
            "cannot ask \"{}\" because there is no terminal ({error})",
            prompt.trim()
        ),
        candidates: Vec::new(),
    })?;
    Ok(answer.trim().to_owned())
}

#[cfg(unix)]
fn ask_terminal(prompt: &str) -> io::Result<String> {
    let mut terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    terminal.write_all(prompt.as_bytes())?;
    terminal.flush()?;
    let mut line = String::new();
    io::BufReader::new(terminal).read_line(&mut line)?;
    Ok(line)
}

#[cfg(not(unix))]
fn ask_terminal(prompt: &str) -> io::Result<String> {
    use std::io::IsTerminal;
    if !io::stdin().is_terminal() {
        return Err(io::Error::other("standard input is not a terminal"));
    }
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

/// Prints the state for a person to read.
pub(crate) fn print_status(status: &Status) {
    let state = match status.state {
        VaultState::LoggedOut => "not logged in",
        VaultState::Locked => "locked",
        VaultState::Unlocked => "unlocked",
    };
    println!("Vault:      {state}");
    if let Some(email) = &status.email {
        println!("Account:    {email}");
    }
    if let Some(server) = &status.server {
        println!("Server:     {server}");
    }
    if let Some(items) = status.items {
        println!("Items:      {items}");
    }
    if status.unreadable_items > 0 {
        println!(
            "Unreadable: {} (items this version could not read)",
            status.unreadable_items
        );
    }
    if status.state != VaultState::LoggedOut {
        match status.last_sync {
            Some(when) => println!("Last sync:  {}", ago(when)),
            None => println!("Last sync:  never"),
        }
    }
    if let Some(seconds) = status.locks_in_secs {
        println!("Locks in:   {}", duration(seconds));
    }
}

/// One line that identifies an item to a person, for lists of candidates.
pub(crate) fn describe(item: &ItemSummary) -> String {
    let mut line = item.name.clone();
    if let Some(username) = &item.username {
        line.push_str(&format!(" ({username})"));
    }
    if let Some(folder) = &item.folder {
        line.push_str(&format!(" in {folder}"));
    }
    if let Some(organization) = &item.organization {
        line.push_str(&format!(", {organization}"));
    }
    line.push_str(&format!("  [{}]", item.id));
    line
}

fn ago(unix_time: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    match now.saturating_sub(unix_time) {
        0..=59 => "just now".to_owned(),
        seconds => format!("{} ago", duration(seconds)),
    }
}

fn duration(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0..=59 => (seconds, "second"),
        60..=3599 => (seconds / 60, "minute"),
        3600..=86_399 => (seconds / 3600, "hour"),
        _ => (seconds / 86_400, "day"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_naturally() {
        assert_eq!(duration(1), "1 second");
        assert_eq!(duration(59), "59 seconds");
        assert_eq!(duration(60), "1 minute");
        assert_eq!(duration(3599), "59 minutes");
        assert_eq!(duration(3600), "1 hour");
        assert_eq!(duration(7200), "2 hours");
        assert_eq!(duration(86_400), "1 day");
        assert_eq!(duration(200_000), "2 days");
    }
}
