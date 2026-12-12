//! Terminal I/O: interactive prompts and human-readable output formatting.

use std::{
    io::{self, BufRead, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use nw_core::{ErrorCode, ItemSummary, SendKind, SendView, Status, VaultState};

use crate::Problem;

/// Reads the master password without echoing it.
///
/// Prompts and reads directly from the controlling terminal rather than stdin/stdout, so this
/// works inside command substitutions (`$(...)`) and when standard streams are redirected.
pub(crate) fn password(prompt: &str) -> Result<String, Problem> {
    secret(prompt, "the master password")
}

/// Reads a secret without echoing it. `what` describes the secret in non-interactive error
/// messages.
pub(crate) fn secret(prompt: &str, what: &str) -> Result<String, Problem> {
    rpassword::prompt_password(prompt).map_err(|error| Problem {
        code: ErrorCode::InvalidInput,
        message: format!(
            "cannot prompt for {what} without a terminal ({error}); \
             pass it on stdin with --password-stdin"
        ),
        candidates: Vec::new(),
    })
}

/// Reads a single line from stdin (used by `--password-stdin`).
pub(crate) fn line_from_stdin() -> Result<String, Problem> {
    line_from_stdin_as("the master password")
}

/// Reads all of stdin as UTF-8 text, stripping a single trailing newline if present.
pub(crate) fn all_of_stdin() -> Result<String, Problem> {
    all_of(io::stdin().lock())
        .map_err(|error| crate::internal(format!("cannot read stdin: {error}")))
}

fn all_of(mut input: impl Read) -> io::Result<String> {
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    // Strip a single trailing newline added by pipes or `echo`, preserving any other newlines.
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

/// Reads a single non-empty line from stdin, describing it as `what` on error.
pub(crate) fn line_from_stdin_as(what: &str) -> Result<String, Problem> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| crate::internal(format!("cannot read stdin: {error}")))?;
    let line = line.trim_end_matches(['\n', '\r']).to_owned();
    if line.is_empty() {
        return Err(Problem {
            code: ErrorCode::InvalidInput,
            message: format!("stdin was empty; expected {what} on the first line"),
            candidates: Vec::new(),
        });
    }
    Ok(line)
}

/// Prompts for non-secret input on the terminal (such as an email address or 2FA code).
pub(crate) fn ask(prompt: &str) -> Result<String, Problem> {
    let answer = ask_terminal(prompt).map_err(|error| Problem {
        code: ErrorCode::InvalidInput,
        message: format!(
            "cannot prompt \"{}\" without a terminal ({error})",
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
        return Err(io::Error::other("stdin is not a terminal"));
    }
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

/// Prints vault status in human-readable form.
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

/// Prints browser integration status.
pub(crate) fn print_browser(browser: &nw_agent::protocol::BrowserStatus) {
    if !browser.enabled {
        println!("Browser integration is disabled. Run `nw browser on` to enable it.");
        return;
    }
    println!("Browser integration: enabled");
    if !browser.reachable {
        println!();
        println!("No browsers were configured because a custom data directory is in use.");
        println!("Browsers launch `nw` with the default data directory.");
        return;
    }
    match &browser.program {
        Some(program) => println!("Native host binary:  {program}"),
        None => println!("Native host binary:  none (CLI binary not found)"),
    }
    if browser.told.is_empty() {
        println!("Configured browsers: none (installed browsers are detected after first launch)");
    } else {
        println!("Configured browsers: {}", browser.told.join(", "));
    }
    println!();
    println!("While the vault is unlocked, the extension can list matching logins for the");
    println!("current page and fill the one you select.");
}

/// Prints SSH agent status and, when enabled, instructions for configuring `ssh`.
pub(crate) fn print_ssh_agent(agent: &nw_core::SshAgentStatus, setup: &nw_core::SshSetup) {
    use nw_core::SshAsk;

    if !agent.enabled {
        println!("The SSH agent is off. Run `nw ssh-agent on` to enable it.");
        return;
    }
    println!("SSH agent:  on");
    println!(
        "Asks:       {}",
        match agent.ask {
            SshAsk::Always => "before every use of a key",
            SshAsk::UntilLocked => "the first time a key is used after unlocking",
            SshAsk::Never => "never",
        }
    );
    println!("Keys:       {}", agent.keys);
    println!("Listens at: {}", agent.address);
    if !agent.can_ask && agent.ask != SshAsk::Never {
        println!();
        println!(
            "No desktop app is running to prompt for approval, so all requests will be refused."
        );
        println!(
            "Open the NativeWarden app to handle prompts, or disable prompting for CLI-only use:"
        );
        println!("    nw ssh-agent on --ask never");
    }
    if agent.keys == 0 {
        println!();
        println!("No keys are available yet. Unlock the vault once to load your SSH key items.");
    }
    println!();
    if cfg!(windows) {
        // Windows' built-in `ssh` checks its default named pipe when SSH_AUTH_SOCK is unset,
        // and this agent listens there too unless another agent already owns it.
        println!(
            "Windows' built-in ssh finds this agent automatically unless another one is running."
        );
        println!("To configure all new processes to use it, run in PowerShell:");
    } else {
        println!("To use it in this shell:");
    }
    println!("    {}", setup.shell);
    println!("Or configure it globally in ~/.ssh/config:");
    for line in setup.config.lines() {
        println!("    {line}");
    }
}

/// Formats a one-line summary of an item (used when listing ambiguous matches).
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

/// Formats a one-line summary of a Send.
pub(crate) fn describe_send(send: &SendView) -> String {
    format!("{}  [{}]", send.name, send.id)
}

/// Prints a Send in human-readable form.
pub(crate) fn print_send(send: &SendView, now: u64) {
    println!("Name:      {}", send.name);
    println!("ID:        {}", send.id);
    match send.kind {
        SendKind::Text => {
            println!("Type:      text");
            if let Some(text) = &send.text {
                println!("Text:      {text}");
            }
        }
        SendKind::File => {
            let name = send.file_name.as_deref().unwrap_or("(unnamed)");
            println!("Type:      file");
            match send.file_size {
                Some(size) => println!("File:      {name} ({size} bytes encrypted)"),
                None => println!("File:      {name}"),
            }
        }
        SendKind::Other => println!("Type:      unknown (unsupported by this version)"),
    }
    if let Some(notes) = &send.notes {
        println!("Notes:     {notes}");
    }
    let times = |count: u64| format!("{count} time{}", if count == 1 { "" } else { "s" });
    match send.max_access_count {
        Some(most) => println!("Accessed:  {} of {}", send.access_count, times(most)),
        None => println!("Accessed:  {}", times(send.access_count)),
    }
    if send.has_password {
        println!("Password:  required");
    }
    if !send.emails.is_empty() {
        println!("Emails:    {}", send.emails.join(", "));
    }
    if send.hide_email {
        println!("Email:     hidden");
    }
    if let Some(expiration) = send.expiration_date {
        println!("Expires:   {}", relative(expiration, now));
    }
    println!("Deletes:   {}", relative(send.deletion_date, now));
    if send.disabled {
        println!("Status:    disabled");
    }
}

/// Formats a timestamp relative to `now`, rounded to the nearest unit (e.g., "in 7 days" or
/// "2 hours ago"), so a Send created for a week reads "in 7 days" rather than "in 6 days".
fn relative(unix_time: u64, now: u64) -> String {
    let nearest = |seconds: u64| {
        let unit = match seconds {
            0..=59 => 1,
            60..=3599 => 60,
            3600..=86_399 => 3600,
            _ => 86_400,
        };
        duration((seconds + unit / 2) / unit * unit)
    };
    if unix_time > now {
        format!("in {}", nearest(unix_time - now))
    } else {
        format!("{} ago", nearest(now - unix_time))
    }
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

    #[test]
    fn text_on_standard_input_loses_the_line_break_that_ends_it_and_no_other() {
        let read = |input: &str| all_of(input.as_bytes()).unwrap();
        assert_eq!(read("hello\n"), "hello");
        assert_eq!(read("hello\r\n"), "hello");
        assert_eq!(read("hello"), "hello");
        assert_eq!(read("two\nlines\n\n"), "two\nlines\n");
        assert_eq!(read(" spaced \n"), " spaced ");
        assert_eq!(read(""), "");
        assert_eq!(read("\n"), "");
    }

    #[test]
    fn a_moment_is_told_as_it_stands_to_now() {
        assert_eq!(relative(1_000 + 7 * 86_400 - 3, 1_000), "in 7 days");
        assert_eq!(relative(1_000 + 6 * 86_400 + 5, 1_000), "in 6 days");
        assert_eq!(relative(1_000 + 36 * 3_600, 1_000), "in 2 days");
        assert_eq!(relative(1_000 + 86_399, 1_000), "in 1 day");
        assert_eq!(relative(1_000 + 3_599, 1_000), "in 1 hour");
        assert_eq!(relative(1_000 + 80, 1_000), "in 1 minute");
        assert_eq!(relative(1_000 + 59, 1_000), "in 59 seconds");
        assert_eq!(relative(1_000, 1_000 + 7_200), "2 hours ago");
        assert_eq!(relative(1_000, 1_000), "0 seconds ago");
    }
}
