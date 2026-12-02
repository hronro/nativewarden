//! Talking to the person at the terminal: prompts in, readable text out.

use std::{
    io::{self, BufRead, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use nw_core::{ErrorCode, ItemSummary, SendKind, SendView, Status, VaultState};

use crate::Problem;

/// Reads the master password without echoing it.
///
/// The prompt and the answer go through the terminal itself, not through standard input and
/// output, so this works inside `$(...)` and with either stream redirected.
pub(crate) fn password(prompt: &str) -> Result<String, Problem> {
    secret(prompt, "the master password")
}

/// Reads something that is not to be echoed, the same way. `what` says what it is, for when
/// it cannot be asked for.
pub(crate) fn secret(prompt: &str, what: &str) -> Result<String, Problem> {
    rpassword::prompt_password(prompt).map_err(|error| Problem {
        code: ErrorCode::InvalidInput,
        message: format!(
            "cannot ask for {what} because there is no terminal ({error}); \
             pass it on standard input with --password-stdin"
        ),
        candidates: Vec::new(),
    })
}

/// Reads one line from standard input, for `--password-stdin`.
pub(crate) fn line_from_stdin() -> Result<String, Problem> {
    line_from_stdin_as("the master password")
}

/// Reads all of standard input as text, for a command that is given its text that way.
pub(crate) fn all_of_stdin() -> Result<String, Problem> {
    all_of(io::stdin().lock())
        .map_err(|error| crate::internal(format!("cannot read standard input: {error}")))
}

fn all_of(mut input: impl Read) -> io::Result<String> {
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    // What a command or an `echo` wrote ends in a line break that is not part of the text.
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

/// Reads one line from standard input that is to be `what`.
pub(crate) fn line_from_stdin_as(what: &str) -> Result<String, Problem> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| crate::internal(format!("cannot read standard input: {error}")))?;
    let line = line.trim_end_matches(['\n', '\r']).to_owned();
    if line.is_empty() {
        return Err(Problem {
            code: ErrorCode::InvalidInput,
            message: format!("standard input was empty; expected {what} on its first line"),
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

/// Says how things stand between browsers and this program.
pub(crate) fn print_browser(browser: &nw_agent::protocol::BrowserStatus) {
    if !browser.enabled {
        println!("The browser extension is not answered. `nw browser on` has it answered.");
        return;
    }
    println!("Browser extension: answered");
    if !browser.reachable {
        println!();
        println!("These are not the files a browser would be answered from, so no browser");
        println!("was told of them: a browser starts this program without saying where to look.");
        return;
    }
    match &browser.program {
        Some(program) => println!("Browsers start:    {program}"),
        None => println!("Browsers start:    nothing: there is no command line here to start"),
    }
    if browser.told.is_empty() {
        println!("Browsers told:     none. One that is there is told once it has been run.");
    } else {
        println!("Browsers told:     {}", browser.told.join(", "));
    }
    println!();
    println!("The extension is told the logins for the page it is on while the vault is");
    println!("open, and is given one of them when you choose it there.");
}

/// Prints how the SSH agent stands and, where it is on, how to point `ssh` at it.
pub(crate) fn print_ssh_agent(agent: &nw_core::SshAgentStatus, setup: &nw_core::SshSetup) {
    use nw_core::SshAsk;

    if !agent.enabled {
        println!("The SSH agent is off. `nw ssh-agent on` turns it on.");
        return;
    }
    println!("SSH agent:  on");
    println!(
        "Asks:       {}",
        match agent.ask {
            SshAsk::Always => "before every use of a key",
            SshAsk::UntilLocked => "the first time a key is used after the vault is unlocked",
            SshAsk::Never => "never",
        }
    );
    println!("Keys:       {}", agent.keys);
    println!("Listens at: {}", agent.address);
    if !agent.can_ask && agent.ask != SshAsk::Never {
        println!();
        println!("Nothing is running that could ask you, so every request will be refused.");
        println!("The app asks while it runs. With the command line alone, turn asking off:");
        println!("    nw ssh-agent on --ask never");
    }
    if agent.keys == 0 {
        println!();
        println!("It has no keys to offer until the vault has been unlocked once, and then");
        println!("offers those of its SSH key items.");
    }
    println!();
    if cfg!(windows) {
        // Windows' own `ssh` looks under a name of its own when it is told nothing, and this
        // agent answers there too unless another one already does.
        println!("Windows' own ssh finds it by itself, unless another agent is running.");
        println!("To point every program you start from now on at it, in PowerShell:");
    } else {
        println!("To use it from this shell:");
    }
    println!("    {}", setup.shell);
    println!("Or from every program, in ~/.ssh/config:");
    for line in setup.config.lines() {
        println!("    {line}");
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

/// One line that identifies a Send to a person.
pub(crate) fn describe_send(send: &SendView) -> String {
    format!("{}  [{}]", send.name, send.id)
}

/// Prints a Send for a person to read.
pub(crate) fn print_send(send: &SendView, now: u64) {
    println!("Name:      {}", send.name);
    println!("Id:        {}", send.id);
    match send.kind {
        SendKind::Text => {
            println!("Carries:   text");
            if let Some(text) = &send.text {
                println!("Text:      {text}");
            }
        }
        SendKind::File => {
            let name = send.file_name.as_deref().unwrap_or("without a name");
            match send.file_size {
                Some(size) => println!("Carries:   a file, {name} ({size} bytes encrypted)"),
                None => println!("Carries:   a file, {name}"),
            }
        }
        SendKind::Other => println!("Carries:   something this version does not know"),
    }
    if let Some(notes) = &send.notes {
        println!("Notes:     {notes}");
    }
    let times = |count: u64| format!("{count} time{}", if count == 1 { "" } else { "s" });
    match send.max_access_count {
        Some(most) => println!("Opened:    {} of {}", send.access_count, times(most)),
        None => println!("Opened:    {}", times(send.access_count)),
    }
    if send.has_password {
        println!("Password:  asked for");
    }
    if !send.emails.is_empty() {
        println!("Only for:  {}", send.emails.join(", "));
    }
    if send.hide_email {
        println!("Email:     yours is not shown");
    }
    if let Some(expiration) = send.expiration_date {
        println!("Expires:   {}", relative(expiration, now));
    }
    println!("Deleted:   {}", relative(send.deletion_date, now));
    if send.disabled {
        println!("Switched:  off");
    }
}

/// A moment as it stands to now, to the nearest of whatever it is counted in: "in 7 days",
/// or "2 hours ago". A Send made a moment ago to last a week is deleted in seven days, not
/// in six and most of a seventh.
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
