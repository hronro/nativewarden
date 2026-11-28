//! Catches the email a test server sends, so tests can read the codes in it.
//!
//! This is a deliberately tiny SMTP server: no encryption, no authentication, and it accepts
//! everything. The test server is configured to deliver to it; see `core/test-server.sh`.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Condvar, Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

/// The environment variable that says which port the test server delivers mail to. Tests that
/// need mail are skipped unless it is set.
pub const MAIL_PORT_VARIABLE: &str = "NW_TEST_MAIL_PORT";

struct Message {
    recipients: Vec<String>,
    data: String,
}

#[derive(Default)]
struct Inbox {
    messages: Vec<Message>,
    /// How many messages each address has already had a code taken from.
    read: HashMap<String, usize>,
}

/// Every message the test server has sent since this process started listening.
pub struct Mailbox {
    inbox: Arc<(Mutex<Inbox>, Condvar)>,
}

impl Mailbox {
    /// The process's mailbox, listening on the port named by [`MAIL_PORT_VARIABLE`]. `None`
    /// when the variable is not set, which means mail cannot be tested here.
    pub fn shared() -> Option<&'static Mailbox> {
        static SHARED: OnceLock<Option<Mailbox>> = OnceLock::new();
        SHARED
            .get_or_init(|| {
                let port: u16 = std::env::var(MAIL_PORT_VARIABLE)
                    .ok()?
                    .trim()
                    .parse()
                    .ok()?;
                Some(Mailbox::listen(port))
            })
            .as_ref()
    }

    fn listen(port: u16) -> Self {
        // The server runs in a container, so it reaches this machine over a network interface
        // rather than through loopback.
        let listener = TcpListener::bind(("0.0.0.0", port))
            .unwrap_or_else(|error| panic!("cannot listen for mail on port {port}: {error}"));
        let inbox = Arc::new((Mutex::new(Inbox::default()), Condvar::new()));
        let shared = inbox.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let inbox = shared.clone();
                thread::spawn(move || {
                    let _ = session(stream, &inbox);
                });
            }
        });
        Self { inbox }
    }

    /// Waits for the next message to `address` that carries a two-step login code, and returns
    /// the code. Each message is returned once, so asking again waits for a newer one.
    pub fn next_code(&self, address: &str) -> String {
        let address = address.to_lowercase();
        let (inbox, arrived) = &*self.inbox;
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut inbox = inbox.lock().expect("mailbox lock");
        loop {
            let already_read = inbox.read.get(&address).copied().unwrap_or_default();
            let found = inbox
                .messages
                .iter()
                .enumerate()
                .skip(already_read)
                .filter(|(_, message)| message.recipients.contains(&address))
                .find_map(|(index, message)| Some((index, code_in(&message.data)?)));
            if let Some((index, code)) = found {
                inbox.read.insert(address, index + 1);
                return code;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "no email with a code arrived for {address}"
            );
            inbox = arrived.wait_timeout(inbox, left).expect("mailbox lock").0;
        }
    }
}

/// Speaks just enough SMTP to accept one connection's messages.
fn session(stream: TcpStream, inbox: &(Mutex<Inbox>, Condvar)) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    writer.write_all(b"220 nw-testkit ESMTP\r\n")?;
    let mut recipients = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let command = line.trim_end().to_ascii_uppercase();
        if command.starts_with("EHLO") || command.starts_with("HELO") {
            writer.write_all(b"250 nw-testkit\r\n")?;
        } else if command.starts_with("MAIL FROM") {
            recipients.clear();
            writer.write_all(b"250 OK\r\n")?;
        } else if command.starts_with("RCPT TO") {
            let address = line
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
                .map(|(address, _)| address.trim().to_lowercase())
                .unwrap_or_default();
            recipients.push(address);
            writer.write_all(b"250 OK\r\n")?;
        } else if command == "DATA" {
            writer.write_all(b"354 End with a line holding only a full stop\r\n")?;
            let mut data = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line)? == 0 {
                    return Ok(());
                }
                if line.trim_end_matches(['\r', '\n']) == "." {
                    break;
                }
                data.push_str(&line);
            }
            let (messages, arrived) = inbox;
            messages
                .lock()
                .expect("mailbox lock")
                .messages
                .push(Message {
                    recipients: std::mem::take(&mut recipients),
                    data,
                });
            arrived.notify_all();
            writer.write_all(b"250 OK\r\n")?;
        } else if command.starts_with("QUIT") {
            writer.write_all(b"221 Bye\r\n")?;
            return Ok(());
        } else if command.starts_with("RSET") || command.starts_with("NOOP") {
            writer.write_all(b"250 OK\r\n")?;
        } else {
            writer.write_all(b"502 Not implemented\r\n")?;
        }
    }
}

/// Finds the code in a two-step login email: the digits that follow "verification code is".
fn code_in(data: &str) -> Option<String> {
    // Long lines are wrapped with a trailing "=" in the encoding mail usually arrives in.
    let text = data.replace("=\r\n", "").replace("=\n", "");
    let after = &text[text.to_lowercase().find("verification code is")?..];
    let digits: String = after
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    (digits.len() >= 6).then_some(digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_is_found_in_plain_and_wrapped_and_marked_up_text() {
        assert_eq!(
            code_in("Subject: x\r\n\r\nYour two-step verification code is: 123456\r\n").as_deref(),
            Some("123456")
        );
        assert_eq!(
            code_in("Your two-step verification code is: <b>654=\r\n321</b>").as_deref(),
            Some("654321")
        );
        assert_eq!(code_in("Welcome! Your account 2026 is ready."), None);
    }
}
