//! What `nw` is when a browser starts it: the one thing on this machine that the browser's
//! extension can talk to.
//!
//! A browser lets its extension reach a program in one way only. The browser starts the
//! program, writes what the extension says to the program's standard input and reads the
//! answer from its standard output: each message is JSON, with its length before it as four
//! bytes in the machine's own order. `nw` is that program. It asks the agent as it does for
//! any other command, and never starts one: with nothing holding the vault, it says so.
//!
//! The extension asks four things, and nothing else is answered:
//!
//! - `logins`, with the address of a page: how the vault stands, and if it is open, the
//!   logins for that page, and which of them, if any, is to be filled in at once. None
//!   is, unless the extension says that it was the browser's own button or keys that
//!   called it, and not something inside the page. With something to look for, the logins
//!   anywhere in the vault that have it, each said to be for the page or not.
//! - `fill`, with the address of a page, the id of the login that was chosen there and
//!   what the page has to type into: which fields get what. For a login that is not for
//!   the page, it also has to say that the person was asked and chose it all the same.
//! - `open`: bring the app forward, which is where a locked vault is opened.
//! - `stands`: how the vault stands and nothing else, with what the settings say of
//!   filling in at once, for the extension's own page of settings to show.
//!
//! What is offered and what goes where is decided by the core, by whoever holds the vault,
//! and so is whether a browser is answered at all: this only carries the question there.
//! The messages have a number of their own, [`SPOKEN`], which is not the agent's and not
//! the version: the extension comes from a browser's store and the app from elsewhere, and
//! each has to do with whichever copy of the other is there.

use std::{
    io::{self, Read, Write},
    process::ExitCode,
};

use nw_agent::{
    Client,
    protocol::{Failure, NotThat, Request},
};
use nw_core::{CalledBy, PageField, PageFill, VaultState};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The number of the messages this speaks with the extension. It goes up when a message
/// changes in a way that an extension or a command line from before would misread, and
/// not when something is added that either can leave unread.
///
/// It is 1 until a first version of nativewarden has been brought out, whatever changes
/// in the messages before that: there is nothing from before to misread them.
pub(crate) const SPOKEN: u32 = 1;

/// The longest message that is read. What a page has to type into is a few kilobytes;
/// what goes on past this is not from the extension.
const LONGEST_ASKED: u32 = 1024 * 1024;

/// The longest answer a browser takes.
const LONGEST_ANSWER: usize = 1024 * 1024;

/// The most fields of a page that are looked at. A page with more is one with a great
/// many that nobody types into, and the ones for a login come first or not at all.
const MOST_FIELDS: usize = 2000;

/// What the extension says.
#[derive(Deserialize)]
struct Message {
    /// The number of the messages it speaks.
    #[serde(default)]
    protocol: u32,
    #[serde(flatten)]
    asked: Asked,
}

#[derive(Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
enum Asked {
    Logins {
        page: String,
        #[serde(default)]
        search: String,
        /// What called the extension: the browser's own button or keys, or something
        /// inside the page, which is also what saying nothing is taken for.
        #[serde(default)]
        called: CalledBy,
        /// Whether the page was filled in at once before.
        #[serde(default)]
        filled_before: bool,
    },
    Fill {
        page: String,
        id: String,
        #[serde(default)]
        fields: Vec<PageField>,
        #[serde(default)]
        elsewhere: bool,
    },
    Open,
    Stands,
}

/// What it is told. Every answer says the number of the messages this speaks and which
/// version of nativewarden this is, and how things stand.
#[derive(Serialize)]
struct Answer {
    protocol: u32,
    version: &'static str,
    state: State,
    /// Which of the two has to be brought up to date, where the state is that they do not
    /// understand each other.
    #[serde(skip_serializing_if = "Option::is_none")]
    update: Option<Outdated>,
    /// The logins for the page, where they were asked for and the vault is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    logins: Option<Vec<Login>>,
    /// The id of the one of them that is to be filled in at once, without being listed to
    /// be chosen, where there is such a one.
    #[serde(skip_serializing_if = "Option::is_none")]
    at_once: Option<String>,
    /// Whether the settings say that the only login for a page is filled in at once,
    /// where the extension asked how things stand and the vault is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    fills_at_once: Option<bool>,
    /// What goes into which field, where that was asked for and given.
    #[serde(skip_serializing_if = "Option::is_none")]
    fills: Option<Vec<PageFill>>,
    /// Whether the app was asked to come forward, where that was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    opened: Option<bool>,
    /// Why nothing was given, where the vault is open and something was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<Refusal>,
}

/// How things stand, as far as the extension has to tell them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    /// Nothing holds the vault: the app is not running.
    NotRunning,
    /// The two do not understand each other: see [`Answer::update`].
    Incompatible,
    /// The settings say that browsers are not answered.
    Off,
    /// Nobody is logged in.
    LoggedOut,
    /// The vault is locked.
    Locked,
    /// The vault is open.
    Unlocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outdated {
    /// The app, or this command line: the extension speaks messages from after them.
    App,
    /// The extension.
    Extension,
}

/// A login to offer, as the extension lists it. Nothing in it is secret.
#[derive(Serialize)]
struct Login {
    id: String,
    name: String,
    username: Option<String>,
    /// Whether it asks for the master password again, and so is not given to a browser.
    reprompt: bool,
    /// Whether it is for the page that was asked about. One that is not was looked for.
    here: bool,
}

#[derive(Serialize)]
struct Refusal {
    code: nw_core::ErrorCode,
    message: String,
}

impl Answer {
    fn of(state: State) -> Self {
        Self {
            protocol: SPOKEN,
            version: nw_core::VERSION,
            state,
            update: None,
            logins: None,
            at_once: None,
            fills_at_once: None,
            fills: None,
            opened: None,
            problem: None,
        }
    }

    fn refused(failure: Failure) -> Self {
        Self {
            problem: Some(Refusal {
                code: failure.code,
                message: failure.message,
            }),
            ..Self::of(State::Unlocked)
        }
    }
}

/// Answers a browser's extension until the browser has no more to ask, which it says by
/// closing the input.
pub(crate) fn run() -> ExitCode {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let message = match read(&mut input) {
            Ok(Some(message)) => message,
            Ok(None) => return ExitCode::SUCCESS,
            Err(error) => {
                // A browser shows what is said here in its own console, and nowhere else.
                eprintln!(
                    "{}: the browser's message could not be read: {error}",
                    crate::NAME
                );
                return ExitCode::from(2);
            }
        };
        let answer = match serde_json::from_slice::<Message>(&message) {
            Ok(message) => answer(message),
            // What cannot be read is from an extension that speaks something else.
            Err(_) => Answer {
                update: Some(Outdated::App),
                ..Answer::of(State::Incompatible)
            },
        };
        if let Err(error) = write(&mut output, &answer) {
            eprintln!(
                "{}: the browser could not be answered: {error}",
                crate::NAME
            );
            return ExitCode::FAILURE;
        }
    }
}

/// The next message: its length, and then that many bytes. Nothing at the end of the
/// input. It is written over when it is let go of, as everything is that may be an answer
/// to it.
fn read(input: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut length = [0u8; 4];
    match input.read(&mut length[..1])? {
        0 => return Ok(None),
        _ => input.read_exact(&mut length[1..])?,
    }
    let length = u32::from_ne_bytes(length);
    if length > LONGEST_ASKED {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a message longer than any the extension sends",
        ));
    }
    let mut message = Zeroizing::new(vec![0u8; length as usize]);
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

fn write(output: &mut impl Write, answer: &Answer) -> io::Result<()> {
    let message = Zeroizing::new(serde_json::to_vec(answer).map_err(io::Error::other)?);
    if message.len() > LONGEST_ANSWER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an answer longer than a browser takes",
        ));
    }
    output.write_all(&(message.len() as u32).to_ne_bytes())?;
    output.write_all(&message)?;
    output.flush()
}

fn answer(message: Message) -> Answer {
    if message.protocol != SPOKEN {
        return Answer {
            update: Some(if message.protocol > SPOKEN {
                Outdated::App
            } else {
                Outdated::Extension
            }),
            ..Answer::of(State::Incompatible)
        };
    }
    if matches!(message.asked, Asked::Open) {
        return Answer {
            opened: Some(open_the_app()),
            ..Answer::of(stands().map_or_else(|state| state, |(_, state)| state))
        };
    }
    let (mut client, state) = match stands() {
        Ok(reached) => reached,
        Err(state) => return Answer::of(state),
    };
    if matches!(message.asked, Asked::Stands) {
        // What the settings say is known for sure once the vault is open, and not before.
        let fills_at_once = matches!(state, State::Unlocked | State::Off)
            .then(|| client.call(Request::Settings).ok()?.settings().ok())
            .flatten()
            .map(|settings| settings.browser_fills_at_once);
        return Answer {
            fills_at_once,
            ..Answer::of(state)
        };
    }
    if state != State::Unlocked {
        return Answer::of(state);
    }
    match message.asked {
        Asked::Logins {
            page,
            search,
            called,
            filled_before,
        } => {
            match ask(
                &mut client,
                Request::BrowserLogins {
                    page,
                    search,
                    called,
                    filled_before,
                },
                |reply| reply.page_logins(),
            ) {
                Ok(told) => Answer {
                    at_once: told.at_once,
                    logins: Some(
                        told.logins
                            .into_iter()
                            .map(|login| Login {
                                id: login.id,
                                name: login.name,
                                username: login.username,
                                reprompt: login.reprompt,
                                here: login.here,
                            })
                            .collect(),
                    ),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::Fill {
            page,
            id,
            mut fields,
            elsewhere,
        } => {
            fields.truncate(MOST_FIELDS);
            match ask(
                &mut client,
                Request::BrowserFill {
                    id,
                    page,
                    fields,
                    elsewhere,
                },
                |reply| reply.page_fills(),
            ) {
                Ok(fills) => Answer {
                    fills: Some(fills),
                    ..Answer::of(State::Unlocked)
                },
                Err(answer) => *answer,
            }
        }
        Asked::Open | Asked::Stands => Answer::of(State::Unlocked),
    }
}

/// Reaches whoever holds the vault and asks how it stands, or says why nothing was asked.
/// Nothing is started for it: an agent that the command line starts has nobody to unlock
/// it, and it is the app a browser's extension is for.
fn stands() -> Result<(Client, State), State> {
    let paths = nw_agent::default_paths().map_err(|_| State::NotRunning)?;
    let mut client = Client::connect(&paths).map_err(|_| State::NotRunning)?;
    if !client.is_compatible() {
        return Err(State::Incompatible);
    }
    let status = client
        .call(Request::Status)
        .map_err(|_| State::NotRunning)?
        .status()
        .map_err(|_| State::Incompatible)?;
    let state = match status.state {
        VaultState::LoggedOut => State::LoggedOut,
        VaultState::Locked => State::Locked,
        VaultState::Unlocked => {
            // Whether browsers are answered is a setting, and what the setting is, is
            // known for sure once the vault is open. The core refuses all the same.
            let settings = client
                .call(Request::Settings)
                .map_err(|_| State::NotRunning)?
                .settings()
                .map_err(|_| State::Incompatible)?;
            if settings.browser {
                State::Unlocked
            } else {
                State::Off
            }
        }
    };
    Ok((client, state))
}

/// Asks the agent one thing, and takes its answer for what it should be, or makes of what
/// went wrong what the extension is told.
fn ask<T>(
    client: &mut Client,
    request: Request,
    take: impl FnOnce(nw_agent::protocol::Reply) -> Result<T, NotThat>,
) -> Result<T, Box<Answer>> {
    let reply = client
        .call(request)
        .map_err(|_| Box::new(Answer::of(State::NotRunning)))?;
    take(reply).map_err(|not_that| {
        Box::new(match not_that {
            // The vault can have been locked between the two questions.
            NotThat::Failed(failure) if failure.code == nw_core::ErrorCode::Locked => {
                Answer::of(State::Locked)
            }
            NotThat::Failed(failure) if failure.code == nw_core::ErrorCode::NotLoggedIn => {
                Answer::of(State::LoggedOut)
            }
            NotThat::Failed(failure) => Answer::refused(failure),
            NotThat::Unexpected => Answer::of(State::Incompatible),
        })
    })
}

/// Asks the system to bring the app forward, starting it if it is not running: the app
/// this command line came with. Says whether there was one to ask for.
///
/// It is the app that opens a locked vault, with the master password or with whatever the
/// device has for it. Nothing here asks the app to unlock by itself: anything can start
/// this program and say it is a browser, and a question put to the person at the machine
/// in the app's name is not for anything to raise.
fn open_the_app() -> bool {
    let Some(mut command) = std::env::current_exe()
        .ok()
        .and_then(|this| app_command(&this))
    else {
        return false;
    };
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // A browser ends what it started together with everything that started in turn,
        // unless that says it is none of the browser's. Where it may not say so, it is
        // started as it is.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        command.creation_flags(
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        );
        if command.spawn().is_ok() {
            return true;
        }
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    command.spawn().is_ok()
}

/// What is run to bring the app forward, going by where this command line is: in an app's
/// bundle on a Mac, and in the folder an app has for it on Windows. Nothing for a command
/// line that came by itself.
fn app_command(this: &std::path::Path) -> Option<std::process::Command> {
    if cfg!(target_os = "macos") {
        // NativeWarden.app/Contents/MacOS/nw
        let bundle = this.parent()?.parent()?.parent()?;
        let is_bundle = bundle.extension().is_some_and(|it| it == "app")
            && this.parent()?.ends_with("Contents/MacOS");
        if !is_bundle {
            return None;
        }
        let mut command = std::process::Command::new("/usr/bin/open");
        command.arg(bundle);
        Some(command)
    } else if cfg!(windows) {
        // NativeWarden\bin\nw.exe, beside NativeWarden\NativeWarden.exe
        let folder = this.parent()?;
        if !folder.file_name()?.eq_ignore_ascii_case("bin") {
            return None;
        }
        let app = folder.parent()?.join("NativeWarden.exe");
        app.is_file().then(|| std::process::Command::new(app))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(text: &str) -> Vec<u8> {
        let mut message = (text.len() as u32).to_ne_bytes().to_vec();
        message.extend_from_slice(text.as_bytes());
        message
    }

    #[test]
    fn messages_are_read_by_their_length_and_answers_written_with_theirs() {
        let mut sent = framed(r#"{"ask":"open"}"#);
        sent.extend(framed("second"));
        let mut input = &sent[..];
        assert_eq!(
            read(&mut input).unwrap().unwrap().as_slice(),
            br#"{"ask":"open"}"#
        );
        assert_eq!(read(&mut input).unwrap().unwrap().as_slice(), b"second");
        // The end of the input is the end, and not a message.
        assert!(read(&mut input).unwrap().is_none());
        // One that stops short is not one, and neither is one that says it is longer than
        // any is.
        let mut short = &framed("cut off")[..6];
        assert!(read(&mut short).is_err());
        let mut endless = &(LONGEST_ASKED + 1).to_ne_bytes()[..];
        let refused = read(&mut endless).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);

        let mut written = Vec::new();
        write(&mut written, &Answer::of(State::Locked)).unwrap();
        let length = u32::from_ne_bytes(written[..4].try_into().unwrap()) as usize;
        assert_eq!(length, written.len() - 4);
        let said: serde_json::Value = serde_json::from_slice(&written[4..]).unwrap();
        assert_eq!(
            said,
            serde_json::json!({
                "protocol": SPOKEN,
                "version": nw_core::VERSION,
                "state": "locked",
            })
        );
    }

    #[test]
    fn what_the_extension_says_is_read_and_nothing_else_is() {
        let read = |text: &str| serde_json::from_str::<Message>(text);
        let message =
            read(r#"{"protocol":1,"ask":"logins","page":"https://example.com/"}"#).unwrap();
        assert_eq!(message.protocol, 1);
        // Saying nothing of what called it is not saying that the browser did.
        assert!(matches!(
            message.asked,
            Asked::Logins { page, search, called: CalledBy::Page, filled_before: false }
                if page == "https://example.com/" && search.is_empty()
        ));
        // With something to look for.
        let message =
            read(r#"{"protocol":1,"ask":"logins","page":"https://example.com/","search":"mail"}"#)
                .unwrap();
        assert!(matches!(message.asked, Asked::Logins { search, .. } if search == "mail"));
        // Called by the browser's own button or keys, at a page that was filled in before.
        let message = read(
            r#"{"protocol":1,"ask":"logins","page":"https://example.com/","called":"browser","filled_before":true}"#,
        )
        .unwrap();
        assert!(matches!(
            message.asked,
            Asked::Logins {
                called: CalledBy::Browser,
                filled_before: true,
                ..
            }
        ));
        // Called by something this knows nothing of, which is not the browser.
        let message = read(
            r#"{"protocol":1,"ask":"logins","page":"https://example.com/","called":"a page's script"}"#,
        )
        .unwrap();
        assert!(matches!(
            message.asked,
            Asked::Logins {
                called: CalledBy::Page,
                ..
            }
        ));
        assert!(matches!(
            read(r#"{"protocol":1,"ask":"stands"}"#).unwrap().asked,
            Asked::Stands
        ));
        // What the page has to type into, with what is not said of a field left as nothing,
        // and what this knows nothing of left unread.
        let message = read(
            r#"{"protocol":1,"ask":"fill","page":"https://example.com/","id":"an id",
                "fields":[{"field":4,"kind":"password","shown":true,"editable":true,"new":1,
                           "screen":{"x":700,"y":340,"width":200,"height":24}},{}]}"#,
        )
        .unwrap();
        let Asked::Fill {
            id,
            fields,
            elsewhere,
            ..
        } = message.asked
        else {
            panic!("not taken for a fill");
        };
        assert_eq!(id, "an id");
        // Nothing said of the person having been asked is their not having been.
        assert!(!elsewhere);
        let message = read(
            r#"{"protocol":1,"ask":"fill","page":"https://example.com/","id":"an id","elsewhere":true}"#,
        )
        .unwrap();
        assert!(matches!(
            message.asked,
            Asked::Fill {
                elsewhere: true,
                ..
            }
        ));
        assert_eq!(fields.len(), 2);
        assert_eq!((fields[0].field, fields[0].kind.as_str()), (4, "password"));
        // Where a field is on the screen, where the page says, for the app to show what
        // it has to show beside it.
        assert_eq!(
            fields[0].screen.map(|at| (at.x, at.y, at.width, at.height)),
            Some((700, 340, 200, 24))
        );
        assert_eq!(fields[1].screen, None);
        assert!(fields[0].shown && !fields[1].shown);
        assert!(matches!(
            read(r#"{"protocol":1,"ask":"open"}"#).unwrap().asked,
            Asked::Open
        ));
        // A message that says no number is from before there were numbers.
        assert_eq!(read(r#"{"ask":"open"}"#).unwrap().protocol, 0);
        // Nothing else is something to ask: not for an item, and not for a list.
        for other in [
            r#"{"protocol":1,"ask":"get","id":"an id"}"#,
            r#"{"protocol":1,"ask":"list"}"#,
            r#"{"protocol":1,"ask":"unlock","password":"x"}"#,
            r#"{"protocol":1}"#,
            r#"[]"#,
        ] {
            assert!(read(other).is_err(), "{other}");
        }
    }

    #[test]
    fn an_extension_and_a_command_line_that_speak_differently_say_which_is_behind() {
        let asked = |protocol: u32| Message {
            protocol,
            asked: Asked::Logins {
                page: "https://example.com/".into(),
                search: String::new(),
                called: CalledBy::Browser,
                filled_before: false,
            },
        };
        let newer = answer(asked(SPOKEN + 1));
        assert_eq!(
            (newer.state, newer.update),
            (State::Incompatible, Some(Outdated::App))
        );
        let older = answer(asked(SPOKEN - 1));
        assert_eq!(
            (older.state, older.update),
            (State::Incompatible, Some(Outdated::Extension))
        );
        assert!(older.logins.is_none() && older.fills.is_none());
    }

    #[test]
    fn the_app_is_the_one_the_command_line_came_with() {
        use std::path::Path;
        if cfg!(target_os = "macos") {
            let command = app_command(Path::new(
                "/Applications/NativeWarden.app/Contents/MacOS/nw",
            ))
            .unwrap();
            assert_eq!(command.get_program(), "/usr/bin/open");
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                ["/Applications/NativeWarden.app"]
            );
        }
        // A command line that came by itself has no app to bring forward.
        for alone in ["/usr/local/bin/nw", "/Users/somebody/nw", "/nw"] {
            assert!(app_command(Path::new(alone)).is_none(), "{alone}");
        }
    }
}
