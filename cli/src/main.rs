//! `nw`, the nativewarden command line: the fourth shell.
//!
//! It is a thin client of the agent in `nw-agent`. Every command except `agent` connects to the
//! agent, starting one in the background if needed, sends one or two requests and prints the
//! answer. All vault logic stays in the core; this crate parses arguments, prompts, and formats.
//!
//! It is also what a browser starts for its extension, which is then the one doing the
//! asking: see `browser`.

mod agent;
mod browser;
mod send;
mod terminal;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nw_agent::{
    Client,
    protocol::{Failure, NotThat, Reply, Request},
};
use nw_core::{
    Change, ErrorCode, FieldInput, FieldSelector, ItemKind, ItemQuery, ItemSummary, LoginRequest,
    NewItem, PasswordWishes, Property, ServerUrls, Settings, TwoFactorAnswer, TwoFactorProvider,
    UriInput,
};

/// The name of the binary, taken from cargo so that renaming it is a manifest-only change.
const NAME: &str = env!("CARGO_BIN_NAME");

const EXIT_CODES: &str = "\
Exit codes:
  0  success
  1  the server refused, or something went wrong in this program
  2  the command line or the input was not valid
  3  no item, or no such field, matched
  4  more than one item matched
  5  the vault is locked and the master password could not be asked for
  6  not logged in, or the server ended the session
  7  the master password, or a login code, was wrong or is still needed
  8  the server could not be reached

Only the requested value is ever written to standard output. Prompts go to the terminal
and messages to standard error, so `VALUE=$(nw get ITEM)` captures the value and nothing else.";

#[derive(Parser)]
#[command(
    name = NAME,
    version,
    about = "An unofficial command-line client for Bitwarden and Vaultwarden",
    after_help = EXIT_CODES
)]
struct Cli {
    /// Never ask for anything on the terminal; fail with an exit code instead
    #[arg(long, global = true)]
    no_prompt: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to a server, download the vault and unlock it
    Login {
        /// The server's address [default: Bitwarden's hosted service]
        #[arg(long)]
        server: Option<String>,
        /// The account's email address
        #[arg(long)]
        email: Option<String>,
        /// Read the master password from the first line of standard input
        #[arg(long)]
        password_stdin: bool,
        /// The two-step login code, for when nobody is there to be asked
        #[arg(long)]
        code: Option<String>,
        /// Which two-step login method to use, when the account offers more than one
        #[arg(long, value_enum)]
        method: Option<Method>,
        /// Log in to a server over plain HTTP, which sends the login across the network
        /// unencrypted. Not needed for a server on this machine
        #[arg(long)]
        allow_unencrypted: bool,
    },
    /// Log out and remove the account's data from this machine
    Logout,
    /// Unlock the vault with the master password
    Unlock {
        /// Read the master password from the first line of standard input
        #[arg(long)]
        password_stdin: bool,
    },
    /// Lock the vault
    Lock,
    /// Download the vault again
    Sync,
    /// Show which account is logged in and whether the vault is unlocked
    Status {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// List the items in the vault
    List {
        /// Print JSON
        #[arg(long)]
        json: bool,
        /// Include items in the trash
        #[arg(long)]
        trash: bool,
        /// Only the logins for this address: those that would be offered to be filled in
        /// on the page there, going by how each login says its addresses are matched
        #[arg(long = "for", value_name = "ADDRESS", conflicts_with = "trash")]
        address: Option<String>,
    },
    /// Print one value of one item: its password, unless --field says otherwise
    ///
    /// ITEM is an item's name, its id, or the host of one of its addresses. The name must match
    /// in full. If more than one item matches, nothing is printed and the command fails, so a
    /// script never receives the wrong secret.
    Get {
        /// The item's name, id, or the host of one of its addresses
        item: String,
        /// Which value to print: password, username, totp, uri, notes, or the name of a custom
        /// field or of a card, identity or SSH key field
        #[arg(long, short)]
        field: Option<String>,
        /// Print the whole item as JSON
        #[arg(long, conflicts_with = "field")]
        json: bool,
        /// Only match logins with exactly this username
        #[arg(long)]
        username: Option<String>,
        /// Only match items in the folder with exactly this name
        #[arg(long)]
        folder: Option<String>,
    },
    /// Add a login to the vault
    ///
    /// Values given as arguments are visible to other programs on this machine while the
    /// command runs and may be kept in your shell's history. A password is therefore never
    /// taken as an argument: it is read from standard input or generated. Anything else
    /// that is to stay out of sight, an authenticator key, a card's security code, a
    /// concealed field, goes on standard input with --values-stdin.
    Add {
        /// The new item's name
        name: String,
        /// What kind of item to make
        #[arg(long = "type", value_enum, default_value_t = Kind::Login)]
        kind: Kind,
        /// A part of a card or an identity, as NAME=VALUE; may be given more than once.
        /// A card has cardholder, brand, number, exp-month, exp-year and code. An identity
        /// has title, first-name, middle-name, last-name, username, company, ssn,
        /// passport, license, email, phone, address1, address2, address3, city, state,
        /// postal-code and country
        #[arg(long = "set", value_name = "NAME=VALUE")]
        parts: Vec<String>,
        /// Read a card's number from the first line of standard input
        #[arg(long, group = "from_stdin")]
        number_stdin: bool,
        /// Read an SSH key's private key from standard input, instead of making a new key
        #[arg(long, group = "from_stdin")]
        private_key_stdin: bool,
        /// Read the notes from standard input
        #[arg(long, group = "from_stdin", conflicts_with = "notes")]
        notes_stdin: bool,
        /// Read values from standard input, one to a line, each as NAME=VALUE, so that
        /// they are on no command line. NAME is `password`, `totp`, a part that --set
        /// takes, or `field:NAME` or `hidden-field:NAME` for a custom field
        #[arg(long, group = "from_stdin")]
        values_stdin: bool,
        /// Have apps ask for the master password again before they show the item's secrets
        #[arg(long)]
        ask_again: bool,
        /// The username
        #[arg(long)]
        username: Option<String>,
        /// Read the password from the first line of standard input
        #[arg(long, group = "from_stdin", conflicts_with = "generate")]
        password_stdin: bool,
        /// Generate the password
        #[arg(long)]
        generate: bool,
        #[command(flatten)]
        generator: GeneratorOptions,
        /// An address the login is for; may be given more than once
        #[arg(long = "uri")]
        uris: Vec<String>,
        /// The authenticator key: a base32 secret or an otpauth:// URI
        #[arg(long)]
        totp: Option<String>,
        /// Notes
        #[arg(long)]
        notes: Option<String>,
        /// The name of an existing folder to put the item in
        #[arg(long)]
        folder: Option<String>,
        /// Mark the item as a favourite
        #[arg(long)]
        favorite: bool,
        /// A custom field, as NAME=VALUE; may be given more than once
        #[arg(long = "field", value_name = "NAME=VALUE")]
        fields: Vec<String>,
        /// A custom field whose value should be concealed, as NAME=VALUE
        #[arg(long = "hidden-field", value_name = "NAME=VALUE")]
        hidden_fields: Vec<String>,
    },
    /// Change an item
    ///
    /// Only what is named on the command line changes. Everything else about the item,
    /// including parts this program does not understand, is sent back to the server as it was.
    Edit {
        /// The item's name, id, or the host of one of its addresses
        item: String,
        /// Rename the item
        #[arg(long)]
        name: Option<String>,
        /// Set the username
        #[arg(long, conflicts_with = "no_username")]
        username: Option<String>,
        /// Remove the username
        #[arg(long)]
        no_username: bool,
        /// Read a new password from the first line of standard input
        #[arg(long, conflicts_with_all = ["generate", "no_password"])]
        password_stdin: bool,
        /// Generate a new password
        #[arg(long, conflicts_with = "no_password")]
        generate: bool,
        /// Remove the password
        #[arg(long)]
        no_password: bool,
        #[command(flatten)]
        generator: GeneratorOptions,
        /// Set the authenticator key
        #[arg(long, conflicts_with = "no_totp")]
        totp: Option<String>,
        /// Remove the authenticator key
        #[arg(long)]
        no_totp: bool,
        /// Set the notes
        #[arg(long, conflicts_with = "no_notes")]
        notes: Option<String>,
        /// Remove the notes
        #[arg(long)]
        no_notes: bool,
        /// Set a part of a card or an identity, as NAME=VALUE; may be given more than once.
        /// `add --help` lists the names
        #[arg(long = "set", value_name = "NAME=VALUE")]
        parts: Vec<String>,
        /// Clear a part of a card or an identity; may be given more than once
        #[arg(long = "unset", value_name = "NAME")]
        no_parts: Vec<String>,
        /// Read a card's new number from the first line of standard input
        #[arg(long, conflicts_with = "password_stdin")]
        number_stdin: bool,
        /// Read new values from standard input, one to a line, each as NAME=VALUE, so that
        /// they are on no command line. NAME is `password`, `totp`, a part that --set
        /// takes, or `field:NAME` or `hidden-field:NAME` for a custom field
        #[arg(long, conflicts_with_all = ["password_stdin", "number_stdin"])]
        values_stdin: bool,
        /// Have apps ask for the master password again before they show the item's secrets
        #[arg(long, conflicts_with = "no_ask_again")]
        ask_again: bool,
        /// Have apps show the item's secrets without asking again
        #[arg(long)]
        no_ask_again: bool,
        /// Add an address; may be given more than once
        #[arg(long = "add-uri", value_name = "URI")]
        add_uris: Vec<String>,
        /// Remove an address; may be given more than once
        #[arg(long = "remove-uri", value_name = "URI")]
        remove_uris: Vec<String>,
        /// Move the item to the existing folder with this name
        #[arg(long, conflicts_with = "no_folder")]
        folder: Option<String>,
        /// Take the item out of its folder
        #[arg(long)]
        no_folder: bool,
        /// Mark the item as a favourite
        #[arg(long, conflicts_with = "no_favorite")]
        favorite: bool,
        /// Unmark the item as a favourite
        #[arg(long)]
        no_favorite: bool,
        /// Add a custom field or change its value, as NAME=VALUE
        #[arg(long = "field", value_name = "NAME=VALUE")]
        fields: Vec<String>,
        /// The same, for a field whose value should be concealed
        #[arg(long = "hidden-field", value_name = "NAME=VALUE")]
        hidden_fields: Vec<String>,
        /// Remove the custom field with this name
        #[arg(long = "remove-field", value_name = "NAME")]
        remove_fields: Vec<String>,
    },
    /// Move an item to the trash
    Rm {
        /// The item's name, id, or the host of one of its addresses
        item: String,
        /// Delete the item for good instead; this cannot be undone
        #[arg(long)]
        permanent: bool,
    },
    /// Take an item back out of the trash
    Restore {
        /// The name or id of an item in the trash
        item: String,
    },
    /// List an item's attachments, save one of them to a file, attach a file, or remove one
    Attachment {
        /// The item's name, id, or the host of one of its addresses
        item: String,
        /// The attachment to save, by file name or id; without it, the attachments are listed
        file: Option<String>,
        /// Attach this file to the item, under the file's own name. It is encrypted on this
        /// machine before any of it leaves
        #[arg(long, value_name = "FILE", conflicts_with_all = ["file", "output", "force", "remove"])]
        add: Option<std::path::PathBuf>,
        /// Take this attachment off the item for good, by file name or id
        #[arg(long, value_name = "ATTACHMENT", conflicts_with_all = ["file", "output", "force"])]
        remove: Option<String>,
        /// Where to save it: a file, or a directory to save it into under its own name
        /// [default: the current directory]
        #[arg(long, short)]
        output: Option<std::path::PathBuf>,
        /// Replace the file if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Print a generated password
    Generate {
        #[command(flatten)]
        generator: GeneratorOptions,
    },
    /// Share a text or a file by a link, and manage what you have shared
    ///
    /// A Send is opened by whoever has its link, without an account. It is encrypted on this
    /// machine with a key that is in the link and nowhere on the server, and the server
    /// deletes it on the day you say, a week from now unless you say otherwise.
    Send {
        #[command(subcommand)]
        action: send::Action,
    },
    /// Let ssh and git use the SSH keys in the vault
    ///
    /// With no more said, this shows whether the SSH agent is on and how to point ssh at it.
    /// The keys stay in the vault: ssh is given a list of the public keys and, each time it
    /// asks and is allowed, one signature. Keys are added and removed as items, with `add`
    /// and `rm`, and not with ssh-add.
    SshAgent {
        #[command(subcommand)]
        action: Option<SshAgentAction>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Let the browser extension ask for the logins of the page it is on
    ///
    /// With no more said, this shows whether browsers are answered and which of them have
    /// been told where to find this program. The extension has no vault of its own: the
    /// browser starts this program for it, which asks whoever holds the vault. It is told
    /// only of the logins for the page it is on, and is given one only for that page.
    Browser {
        #[command(subcommand)]
        action: Option<BrowserAction>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the settings, or change one
    ///
    /// With no more said, this lists every setting by name with what it is set to. They
    /// are kept in a file that is signed with the vault's key, so they are changed here or
    /// in an app, with the vault open, and not by editing the file: a file that something
    /// else changed is found out when the vault is next unlocked, and every setting is then
    /// reset to its default.
    Settings {
        #[command(subcommand)]
        action: Option<SettingsAction>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the agent in the foreground, or stop the running one
    ///
    /// The agent holds the unlocked vault between commands. It is started in the background
    /// automatically, so this is only needed to watch it or to stop it.
    Agent {
        #[command(subcommand)]
        action: Option<AgentAction>,
        /// Detach from the terminal; used when the agent is started automatically
        #[arg(long, hide = true)]
        detach: bool,
    },
}

/// What a generated password is made of, where that is to differ from the settings: the
/// ones an app's Password Generator shows, which are kept in `settings.json`.
#[derive(clap::Args)]
struct GeneratorOptions {
    /// How long a generated password is [default: as the settings say, which is 20]
    #[arg(long)]
    length: Option<usize>,
    /// Use lower-case letters in a generated password, whatever the settings say
    #[arg(long, conflicts_with = "no_lowercase")]
    lowercase: bool,
    /// Leave lower-case letters out of a generated password
    #[arg(long)]
    no_lowercase: bool,
    /// Use upper-case letters, whatever the settings say
    #[arg(long, conflicts_with = "no_uppercase")]
    uppercase: bool,
    /// Leave upper-case letters out of a generated password
    #[arg(long)]
    no_uppercase: bool,
    /// Use digits, whatever the settings say
    #[arg(long, conflicts_with = "no_digits")]
    digits: bool,
    /// Leave digits out of a generated password
    #[arg(long)]
    no_digits: bool,
    /// Use symbols, whatever the settings say
    #[arg(long, conflicts_with = "no_symbols")]
    symbols: bool,
    /// Leave symbols out of a generated password
    #[arg(long)]
    no_symbols: bool,
    /// Use every character, the ones that are taken for one another included
    #[arg(long, conflicts_with = "no_ambiguous")]
    ambiguous: bool,
    /// Leave out the characters that are taken for one another: l, I, O, 1 and 0
    #[arg(long)]
    no_ambiguous: bool,
}

impl GeneratorOptions {
    /// A password as the settings say one is made, with whatever was said otherwise on the
    /// command line. What that comes to, and whether it can be made, is the core's to say.
    fn generate(&self, settings: &Settings) -> Result<String, Problem> {
        // Said one way, said the other, or not said.
        let said = |yes: bool, no: bool| match (yes, no) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            _ => None,
        };
        let wishes = PasswordWishes {
            length: self.length,
            lowercase: said(self.lowercase, self.no_lowercase),
            uppercase: said(self.uppercase, self.no_uppercase),
            digits: said(self.digits, self.no_digits),
            symbols: said(self.symbols, self.no_symbols),
            avoid_ambiguous: said(self.no_ambiguous, self.ambiguous),
        };
        Ok(nw_core::generate_password(
            &settings.generator.with(&wishes),
        )?)
    }
}

/// The two-step login methods this client can complete.
#[derive(Clone, Copy, clap::ValueEnum)]
enum Method {
    /// A code from an authenticator app
    Authenticator,
    /// A code the server sends by email
    Email,
    /// A one-time password from a YubiKey
    Yubikey,
}

impl Method {
    fn provider(self) -> TwoFactorProvider {
        match self {
            Method::Authenticator => TwoFactorProvider::Authenticator,
            Method::Email => TwoFactorProvider::Email,
            Method::Yubikey => TwoFactorProvider::Yubikey,
        }
    }
}

#[derive(Subcommand)]
enum SettingsAction {
    /// Change one setting
    Set {
        /// The setting's name, as `nw settings` lists it
        name: String,
        /// What to set it to: a number, true or false, or a word, whichever the setting is
        value: String,
    },
}

#[derive(Subcommand)]
enum BrowserAction {
    /// Answer the browser extension, and tell the browsers that are there where this
    /// program is
    On,
    /// Answer it no longer, and take back what browsers were told
    Off,
    /// Print what a browser is told, for one that is not told by itself
    ///
    /// A browser made from Chromium looks for this as a file named after what it says its
    /// name is, with .json after it, in the NativeMessagingHosts folder among what the
    /// browser keeps for you. On Windows it looks in the registry for where the file is.
    Manifest {
        /// What Firefox is told, which differs
        #[arg(long)]
        firefox: bool,
    },
}

#[derive(Subcommand)]
enum SshAgentAction {
    /// Turn the SSH agent on
    On {
        /// When to ask before a key is used. Asking is done by the app: with only the
        /// command line running there is nothing to ask with, and anything but `never`
        /// refuses every request
        #[arg(long, value_enum)]
        ask: Option<Ask>,
    },
    /// Turn the SSH agent off
    Off,
}

/// When the SSH agent asks before it uses a key.
#[derive(Clone, Copy, clap::ValueEnum)]
enum Ask {
    /// Every time
    Always,
    /// The first time for each key after the vault is unlocked
    UntilLocked,
    /// Never: a key is used whenever something asks, while the vault is unlocked
    Never,
}

#[derive(Subcommand)]
enum AgentAction {
    /// Stop the running agent, which also locks the vault
    Stop,
}

/// Why a command failed, in the terms the user and the exit code need.
pub(crate) struct Problem {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
    pub(crate) candidates: Vec<ItemSummary>,
}

impl From<Failure> for Problem {
    fn from(failure: Failure) -> Self {
        Self {
            code: failure.code,
            message: failure.message,
            candidates: failure.candidates,
        }
    }
}

impl From<NotThat> for Problem {
    fn from(not_that: NotThat) -> Self {
        match not_that {
            NotThat::Failed(failure) => failure.into(),
            NotThat::Unexpected => unexpected(),
        }
    }
}

impl From<nw_core::Error> for Problem {
    fn from(error: nw_core::Error) -> Self {
        Failure::from(error).into()
    }
}

pub(crate) fn internal(message: String) -> Problem {
    Problem {
        code: ErrorCode::Internal,
        message,
        candidates: Vec::new(),
    }
}

fn invalid(message: impl Into<String>) -> Problem {
    Problem {
        code: ErrorCode::InvalidInput,
        message: message.into(),
        candidates: Vec::new(),
    }
}

fn exit_code(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::Server | ErrorCode::Unsupported | ErrorCode::Internal => 1,
        ErrorCode::InvalidInput => 2,
        ErrorCode::NotFound | ErrorCode::NoSuchField => 3,
        ErrorCode::Ambiguous => 4,
        ErrorCode::Locked => 5,
        ErrorCode::NotLoggedIn | ErrorCode::SessionExpired => 6,
        ErrorCode::InvalidCredentials
        | ErrorCode::WrongPassword
        | ErrorCode::PasswordRequired
        | ErrorCode::TwoFactorRequired
        | ErrorCode::DeviceVerificationRequired
        | ErrorCode::InvalidCode => 7,
        ErrorCode::Network => 8,
    }
}

fn main() -> ExitCode {
    // This process is handed the master password to pass on, and the secrets it prints. A
    // crash is not to leave them in a core file. The agent does the same for itself.
    nw_agent::keep_memory_out_of_core_files();
    // A browser starts this program for its extension, and says so by what it starts it
    // with, which nobody types. Then it is the extension that is answered, and not a
    // command line that is read.
    let arguments: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    if nw_core::browser_caller(&arguments).is_some() {
        return browser::run();
    }
    if nw_core::looks_like_a_browser(&arguments) {
        eprintln!("{NAME}: that extension is not nativewarden's, and is answered nothing.");
        return ExitCode::from(2);
    }
    #[cfg(unix)]
    end_quietly_when_output_is_closed();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(problem) => {
            eprintln!("{NAME}: {}", problem.message);
            for candidate in &problem.candidates {
                eprintln!("  {}", terminal::describe(candidate));
            }
            match problem.code {
                // Items that share a name are listed, and can be told apart in these ways.
                ErrorCode::Ambiguous if !problem.candidates.is_empty() => {
                    eprintln!("Use an id, or narrow it down with --username or --folder.")
                }
                ErrorCode::NotLoggedIn => eprintln!("Log in with `{NAME} login`."),
                _ => {}
            }
            ExitCode::from(exit_code(problem.code))
        }
    }
}

/// Lets a closed output pipe end the command quietly, as it does for other Unix tools.
///
/// Rust programs ignore the signal that a closed pipe raises and report the failed write
/// instead, which for a command like `nw list | head -1` means a panic message once `head` has
/// what it wants. The agent undoes this for itself: a client hanging up is no reason to exit.
#[cfg(unix)]
fn end_quietly_when_output_is_closed() {
    // SAFETY: called once at start-up, before any other thread exists, and only replaces the
    // disposition of one signal with the system default.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn run(cli: Cli) -> Result<ExitCode, Problem> {
    let prompting = !cli.no_prompt;
    match cli.command {
        Command::Agent {
            action: None,
            detach,
        } => agent::run(detach),
        Command::Agent {
            action: Some(AgentAction::Stop),
            ..
        } => agent::stop(&nw_agent::default_paths()?),
        Command::Login {
            server,
            email,
            password_stdin,
            code,
            method,
            allow_unencrypted,
        } => login(
            server,
            email,
            password_stdin,
            code,
            method,
            allow_unencrypted,
            prompting,
        ),
        Command::Logout => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            done(call(&mut client, Request::Logout)?)?;
            println!("Logged out.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Unlock { password_stdin } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if password_stdin {
                let password = terminal::line_from_stdin()?;
                let password = password.into();
                let now = status(call(&mut client, Request::Unlock { password })?)?;
                tell_of_reset(&mut client, &now);
            } else {
                // Asking the agent first avoids prompting for a password nobody needs.
                let current = status(call(&mut client, Request::Status)?)?;
                match current.state {
                    nw_core::VaultState::Unlocked => {}
                    nw_core::VaultState::LoggedOut => {
                        return Err(nw_core::Error::NotLoggedIn.into());
                    }
                    nw_core::VaultState::Locked => unlock_interactively(&mut client, prompting)?,
                }
            }
            println!("The vault is unlocked.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Lock => {
            // With no agent running there are no keys in memory, so there is nothing to lock.
            if let Some(mut client) = agent::connect_if_running(&nw_agent::default_paths()?)? {
                done(call(&mut client, Request::Lock)?)?;
            }
            println!("The vault is locked.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Sync => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            status(call(&mut client, Request::Sync)?)?;
            println!("The vault is up to date.");
            Ok(ExitCode::SUCCESS)
        }
        Command::SshAgent { action, json } => {
            let (enabled, ask) = match action {
                None => (None, None),
                Some(SshAgentAction::Off) => (Some(false), None),
                Some(SshAgentAction::On { ask }) => (
                    Some(true),
                    ask.map(|ask| match ask {
                        Ask::Always => nw_core::SshAsk::Always,
                        Ask::UntilLocked => nw_core::SshAsk::UntilLocked,
                        Ask::Never => nw_core::SshAsk::Never,
                    }),
                ),
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Turning it on or off, or changing when it asks, is changing a setting, which
            // a locked vault lets nobody do: the master password is asked for first, as
            // for anything else that needs the vault open. Saying how it stands needs none.
            let agent = call_unlocked(&mut client, prompting, || Request::SshAgent {
                enabled,
                ask,
            })?
            .ssh_agent()?;
            let setup = nw_core::SshSetup::at(&agent.address);
            if json {
                print_json(&serde_json::json!({
                    "enabled": agent.enabled,
                    "ask": agent.ask,
                    "address": agent.address,
                    "can_ask": agent.can_ask,
                    "keys": agent.keys,
                    "shell": setup.shell,
                    "config": setup.config,
                }))?;
            } else {
                terminal::print_ssh_agent(&agent, &setup);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Browser {
            action: Some(BrowserAction::Manifest { firefox }),
            ..
        } => {
            let program = nw_agent::browser_program()
                .ok_or_else(|| internal("cannot find this program".into()))?;
            let kind = if firefox {
                nw_core::BrowserKind::Firefox
            } else {
                nw_core::BrowserKind::Chromium
            };
            print!(
                "{}",
                nw_core::browser_manifest(kind, &program.to_string_lossy())
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Browser { action, json } => {
            let enabled = match action {
                None => None,
                Some(BrowserAction::On) => Some(true),
                Some(BrowserAction::Off) => Some(false),
                Some(BrowserAction::Manifest { .. }) => None,
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Turning it on or off is changing a setting, which takes the vault being
            // open. Saying how it stands takes nothing.
            let browser = call_unlocked(&mut client, prompting, || Request::Browser { enabled })?
                .browser()?;
            if json {
                print_json(&browser)?;
            } else {
                terminal::print_browser(&browser);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { json } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let current = status(call(&mut client, Request::Status)?)?;
            if json {
                print_json(&current)?;
            } else {
                terminal::print_status(&current);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::List {
            json,
            trash,
            address,
        } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // Which items those are is the core's to say: what is in the trash or not, and
            // which logins go with an address.
            let reply = call_unlocked(&mut client, prompting, || Request::List {
                trash,
                address: address.clone(),
            })?;
            let items = reply.items()?;
            if json {
                print_json(&items)?;
            } else {
                for item in &items {
                    println!(
                        "{}\t{}\t{}",
                        item.name,
                        item.username.as_deref().unwrap_or_default(),
                        item.folder.as_deref().unwrap_or_default()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Attachment {
            item,
            file,
            add,
            remove,
            output,
            force,
        } => {
            let query = ItemQuery {
                text: item,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if let Some(path) = add {
                // The agent reads the file and has its own working directory, so it is
                // given an absolute path.
                let path = std::path::absolute(&path).map_err(|error| {
                    invalid(format!("cannot work out where the file is: {error}"))
                })?;
                let reply = call_unlocked(&mut client, prompting, || Request::Attach {
                    query: query.clone(),
                    path: path.to_string_lossy().into_owned(),
                })?;
                return changed("Attached to", reply);
            }
            if let Some(attachment) = remove {
                let reply = call_unlocked(&mut client, prompting, || Request::RemoveAttachment {
                    query: query.clone(),
                    attachment: attachment.clone(),
                })?;
                return changed("Removed from", reply);
            }
            let Some(file) = file else {
                let reply = call_unlocked(&mut client, prompting, || Request::Get(query.clone()))?;
                let item = reply.item()?;
                for attachment in &item.attachments {
                    let size = attachment
                        .size
                        .map(|size| size.to_string())
                        .unwrap_or_default();
                    println!("{}\t{size}\t{}", attachment.file_name, attachment.id);
                }
                return Ok(ExitCode::SUCCESS);
            };
            // The agent writes the file and has its own working directory, so it is given an
            // absolute path.
            let destination =
                std::path::absolute(output.unwrap_or_else(|| ".".into())).map_err(|error| {
                    invalid(format!("cannot work out where to save the file: {error}"))
                })?;
            let reply = call_unlocked(&mut client, prompting, || Request::SaveAttachment {
                query: query.clone(),
                attachment: file.clone(),
                destination: destination.to_string_lossy().into_owned(),
                overwrite: force,
            })?;
            let saved = reply.saved()?;
            println!("{}", saved.path);
            Ok(ExitCode::SUCCESS)
        }
        Command::Generate { generator } => {
            // As the settings say, where a vault is open to say what they are: the file
            // they are in is believed only once it has been held against its signature,
            // which takes the vault's key. Without that a password is made the way one is
            // when nothing has been set, and nobody is asked for a master password over it.
            let paths = nw_agent::default_paths()?;
            let settings = match agent::connect_if_running(&paths)? {
                Some(mut client) => {
                    let current = status(call(&mut client, Request::Status)?)?;
                    if current.state == nw_core::VaultState::Unlocked {
                        Some(*call(&mut client, Request::Settings)?.settings()?)
                    } else {
                        None
                    }
                }
                None => None,
            };
            let settings = settings.unwrap_or_else(|| {
                if Settings::are_written(&paths) {
                    eprintln!(
                        "{NAME}: the vault is not open, so what the settings say a password is \
                         made of is not known. This one is made the usual way; unlock first \
                         for one made your way."
                    );
                }
                Settings::default()
            });
            println!("{}", generator.generate(&settings)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Settings { action, json } => {
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            // What the settings are is known once the vault is open, and they are changed
            // only then.
            let settings = settings_of_open_vault(&mut client, prompting)?;
            let settings = match action {
                None => settings,
                Some(SettingsAction::Set { name, value }) => {
                    let wanted = with_setting(&settings, &name, &value)?;
                    let now = *call_unlocked(&mut client, prompting, || {
                        Request::SetSettings(Box::new(wanted.clone()))
                    })?
                    .settings()?;
                    if !json {
                        let listed = listed_settings(&now)?;
                        if let Some((name, value)) =
                            listed.iter().find(|(listed, _)| *listed == name)
                        {
                            println!("{name} = {value}");
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    now
                }
            };
            if json {
                print_json(&settings)?;
            } else {
                for (name, value) in listed_settings(&settings)? {
                    println!("{name} = {value}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Send { action } => send::run(action, prompting),
        Command::Add {
            name,
            kind,
            parts,
            number_stdin,
            private_key_stdin,
            notes_stdin,
            ask_again,
            username,
            password_stdin,
            generate,
            generator,
            uris,
            totp,
            notes,
            folder,
            favorite,
            fields,
            hidden_fields,
            values_stdin,
        } => {
            let given = if values_stdin {
                StdinValues::read()?
            } else {
                StdinValues::default()
            };
            let (parts, fields, hidden_fields) = given.added_to(parts, fields, hidden_fields);
            let totp = given.totp.or(totp);
            let password = if password_stdin {
                Some(terminal::line_from_stdin()?)
            } else if generate {
                if given.password.is_some() {
                    return Err(invalid("a password was given and one is to be generated"));
                }
                let mut client = agent::connect(&nw_agent::default_paths()?)?;
                Some(generator.generate(&settings_of_open_vault(&mut client, prompting)?)?)
            } else {
                given.password
            };
            let mut properties = parts_named(&parts)?;
            if number_stdin {
                let number = terminal::line_from_stdin_as("the card's number")?;
                properties.push((Property::CardNumber, number));
            }
            // An SSH key item is given the key that was typed in, if one was. Without one
            // the core makes it a new one.
            let ssh_key = match (kind, private_key_stdin) {
                (Kind::SshKey, true) => Some(nw_core::read_ssh_key(&terminal::all_of_stdin()?)?),
                (_, true) => return Err(invalid("only an SSH key item has a private key")),
                (_, false) => None,
            };
            let notes = if notes_stdin {
                Some(terminal::all_of_stdin()?)
            } else {
                notes
            };
            // Whether what was given fits the kind of item is the core's to say.
            let new = NewItem {
                notes,
                folder,
                favorite,
                fields: field_inputs(&fields, &hidden_fields)?,
                username,
                password,
                totp,
                reprompt: ask_again,
                uris: uris
                    .iter()
                    .map(|uri| UriInput::from(uri.as_str()))
                    .collect(),
                properties,
                ssh_key,
                ..NewItem::named(kind.into(), &name)
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::CreateItem(new.clone()))?;
            changed("Added", reply)
        }
        Command::Edit {
            item,
            name,
            username,
            no_username,
            password_stdin,
            generate,
            no_password,
            generator,
            totp,
            no_totp,
            notes,
            no_notes,
            parts,
            no_parts,
            number_stdin,
            ask_again,
            no_ask_again,
            add_uris,
            remove_uris,
            folder,
            no_folder,
            favorite,
            no_favorite,
            fields,
            hidden_fields,
            remove_fields,
            values_stdin,
        } => {
            // Either a new value or an instruction to clear it, or neither.
            let set_or_clear = |value: Option<String>, clear: bool| match (value, clear) {
                (Some(value), _) => Some(Some(value)),
                (None, true) => Some(None),
                (None, false) => None,
            };
            let given = if values_stdin {
                StdinValues::read()?
            } else {
                StdinValues::default()
            };
            let (parts, fields, hidden_fields) = given.added_to(parts, fields, hidden_fields);
            let totp = given.totp.or(totp);
            if given.password.is_some() && (generate || no_password) {
                return Err(invalid(
                    "a password was given and one is to be generated or removed",
                ));
            }
            let new_password = if password_stdin {
                Some(terminal::line_from_stdin()?)
            } else if generate {
                let mut client = agent::connect(&nw_agent::default_paths()?)?;
                Some(generator.generate(&settings_of_open_vault(&mut client, prompting)?)?)
            } else {
                given.password
            };

            let mut changes = Vec::new();
            changes.extend(name.map(Change::Name));
            changes.extend(set_or_clear(username, no_username).map(Change::Username));
            changes.extend(set_or_clear(new_password, no_password).map(Change::Password));
            changes.extend(set_or_clear(totp, no_totp).map(Change::Totp));
            changes.extend(set_or_clear(notes, no_notes).map(Change::Notes));
            for (property, value) in parts_named(&parts)? {
                changes.push(Change::Set(property, Some(value)));
            }
            for name in &no_parts {
                changes.push(Change::Set(part_named(name)?, None));
            }
            if number_stdin {
                let number = terminal::line_from_stdin_as("the card's number")?;
                changes.push(Change::Set(Property::CardNumber, Some(number)));
            }
            if ask_again || no_ask_again {
                changes.push(Change::Reprompt(ask_again));
            }
            changes.extend(remove_uris.into_iter().map(Change::RemoveUri));
            changes.extend(add_uris.into_iter().map(Change::AddUri));
            changes.extend(set_or_clear(folder, no_folder).map(Change::Folder));
            if favorite || no_favorite {
                changes.push(Change::Favorite(favorite));
            }
            changes.extend(remove_fields.into_iter().map(Change::RemoveField));
            changes.extend(
                field_inputs(&fields, &hidden_fields)?
                    .into_iter()
                    .map(Change::SetField),
            );
            if changes.is_empty() {
                return Err(invalid(
                    "nothing to change; see `edit --help` for what can be",
                ));
            }

            let query = ItemQuery {
                text: item,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::Edit {
                query: query.clone(),
                changes: changes.clone(),
            })?;
            changed("Changed", reply)
        }
        Command::Rm { item, permanent } => {
            let query = ItemQuery {
                text: item,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || {
                if permanent {
                    Request::Delete(query.clone())
                } else {
                    Request::Trash(query.clone())
                }
            })?;
            changed(
                if permanent {
                    "Deleted"
                } else {
                    "Moved to the trash:"
                },
                reply,
            )
        }
        Command::Restore { item } => {
            let query = ItemQuery {
                text: item,
                in_trash: true,
                ..ItemQuery::default()
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            let reply = call_unlocked(&mut client, prompting, || Request::Restore(query.clone()))?;
            changed("Restored", reply)
        }
        Command::Get {
            item,
            field,
            json,
            username,
            folder,
        } => {
            let query = ItemQuery {
                text: item,
                username,
                folder,
                in_trash: false,
            };
            let mut client = agent::connect(&nw_agent::default_paths()?)?;
            if json {
                let reply = call_unlocked(&mut client, prompting, || Request::Get(query.clone()))?;
                let item = reply.item()?;
                print_json(&item)?;
            } else {
                let field = field
                    .as_deref()
                    .map_or(FieldSelector::Password, FieldSelector::parse);
                let reply = call_unlocked(&mut client, prompting, || Request::GetField {
                    query: query.clone(),
                    field: field.clone(),
                })?;
                let value = reply.value()?;
                println!("{value}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn login(
    server: Option<String>,
    email: Option<String>,
    password_stdin: bool,
    code: Option<String>,
    method: Option<Method>,
    allow_unencrypted: bool,
    prompting: bool,
) -> Result<ExitCode, Problem> {
    // Standard input carries the password in this mode, so nothing else may be read from it,
    // and a missing answer cannot be asked for.
    let interactive = prompting && !password_stdin;
    let need = |what: &str, flag: &str| invalid(format!("{what} is needed; pass it with {flag}"));

    let server = match server {
        Some(server) => server,
        None if interactive => {
            let answer = terminal::ask(&format!("Server [{}]: ", ServerUrls::DEFAULT))?;
            if answer.is_empty() {
                ServerUrls::DEFAULT.to_owned()
            } else {
                answer
            }
        }
        None => ServerUrls::DEFAULT.to_owned(),
    };
    // Reject a bad address before asking for a password, and one that would send the login
    // across the network unencrypted unless that was asked for. The core refuses it too;
    // here it is said in the command line's own terms, and before anything is typed.
    if ServerUrls::from_base(&server)?.is_unencrypted() {
        if !allow_unencrypted {
            return Err(invalid(format!(
                "{server} is plain HTTP, so the login would cross the network unencrypted; \
                 use an https address, or pass --allow-unencrypted if this is meant"
            )));
        }
        eprintln!(
            "{NAME}: warning: {server} is plain HTTP, so the login will cross the network \
             unencrypted"
        );
    }
    let email = match email {
        Some(email) => email,
        None if interactive => terminal::ask("Email: ")?,
        None => return Err(need("the email address", "--email")),
    };
    let password = if password_stdin {
        terminal::line_from_stdin()?
    } else if prompting {
        terminal::password("Master password: ")?
    } else {
        return Err(need("the master password", "--password-stdin"));
    };

    let mut client = agent::connect(&nw_agent::default_paths()?)?;
    let mut request = LoginRequest {
        server: server.clone(),
        email: email.clone(),
        password: password.clone().into(),
        allow_unencrypted,
        two_factor: None,
        device_verification_code: None,
    };
    let mut code = code;
    loop {
        let failure = match call(&mut client, Request::Login(request.clone()))? {
            Reply::Status(current) => {
                tell_of_reset(&mut client, &current);
                println!(
                    "Logged in as {}. The vault is unlocked and has {} items.",
                    current.email.as_deref().unwrap_or(&email),
                    current.items.unwrap_or_default()
                );
                return Ok(ExitCode::SUCCESS);
            }
            Reply::Failure(failure) => failure,
            _ => return Err(unexpected()),
        };

        match failure.code {
            ErrorCode::TwoFactorRequired if request.two_factor.is_none() => {
                // Which of the account's methods a login can go on with, and what to say if
                // none can, is the core's.
                let offered = TwoFactorProvider::usable(&failure.two_factor_providers)?;
                let provider = choose_method(&offered, method, interactive && code.is_none())?;
                let answer = match code.take() {
                    Some(code) => code,
                    None => {
                        // The client asks for the email; servers no longer send it unprompted
                        // to clients as new as this one claims to be. Asking again would cancel
                        // a code already sent, which is why this is skipped when the caller
                        // brought one.
                        if provider == TwoFactorProvider::Email {
                            done(call(
                                &mut client,
                                Request::RequestEmailCode {
                                    server: server.clone(),
                                    email: email.clone(),
                                    password: password.clone().into(),
                                },
                            )?)?;
                        }
                        let (prompt, next_step) = match provider {
                            TwoFactorProvider::Email => (
                                "Code from the email you were just sent: ",
                                "a code has been emailed to you; run this again with --code",
                            ),
                            TwoFactorProvider::Yubikey => (
                                "Touch your YubiKey: ",
                                "run this again with --code and a one-time password from your \
                                 YubiKey",
                            ),
                            _ => (
                                "Code from your authenticator app: ",
                                "run this again with --code and the code from your \
                                 authenticator app",
                            ),
                        };
                        if !interactive {
                            return Err(Problem {
                                code: ErrorCode::TwoFactorRequired,
                                message: format!("two-step login is required; {next_step}"),
                                candidates: Vec::new(),
                            });
                        }
                        terminal::ask(prompt)?
                    }
                };
                request.two_factor = Some(TwoFactorAnswer {
                    provider,
                    code: answer,
                });
            }
            ErrorCode::DeviceVerificationRequired if request.device_verification_code.is_none() => {
                let answer = match code.take() {
                    Some(code) => code,
                    None if interactive => terminal::ask(
                        "This device is new to the server. Code from the email you were sent: ",
                    )?,
                    None => return Err(failure.into()),
                };
                request.device_verification_code = Some(answer);
            }
            _ => return Err(failure.into()),
        }
    }
}

/// Picks the two-step login method: the one asked for, the only one, or the user's choice.
fn choose_method(
    offered: &[TwoFactorProvider],
    wanted: Option<Method>,
    may_ask: bool,
) -> Result<TwoFactorProvider, Problem> {
    let name = |provider: &TwoFactorProvider| match provider {
        TwoFactorProvider::Email => "email",
        TwoFactorProvider::Yubikey => "yubikey",
        _ => "authenticator",
    };
    let Some(first) = offered.first().copied() else {
        return Err(internal("no two-step login method to choose".to_owned()));
    };
    if let Some(wanted) = wanted {
        let wanted = wanted.provider();
        if offered.contains(&wanted) {
            return Ok(wanted);
        }
        let names: Vec<&str> = offered.iter().map(name).collect();
        return Err(invalid(format!(
            "the account does not offer the two-step login method \"{}\"; it offers: {}",
            name(&wanted),
            names.join(", ")
        )));
    }
    if offered.len() == 1 || !may_ask {
        return Ok(first);
    }

    let mut prompt = String::from("Two-step login methods:\n");
    for (number, provider) in offered.iter().enumerate() {
        prompt.push_str(&format!("  {}. {}\n", number + 1, name(provider)));
    }
    prompt.push_str("Which one [1]: ");
    let answer = terminal::ask(&prompt)?;
    if answer.is_empty() {
        return Ok(first);
    }
    answer
        .parse::<usize>()
        .ok()
        .and_then(|number| offered.get(number.checked_sub(1)?).copied())
        .ok_or_else(|| invalid(format!("\"{answer}\" is not one of the listed methods")))
}

/// Sends a request that needs the vault unlocked. If it is locked and prompting is allowed,
/// asks for the master password and sends the request again.
fn call_unlocked(
    client: &mut Client,
    prompting: bool,
    request: impl Fn() -> Request,
) -> Result<Reply, Problem> {
    match call(client, request())? {
        Reply::Failure(failure) if failure.code == ErrorCode::Locked => {
            unlock_interactively(client, prompting)?;
            ok(call(client, request())?)
        }
        reply => ok(reply),
    }
}

/// Says, once, that the settings were reset, where the state after the vault was opened
/// says they were and nobody has been told. It is said here and now, so whatever else holds
/// the vault is told that it has been.
fn tell_of_reset(client: &mut Client, status: &nw_core::Status) {
    if status.settings_reset {
        eprintln!(
            "{NAME}: warning: the settings file was changed by another program. Settings are \
             kept only as {NAME} or an app made them with the vault open, so every setting \
             has been reset to its default. `{NAME} settings` lists them, and \
             `{NAME} settings set` changes one."
        );
        let _ = client.call(Request::SettingsResetTold);
    }
}

/// The settings as they are known to be: those of the open vault. A locked one is opened
/// first, by asking for the master password, as for anything else that needs it open.
fn settings_of_open_vault(client: &mut Client, prompting: bool) -> Result<Settings, Problem> {
    match status(call(client, Request::Status)?)?.state {
        nw_core::VaultState::Unlocked => {}
        nw_core::VaultState::LoggedOut => return Err(nw_core::Error::NotLoggedIn.into()),
        nw_core::VaultState::Locked => unlock_interactively(client, prompting)?,
    }
    Ok(*call(client, Request::Settings)?.settings()?)
}

/// The settings by name, each with what it is set to, as they are listed and named on the
/// command line. One that is made of several is listed by each of them, with a dot between.
fn listed_settings(settings: &Settings) -> Result<Vec<(String, String)>, Problem> {
    fn list(value: &serde_json::Value, under: &str, listed: &mut Vec<(String, String)>) {
        match value {
            serde_json::Value::Object(parts) => {
                for (name, part) in parts {
                    let name = if under.is_empty() {
                        name.clone()
                    } else {
                        format!("{under}.{name}")
                    };
                    list(part, &name, listed);
                }
            }
            serde_json::Value::String(text) => listed.push((under.to_owned(), text.clone())),
            other => listed.push((under.to_owned(), other.to_string())),
        }
    }
    let all = serde_json::to_value(settings)
        .map_err(|error| internal(format!("cannot list the settings: {error}")))?;
    let mut listed = Vec::new();
    list(&all, "", &mut listed);
    listed.sort();
    Ok(listed)
}

/// The settings with the one called `name` set to `value`, as it was typed. What a setting
/// can be set to is the core's to say: what was typed is only taken for a number, a yes or
/// no, or a word, whichever the setting is.
fn with_setting(settings: &Settings, name: &str, value: &str) -> Result<Settings, Problem> {
    let no_such = || {
        invalid(format!(
            "there is no setting called {name}; `{NAME} settings` lists them"
        ))
    };
    let mut all = serde_json::to_value(settings)
        .map_err(|error| internal(format!("cannot read the settings: {error}")))?;
    let mut place = &mut all;
    for part in name.split('.') {
        place = place
            .as_object_mut()
            .and_then(|parts| parts.get_mut(part))
            .ok_or_else(no_such)?;
    }
    *place = match place {
        serde_json::Value::Object(_) => return Err(no_such()),
        serde_json::Value::Bool(_) => match value {
            "true" | "yes" | "on" => true.into(),
            "false" | "no" | "off" => false.into(),
            _ => return Err(invalid(format!("{name} is set to true or false"))),
        },
        serde_json::Value::Number(_) => value
            .parse::<u64>()
            .map_err(|_| invalid(format!("{name} is set to a number")))?
            .into(),
        _ => value.into(),
    };
    serde_json::from_value(all)
        .map_err(|error| invalid(format!("{name} cannot be set to {value}: {error}")))
}

fn unlock_interactively(client: &mut Client, prompting: bool) -> Result<(), Problem> {
    if !prompting {
        return Err(nw_core::Error::Locked.into());
    }
    const ATTEMPTS: usize = 3;
    for attempt in 1..=ATTEMPTS {
        // With no terminal there is nobody to ask, which is the vault being locked and the
        // password not to be had: the same as when asking was ruled out, and said so that
        // whoever reads it knows where the master password does go. It does not go into
        // whatever this command reads from standard input.
        let password = terminal::password("Master password: ").map_err(|_| Problem {
            code: ErrorCode::Locked,
            message: format!(
                "the vault is locked, and there is no terminal to ask for the master password \
                 on; unlock it first, with `{NAME} unlock --password-stdin`"
            ),
            candidates: Vec::new(),
        })?;
        let password = password.into();
        match call(client, Request::Unlock { password })? {
            Reply::Failure(failure)
                if failure.code == ErrorCode::WrongPassword && attempt < ATTEMPTS =>
            {
                eprintln!("{NAME}: {}", failure.message);
            }
            reply => {
                let now = status(reply)?;
                tell_of_reset(client, &now);
                return Ok(());
            }
        }
    }
    unreachable!("the last attempt always returns")
}

fn call(client: &mut Client, request: Request) -> Result<Reply, Problem> {
    client
        .call(request)
        .map_err(|error| internal(format!("lost contact with the agent: {error}")))
}

/// Turns a failure reply into an error and passes every other reply through.
fn ok(reply: Reply) -> Result<Reply, Problem> {
    match reply {
        Reply::Failure(failure) => Err(failure.into()),
        reply => Ok(reply),
    }
}

fn done(reply: Reply) -> Result<(), Problem> {
    Ok(reply.done()?)
}

fn status(reply: Reply) -> Result<nw_core::Status, Problem> {
    Ok(reply.status()?)
}

/// Reports the item a change was made to.
fn changed(what: &str, reply: Reply) -> Result<ExitCode, Problem> {
    let item = reply.summary()?;
    println!("{what} {}", terminal::describe(&item));
    Ok(ExitCode::SUCCESS)
}

/// What kind of item `add` is to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Kind {
    Login,
    Card,
    Identity,
    Note,
    SshKey,
}

impl From<Kind> for ItemKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Login => ItemKind::Login,
            Kind::Card => ItemKind::Card,
            Kind::Identity => ItemKind::Identity,
            Kind::Note => ItemKind::SecureNote,
            Kind::SshKey => ItemKind::SshKey,
        }
    }
}

/// The part of a card or an identity that goes by this name. Which names there are, and that
/// a part is read back by the name it was set under, is the core's to say.
fn part_named(name: &str) -> Result<Property, Problem> {
    Property::named(name).ok_or_else(|| {
        let known: Vec<&str> = Property::ALL.iter().map(|part| part.name()).collect();
        invalid(format!(
            "\"{name}\" is not a part of a card or an identity; those are {}",
            known.join(", ")
        ))
    })
}

/// Turns `NAME=VALUE` arguments into parts of a card or an identity.
fn parts_named(arguments: &[String]) -> Result<Vec<(Property, String)>, Problem> {
    arguments
        .iter()
        .map(|argument| {
            let (name, value) = named_value(argument, "--set")?;
            Ok((part_named(name)?, value.to_owned()))
        })
        .collect()
}

/// Takes `NAME=VALUE` apart. What does not have that form is not repeated in what is said
/// about it: it may be a secret that was mistyped, and what is said ends up on a screen or
/// in a log.
fn named_value<'a>(argument: &'a str, option: &str) -> Result<(&'a str, &'a str), Problem> {
    argument
        .split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .ok_or_else(|| {
            invalid(format!(
                "what was given to {option} is not in the form NAME=VALUE"
            ))
        })
}

/// Values that were read from standard input, each under its name, so that none of them
/// was on the command line: see `--values-stdin`.
#[derive(Default)]
struct StdinValues {
    password: Option<String>,
    totp: Option<String>,
    parts: Vec<String>,
    fields: Vec<String>,
    hidden_fields: Vec<String>,
}

impl StdinValues {
    /// Reads standard input to its end: a `NAME=VALUE` to a line. A line with nothing on it
    /// is passed over.
    fn read() -> Result<Self, Problem> {
        let mut values = Self::default();
        for (number, line) in terminal::all_of_stdin()?.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .map(|(name, value)| (name.trim(), value))
                .filter(|(name, _)| !name.is_empty())
                .ok_or_else(|| {
                    invalid(format!(
                        "line {} of standard input is not in the form NAME=VALUE",
                        number + 1
                    ))
                })?;
            if name == "password" {
                values.password = Some(value.to_owned());
            } else if name == "totp" {
                values.totp = Some(value.to_owned());
            } else if let Some(field) = name.strip_prefix("hidden-field:") {
                values.hidden_fields.push(format!("{field}={value}"));
            } else if let Some(field) = name.strip_prefix("field:") {
                values.fields.push(format!("{field}={value}"));
            } else if Property::named(name).is_some() {
                values.parts.push(format!("{name}={value}"));
            } else {
                // Not a name of anything. What stands before the `=` is not said back, as
                // it would be for a name given as an argument: a line here may be a secret
                // that was meant for another line, and many a secret has an `=` in it.
                let parts: Vec<&str> = Property::ALL.iter().map(|part| part.name()).collect();
                return Err(invalid(format!(
                    "line {} of standard input names nothing that can be set; the names are \
                     password, totp, field:NAME, hidden-field:NAME, and the parts of a card or \
                     an identity, which are {}",
                    number + 1,
                    parts.join(", ")
                )));
            }
        }
        Ok(values)
    }

    /// What the options gave, with what standard input gave after it.
    fn added_to(
        &self,
        mut parts: Vec<String>,
        mut fields: Vec<String>,
        mut hidden_fields: Vec<String>,
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        parts.extend(self.parts.iter().cloned());
        fields.extend(self.fields.iter().cloned());
        hidden_fields.extend(self.hidden_fields.iter().cloned());
        (parts, fields, hidden_fields)
    }
}

/// Turns `NAME=VALUE` arguments into custom fields.
fn field_inputs(plain: &[String], hidden: &[String]) -> Result<Vec<FieldInput>, Problem> {
    let parse = |argument: &String, hidden: bool| {
        let option = if hidden { "--hidden-field" } else { "--field" };
        let (name, value) = named_value(argument, option)?;
        Ok(FieldInput {
            name: name.to_owned(),
            value: value.to_owned(),
            hidden: Some(hidden),
            ..FieldInput::default()
        })
    };
    plain
        .iter()
        .map(|argument| parse(argument, false))
        .chain(hidden.iter().map(|argument| parse(argument, true)))
        .collect()
}

fn unexpected() -> Problem {
    internal("the agent sent a reply that does not fit the request".to_owned())
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Problem> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| internal(format!("cannot encode the result: {error}")))?;
    println!("{text}");
    Ok(())
}
