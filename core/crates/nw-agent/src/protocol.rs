//! The wire protocol between a client and the agent.
//!
//! It is newline-delimited JSON over a local socket. When a client connects, the agent sends one
//! [`Greeting`] line. After that the client sends [`Envelope`] lines and the agent answers each
//! with one [`Reply`] line, in order. A connection can carry any number of requests.
//!
//! The greeting comes first and never changes shape, so a client can always tell which agent it
//! reached, even one too old or too new to understand its requests.

use nw_core::{
    CalledBy, Change, Error, ErrorCode, FieldSelector, FillCandidate, FillCredential, FillTarget,
    FillWanted, Item, ItemQuery, ItemSummary, LoginRequest, NewItem, NewSend, PageField, PageFill,
    PageLogins, SavedAttachment, SendChange, SendView, Settings, SshAgentStatus, SshAsk, Status,
    TwoFactorProvider,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The version of the request and reply format. An agent refuses envelopes with another number.
///
/// It is 1 until a first version of nativewarden has been brought out, whatever changes
/// in the format before that: there is no agent or client from before to tell apart.
/// From then on it goes up with every change that one of them would misread.
pub const PROTOCOL: u32 = 1;

/// The first line an agent sends on every connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Greeting {
    /// The agent's version of nativewarden.
    pub version: String,
    /// The [`PROTOCOL`] the agent speaks.
    pub protocol: u32,
    /// The agent's process id, so that a client that cannot talk to it can still stop it.
    pub pid: u32,
    /// Whether the agent is in an app, which is the agent among other things. Such a
    /// process is not ended to stop the agent: the app would go with it, and whatever was
    /// being typed into it. An agent from before this was said says nothing, which reads
    /// as no.
    #[serde(default)]
    pub in_app: bool,
}

/// One request, wrapped with the protocol version the client speaks.
#[derive(Serialize, Deserialize)]
pub struct Envelope {
    /// The client's [`PROTOCOL`].
    pub protocol: u32,
    /// The request itself.
    pub request: Request,
}

/// What a client can ask the agent to do. Each maps onto one call of the core.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Request {
    /// Report the current state.
    Status,
    /// Log in. Answered with [`Reply::Status`], or a failure that says which code is needed.
    Login(LoginRequest),
    /// Ask the server to email a two-step login code.
    RequestEmailCode {
        /// The server's address.
        server: String,
        /// The account's email address.
        email: String,
        /// The master password.
        password: Zeroizing<String>,
    },
    /// Unlock the vault with the master password.
    Unlock {
        /// The master password.
        password: Zeroizing<String>,
    },
    /// Forget the keys.
    Lock,
    /// Download the vault again.
    Sync,
    /// List the outline of the items: see `Core::list_matching`.
    List {
        /// Whether what is in the trash is listed as well.
        #[serde(default)]
        trash: bool,
        /// List only the logins that would be offered to fill in at this address.
        #[serde(default)]
        address: Option<String>,
    },
    /// Fetch one whole item.
    Get(ItemQuery),
    /// Fetch one value of one item.
    GetField {
        /// Which item.
        query: ItemQuery,
        /// Which value.
        field: FieldSelector,
    },
    /// Create an item of any kind in the user's own vault.
    CreateItem(NewItem),
    /// Change an item.
    Edit {
        /// Which item.
        query: ItemQuery,
        /// What to change, in order.
        changes: Vec<Change>,
    },
    /// Move an item to the trash.
    Trash(ItemQuery),
    /// Take an item back out of the trash.
    Restore(ItemQuery),
    /// Delete an item for good.
    Delete(ItemQuery),
    /// Download one of an item's attachments, decrypt it and write it to a file. The agent
    /// does the writing, so the file's contents never travel over this connection.
    SaveAttachment {
        /// Which item.
        query: ItemQuery,
        /// The attachment's file name or id.
        attachment: String,
        /// An absolute path: the file to write, or a directory to write it into.
        destination: String,
        /// Replace a file that is already there.
        overwrite: bool,
    },
    /// Attach a file to an item. The agent reads and encrypts the file, so its contents never
    /// travel over this connection. Answered with the item's outline.
    Attach {
        /// Which item.
        query: ItemQuery,
        /// The file's full path.
        path: String,
    },
    /// Take an attachment off an item, for good. Answered with the item's outline.
    RemoveAttachment {
        /// Which item.
        query: ItemQuery,
        /// The attachment's file name or id.
        attachment: String,
    },
    /// List the account's Sends.
    Sends,
    /// Fetch one Send, by its id or its name.
    GetSend(String),
    /// Fetch the link a Send is shared by.
    SendLink(String),
    /// Create a Send. A file is read by the agent, from the path in the request, so its
    /// contents never travel over this connection.
    CreateSend(NewSend),
    /// Change a Send.
    EditSend {
        /// Which Send, by its id or its name.
        send: String,
        /// What to change, in order.
        changes: Vec<SendChange>,
    },
    /// Take the password off a Send.
    RemoveSendPassword(String),
    /// Delete a Send.
    DeleteSend(String),
    /// Say how the SSH agent stands, after turning it on or off or changing when it asks,
    /// for whichever of the two is given.
    SshAgent {
        /// Whether it is to be on.
        enabled: Option<bool>,
        /// When it is to ask before it uses a key.
        ask: Option<SshAsk>,
    },
    /// The settings as whoever holds the vault has them: held against their file's
    /// signature once the vault has been open, and before that as they start out, but for
    /// the two that something has to go by sooner. Answered with [`Reply::Settings`].
    Settings,
    /// Change the settings to these, which takes the vault being open. Answered with
    /// [`Reply::Settings`], which is how they stand afterwards.
    SetSettings(Box<Settings>),
    /// Say that the person has been told that the settings were reset: see
    /// `Status::settings_reset`.
    SettingsResetTold,
    /// The logins to offer to whatever asks for one: those for any of `targets`, or, with
    /// `search`, those anywhere in the vault that it finds. Answered with
    /// [`Reply::Candidates`].
    FillCandidates {
        /// What asks: a page's address, or the domains an app belongs to.
        targets: Vec<FillTarget>,
        /// What is looked for, if anything.
        #[serde(default)]
        search: String,
    },
    /// One login, to be filled in. Answered with [`Reply::Credential`].
    FillCredential {
        /// The item's id, as a candidate has it.
        id: String,
        /// The master password, for an item that asks for it again.
        #[serde(default)]
        password: Option<Zeroizing<String>>,
        /// What the login is filled in for, where what asks says so: its username and
        /// password, or its code. Whoever holds the vault then offers the code of a login
        /// that was filled in without it to the person at the machine, and offers it no
        /// longer once it went where it was asked for. See `Core::note_filled`.
        #[serde(default)]
        wanted: Option<FillWanted>,
    },
    /// The logins a browser's extension is told of at a page that a browser shows: those
    /// for the page's address, or, with `search`, those anywhere in the vault that it
    /// finds, each said to be for the page or not. Answered with [`Reply::PageLogins`],
    /// and not at all unless the settings say that browsers are answered. See
    /// `Core::browser_logins`.
    BrowserLogins {
        /// The page's address, as the browser says it.
        page: String,
        /// What is looked for, if anything.
        #[serde(default)]
        search: String,
        /// What called the extension: the browser's own button or keys, or something
        /// inside the page. Nothing is filled in at once for what a page can bring about,
        /// and that is what saying nothing is taken for.
        #[serde(default)]
        called: CalledBy,
        /// Whether the page was filled in at once before, and the extension is called
        /// there again for another login to be chosen.
        #[serde(default)]
        filled_before: bool,
    },
    /// What the browser's extension puts into a page for the login that was chosen there.
    /// Answered with [`Reply::PageFills`]: which of the page's fields get what. A login
    /// that is not for that page is given only with `elsewhere`. See `Core::browser_fill`.
    BrowserFill {
        /// The item's id, as a login the extension was told of has it.
        id: String,
        /// The page's address, as the browser says it.
        page: String,
        /// What the page has to type into, as the extension found it.
        fields: Vec<PageField>,
        /// Whether the person was shown that the login is not for this page, and chose
        /// it all the same.
        #[serde(default)]
        elsewhere: bool,
    },
    /// Say how things stand between browsers and this program, after turning the
    /// answering of browsers on or off if that is given. Answered with [`Reply::Browser`].
    /// Browsers are told where the command line is, or what they were told is taken back,
    /// before the answer is given.
    Browser {
        /// Whether browsers are to be answered.
        enabled: Option<bool>,
    },
    /// Ask whoever holds the vault to unlock it with the device: with a fingerprint, for
    /// one. Answered at once with [`Reply::Status`], which says how the vault stands now
    /// and not what will come of the asking. See `Core::ask_device_unlock`.
    AskDeviceUnlock,
    /// Log out and remove the account's local data.
    Logout,
    /// Shut the agent down.
    Stop,
}

impl Request {
    /// Whether this is something that fills logins in may ask: how the vault stands, to
    /// have it unlocked, with the master password or by the device, which logins there are
    /// to offer, and the one that was chosen.
    /// That is all the socket for filling in answers. See [`crate::serve_fills`].
    pub fn is_for_filling(&self) -> bool {
        matches!(
            self,
            Request::Status
                | Request::Unlock { .. }
                | Request::AskDeviceUnlock
                | Request::FillCandidates { .. }
                | Request::FillCredential { .. }
        )
    }

    /// Whether this is something that only what fills logins in may ask, on the socket
    /// that is listened on for it. To have the vault unlocked by the device is: it puts a
    /// question to the person at the machine, in the host's own name, and a yes opens the
    /// vault to everything that can reach the agent. On that socket a host can tell who is
    /// asking. On the agent's own, where the command line asks, it cannot.
    pub fn is_for_filling_only(&self) -> bool {
        matches!(self, Request::AskDeviceUnlock)
    }
}

/// The agent's answer to one request.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Reply {
    /// The request succeeded and has nothing to return.
    Done,
    /// The state after the request.
    Status(Status),
    /// The outline of every item.
    Items(Vec<ItemSummary>),
    /// One decrypted item.
    Item(Box<Item>),
    /// One value of one item.
    Value(String),
    /// The outline of the item a change was made to.
    Summary(ItemSummary),
    /// Where an attachment was saved.
    Saved(SavedAttachment),
    /// The account's Sends.
    Sends(Vec<SendView>),
    /// One Send: the one asked for, or the one a change was made to.
    Send(Box<SendView>),
    /// How the SSH agent stands.
    SshAgent(SshAgentStatus),
    /// The settings.
    Settings(Box<Settings>),
    /// The logins to offer.
    Candidates(Vec<FillCandidate>),
    /// The login to fill in.
    Credential(FillCredential),
    /// The logins a browser's extension is told of, and which of them, if any, is to be
    /// filled in at once.
    PageLogins(PageLogins),
    /// What goes into which field of a page.
    PageFills(Vec<PageFill>),
    /// How things stand between browsers and this program.
    Browser(BrowserStatus),
    /// The request failed.
    Failure(Failure),
}

/// Why a reply was not what whoever asked took it for.
#[derive(Clone, Debug)]
pub enum NotThat {
    /// The request failed, and this is why.
    Failed(Failure),
    /// The reply is of a kind the request does not have: the agent and its client do not
    /// agree about the protocol.
    Unexpected,
}

/// Gives [`Reply`] a way of being taken for each thing it can carry, so that whoever asked
/// says once what the answer should be and gets that, or why not.
macro_rules! takers {
    ($($(#[$doc:meta])* $name:ident => $variant:ident($carried:ty)),* $(,)?) => {
        impl Reply {
            $(
                $(#[$doc])*
                pub fn $name(self) -> Result<$carried, NotThat> {
                    match self {
                        Reply::$variant(carried) => Ok(carried),
                        Reply::Failure(failure) => Err(NotThat::Failed(failure)),
                        _ => Err(NotThat::Unexpected),
                    }
                }
            )*
        }
    };
}

takers! {
    /// The state after the request.
    status => Status(Status),
    /// The outline of the items asked about.
    items => Items(Vec<ItemSummary>),
    /// One decrypted item.
    item => Item(Box<Item>),
    /// One value of one item.
    value => Value(String),
    /// The outline of the item a change was made to.
    summary => Summary(ItemSummary),
    /// Where an attachment was saved.
    saved => Saved(SavedAttachment),
    /// The account's Sends.
    sends => Sends(Vec<SendView>),
    /// One Send.
    send => Send(Box<SendView>),
    /// How the SSH agent stands.
    ssh_agent => SshAgent(SshAgentStatus),
    /// The settings.
    settings => Settings(Box<Settings>),
    /// The logins to offer.
    candidates => Candidates(Vec<FillCandidate>),
    /// The login to fill in.
    credential => Credential(FillCredential),
    /// The logins a browser's extension is told of.
    page_logins => PageLogins(PageLogins),
    /// What goes into which field of a page.
    page_fills => PageFills(Vec<PageFill>),
    /// How things stand between browsers and this program.
    browser => Browser(BrowserStatus),
}

impl Reply {
    /// Nothing, for a request that has nothing to return: or why it failed.
    pub fn done(self) -> Result<(), NotThat> {
        match self {
            Reply::Failure(failure) => Err(NotThat::Failed(failure)),
            _ => Ok(()),
        }
    }
}

/// How things stand between browsers and this program: see `nw_core::browser`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserStatus {
    /// Whether the settings say that browsers are answered.
    pub enabled: bool,
    /// Whether whoever holds the vault holds the one a browser's extension reaches: the
    /// files the command line finds when a browser starts it. Nobody who holds another
    /// profile tells a browser anything.
    pub reachable: bool,
    /// The command line that browsers are told of, where there is one.
    pub program: Option<String>,
    /// The browsers that have been told where it is, by name.
    pub told: Vec<String>,
}

/// Why a request failed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failure {
    /// The kind of failure, for the client to branch on.
    pub code: ErrorCode,
    /// A sentence for the user.
    pub message: String,
    /// For [`ErrorCode::TwoFactorRequired`]: the providers the account has enabled.
    #[serde(default)]
    pub two_factor_providers: Vec<TwoFactorProvider>,
    /// For [`ErrorCode::Ambiguous`]: the items that matched.
    #[serde(default)]
    pub candidates: Vec<ItemSummary>,
}

impl Failure {
    /// A failure that is not one of the core's.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            two_factor_providers: Vec::new(),
            candidates: Vec::new(),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let mut failure = Failure::new(error.code(), error.to_string());
        match error {
            Error::TwoFactorRequired(providers) => failure.two_factor_providers = providers,
            Error::Ambiguous { candidates, .. } => failure.candidates = candidates,
            _ => {}
        }
        failure
    }
}

impl From<Failure> for Reply {
    fn from(failure: Failure) -> Self {
        Reply::Failure(failure)
    }
}
