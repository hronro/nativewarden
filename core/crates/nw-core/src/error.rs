//! The error type of the core, and the stable codes that shells map to their own conventions.

use serde::{Deserialize, Serialize};

use crate::model::{ItemSummary, TwoFactorProvider};

/// A result whose error is [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong in the core.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No account is logged in on this machine.
    #[error("not logged in")]
    NotLoggedIn,

    /// The vault is locked and the operation needs it unlocked.
    #[error("the vault is locked")]
    Locked,

    /// The server rejected the email and master password at login.
    #[error("the email or master password is incorrect")]
    InvalidCredentials,

    /// The master password did not unlock the locally stored key.
    #[error("the master password is incorrect")]
    WrongPassword,

    /// The server wants a two-step login code. The providers are the ones enabled on the account.
    #[error("two-step login is required")]
    TwoFactorRequired(Vec<TwoFactorProvider>),

    /// The server wants the one-time code it emailed because this device is new to it.
    #[error("the server wants to verify this new device")]
    DeviceVerificationRequired,

    /// The server did not accept the two-step login code, or the code it emailed to verify
    /// this device. What it said about that comes along.
    #[error("the code was not accepted: {0}")]
    InvalidCode(String),

    /// The server no longer accepts our session, so the local copy of the vault was removed.
    #[error("the server ended the session; log in again")]
    SessionExpired,

    /// The item asks for the master password again before it gives anything, and none was
    /// given.
    #[error("this item asks for the master password again")]
    PasswordRequired,

    /// No item matches the query.
    #[error("no item matches \"{0}\"")]
    NotFound(String),

    /// More than one item matches the query. The candidates are included so a shell can show them.
    #[error("{} items match \"{query}\"", candidates.len())]
    Ambiguous {
        /// The text that was searched for.
        query: String,
        /// The items that matched.
        candidates: Vec<ItemSummary>,
    },

    /// More than one Send goes by the name that was asked for. Their ids tell them apart.
    #[error(
        "{} Sends are named \"{query}\"; say which by its id: {}",
        ids.len(),
        ids.join(", ")
    )]
    AmbiguousSend {
        /// The name that was asked for.
        query: String,
        /// The ids of the Sends that have it.
        ids: Vec<String>,
    },

    /// The item exists but does not have the requested field.
    #[error("the item has no {0}")]
    NoSuchField(String),

    /// The request could not be completed because the server could not be reached.
    #[error("could not reach the server: {0}")]
    Network(String),

    /// The server answered with an error.
    #[error("the server returned an error: {0}")]
    Server(String),

    /// The account or the data uses something this client does not support yet.
    #[error("not supported: {0}")]
    Unsupported(String),

    /// The caller passed something that makes no sense.
    #[error("{0}")]
    InvalidInput(String),

    /// Data could not be decrypted or a key could not be derived.
    #[error("cryptography failed: {0}")]
    Crypto(String),

    /// Reading or writing local state failed.
    #[error("local storage failed: {0}")]
    Storage(String),
}

/// A stable, serialisable name for each kind of [`Error`].
///
/// Shells branch on this rather than on message text: the CLI turns it into an exit code, and the
/// agent protocol carries it across the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// See [`Error::NotLoggedIn`].
    NotLoggedIn,
    /// See [`Error::Locked`].
    Locked,
    /// See [`Error::InvalidCredentials`].
    InvalidCredentials,
    /// See [`Error::WrongPassword`].
    WrongPassword,
    /// See [`Error::TwoFactorRequired`].
    TwoFactorRequired,
    /// See [`Error::DeviceVerificationRequired`].
    DeviceVerificationRequired,
    /// See [`Error::InvalidCode`].
    InvalidCode,
    /// See [`Error::SessionExpired`].
    SessionExpired,
    /// See [`Error::PasswordRequired`].
    PasswordRequired,
    /// See [`Error::NotFound`].
    NotFound,
    /// See [`Error::Ambiguous`].
    Ambiguous,
    /// See [`Error::NoSuchField`].
    NoSuchField,
    /// See [`Error::Network`].
    Network,
    /// See [`Error::Server`].
    Server,
    /// See [`Error::Unsupported`].
    Unsupported,
    /// See [`Error::InvalidInput`].
    InvalidInput,
    /// Anything that is a fault in this program or its environment rather than in the request.
    Internal,
}

impl Error {
    /// The stable code for this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Error::NotLoggedIn => ErrorCode::NotLoggedIn,
            Error::Locked => ErrorCode::Locked,
            Error::PasswordRequired => ErrorCode::PasswordRequired,
            Error::InvalidCredentials => ErrorCode::InvalidCredentials,
            Error::WrongPassword => ErrorCode::WrongPassword,
            Error::TwoFactorRequired(_) => ErrorCode::TwoFactorRequired,
            Error::DeviceVerificationRequired => ErrorCode::DeviceVerificationRequired,
            Error::InvalidCode(_) => ErrorCode::InvalidCode,
            Error::SessionExpired => ErrorCode::SessionExpired,
            Error::NotFound(_) => ErrorCode::NotFound,
            Error::Ambiguous { .. } | Error::AmbiguousSend { .. } => ErrorCode::Ambiguous,
            Error::NoSuchField(_) => ErrorCode::NoSuchField,
            Error::Network(_) => ErrorCode::Network,
            Error::Server(_) => ErrorCode::Server,
            Error::Unsupported(_) => ErrorCode::Unsupported,
            Error::InvalidInput(_) => ErrorCode::InvalidInput,
            Error::Crypto(_) | Error::Storage(_) => ErrorCode::Internal,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Storage(error.to_string())
    }
}
