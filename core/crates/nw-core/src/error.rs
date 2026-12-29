//! Core error types and stable error codes mapped by clients.

use serde::{Deserialize, Serialize};

use crate::model::{ItemSummary, TwoFactorProvider};

/// A result whose error is [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// All errors returned by the core.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No account is logged in on this machine.
    #[error("not logged in")]
    NotLoggedIn,

    /// The vault is locked and must be unlocked for this operation.
    #[error("vault is locked")]
    Locked,

    /// The server rejected the email and master password during login.
    #[error("incorrect email or master password")]
    InvalidCredentials,

    /// The master password failed to decrypt the locally stored user key.
    #[error("incorrect master password")]
    WrongPassword,

    /// The server requires a two-step login code. Contains the providers enabled on the account.
    #[error("two-step login is required")]
    TwoFactorRequired(Vec<TwoFactorProvider>),

    /// The server requires an emailed one-time code to verify this new device.
    #[error("new device verification is required")]
    DeviceVerificationRequired,

    /// The server rejected the two-step login code or new-device verification code, along with
    /// the server's message.
    #[error("invalid verification code: {0}")]
    InvalidCode(String),

    /// The server invalidated the session, so the local vault copy was removed.
    #[error("session expired; please log in again")]
    SessionExpired,

    /// The item requires master password reprompt, and no password was provided.
    #[error("this item requires your master password")]
    PasswordRequired,

    /// No item matches the query.
    #[error("no item matches \"{0}\"")]
    NotFound(String),

    /// Multiple items match the query. Candidates are included so clients can display them.
    #[error("{} items match \"{query}\"", candidates.len())]
    Ambiguous {
        /// The search query.
        query: String,
        /// The matching items.
        candidates: Vec<ItemSummary>,
    },

    /// Multiple Sends share the requested name. Their IDs are included to disambiguate them.
    #[error(
        "{} Sends are named \"{query}\"; specify one by ID: {}",
        ids.len(),
        ids.join(", ")
    )]
    AmbiguousSend {
        /// The requested Send name.
        query: String,
        /// The IDs of the matching Sends.
        ids: Vec<String>,
    },

    /// The item exists but does not contain the requested field.
    #[error("item has no {0}")]
    NoSuchField(String),

    /// The request failed because the server could not be reached.
    #[error("could not reach the server: {0}")]
    Network(String),

    /// The request failed because the proxy in the system's settings could not be used: it could
    /// not be reached, or it refused, as one does that wants a user name and password.
    #[error("could not connect through the system's proxy: {0}")]
    SystemProxy(String),

    /// The request failed because the proxy entered in NativeWarden could not be used.
    #[error("could not connect through the proxy set in NativeWarden: {0}")]
    ManualProxy(String),

    /// The server responded with an error.
    #[error("server returned an error: {0}")]
    Server(String),

    /// The account or data uses a feature this client does not support yet.
    #[error("not supported: {0}")]
    Unsupported(String),

    /// The caller provided invalid input.
    #[error("{0}")]
    InvalidInput(String),

    /// Decryption or key derivation failed.
    #[error("cryptography failed: {0}")]
    Crypto(String),

    /// Reading or writing local files failed.
    #[error("local storage failed: {0}")]
    Storage(String),
}

/// A stable, serializable code for each [`Error`] category.
///
/// Clients branch on this rather than on message text: the CLI maps it to exit codes, and the
/// agent protocol sends it over IPC.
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
    /// See [`Error::SystemProxy`].
    SystemProxy,
    /// See [`Error::ManualProxy`].
    ManualProxy,
    /// See [`Error::Server`].
    Server,
    /// See [`Error::Unsupported`].
    Unsupported,
    /// See [`Error::InvalidInput`].
    InvalidInput,
    /// Internal failure in the client or environment rather than in the caller's request.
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
            Error::SystemProxy(_) => ErrorCode::SystemProxy,
            Error::ManualProxy(_) => ErrorCode::ManualProxy,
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
