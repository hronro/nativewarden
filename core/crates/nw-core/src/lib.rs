//! The nativewarden core: everything that is not platform mechanism.
//!
//! Protocol, vault model, sync, storage and session state all live here, behind an ordinary Rust
//! API whose entry point is [`Core`]. This crate knows nothing about the C ABI (`nw-ffi`) or the
//! local agent protocol (`nw-agent`); both are thin layers over it.
//!
//! The module layout mirrors the layers:
//!
//! - `api`: the HTTP requests.
//! - `crypto`: which key an item is under, on top of the cryptography in `nw-crypto`.
//! - `model`: the vault's wire format, the decrypted views, and item lookup.
//! - `store`: the files on disk.
//! - `write`: building the requests that change the vault.
//! - `send`: Sends, which are shared by a link and are not part of the vault.
//! - `session`: the state machine that ties them together.
//! - `ssh_agent`: the messages `ssh` and `git` exchange with an agent, which the session
//!   answers from the vault's SSH keys.
//! - `app`: the presentation layer a graphical shell draws from.

#![warn(missing_docs)]
// Nothing here needs it, and nothing here is to start needing it unnoticed.
#![forbid(unsafe_code)]

mod api;
mod app;
mod autofill;
mod crypto;
mod error;
mod generator;
mod housekeeping;
mod icons;
mod model;
mod paths;
mod push;
mod send;
mod session;
pub mod ssh_agent;
mod store;
mod totp;
mod write;

pub use api::ServerUrls;
pub use app::{
    AccountView, Activity, App, Challenge, Command, Commands, Control, Detail, DetailField,
    DeviceAnswer, Draft, DraftField, DraftGroup, DraftPart, Editing, FieldGroup, FieldRole,
    PasswordAsk, Place, PlaceSection, Problem, Row, Scope, Screen, Setting, SettingKind,
    SshHostSetup, SshQuestion, SshSetup, StatusLine, TotpCode, ValueKind, View, Wanted, item_kinds,
    linked_role,
};
pub use autofill::{FillCandidate, FillCredential, FillIdentity, FillTarget};
pub use crypto::{generate_ssh_key, read_ssh_key};
pub use error::{Error, ErrorCode, Result};
pub use generator::{
    CharacterKind, PasswordOptions, PasswordWishes, character_kind, generate_password,
    symbols as generator_symbols,
};
pub use housekeeping::keep_house;
pub use icons::Icon;
pub use model::{
    AttachmentView, CardView, CollectionView, FieldKind, FieldSelector, FieldView, IdentityView,
    Item, ItemKind, ItemQuery, ItemSummary, LoginView, PastPasswordView, SshKeyView,
    TwoFactorAnswer, TwoFactorProvider, UriMatch,
};
pub use paths::{DATA_DIR_VARIABLE, OPENSSH_PIPE, Paths, create_private_dir};
pub use send::{
    DEFAULT_SEND_LIFETIME_SECS, MAX_SEND_FILE_BYTES, MAX_SEND_LIFETIME_SECS, NewSend, SendChange,
    SendContent, SendKind, SendView, check_send_times,
};
pub use session::{
    Core, LoginRequest, MAX_ATTACHMENT_BYTES, SavedAttachment, SshAgentStatus, SshIdentity,
    SshPeer, SshRequest, Status, VaultState, save_name,
};
pub use ssh_agent::SshUse;
pub use store::{Settings, SshAsk};
pub use totp::grouped as grouped_code;
pub use write::{Change, FieldInput, NewItem, NewLogin, Property, SshKeyInput, UriInput};

/// Version of the core, shared by every shell.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
