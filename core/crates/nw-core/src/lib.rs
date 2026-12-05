//! The nativewarden core: everything that is not platform mechanism.
//!
//! Protocol, vault model, sync, storage and session state all live here, behind an ordinary Rust
//! API whose entry point is [`Core`]. This crate knows nothing about the C ABI (`nw-ffi`) or the
//! local agent protocol (`nw-agent`); both are thin layers over it.
//!
//! The module layout mirrors the layers:
//!
//! - `api`: the HTTP requests, and `push`: hearing from the server that something changed.
//! - `crypto`: which key an item is under, on top of the cryptography in `nw-crypto`.
//! - `model`: the vault's wire format, the decrypted views, and item lookup.
//! - `store`: the files on disk, and `paths`: where they are.
//! - `write`: building the requests that change the vault.
//! - `send`: Sends, which are shared by a link and are not part of the vault.
//! - `totp`: verification codes, and `generator`: passwords.
//! - `autofill`: which logins are for a page or an app.
//! - `icons`: the icons of the websites that logins are for.
//! - `session`: the state machine that ties them together, in a module for each thing it
//!   does: logging in, unlocking, locking, syncing, reading items, changing them, attached
//!   files, Sends, filling in, and the SSH agent's part.
//! - `housekeeping`: what happens without anyone asking, such as locking an unused vault.
//! - `ssh_agent`: the messages `ssh` and `git` exchange with an agent, which the session
//!   answers from the vault's SSH keys.
//! - `app`: the presentation layer a graphical shell draws from: the view, the item being
//!   looked at, the draft and its editor, what can be done, and the settings.
//! - `error`: the one error type, and the stable codes shells go by.

#![warn(missing_docs)]
// Nothing here needs it, and nothing here is to start needing it unnoticed.
#![forbid(unsafe_code)]

mod api;
mod app;
mod autofill;
mod autotype;
mod browser;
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
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
mod totp;
mod write;

pub use api::ServerUrls;
pub use app::{
    AccountView, Activity, App, Challenge, CodeUse, Command, Commands, Confirm, Confirmation,
    Control, Detail, DetailField, DeviceAnswer, Draft, DraftField, DraftGroup, DraftPart, Editing,
    Emptiness, FieldGroup, FieldRole, LoginForm, Makes, Notice, OfferedCode, PasswordAsk, Place,
    PlaceSection, Problem, Row, Scope, Screen, Setting, SettingKind, SshHostSetup, SshQuestion,
    SshSetup, StatusLine, TotpCode, Typing, TypingStage, ValueKind, View, Wanted, item_kinds,
    linked_role,
};
pub use autofill::{FillCandidate, FillCredential, FillIdentity, FillTarget, FillWanted};
pub use autotype::{Shortcut, TypeCaution, TypeTarget, TypedField, TypedFieldKind, is_browser};
pub use browser::{
    BROWSER_HOST, BrowserKind, CHROMIUM_EXTENSIONS, CalledBy, FIREFOX_EXTENSIONS, PageField,
    PageFill, PageLogin, PageLogins, ScreenBox, browser_caller, browser_manifest,
    looks_like_a_browser,
};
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
pub use paths::{DATA_DIR_VARIABLE, OPENSSH_PIPE, Paths, create_private_dir, home_dir};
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
