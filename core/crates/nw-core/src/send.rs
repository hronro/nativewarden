//! Bitwarden Sends: end-to-end encrypted text or files shared via a link.
//!
//! Sends live outside the vault and use their own per-Send random secret embedded in the link
//! fragment (`#...`, never sent to the server), so recipients do not need a Bitwarden account.
//! A copy of that secret is stored on the server encrypted with the owner's user key so the
//! owner's clients can view, edit, and reconstruct the share link.
//!
//! This module defines the wire format, decrypted views, and request builders; network operations
//! live in `session`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    api::ServerUrls,
    crypto::{KeyRing, SendCrypto},
    error::{Error, Result},
    model::null_as_default,
    store::{iso_timestamp, unix_seconds},
};

/// Maximum Send deletion lifetime in seconds (31 days), enforced by servers.
pub const MAX_SEND_LIFETIME_SECS: u64 = 31 * 24 * 60 * 60;

/// Default Send deletion lifetime in seconds (7 days).
pub const DEFAULT_SEND_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum file size for a file Send in bytes (500 MiB, matching hosted Bitwarden's limit).
pub const MAX_SEND_FILE_BYTES: u64 = 500 * 1024 * 1024;

/// Wire-protocol enum values for Send content types and access protection modes.
mod wire {
    pub const TEXT: u64 = 0;
    pub const FILE: u64 = 1;
    pub const AUTH_EMAIL: u64 = 0;
    pub const AUTH_PASSWORD: u64 = 1;
    pub const AUTH_NONE: u64 = 2;
}

/// Server-managed fields stripped before sending an update request.
/// `password` must be stripped because the server returns its own hash rather than the client's
/// password proof—sending it back would overwrite the password with the hash.
const NOT_PART_OF_AN_UPDATE: &[&str] = &[
    "id",
    "accessId",
    "accessCount",
    "revisionDate",
    "object",
    "password",
];

// ---------------------------------------------------------------------------------------------
// Wire format: a Send as a sync response describes it. Text fields are still encrypted here.
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SendRecord {
    pub id: String,
    access_id: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "null_as_default")]
    kind: u64,
    name: Option<String>,
    notes: Option<String>,
    /// The Send's secret, encrypted with the user key.
    key: Option<String>,
    text: Option<TextPart>,
    file: Option<FilePart>,
    max_access_count: Option<u64>,
    #[serde(default, deserialize_with = "null_as_default")]
    access_count: u64,
    /// Server-stored password hash (only its presence is meaningful).
    password: Option<String>,
    /// Comma-separated recipient email allowlist, if restricted.
    emails: Option<String>,
    auth_type: Option<u64>,
    #[serde(default, deserialize_with = "null_as_default")]
    disabled: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    hide_email: bool,
    revision_date: Option<String>,
    expiration_date: Option<String>,
    deletion_date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TextPart {
    text: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    hidden: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FilePart {
    file_name: Option<String>,
    /// Encrypted file size in bytes (sent as either a string or number).
    size: Option<Value>,
}

// ---------------------------------------------------------------------------------------------
// Views exposed to clients.
// ---------------------------------------------------------------------------------------------

/// Type of content stored in a Send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendKind {
    /// Text Send.
    Text,
    /// File Send.
    File,
    /// Unrecognized Send type (can still be listed and deleted).
    Other,
}

/// Decrypted Send returned to clients. Intentionally omits `Debug` because it holds shared
/// secrets. Use [`crate::Core::send_link`] to construct the shareable URL.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendView {
    /// Server-assigned Send ID.
    pub id: String,
    /// Public access ID used in the share link.
    pub access_id: String,
    /// Send name (visible only to the owner).
    pub name: String,
    /// Content type.
    #[serde(rename = "type")]
    pub kind: SendKind,
    /// Private owner notes (not shared with recipients).
    pub notes: Option<String>,
    /// Shared text body (for text Sends).
    pub text: Option<String>,
    /// Whether the shared text is hidden by default until the recipient clicks to reveal it.
    pub text_hidden: bool,
    /// Original filename (for file Sends).
    pub file_name: Option<String>,
    /// Encrypted file size in bytes, if provided by the server.
    pub file_size: Option<u64>,
    /// Number of times this Send has been accessed.
    pub access_count: u64,
    /// Maximum access count allowed before the Send becomes unavailable, if set.
    pub max_access_count: Option<u64>,
    /// Whether recipients must enter a password to open the Send.
    pub has_password: bool,
    /// Email addresses allowed to access the Send (read-only in this client).
    pub emails: Vec<String>,
    /// Whether the Send is currently disabled.
    pub disabled: bool,
    /// Whether the owner's email address is hidden from recipients.
    pub hide_email: bool,
    /// Deletion timestamp (Unix seconds).
    pub deletion_date: u64,
    /// Optional expiration timestamp before deletion (Unix seconds).
    pub expiration_date: Option<u64>,
    /// Last modification timestamp (Unix seconds).
    pub revision_date: Option<u64>,
}

impl SendRecord {
    /// Returns the Send's secret encrypted under the user key.
    pub(crate) fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// Decrypts the Send into a [`SendView`].
    pub(crate) fn view(&self, keys: &KeyRing) -> Result<SendView> {
        let crypto = self.crypto(keys)?;
        let fields = crypto.fields();
        let kind = match self.kind {
            wire::TEXT => SendKind::Text,
            wire::FILE => SendKind::File,
            _ => SendKind::Other,
        };
        let text = self.text.as_ref().filter(|_| kind == SendKind::Text);
        let file = self.file.as_ref().filter(|_| kind == SendKind::File);
        let time = |written: &Option<String>| written.as_deref().and_then(unix_seconds);
        Ok(SendView {
            id: self.id.clone(),
            access_id: self.access_id.clone().unwrap_or_default(),
            name: fields.optional(self.name.as_deref())?.unwrap_or_default(),
            kind,
            notes: fields.optional(self.notes.as_deref())?,
            text: match text {
                Some(text) => fields.optional(text.text.as_deref())?,
                None => None,
            },
            text_hidden: text.is_some_and(|text| text.hidden),
            file_name: match file {
                Some(file) => fields.optional(file.file_name.as_deref())?,
                None => None,
            },
            file_size: file.and_then(|file| match file.size.as_ref()? {
                Value::Number(size) => size.as_u64(),
                Value::String(size) => size.parse().ok(),
                _ => None,
            }),
            access_count: self.access_count,
            max_access_count: self.max_access_count,
            has_password: self.has_password(),
            emails: self
                .emails
                .as_deref()
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|email| !email.is_empty())
                .map(str::to_owned)
                .collect(),
            disabled: self.disabled,
            hide_email: self.hide_email,
            deletion_date: time(&self.deletion_date).ok_or_else(|| {
                Error::Server("server response is missing a Send deletion date".into())
            })?,
            expiration_date: time(&self.expiration_date),
            revision_date: time(&self.revision_date),
        })
    }

    /// Unwraps and derives the Send's encryption context.
    pub(crate) fn crypto<'a>(&self, keys: &'a KeyRing) -> Result<SendCrypto<'a>> {
        let wrapped = self
            .key
            .as_deref()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| Error::Crypto("Send is missing its encryption key".into()))?;
        keys.for_send(wrapped)
    }

    fn has_password(&self) -> bool {
        self.password.as_ref().is_some_and(|hash| !hash.is_empty())
            || self.auth_type == Some(wire::AUTH_PASSWORD)
    }
}

/// Builds the shareable URL for a Send, placing its decryption secret in the URL fragment (`#`)
/// so browsers never send it to the server.
///
/// Hosted Bitwarden US uses `https://send.bitwarden.com/#<access_id>/<secret>`; Bitwarden EU
/// and self-hosted servers serve Sends under `<base>/#/send/<access_id>/<secret>`.
pub(crate) fn link(server: &ServerUrls, access_id: &str, secret: &str) -> Result<String> {
    if access_id.is_empty() {
        return Err(Error::Server(
            "server response is missing the Send access ID".into(),
        ));
    }
    Ok(if server.base == ServerUrls::DEFAULT {
        format!("https://send.bitwarden.com/#{access_id}/{secret}")
    } else {
        format!("{}/#/send/{access_id}/{secret}", server.base)
    })
}

/// Resolves `which` to a unique Send index by ID, then exact name, then case-insensitive name.
/// Returns `NotFound` or `AmbiguousSend` if no single match exists.
pub(crate) fn resolve(which: &str, sends: &[SendView]) -> Result<usize> {
    let which = which.trim();
    if which.is_empty() {
        return Err(Error::InvalidInput("Send query cannot be empty".into()));
    }
    let lowered = which.to_lowercase();
    let tiers: [&dyn Fn(&SendView) -> bool; 3] = [
        &|send| send.id.eq_ignore_ascii_case(which),
        &|send| send.name == which,
        &|send| send.name.to_lowercase() == lowered,
    ];
    for tier in tiers {
        let matches: Vec<usize> = (0..sends.len())
            .filter(|&index| tier(&sends[index]))
            .collect();
        match matches.as_slice() {
            [] => continue,
            [only] => return Ok(*only),
            many => {
                return Err(Error::AmbiguousSend {
                    query: which.to_owned(),
                    ids: many.iter().map(|&index| sends[index].id.clone()).collect(),
                });
            }
        }
    }
    Err(Error::NotFound(which.to_owned()))
}

// ---------------------------------------------------------------------------------------------
// Creating and editing Sends
// ---------------------------------------------------------------------------------------------

/// Payload for a new Send.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendContent {
    /// Shared text.
    Text {
        /// Text body.
        text: String,
        /// Hide the text by default until the recipient reveals it.
        hidden: bool,
    },
    /// Shared file read from disk by the core.
    File {
        /// Absolute path to the file on disk.
        path: PathBuf,
    },
}

/// Parameters for creating a new Send.
#[derive(Clone, Serialize, Deserialize)]
pub struct NewSend {
    /// Send name (visible only to the owner).
    pub name: String,
    /// Private owner notes (not shared).
    pub notes: Option<String>,
    /// Shared text or file content.
    pub content: SendContent,
    /// Deletion timestamp (Unix seconds): must be in the future and within
    /// [`MAX_SEND_LIFETIME_SECS`] of now.
    pub deletion_date: u64,
    /// Optional expiration timestamp before deletion (Unix seconds).
    pub expiration_date: Option<u64>,
    /// Optional maximum access count.
    pub max_access_count: Option<u32>,
    /// Optional password required to open the Send.
    pub password: Option<String>,
    /// Hide the owner's email address from recipients.
    pub hide_email: bool,
    /// Create the Send in a disabled state.
    pub disabled: bool,
}

/// A single edit to apply to an existing Send. A Send's content kind cannot change after
/// creation (text can be edited, but a file cannot be replaced).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendChange {
    /// Rename the Send.
    Name(String),
    /// Set or clear private owner notes.
    Notes(Option<String>),
    /// Replace the text body of a text Send.
    Text(String),
    /// Set whether text is hidden by default for recipients.
    TextHidden(bool),
    /// Update the deletion timestamp (within the same lifetime limits as creation).
    DeletionDate(u64),
    /// Set or clear the expiration timestamp.
    ExpirationDate(Option<u64>),
    /// Set or clear the maximum access count.
    MaxAccessCount(Option<u32>),
    /// Set a password on a Send that does not currently have one. To change an existing
    /// password, remove it first with [`crate::Core::remove_send_password`].
    Password(String),
    /// Set whether to hide the owner's email address from recipients.
    HideEmail(bool),
    /// Disable or re-enable the Send.
    Disabled(bool),
}

/// Builds the JSON request body for creating a Send.
///
/// `crypto` holds the new Send's derived key and `wrapped_secret` is the copy encrypted under
/// the user key. For file Sends, `file_name` provides the filename; the caller adds `fileLength`
/// after encrypting the file.
pub(crate) fn new_request(
    new: &NewSend,
    crypto: &SendCrypto<'_>,
    wrapped_secret: &str,
    file_name: Option<&str>,
    now: u64,
) -> Result<Value> {
    let fields = crypto.fields();
    let name = fields.encrypt(usable_name(&new.name)?)?;
    check_send_times(new.deletion_date, new.expiration_date, now)?;
    let max_access_count = match new.max_access_count {
        Some(count) => json!(usable_count(count)?),
        None => Value::Null,
    };
    let (auth_type, password) = match &new.password {
        Some(password) => (
            wire::AUTH_PASSWORD,
            json!(crypto.password_proof(usable_password(password)?)),
        ),
        None => (wire::AUTH_NONE, Value::Null),
    };

    let (kind, text, file) = match (&new.content, file_name) {
        (SendContent::Text { text, hidden }, _) => {
            if text.is_empty() {
                return Err(Error::InvalidInput("Send text cannot be empty".into()));
            }
            let text = json!({ "text": fields.encrypt(text)?, "hidden": hidden });
            (wire::TEXT, text, Value::Null)
        }
        (SendContent::File { .. }, Some(file_name)) => {
            let file = json!({ "fileName": fields.encrypt(file_name)? });
            (wire::FILE, Value::Null, file)
        }
        (SendContent::File { .. }, None) => {
            return Err(Error::InvalidInput("file to send has no filename".into()));
        }
    };

    Ok(json!({
        "type": kind,
        "authType": auth_type,
        "name": name,
        "notes": optional(new.notes.as_deref(), crypto)?,
        "key": wrapped_secret,
        "text": text,
        "file": file,
        "maxAccessCount": max_access_count,
        "expirationDate": new.expiration_date.map(iso_timestamp),
        "deletionDate": iso_timestamp(new.deletion_date),
        "password": password,
        "disabled": new.disabled,
        "hideEmail": new.hide_email,
    }))
}

/// Builds a Send update request by patching `current` (the raw server JSON) in place so unknown
/// fields are preserved untouched.
pub(crate) fn edited_request(
    mut current: Value,
    changes: &[SendChange],
    crypto: &SendCrypto<'_>,
    now: u64,
) -> Result<Value> {
    let object = current.as_object_mut().ok_or_else(unexpected_shape)?;
    let kind = object.get("type").and_then(Value::as_u64);
    let had_password = object
        .get("password")
        .and_then(Value::as_str)
        .is_some_and(|hash| !hash.is_empty())
        || object.get("authType").and_then(Value::as_u64) == Some(wire::AUTH_PASSWORD);
    for name in NOT_PART_OF_AN_UPDATE {
        object.remove(*name);
    }

    let fields = crypto.fields();
    let mut new_password = None;
    let mut dates_changed = false;
    for change in changes {
        match change {
            SendChange::Name(name) => {
                object.insert("name".into(), json!(fields.encrypt(usable_name(name)?)?));
            }
            SendChange::Notes(notes) => {
                object.insert("notes".into(), optional(notes.as_deref(), crypto)?);
            }
            SendChange::Text(text) => {
                if text.is_empty() {
                    return Err(Error::InvalidInput("Send text cannot be empty".into()));
                }
                let encrypted = json!(fields.encrypt(text)?);
                text_part(object, kind)?.insert("text".into(), encrypted);
            }
            SendChange::TextHidden(hidden) => {
                text_part(object, kind)?.insert("hidden".into(), json!(hidden));
            }
            SendChange::DeletionDate(deletion) => {
                check_deletion_date(*deletion, now)?;
                object.insert("deletionDate".into(), json!(iso_timestamp(*deletion)));
                dates_changed = true;
            }
            SendChange::ExpirationDate(expiration) => {
                if expiration.is_some_and(|expiration| expiration <= now) {
                    return Err(expires_in_the_past());
                }
                object.insert(
                    "expirationDate".into(),
                    json!(expiration.map(iso_timestamp)),
                );
                dates_changed = true;
            }
            SendChange::MaxAccessCount(count) => {
                let count = match count {
                    Some(count) => json!(usable_count(*count)?),
                    None => Value::Null,
                };
                object.insert("maxAccessCount".into(), count);
            }
            SendChange::Password(password) => {
                if had_password {
                    return Err(Error::InvalidInput(
                        "this Send already has a password; remove it first before setting a new one"
                            .into(),
                    ));
                }
                new_password = Some(crypto.password_proof(usable_password(password)?));
            }
            SendChange::HideEmail(hide) => {
                object.insert("hideEmail".into(), json!(hide));
            }
            SendChange::Disabled(disabled) => {
                object.insert("disabled".into(), json!(disabled));
            }
        }
    }

    if dates_changed {
        // Validate expiration <= deletion whenever either date changed. An already-expired Send
        // can still have its deletion date updated as long as expiration stays <= deletion.
        let time = |name: &str| {
            object
                .get(name)
                .and_then(Value::as_str)
                .and_then(unix_seconds)
        };
        if let (Some(expiration), Some(deletion)) = (time("expirationDate"), time("deletionDate"))
            && expiration > deletion
        {
            return Err(expires_after_deletion());
        }
    }

    // Set `authType` explicitly so both hosted Bitwarden (which inspects `authType`) and
    // Vaultwarden (which inspects `password`) preserve existing protection.
    let restricted_to_emails = object
        .get("emails")
        .and_then(Value::as_str)
        .is_some_and(|emails| !emails.trim().is_empty());
    if !restricted_to_emails {
        // Omit `emails` when unused; servers that do not support email-restricted Sends reject it.
        object.remove("emails");
    }
    let auth_type = if new_password.is_some() || had_password {
        wire::AUTH_PASSWORD
    } else if restricted_to_emails {
        wire::AUTH_EMAIL
    } else {
        wire::AUTH_NONE
    };
    object.insert("authType".into(), json!(auth_type));
    if let Some(proof) = new_password {
        object.insert("password".into(), json!(proof));
    }
    Ok(current)
}

/// Returns the mutable `text` object for a text Send, initializing it if null or absent.
fn text_part(
    object: &mut Map<String, Value>,
    kind: Option<u64>,
) -> Result<&mut Map<String, Value>> {
    if kind != Some(wire::TEXT) {
        return Err(Error::InvalidInput(
            "only text Sends have text content to edit".into(),
        ));
    }
    let text = object.entry("text").or_insert(Value::Null);
    if text.is_null() {
        *text = json!({});
    }
    text.as_object_mut().ok_or_else(unexpected_shape)
}

/// Encrypts an optional string, returning JSON `null` if absent or empty.
fn optional(value: Option<&str>, crypto: &SendCrypto<'_>) -> Result<Value> {
    match value.filter(|value| !value.is_empty()) {
        Some(value) => Ok(json!(crypto.fields().encrypt(value)?)),
        None => Ok(Value::Null),
    }
}

fn usable_name(name: &str) -> Result<&str> {
    if name.trim().is_empty() {
        return Err(Error::InvalidInput("a Send needs a name".into()));
    }
    Ok(name)
}

fn usable_password(password: &str) -> Result<&str> {
    if password.is_empty() {
        return Err(Error::InvalidInput("Send password cannot be empty".into()));
    }
    Ok(password)
}

fn usable_count(count: u32) -> Result<u32> {
    // Wire protocol uses a signed 32-bit integer.
    if count == 0 || i32::try_from(count).is_err() {
        return Err(Error::InvalidInput(
            "max access count must be at least 1".into(),
        ));
    }
    Ok(count)
}

/// Validates Send `deletion` and optional `expiration` timestamps (Unix seconds) against `now`.
/// Checked client-side before encrypting or uploading so errors are immediate and consistent
/// across servers.
pub fn check_send_times(deletion: u64, expiration: Option<u64>, now: u64) -> Result<()> {
    check_deletion_date(deletion, now)?;
    match expiration {
        Some(expiration) => check_expiration_date(expiration, deletion, now),
        None => Ok(()),
    }
}

fn check_deletion_date(deletion: u64, now: u64) -> Result<()> {
    if deletion <= now {
        return Err(Error::InvalidInput(
            "deletion date must be in the future".into(),
        ));
    }
    if deletion > now + MAX_SEND_LIFETIME_SECS {
        return Err(Error::InvalidInput(
            "a Send cannot be kept for more than 31 days".into(),
        ));
    }
    Ok(())
}

fn check_expiration_date(expiration: u64, deletion: u64, now: u64) -> Result<()> {
    if expiration <= now {
        return Err(expires_in_the_past());
    }
    if expiration > deletion {
        return Err(expires_after_deletion());
    }
    Ok(())
}

fn expires_in_the_past() -> Error {
    Error::InvalidInput("expiration date cannot be in the past".into())
}

fn expires_after_deletion() -> Error {
    Error::InvalidInput("expiration date cannot be after the deletion date".into())
}

fn unexpected_shape() -> Error {
    Error::Server("server returned a Send in an unexpected format".into())
}

#[cfg(test)]
mod tests {
    //! Tests against Bitwarden's official Send test vectors (`tests/vectors/bitwarden/README.md`).

    use data_encoding::{BASE64, BASE64URL_NOPAD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    use super::*;
    use crate::crypto::{KdfParams, MasterKey};

    const CLASSIC: &str = include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
    const CLASSIC_ARGON2: &str =
        include_str!("../tests/vectors/bitwarden/users/v1-argon2id-password.json");
    const NEWER: &str = include_str!("../tests/vectors/bitwarden/users/v2-argon2id-blob.json");

    /// Reference timestamp and one week later.
    const NOW: u64 = 1_800_000_000;
    const IN_A_WEEK: u64 = NOW + 7 * 86_400;

    /// Unlocks the keyring for a Bitwarden test vector account.
    fn keys_of(vector: &Value) -> KeyRing {
        let account = &vector["account"];
        let number =
            |value: &Value| u32::try_from(value.as_u64().expect("expected number")).unwrap();
        let kdf = match account["kdf"].get("pBKDF2") {
            Some(pbkdf2) => KdfParams::Pbkdf2 {
                iterations: number(&pbkdf2["iterations"]),
            },
            None => {
                let argon2id = &account["kdf"]["argon2id"];
                KdfParams::Argon2id {
                    iterations: number(&argon2id["iterations"]),
                    memory_mib: number(&argon2id["memory"]),
                    parallelism: number(&argon2id["parallelism"]),
                }
            }
        };
        let wrapped_user_key = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
            .and_then(Value::as_str)
            .expect("master password unlock method");
        let master_key = MasterKey::derive(
            account["password"].as_str().unwrap(),
            account["email"].as_str().unwrap(),
            &kdf,
        )
        .unwrap();
        KeyRing::unlock(&master_key, wrapped_user_key).unwrap()
    }

    fn classic_keys() -> KeyRing {
        keys_of(&serde_json::from_str(CLASSIC).unwrap())
    }

    fn record(send: &Value) -> SendRecord {
        serde_json::from_value(send.clone()).expect("valid Send JSON")
    }

    fn server(base: &str) -> ServerUrls {
        ServerUrls::from_base(base).unwrap()
    }

    fn text_send(text: &str) -> NewSend {
        NewSend {
            name: "Wifi for guests".into(),
            notes: None,
            content: SendContent::Text {
                text: text.into(),
                hidden: false,
            },
            deletion_date: IN_A_WEEK,
            expiration_date: None,
            max_access_count: None,
            password: None,
            hide_email: false,
            disabled: false,
        }
    }

    /// Simulates the server response for a newly created Send.
    fn stored(request: &Value) -> Value {
        let mut stored = request.clone();
        let had_password = !stored["password"].is_null();
        stored["id"] = json!("3d4e5f60-1111-4222-8333-444455556666");
        stored["accessId"] = json!("YF9OPREREkKDM0REVVVmZg");
        stored["accessCount"] = json!(3);
        stored["revisionDate"] = json!("2027-01-15T08:00:00.123456Z");
        stored["object"] = json!("send");
        // Server replaces the client password proof with its own hash.
        stored["password"] = if had_password {
            json!("the-servers-own-hash")
        } else {
            Value::Null
        };
        stored["emails"] = Value::Null;
        stored.as_object_mut().unwrap().remove("fileLength");
        stored
    }

    #[test]
    fn the_sends_in_bitwardens_test_accounts_are_read() {
        for vector in [CLASSIC, CLASSIC_ARGON2, NEWER] {
            let vector: Value = serde_json::from_str(vector).unwrap();
            let name = vector["name"].as_str().unwrap();
            let keys = keys_of(&vector);
            let sends = vector["vault"]["sends"].as_array().unwrap();
            assert_eq!(sends.len(), 1, "{name}");
            let (encrypted, expected) = (&sends[0]["encrypted"], &sends[0]["decrypted"]);

            let record = record(encrypted);
            let view = record.view(&keys).unwrap();
            assert_eq!(view.id, expected["id"].as_str().unwrap(), "{name}");
            assert_eq!(view.name, expected["name"].as_str().unwrap(), "{name}");
            assert_eq!(view.notes.as_deref(), expected["notes"].as_str(), "{name}");
            assert_eq!(view.kind, SendKind::Text, "{name}");
            assert_eq!(
                view.text.as_deref(),
                expected["text"]["text"].as_str(),
                "{name}"
            );
            assert_eq!(view.text_hidden, expected["text"]["hidden"], "{name}");
            assert_eq!((view.file_name, view.file_size), (None, None), "{name}");
            assert_eq!(view.access_count, 0, "{name}");
            assert_eq!(view.max_access_count, None, "{name}");
            assert_eq!(view.has_password, expected["hasPassword"], "{name}");
            assert!(view.emails.is_empty(), "{name}");
            assert!(!view.disabled && !view.hide_email, "{name}");
            // 2034-06-15T12:30:00Z and 2024-06-15T12:30:00Z.
            assert_eq!(view.deletion_date, 2_033_987_400, "{name}");
            assert_eq!(view.revision_date, Some(1_718_454_600), "{name}");
            assert_eq!(view.expiration_date, None, "{name}");

            // Verify the extracted link secret matches the Bitwarden test vector.
            let crypto = record.crypto(&keys).unwrap();
            assert_eq!(
                crypto.link_secret(),
                expected["key"].as_str().unwrap(),
                "{name}"
            );
            // Newer-encryption accounts wrap the Send secret in a type-7 envelope.
            assert_eq!(
                encrypted["key"].as_str().unwrap().starts_with("7."),
                keys.check_writable().is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_send_is_read_with_its_own_key_and_with_no_other() {
        let vector: Value = serde_json::from_str(CLASSIC).unwrap();
        let other: Value = serde_json::from_str(CLASSIC_ARGON2).unwrap();
        let send = &vector["vault"]["sends"][0]["encrypted"];

        // Another account's keys cannot decrypt the Send.
        assert!(matches!(
            record(send).view(&keys_of(&other)),
            Err(Error::Crypto(_))
        ));
        // The user key cannot decrypt Send fields directly (they use the Send's derived key).
        let keys = keys_of(&vector);
        let under_the_user_key = keys.for_item(None, None).unwrap();
        assert!(
            under_the_user_key
                .text(send["name"].as_str().unwrap())
                .is_err()
        );

        // Missing Send key or fields encrypted under a different Send's key must fail.
        let mut keyless = send.clone();
        keyless["key"] = Value::Null;
        assert!(matches!(
            record(&keyless).view(&keys),
            Err(Error::Crypto(_))
        ));
        let (another, _) = keys.for_new_send().unwrap();
        let mut swapped = send.clone();
        swapped["text"]["text"] = json!(another.fields().encrypt("from another Send").unwrap());
        assert!(matches!(
            record(&swapped).view(&keys),
            Err(Error::Crypto(_))
        ));
        // Invalid deletion date fails with a Server error.
        let mut undated = send.clone();
        undated["deletionDate"] = json!("some day");
        assert!(matches!(
            record(&undated).view(&keys),
            Err(Error::Server(_))
        ));
    }

    #[test]
    fn what_a_send_carries_is_told_from_its_type() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let request = new_request(&text_send("hello"), &crypto, &wrapped, None, NOW).unwrap();

        // File Send with size sent as either a string or an integer.
        let mut file = stored(&request);
        file["type"] = json!(1);
        file["text"] = Value::Null;
        for size in [json!("1234"), json!(1234)] {
            file["file"] = json!({
                "id": "abc", "fileName": crypto.fields().encrypt("letter.pdf").unwrap(),
                "size": size, "sizeName": "1.2 KB",
            });
            let view = record(&file).view(&keys).unwrap();
            assert_eq!(view.kind, SendKind::File);
            assert_eq!(view.file_name.as_deref(), Some("letter.pdf"));
            assert_eq!(view.file_size, Some(1234));
            assert_eq!(view.text, None);
        }

        // Unknown future Send types still expose their name.
        let mut unknown = stored(&request);
        unknown["type"] = json!(2);
        unknown["data"] = json!({ "encryptionVersion": 1, "data": "opaque" });
        let view = record(&unknown).view(&keys).unwrap();
        assert_eq!(view.kind, SendKind::Other);
        assert_eq!(view.name, "Wifi for guests");
        assert_eq!((view.text, view.file_name), (None, None));

        // Email-restricted Sends parse and trim the comma-separated allowlist.
        let mut restricted = stored(&request);
        restricted["authType"] = json!(0);
        restricted["emails"] = json!("a@example.com, b@example.com,,");
        let view = record(&restricted).view(&keys).unwrap();
        assert_eq!(view.emails, ["a@example.com", "b@example.com"]);
        assert!(!view.has_password);
    }

    /// Reference single-block PBKDF2-HMAC-SHA256 implementation for cross-checking password proofs.
    fn pbkdf2(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
        let code = |message: &[u8]| -> [u8; 32] {
            let mut code = <Hmac<Sha256> as KeyInit>::new_from_slice(password).unwrap();
            code.update(message);
            code.finalize().into_bytes().into()
        };
        let mut block = code(&[salt, &1u32.to_be_bytes()].concat());
        let mut output = block;
        for _ in 1..rounds {
            block = code(&block);
            for (byte, next) in output.iter_mut().zip(block) {
                *byte ^= next;
            }
        }
        output
    }

    #[test]
    fn a_new_send_is_written_the_way_it_is_read() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let new = NewSend {
            notes: Some("for the party".into()),
            content: SendContent::Text {
                text: "pässwörd ☕".into(),
                hidden: true,
            },
            expiration_date: Some(NOW + 86_400),
            max_access_count: Some(5),
            password: Some("open sesame".into()),
            hide_email: true,
            disabled: true,
            ..text_send("")
        };
        let request = new_request(&new, &crypto, &wrapped, None, NOW).unwrap();

        // Plaintext metadata fields.
        assert_eq!(request["type"], 0);
        assert_eq!(request["authType"], 1);
        assert_eq!(request["key"], json!(wrapped));
        assert_eq!(request["file"], Value::Null);
        assert_eq!(request["text"]["hidden"], true);
        assert_eq!(request["maxAccessCount"], 5);
        assert_eq!(request["deletionDate"], "2027-01-22T08:00:00.000Z");
        assert_eq!(request["expirationDate"], "2027-01-16T08:00:00.000Z");
        assert_eq!(request["disabled"], true);
        assert_eq!(request["hideEmail"], true);
        // Omit `emails` when not set so servers without email-restricted Sends accept the request.
        assert!(request.get("emails").is_none());
        // No user-entered plaintext appears in the serialized JSON.
        let written = request.to_string();
        for secret in ["Wifi", "party", "pässwörd", "open sesame"] {
            assert!(!written.contains(secret), "{secret} leaked into request");
        }
        for encrypted in [
            &request["name"],
            &request["notes"],
            &request["text"]["text"],
        ] {
            assert!(encrypted.as_str().unwrap().starts_with("2."));
        }

        // Verify the password proof matches PBKDF2-HMAC-SHA256(password, link_secret, 100_000).
        let secret = BASE64URL_NOPAD
            .decode(crypto.link_secret().as_bytes())
            .unwrap();
        assert_eq!(secret.len(), 16);
        assert_eq!(
            request["password"],
            json!(BASE64.encode(&pbkdf2(b"open sesame", &secret, 100_000)))
        );

        // Round-trip through a simulated server response.
        let read = record(&stored(&request)).view(&keys).unwrap();
        assert_eq!(read.name, "Wifi for guests");
        assert_eq!(read.notes.as_deref(), Some("for the party"));
        assert_eq!(read.text.as_deref(), Some("pässwörd ☕"));
        assert!(read.text_hidden && read.has_password && read.disabled && read.hide_email);
        assert_eq!(read.access_count, 3);
        assert_eq!(read.max_access_count, Some(5));
        assert_eq!(read.deletion_date, IN_A_WEEK);
        assert_eq!(read.expiration_date, Some(NOW + 86_400));
        assert_eq!(read.revision_date, Some(NOW));
        assert_eq!(read.access_id, "YF9OPREREkKDM0REVVVmZg");

        // Unprotected Send sets authType=2 and null optional fields; each Send gets a unique secret.
        let plain = new_request(&text_send("hello"), &crypto, &wrapped, None, NOW).unwrap();
        assert_eq!(plain["authType"], 2);
        assert_eq!(plain["password"], Value::Null);
        assert_eq!(plain["notes"], Value::Null);
        assert_eq!(plain["maxAccessCount"], Value::Null);
        assert_eq!(plain["expirationDate"], Value::Null);
        let (another, wrapped_again) = keys.for_new_send().unwrap();
        assert_ne!(another.link_secret(), crypto.link_secret());
        assert_ne!(wrapped_again, wrapped);
    }

    #[test]
    fn a_send_that_carries_a_file_names_it_and_leaves_the_text_out() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let new = NewSend {
            content: SendContent::File {
                path: "/somewhere/letter.pdf".into(),
            },
            ..text_send("")
        };
        let request = new_request(&new, &crypto, &wrapped, Some("letter.pdf"), NOW).unwrap();
        assert_eq!(request["type"], 1);
        assert_eq!(request["text"], Value::Null);
        let name = request["file"]["fileName"].as_str().unwrap();
        assert_eq!(crypto.fields().text(name).unwrap(), "letter.pdf");
        assert!(!request.to_string().contains("letter"));
        // File Sends require a filename.
        assert!(matches!(
            new_request(&new, &crypto, &wrapped, None, NOW),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn a_send_that_no_server_would_take_is_refused_before_one_is_asked() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let refused =
            |new: NewSend, why: &str| match new_request(&new, &crypto, &wrapped, None, NOW) {
                Err(Error::InvalidInput(said)) => assert!(said.contains(why), "{said}"),
                Err(other) => panic!("unexpected error: {other}"),
                Ok(_) => panic!("expected InvalidInput containing {why:?}"),
            };
        let send = || text_send("hello");

        refused(text_send(""), "Send text cannot be empty");
        refused(
            NewSend {
                name: "  ".into(),
                ..send()
            },
            "needs a name",
        );
        for (deletion, why) in [
            (NOW, "in the future"),
            (NOW - 1, "in the future"),
            (0, "in the future"),
            (NOW + MAX_SEND_LIFETIME_SECS + 1, "more than 31 days"),
            (u64::MAX / 2, "more than 31 days"),
        ] {
            refused(
                NewSend {
                    deletion_date: deletion,
                    ..send()
                },
                why,
            );
        }
        // Boundary: exactly 31 days ahead is allowed.
        let last = NewSend {
            deletion_date: NOW + MAX_SEND_LIFETIME_SECS,
            ..send()
        };
        assert!(new_request(&last, &crypto, &wrapped, None, NOW).is_ok());
        for (expiration, why) in [
            (NOW, "in the past"),
            (NOW - 86_400, "in the past"),
            (IN_A_WEEK + 1, "after the deletion date"),
        ] {
            refused(
                NewSend {
                    expiration_date: Some(expiration),
                    ..send()
                },
                why,
            );
        }
        refused(
            NewSend {
                max_access_count: Some(0),
                ..send()
            },
            "at least 1",
        );
        refused(
            NewSend {
                max_access_count: Some(u32::MAX),
                ..send()
            },
            "at least 1",
        );
        refused(
            NewSend {
                password: Some(String::new()),
                ..send()
            },
            "Send password cannot be empty",
        );
    }

    #[test]
    fn an_edit_changes_what_it_was_asked_to_and_sends_the_rest_back() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let request = new_request(&text_send("hello"), &crypto, &wrapped, None, NOW).unwrap();
        let mut current = stored(&request);
        // Unknown future server fields should round-trip untouched.
        current["someFutureThing"] = json!({ "nested": [1, 2, 3] });
        current["text"]["alsoNew"] = json!("kept");

        let changes = [
            SendChange::Name("Renamed".into()),
            SendChange::Notes(Some("a note".into())),
            SendChange::Text("goodbye".into()),
            SendChange::TextHidden(true),
            SendChange::DeletionDate(NOW + 86_400 * 3),
            SendChange::ExpirationDate(Some(NOW + 86_400)),
            SendChange::MaxAccessCount(Some(2)),
            SendChange::HideEmail(true),
            SendChange::Disabled(true),
        ];
        let edited = edited_request(current.clone(), &changes, &crypto, NOW).unwrap();

        // Server-managed metadata and password hash are stripped from update payloads.
        for name in [
            "id",
            "accessId",
            "accessCount",
            "revisionDate",
            "object",
            "password",
        ] {
            assert!(edited.get(name).is_none(), "{name} should not be in update");
        }
        assert!(edited.get("emails").is_none());
        assert_eq!(edited["someFutureThing"], current["someFutureThing"]);
        assert_eq!(edited["text"]["alsoNew"], "kept");
        assert_eq!(edited["key"], current["key"]);
        assert_eq!(edited["type"], 0);
        assert_eq!(edited["authType"], 2);
        assert_eq!(edited["deletionDate"], "2027-01-18T08:00:00.000Z");
        assert_eq!(edited["expirationDate"], "2027-01-16T08:00:00.000Z");

        let read = record(&stored(&edited)).view(&keys).unwrap();
        assert_eq!(read.name, "Renamed");
        assert_eq!(read.notes.as_deref(), Some("a note"));
        assert_eq!(read.text.as_deref(), Some("goodbye"));
        assert!(read.text_hidden && read.hide_email && read.disabled);
        assert_eq!(read.max_access_count, Some(2));
        assert!(!read.has_password);

        // Editing one field leaves all other ciphertexts untouched.
        let renamed = edited_request(
            current.clone(),
            &[SendChange::Name("Renamed".into())],
            &crypto,
            NOW,
        )
        .unwrap();
        assert_ne!(renamed["name"], current["name"]);
        for untouched in ["notes", "text", "key", "deletionDate", "expirationDate"] {
            assert_eq!(renamed[untouched], current[untouched], "{untouched}");
        }
        // Optional fields can be cleared back to null.
        let cleared = edited_request(
            stored(&edited),
            &[
                SendChange::Notes(None),
                SendChange::ExpirationDate(None),
                SendChange::MaxAccessCount(None),
            ],
            &crypto,
            NOW,
        )
        .unwrap();
        for name in ["notes", "expirationDate", "maxAccessCount"] {
            assert_eq!(cleared[name], Value::Null, "{name}");
        }
    }

    #[test]
    fn a_password_is_given_to_a_send_that_has_none_and_kept_on_one_that_has() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let plain =
            stored(&new_request(&text_send("hello"), &crypto, &wrapped, None, NOW).unwrap());

        // Adding a password sets authType=1 and includes the password proof.
        let given = edited_request(
            plain.clone(),
            &[SendChange::Password("open sesame".into())],
            &crypto,
            NOW,
        )
        .unwrap();
        assert_eq!(given["authType"], 1);
        assert_eq!(
            given["password"],
            json!(crypto.password_proof("open sesame"))
        );

        // Unrelated edits keep authType=1 while omitting the server's stored password hash.
        let protected = stored(&given);
        assert_eq!(protected["password"], "the-servers-own-hash");
        let renamed = edited_request(
            protected.clone(),
            &[SendChange::Name("Renamed".into())],
            &crypto,
            NOW,
        )
        .unwrap();
        assert_eq!(renamed["authType"], 1);
        assert!(renamed.get("password").is_none());
        // Either `password` or `authType == 1` alone indicates password protection.
        for (password, auth_type) in [(json!("hash"), Value::Null), (Value::Null, json!(1))] {
            let mut current = protected.clone();
            current["password"] = password;
            current["authType"] = auth_type;
            let edited =
                edited_request(current, &[SendChange::Disabled(true)], &crypto, NOW).unwrap();
            assert_eq!(edited["authType"], 1);
            assert!(edited.get("password").is_none());
        }

        // Reject overwriting an existing password directly (hosted Bitwarden silently ignores it).
        match edited_request(
            protected,
            &[SendChange::Password("another".into())],
            &crypto,
            NOW,
        ) {
            Err(Error::InvalidInput(said)) => assert!(said.contains("already has a password")),
            other => panic!(
                "expected error when overwriting password: {:?}",
                other.is_ok()
            ),
        }
        assert!(matches!(
            edited_request(plain, &[SendChange::Password(String::new())], &crypto, NOW),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn an_edit_does_not_make_a_send_into_something_else() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let text = stored(&new_request(&text_send("hello"), &crypto, &wrapped, None, NOW).unwrap());

        // File Sends reject text edits and preserve their file metadata.
        let mut file = text.clone();
        file["type"] = json!(1);
        file["text"] = Value::Null;
        file["file"] = json!({
            "id": "abc", "fileName": crypto.fields().encrypt("letter.pdf").unwrap(),
            "size": "1234", "sizeName": "1.2 KB",
        });
        for change in [SendChange::Text("x".into()), SendChange::TextHidden(true)] {
            assert!(matches!(
                edited_request(file.clone(), &[change], &crypto, NOW),
                Err(Error::InvalidInput(_))
            ));
        }
        let renamed = edited_request(
            file.clone(),
            &[SendChange::Name("Renamed".into())],
            &crypto,
            NOW,
        )
        .unwrap();
        assert_eq!(renamed["file"], file["file"]);
        assert_eq!(renamed["type"], 1);
        assert!(renamed.get("fileLength").is_none());

        // Email-restricted Sends preserve authType=0 and their email allowlist.
        let mut restricted = text.clone();
        restricted["authType"] = json!(0);
        restricted["emails"] = json!("a@example.com,b@example.com");
        let renamed = edited_request(
            restricted,
            &[SendChange::Name("Renamed".into())],
            &crypto,
            NOW,
        )
        .unwrap();
        assert_eq!(renamed["authType"], 0);
        assert_eq!(renamed["emails"], "a@example.com,b@example.com");

        // Edits enforce the same validation rules as creation.
        for (change, why) in [
            (SendChange::Name(" ".into()), "needs a name"),
            (SendChange::Text(String::new()), "Send text cannot be empty"),
            (SendChange::DeletionDate(NOW), "in the future"),
            (
                SendChange::DeletionDate(NOW + MAX_SEND_LIFETIME_SECS + 1),
                "more than 31 days",
            ),
            (SendChange::ExpirationDate(Some(NOW)), "in the past"),
            (
                SendChange::ExpirationDate(Some(IN_A_WEEK + 1)),
                "after the deletion date",
            ),
            (SendChange::MaxAccessCount(Some(0)), "at least 1"),
        ] {
            match edited_request(text.clone(), &[change], &crypto, NOW) {
                Err(Error::InvalidInput(said)) => assert!(said.contains(why), "{said}"),
                other => panic!("{why}: {:?}", other.is_ok()),
            }
        }
        // Already-expired Sends can still postpone deletion, while moving deletion earlier than
        // a future expiration is rejected.
        let mut expired = text.clone();
        expired["expirationDate"] = json!("2020-01-01T00:00:00Z");
        assert!(
            edited_request(
                expired,
                &[SendChange::DeletionDate(NOW + 86_400)],
                &crypto,
                NOW
            )
            .is_ok()
        );
        let mut expiring = text.clone();
        expiring["expirationDate"] = json!("2027-01-20T08:00:00Z");
        assert!(matches!(
            edited_request(
                expiring,
                &[SendChange::DeletionDate(NOW + 86_400)],
                &crypto,
                NOW
            ),
            Err(Error::InvalidInput(_))
        ));
        // Non-object JSON is rejected as a Server error.
        assert!(matches!(
            edited_request(json!([]), &[SendChange::Disabled(true)], &crypto, NOW),
            Err(Error::Server(_))
        ));
    }

    #[test]
    fn an_account_that_is_only_read_makes_no_send() {
        let keys = keys_of(&serde_json::from_str(NEWER).unwrap());
        match keys.for_new_send() {
            Err(Error::Unsupported(what)) => assert!(what.contains("newer encryption"), "{what}"),
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("read-only account should not be allowed to create a Send"),
        }
    }

    #[test]
    fn the_link_is_where_the_servers_web_vault_opens_sends() {
        let link = |base: &str| link(&server(base), "accessid", "secret").unwrap();
        // Hosted Bitwarden US uses send.bitwarden.com.
        assert_eq!(
            link("bitwarden.com"),
            "https://send.bitwarden.com/#accessid/secret"
        );
        assert_eq!(
            link("https://vault.bitwarden.com/"),
            "https://send.bitwarden.com/#accessid/secret"
        );
        // Bitwarden EU and self-hosted servers serve Sends under /#/send/.
        assert_eq!(
            link("vault.bitwarden.eu"),
            "https://vault.bitwarden.eu/#/send/accessid/secret"
        );
        assert_eq!(
            link("https://vault.example.com"),
            "https://vault.example.com/#/send/accessid/secret"
        );
        assert_eq!(
            link("http://localhost:8080/vw/"),
            "http://localhost:8080/vw/#/send/accessid/secret"
        );
        // Missing accessId fails with Server error.
        assert!(matches!(
            super::link(&server("vault.example.com"), "", "secret"),
            Err(Error::Server(_))
        ));
    }

    #[test]
    fn a_send_is_found_by_its_id_or_its_whole_name_and_never_guessed() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let named = |id: &str, name: &str| {
            let new = NewSend {
                name: name.into(),
                ..text_send("hello")
            };
            let mut send = stored(&new_request(&new, &crypto, &wrapped, None, NOW).unwrap());
            send["id"] = json!(id);
            record(&send).view(&keys).unwrap()
        };
        let sends = [
            named("aaaa-1", "Wifi"),
            named("bbbb-2", "wifi"),
            named("cccc-3", "Letter"),
            named("dddd-4", "Twice"),
            named("eeee-5", "Twice"),
            // Named identically to another Send's ID: ID match takes precedence.
            named("ffff-6", "cccc-3"),
        ];
        let found = |which: &str| resolve(which, &sends).map(|index| sends[index].id.as_str());

        assert_eq!(found("cccc-3").unwrap(), "cccc-3");
        assert_eq!(found("CCCC-3").unwrap(), "cccc-3");
        assert_eq!(found("Letter").unwrap(), "cccc-3");
        assert_eq!(found("  letter ").unwrap(), "cccc-3");
        // Exact name match beats case-insensitive match.
        assert_eq!(found("Wifi").unwrap(), "aaaa-1");
        assert_eq!(found("wifi").unwrap(), "bbbb-2");
        match found("WIFI") {
            Err(Error::AmbiguousSend { query, ids }) => {
                assert_eq!(query, "WIFI");
                assert_eq!(ids, ["aaaa-1", "bbbb-2"]);
            }
            other => panic!("{:?}", other.ok()),
        }
        let twice = found("Twice").unwrap_err();
        assert_eq!(twice.code(), crate::ErrorCode::Ambiguous);
        assert_eq!(
            twice.to_string(),
            "2 Sends are named \"Twice\"; specify one by ID: dddd-4, eeee-5"
        );
        // Substring queries do not match.
        for which in ["Lett", "Wi", "Letter 2"] {
            assert!(matches!(found(which), Err(Error::NotFound(_))), "{which}");
        }
        assert!(matches!(found("  "), Err(Error::InvalidInput(_))));
    }
}
