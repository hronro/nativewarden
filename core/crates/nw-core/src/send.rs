//! Sends: a text or a file shared by a link, with someone who needs no account to open it.
//!
//! A Send is not part of the vault. It is not encrypted with any of the account's keys,
//! because whoever it is meant for has none of them: it has a secret of its own, and the
//! link carries that secret after the `#`, where a browser keeps it to itself. The server
//! stores the Send without being able to read it, counts how often it is opened, and deletes
//! it on the day it was told to. The owner's copy of the secret is stored with the Send,
//! encrypted with the user key, which is how the owner's clients read it back and make the
//! link again.
//!
//! This module is what a Send looks like on the wire, what a shell is shown of it, and how
//! the requests that make and change one are built. Talking to the server is the session's
//! part.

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

/// How far ahead a Send can be set to be deleted, in seconds: thirty-one days. That is the
/// servers' rule, and a Send cannot be kept for good.
pub const MAX_SEND_LIFETIME_SECS: u64 = 31 * 24 * 60 * 60;

/// How long a Send lasts unless something else is said, in seconds: a week.
pub const DEFAULT_SEND_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;

/// The largest file a Send can carry, in bytes. Bitwarden's service takes no more, and the
/// whole file is encrypted in memory before it is uploaded.
pub const MAX_SEND_FILE_BYTES: u64 = 500 * 1024 * 1024;

/// The numbers the protocol has for what a Send carries, and for how it is protected.
mod wire {
    pub const TEXT: u64 = 0;
    pub const FILE: u64 = 1;
    pub const AUTH_EMAIL: u64 = 0;
    pub const AUTH_PASSWORD: u64 = 1;
    pub const AUTH_NONE: u64 = 2;
}

/// What a server says about a Send that is not part of it, and that an update must not carry.
/// `password` is on the list because what the server gives out is not the password, nor what
/// it was given for one, but its own record of it: sent back, it would become the password.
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
    /// The server's record of the password. Only whether there is one is of any use.
    password: Option<String>,
    /// The addresses the Send is restricted to, separated by commas.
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
    /// The size in bytes. Servers send it as a string or as a number.
    size: Option<Value>,
}

// ---------------------------------------------------------------------------------------------
// Views: what a shell is given.
// ---------------------------------------------------------------------------------------------

/// What a Send carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendKind {
    /// A piece of text.
    Text,
    /// One file.
    File,
    /// Something this client does not know. It is listed, and can be deleted.
    Other,
}

/// A Send, decrypted. It holds the text that is shared, so it deliberately has no `Debug`
/// implementation. The link is not in it: ask for that with [`crate::Core::send_link`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendView {
    /// The Send's id on the server.
    pub id: String,
    /// The id the Send goes by in its link, which is another one.
    pub access_id: String,
    /// The Send's name. Only the owner sees it.
    pub name: String,
    /// What the Send carries.
    #[serde(rename = "type")]
    pub kind: SendKind,
    /// The owner's notes. They are not shared.
    pub notes: Option<String>,
    /// The text, for a Send that carries text.
    pub text: Option<String>,
    /// Whether the text is to be concealed, where it is shown, until whoever opened the
    /// Send asks to see it.
    pub text_hidden: bool,
    /// The file's name, for a Send that carries a file.
    pub file_name: Option<String>,
    /// The size of the encrypted file in bytes, if the server said.
    pub file_size: Option<u64>,
    /// How many times the Send has been opened.
    pub access_count: u64,
    /// How many times it can be opened at the most, if that is limited.
    pub max_access_count: Option<u64>,
    /// Whether a password is asked for before the Send is handed over.
    pub has_password: bool,
    /// The email addresses the Send is restricted to, if it is: each has to prove itself
    /// with a code the server sends it. This client shows such a Send and does not make one.
    pub emails: Vec<String>,
    /// Whether the Send has been switched off: it is still there, and nobody can open it.
    pub disabled: bool,
    /// Whether the owner's email address is kept from whoever opens the Send.
    pub hide_email: bool,
    /// When the server deletes the Send, in seconds since the epoch.
    pub deletion_date: u64,
    /// When the Send stops being handed out, before it is deleted, if that is set.
    pub expiration_date: Option<u64>,
    /// When the Send was last changed.
    pub revision_date: Option<u64>,
}

impl SendRecord {
    /// The Send's secret as the server keeps it: encrypted with the user key.
    pub(crate) fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// Decrypts the Send.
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
                Error::Server("the server did not say when a Send is to be deleted".into())
            })?,
            expiration_date: time(&self.expiration_date),
            revision_date: time(&self.revision_date),
        })
    }

    /// The Send's own key, out of the owner's copy of its secret.
    pub(crate) fn crypto<'a>(&self, keys: &'a KeyRing) -> Result<SendCrypto<'a>> {
        let wrapped = self
            .key
            .as_deref()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| Error::Crypto("a Send came without its key".into()))?;
        keys.for_send(wrapped)
    }

    fn has_password(&self) -> bool {
        self.password.as_ref().is_some_and(|hash| !hash.is_empty())
            || self.auth_type == Some(wire::AUTH_PASSWORD)
    }
}

/// The link a Send is shared by: where the server's web vault opens Sends, then the id the
/// Send goes by there, then its secret. Everything from the `#` on stays in the browser of
/// whoever follows the link, which is how the server never comes to hold the secret.
///
/// Bitwarden's own service in the United States has an address of its own for this. Every
/// other server, its European service included, opens Sends in its web vault.
pub(crate) fn link(server: &ServerUrls, access_id: &str, secret: &str) -> Result<String> {
    if access_id.is_empty() {
        return Err(Error::Server(
            "the server did not say what the Send goes by in a link".into(),
        ));
    }
    Ok(if server.base == ServerUrls::DEFAULT {
        format!("https://send.bitwarden.com/#{access_id}/{secret}")
    } else {
        format!("{}/#/send/{access_id}/{secret}", server.base)
    })
}

/// Finds the one Send that `which` refers to: by its id, or else by its name compared
/// exactly, or else by its name ignoring case. As with items, anything short of exactly one
/// match is an error.
pub(crate) fn resolve(which: &str, sends: &[SendView]) -> Result<usize> {
    let which = which.trim();
    if which.is_empty() {
        return Err(Error::InvalidInput("the Send to look for is empty".into()));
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
// Making and changing a Send
// ---------------------------------------------------------------------------------------------

/// What a new Send is to carry.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendContent {
    /// A piece of text.
    Text {
        /// The text.
        text: String,
        /// Whether it is to be concealed, where it is shown, until asked for.
        hidden: bool,
    },
    /// One file, which the core reads from disk.
    File {
        /// The file, by an absolute path. The Send's file has the name this one has.
        path: PathBuf,
    },
}

/// A Send to create.
#[derive(Clone, Serialize, Deserialize)]
pub struct NewSend {
    /// The Send's name, which only its owner sees.
    pub name: String,
    /// Notes for the owner. They are not shared.
    pub notes: Option<String>,
    /// What is shared.
    pub content: SendContent,
    /// When the server is to delete the Send, in seconds since the epoch: later than now,
    /// and no more than [`MAX_SEND_LIFETIME_SECS`] from now.
    pub deletion_date: u64,
    /// When the Send is to stop being handed out, if before it is deleted.
    pub expiration_date: Option<u64>,
    /// How many times the Send can be opened, if that is to be limited.
    pub max_access_count: Option<u32>,
    /// A password to ask for before the Send is handed over. Whoever is given the link has
    /// to be given this as well, some other way.
    pub password: Option<String>,
    /// Keep the owner's email address from whoever opens the Send.
    pub hide_email: bool,
    /// Make the Send switched off, to be switched on later.
    pub disabled: bool,
}

/// One change to make to an existing Send. What a Send carries cannot be exchanged: the
/// text of one that carries text can be rewritten, and a file stays the file it is.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendChange {
    /// Rename the Send.
    Name(String),
    /// Set or clear the owner's notes.
    Notes(Option<String>),
    /// Replace the text of a Send that carries text.
    Text(String),
    /// Say whether the text is to be concealed until asked for.
    TextHidden(bool),
    /// Move the day the server deletes the Send, within the same limits as for a new one.
    DeletionDate(u64),
    /// Set or clear the moment the Send stops being handed out.
    ExpirationDate(Option<u64>),
    /// Limit how many times the Send can be opened, or lift the limit.
    MaxAccessCount(Option<u32>),
    /// Ask for this password before the Send is handed over. Only a Send that has no
    /// password can be given one: a password that is there is taken off first, with
    /// [`crate::Core::remove_send_password`], because Bitwarden's service does not replace
    /// one with another.
    Password(String),
    /// Keep the owner's email address from whoever opens the Send, or do not.
    HideEmail(bool),
    /// Switch the Send off or on.
    Disabled(bool),
}

/// Builds the request that creates a Send.
///
/// `crypto` is for the new Send's own secret and `wrapped_secret` the owner's copy of it.
/// `file_name` is the name of the file, for a Send that carries one; how large the file is
/// once encrypted is added by the caller, who encrypts it.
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
                return Err(Error::InvalidInput("there is no text to send".into()));
            }
            let text = json!({ "text": fields.encrypt(text)?, "hidden": hidden });
            (wire::TEXT, text, Value::Null)
        }
        (SendContent::File { .. }, Some(file_name)) => {
            let file = json!({ "fileName": fields.encrypt(file_name)? });
            (wire::FILE, Value::Null, file)
        }
        (SendContent::File { .. }, None) => {
            return Err(Error::InvalidInput("the file to send has no name".into()));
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

/// Builds the request that updates a Send.
///
/// As with items, a Send is not rebuilt from this client's idea of one. `current` is the
/// Send as the server last described it; only what is being changed is replaced in it, and
/// the rest goes back as it came, including whatever this client has never heard of.
/// `crypto` is for that Send's own secret.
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
                    return Err(Error::InvalidInput("there is no text to send".into()));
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
                        "the Send already has a password; take that off first, and then give \
                         it the new one"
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
        // The two are held against each other whichever of them moved. A Send that has
        // expired already is no reason to refuse, as long as that is not what was asked for.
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

    // How the Send is protected is said in so many words, and stays as it is unless a
    // password is being set. A server that keeps a password is told that the Send has one
    // and is not given it again. Bitwarden's service goes by this field; Vaultwarden goes
    // by whether a password is in the request.
    let restricted_to_emails = object
        .get("emails")
        .and_then(Value::as_str)
        .is_some_and(|emails| !emails.trim().is_empty());
    if !restricted_to_emails {
        // Some servers refuse the mere mention of what they do not support.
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

/// The text part of a Send that carries text, created if it is missing.
fn text_part(
    object: &mut Map<String, Value>,
    kind: Option<u64>,
) -> Result<&mut Map<String, Value>> {
    if kind != Some(wire::TEXT) {
        return Err(Error::InvalidInput(
            "only a Send that carries text has text to change".into(),
        ));
    }
    let text = object.entry("text").or_insert(Value::Null);
    if text.is_null() {
        *text = json!({});
    }
    text.as_object_mut().ok_or_else(unexpected_shape)
}

/// Encrypts a value, or gives `null` for a missing or empty one.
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
        return Err(Error::InvalidInput(
            "the password for the Send is empty".into(),
        ));
    }
    Ok(password)
}

fn usable_count(count: u32) -> Result<u32> {
    // The protocol's number is a signed one.
    if count == 0 || i32::try_from(count).is_err() {
        return Err(Error::InvalidInput(
            "the number of times a Send can be opened has to be at least one".into(),
        ));
    }
    Ok(count)
}

/// Whether a Send can be deleted at `deletion` and, if it is to stop working sooner, expire
/// at `expiration`, when it is `now`: all in seconds since the epoch. These are the
/// servers' rules, checked here so that the answer comes before anything is encrypted or
/// uploaded, and in the same words whichever server it is. Whatever takes the times from
/// someone asks here as well, before it asks anything of the vault.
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
            "a Send has to be deleted at some time in the future".into(),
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
    Error::InvalidInput("a Send cannot be made to expire in the past".into())
}

fn expires_after_deletion() -> Error {
    Error::InvalidInput("a Send cannot expire after it has been deleted".into())
}

fn unexpected_shape() -> Error {
    Error::Server("the server described the Send in a shape this client does not expect".into())
}

#[cfg(test)]
mod tests {
    //! Bitwarden's test vectors have a Send in three of their accounts, given encrypted and
    //! decrypted. See `tests/vectors/bitwarden/README.md`.

    use data_encoding::{BASE64, BASE64URL_NOPAD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    use super::*;
    use crate::crypto::{KdfParams, MasterKey};

    const CLASSIC: &str = include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
    const CLASSIC_ARGON2: &str =
        include_str!("../tests/vectors/bitwarden/users/v1-argon2id-password.json");
    const NEWER: &str = include_str!("../tests/vectors/bitwarden/users/v2-argon2id-blob.json");

    /// A moment to call now, and one a week after it.
    const NOW: u64 = 1_800_000_000;
    const IN_A_WEEK: u64 = NOW + 7 * 86_400;

    /// The keys of the account a vector describes.
    fn keys_of(vector: &Value) -> KeyRing {
        let account = &vector["account"];
        let number = |value: &Value| u32::try_from(value.as_u64().expect("a number")).unwrap();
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
            .expect("a master password unlock method");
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
        serde_json::from_value(send.clone()).expect("a Send as a server describes it")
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

    /// What a server would say about a Send it was just asked to make.
    fn stored(request: &Value) -> Value {
        let mut stored = request.clone();
        let had_password = !stored["password"].is_null();
        stored["id"] = json!("3d4e5f60-1111-4222-8333-444455556666");
        stored["accessId"] = json!("YF9OPREREkKDM0REVVVmZg");
        stored["accessCount"] = json!(3);
        stored["revisionDate"] = json!("2027-01-15T08:00:00.123456Z");
        stored["object"] = json!("send");
        // Not what it was given, but its own record of it.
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

            // The secret that goes into the link is the one Bitwarden's code says it is.
            let crypto = record.crypto(&keys).unwrap();
            assert_eq!(
                crypto.link_secret(),
                expected["key"].as_str().unwrap(),
                "{name}"
            );
            // The account on the newer encryption keeps that secret in a newer value.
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

        // Another account's keys do not open it.
        assert!(matches!(
            record(send).view(&keys_of(&other)),
            Err(Error::Crypto(_))
        ));
        // Nor does the user key read what is in it: the name is not under that key.
        let keys = keys_of(&vector);
        let under_the_user_key = keys.for_item(None, None).unwrap();
        assert!(
            under_the_user_key
                .text(send["name"].as_str().unwrap())
                .is_err()
        );

        // A Send that lost its key, or whose text was swapped for another Send's, is not read.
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
        // One the server names no day of deletion for is not a Send as this client knows
        // them.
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

        // A file, with its size written as servers write it: a word or a number.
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

        // A kind that did not exist when this was written is listed by its name.
        let mut unknown = stored(&request);
        unknown["type"] = json!(2);
        unknown["data"] = json!({ "encryptionVersion": 1, "data": "opaque" });
        let view = record(&unknown).view(&keys).unwrap();
        assert_eq!(view.kind, SendKind::Other);
        assert_eq!(view.name, "Wifi for guests");
        assert_eq!((view.text, view.file_name), (None, None));

        // One that is restricted to email addresses says which.
        let mut restricted = stored(&request);
        restricted["authType"] = json!(0);
        restricted["emails"] = json!("a@example.com, b@example.com,,");
        let view = record(&restricted).view(&keys).unwrap();
        assert_eq!(view.emails, ["a@example.com", "b@example.com"]);
        assert!(!view.has_password);
    }

    /// PBKDF2-HMAC-SHA256 with one block of output, by its definition.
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

        // What is said in the clear.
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
        // Servers that do not have Sends restricted to email addresses refuse a request
        // that so much as mentions them.
        assert!(request.get("emails").is_none());
        // Nothing that was typed is.
        let written = request.to_string();
        for secret in ["Wifi", "party", "pässwörd", "open sesame"] {
            assert!(!written.contains(secret), "{secret} is in the request");
        }
        for encrypted in [
            &request["name"],
            &request["notes"],
            &request["text"]["text"],
        ] {
            assert!(encrypted.as_str().unwrap().starts_with("2."));
        }

        // The password is not sent. What is sent is made from it and from the secret in
        // the link, by PBKDF2, which is here worked out a second way.
        let secret = BASE64URL_NOPAD
            .decode(crypto.link_secret().as_bytes())
            .unwrap();
        assert_eq!(secret.len(), 16);
        assert_eq!(
            request["password"],
            json!(BASE64.encode(&pbkdf2(b"open sesame", &secret, 100_000)))
        );

        // Read back as the owner would read it after the server has stored it.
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

        // Without a password, the server is told there is none. And every Send has a secret
        // of its own.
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
        // Whoever builds the request has to have found the file's name.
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
                Err(other) => panic!("refused for another reason: {other}"),
                Ok(_) => panic!("a Send was made that should not be: {why}"),
            };
        let send = || text_send("hello");

        refused(text_send(""), "no text");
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
        // The last moment that is allowed is.
        let last = NewSend {
            deletion_date: NOW + MAX_SEND_LIFETIME_SECS,
            ..send()
        };
        assert!(new_request(&last, &crypto, &wrapped, None, NOW).is_ok());
        for (expiration, why) in [
            (NOW, "in the past"),
            (NOW - 86_400, "in the past"),
            (IN_A_WEEK + 1, "after it has been deleted"),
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
            "at least one",
        );
        refused(
            NewSend {
                max_access_count: Some(u32::MAX),
                ..send()
            },
            "at least one",
        );
        refused(
            NewSend {
                password: Some(String::new()),
                ..send()
            },
            "password for the Send is empty",
        );
    }

    #[test]
    fn an_edit_changes_what_it_was_asked_to_and_sends_the_rest_back() {
        let keys = classic_keys();
        let (crypto, wrapped) = keys.for_new_send().unwrap();
        let request = new_request(&text_send("hello"), &crypto, &wrapped, None, NOW).unwrap();
        let mut current = stored(&request);
        // Things this client has no model for, of the kind a newer server might add.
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

        // What the server says about a Send is not sent back to it as if it were part of
        // one, and its record of a password least of all.
        for name in [
            "id",
            "accessId",
            "accessCount",
            "revisionDate",
            "object",
            "password",
        ] {
            assert!(edited.get(name).is_none(), "{name} is in the update");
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

        // One change leaves every encrypted value but its own exactly as it came.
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
        // And what was set can be cleared again.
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

        // Given one, the Send says so, in both of the ways servers go by.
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

        // A Send that has one keeps it through a change to something else: the server is
        // told that there is a password, and is not sent one, least of all its own record
        // of the old one.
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
        // A server that says only one of the two is believed either way.
        for (password, auth_type) in [(json!("hash"), Value::Null), (Value::Null, json!(1))] {
            let mut current = protected.clone();
            current["password"] = password;
            current["authType"] = auth_type;
            let edited =
                edited_request(current, &[SendChange::Disabled(true)], &crypto, NOW).unwrap();
            assert_eq!(edited["authType"], 1);
            assert!(edited.get("password").is_none());
        }

        // It is not given another over the one it has. Bitwarden's service would keep the
        // old one and say nothing.
        match edited_request(
            protected,
            &[SendChange::Password("another".into())],
            &crypto,
            NOW,
        ) {
            Err(Error::InvalidInput(said)) => assert!(said.contains("already has a password")),
            other => panic!("a second password was accepted: {:?}", other.is_ok()),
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

        // A Send that carries a file has no text to change, and its file goes back as it is.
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

        // One restricted to email addresses stays restricted to them.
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

        // The same rules as for a new one.
        for (change, why) in [
            (SendChange::Name(" ".into()), "needs a name"),
            (SendChange::Text(String::new()), "no text"),
            (SendChange::DeletionDate(NOW), "in the future"),
            (
                SendChange::DeletionDate(NOW + MAX_SEND_LIFETIME_SECS + 1),
                "more than 31 days",
            ),
            (SendChange::ExpirationDate(Some(NOW)), "in the past"),
            (
                SendChange::ExpirationDate(Some(IN_A_WEEK + 1)),
                "after it has been deleted",
            ),
            (SendChange::MaxAccessCount(Some(0)), "at least one"),
        ] {
            match edited_request(text.clone(), &[change], &crypto, NOW) {
                Err(Error::InvalidInput(said)) => assert!(said.contains(why), "{said}"),
                other => panic!("{why}: {:?}", other.is_ok()),
            }
        }
        // A Send that has expired can still be put off being deleted; and bringing the
        // deletion forward to before it expires is refused, whichever of the two moved.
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
        // What is not a Send at all is the server's mistake.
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
            Err(other) => panic!("refused for another reason: {other}"),
            Ok(_) => panic!("an account that is only read was given a Send"),
        }
    }

    #[test]
    fn the_link_is_where_the_servers_web_vault_opens_sends() {
        let link = |base: &str| link(&server(base), "accessid", "secret").unwrap();
        // Bitwarden's service in the United States has an address of its own for Sends.
        assert_eq!(
            link("bitwarden.com"),
            "https://send.bitwarden.com/#accessid/secret"
        );
        assert_eq!(
            link("https://vault.bitwarden.com/"),
            "https://send.bitwarden.com/#accessid/secret"
        );
        // Its European service does not, and no other server does.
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
        // A server that did not say what the Send goes by leaves nothing to make a link of.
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
            // Named after another Send's id: the id wins.
            named("ffff-6", "cccc-3"),
        ];
        let found = |which: &str| resolve(which, &sends).map(|index| sends[index].id.as_str());

        assert_eq!(found("cccc-3").unwrap(), "cccc-3");
        assert_eq!(found("CCCC-3").unwrap(), "cccc-3");
        assert_eq!(found("Letter").unwrap(), "cccc-3");
        assert_eq!(found("  letter ").unwrap(), "cccc-3");
        // The exact name wins over the same name in another case.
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
            "2 Sends are named \"Twice\"; say which by its id: dddd-4, eeee-5"
        );
        // Part of a name is not a name.
        for which in ["Lett", "Wi", "Letter 2"] {
            assert!(matches!(found(which), Err(Error::NotFound(_))), "{which}");
        }
        assert!(matches!(found("  "), Err(Error::InvalidInput(_))));
    }
}
