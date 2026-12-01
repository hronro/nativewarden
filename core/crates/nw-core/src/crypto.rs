//! Keys, and what the rest of the core does with them.
//!
//! The cryptography itself is in the `nw-crypto` crate. This module is the core's side of it:
//! which key an item is under, what happens to a key or an item that will not open, and the
//! core's own errors. The rest of the core speaks in [`KdfParams`], [`MasterKey`], [`KeyRing`]
//! and plain strings, and never names a key's bytes.

use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, PoisonError, RwLock},
};

use nw_crypto::{Kdf, PrivateKey, SealedAs, SendSecret, SymmetricKey, cbor};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{Error, Result},
    write::SshKeyInput,
};

/// How the master key is derived from the master password. The server chooses this per account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KdfParams {
    /// PBKDF2 with SHA-256.
    Pbkdf2 {
        /// Number of iterations.
        iterations: u32,
    },
    /// Argon2id.
    Argon2id {
        /// Number of passes.
        iterations: u32,
        /// Memory cost in mebibytes.
        memory_mib: u32,
        /// Degree of parallelism.
        parallelism: u32,
    },
}

impl KdfParams {
    fn to_kdf(&self) -> Kdf {
        match *self {
            KdfParams::Pbkdf2 { iterations } => Kdf::Pbkdf2 { iterations },
            KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            },
        }
    }
}

/// The key derived from the master password. It proves the password to the server and unwraps
/// the user key; it never encrypts vault data itself.
pub(crate) struct MasterKey(nw_crypto::MasterKey);

impl MasterKey {
    /// Runs the account's KDF. This is deliberately slow, so call it off the async executor.
    pub(crate) fn derive(password: &str, email: &str, kdf: &KdfParams) -> Result<Self> {
        nw_crypto::MasterKey::derive(password, email, &kdf.to_kdf())
            .map(Self)
            .map_err(|error| match error {
                // The settings are the server's. A server that names ones too weak to use is
                // either very old or not to be trusted with a hash of the password.
                nw_crypto::Error::Kdf(_) => Error::Server(format!(
                    "the server named key derivation settings this client will not use: {error}"
                )),
                other => Error::Crypto(format!("could not derive the master key: {other}")),
            })
    }

    /// The value sent to the server as the "password" at login.
    pub(crate) fn server_hash(&self, password: &str) -> String {
        self.0.server_hash(password)
    }
}

/// The unlocked keys of one account: the user key, the private key and one key per organisation.
pub(crate) struct KeyRing {
    user: Arc<SymmetricKey>,
    private: RwLock<Option<PrivateKey>>,
    organizations: RwLock<HashMap<Uuid, Arc<SymmetricKey>>>,
}

impl KeyRing {
    /// Unwraps the user key with the master key. A wrong master password fails here, with
    /// [`Error::WrongPassword`], because the wrapped key is authenticated.
    ///
    /// The user key can be of the classic kind or of one of the kinds Bitwarden's newer
    /// encryption uses. Either way it is kept under the master key in the same way.
    pub(crate) fn unlock(master_key: &MasterKey, protected_user_key: &str) -> Result<Self> {
        let user =
            master_key
                .0
                .unwrap_user_key(protected_user_key)
                .map_err(|error| match error {
                    nw_crypto::Error::NotAuthentic => Error::WrongPassword,
                    // Half a key, with nothing to authenticate with, or a value of a kind that
                    // never carried an authentication code.
                    nw_crypto::Error::KeyLength(32) | nw_crypto::Error::UnsupportedType(_) => {
                        Error::Unsupported(
                            "this account's key is still in an old format that carries no \
                         authentication; logging in to the web vault once brings it up to date"
                                .into(),
                        )
                    }
                    nw_crypto::Error::UnsupportedAlgorithm(_) => Error::Unsupported(format!(
                        "this account's key is for a cipher this client does not have yet: {error}"
                    )),
                    other => Error::Crypto(format!("could not decrypt the user key: {other}")),
                })?;
        Ok(Self {
            user: Arc::new(user),
            private: RwLock::default(),
            organizations: RwLock::default(),
        })
    }

    /// Whether `other` was opened to the same user key as this.
    pub(crate) fn has_user_key_of(&self, other: &KeyRing) -> bool {
        self.user.is_same_as(&other.user)
    }

    /// The user key, wrapped under a key made from a secret that only this device can
    /// produce, for keeping until it next does. `account` says whose key it is.
    pub(crate) fn wrap_for_device(&self, secret: &[u8], account: &str) -> Result<String> {
        let device = nw_crypto::DeviceKey::derive(secret, account).map_err(device_error)?;
        device
            .wrap(&self.user)
            .map_err(|error| Error::Crypto(format!("could not keep the user key: {error}")))
    }

    /// Opens the keys with what [`KeyRing::wrap_for_device`] kept and the secret the device
    /// has produced again. A secret that is not the one it was kept under opens nothing.
    pub(crate) fn unlock_with_device(secret: &[u8], account: &str, wrapped: &str) -> Result<Self> {
        let device = nw_crypto::DeviceKey::derive(secret, account).map_err(device_error)?;
        let user = device.unwrap(wrapped).map_err(|error| match error {
            nw_crypto::Error::NotAuthentic => Error::InvalidInput(
                "what this device kept no longer opens the vault; unlock with the master \
                 password and set it up again"
                    .into(),
            ),
            other => Error::Crypto(format!("could not read the user key: {other}")),
        })?;
        Ok(Self {
            user: Arc::new(user),
            private: RwLock::default(),
            organizations: RwLock::default(),
        })
    }

    /// A key for something this program keeps on this machine for itself, such as a cache.
    /// It is derived from the user key, so what is kept under it is as closed as the vault.
    pub(crate) fn local_key(&self, purpose: &str) -> Result<LocalKey> {
        nw_crypto::LocalKey::derive(&self.user, purpose)
            .map(LocalKey)
            .map_err(|error| Error::Crypto(format!("could not derive a key: {error}")))
    }

    /// Refuses, for an account whose vault this client reads and does not change.
    ///
    /// That is an account on Bitwarden's newer encryption. Its keys are of kinds that are
    /// only read with here, and its items are sealed as a whole, which is not written here
    /// either. Changing one field of such a vault in the old way would leave it half in one
    /// format and half in the other.
    pub(crate) fn check_writable(&self) -> Result<()> {
        if self.user.can_encrypt() {
            Ok(())
        } else {
            Err(Error::Unsupported(
                "changing the vault of an account that uses Bitwarden's newer encryption, \
                 which this client reads but does not write yet"
                    .into(),
            ))
        }
    }

    /// Unwraps the account's private key, which is needed to unwrap organisation keys.
    pub(crate) fn add_private_key(&self, protected_private_key: &str) -> Result<()> {
        let private_key = self
            .user
            .unwrap_private_key(protected_private_key)
            .map_err(crypto_error("could not decrypt the private key"))?;
        *self.private.write().unwrap_or_else(PoisonError::into_inner) = Some(private_key);
        Ok(())
    }

    /// Unwraps an organisation's key, which the server stores encrypted to our public key.
    pub(crate) fn add_organization_key(&self, organization: Uuid, shared_key: &str) -> Result<()> {
        let key = self
            .private
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .ok_or_else(|| Error::Crypto("the account's private key is missing".into()))?
            .unwrap_key(shared_key)
            .map_err(crypto_error("could not decrypt the organisation key"))?;
        self.organizations
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(organization, Arc::new(key));
        Ok(())
    }

    /// Whether the key for this organisation has been added.
    pub(crate) fn has_organization_key(&self, organization: Uuid) -> bool {
        self.organizations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&organization)
    }

    /// Starts decrypting one vault item.
    ///
    /// `organization` selects the organisation key instead of the user key. `item_key`, when the
    /// item has one, is unwrapped with that key and then used for the item's fields.
    pub(crate) fn for_item(
        &self,
        organization: Option<Uuid>,
        item_key: Option<&str>,
    ) -> Result<ItemCrypto<'_>> {
        let mut key = match organization {
            Some(id) => self
                .organizations
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .cloned()
                .ok_or_else(|| {
                    Error::Crypto("the key for the item's organisation is missing".into())
                })?,
            None => self.user.clone(),
        };
        if let Some(item_key) = item_key {
            key = Arc::new(
                key.unwrap_key(item_key)
                    .map_err(crypto_error("could not decrypt the item's key"))?,
            );
        }
        Ok(ItemCrypto {
            key,
            ring: PhantomData,
        })
    }
}

/// Decrypts the fields of one item, or of anything else encrypted with a single key.
pub(crate) struct ItemCrypto<'a> {
    key: Arc<SymmetricKey>,
    /// An item's decryptor does not outlive the unlocked keys it came from.
    ring: PhantomData<&'a KeyRing>,
}

impl ItemCrypto<'_> {
    /// Decrypts a text field.
    pub(crate) fn text(&self, encrypted: &str) -> Result<String> {
        self.key
            .decrypt_text(encrypted)
            .map_err(crypto_error("could not decrypt a field"))
    }

    /// Opens an item whose contents are sealed as one blob, the format newer accounts use.
    ///
    /// `wrapped_cek` is the blob's own key, wrapped with this decryptor's key, and `envelope`
    /// is the sealed data. What is sealed says which version of the contents it is; version 1
    /// is the one there is, and its contents come back as generic JSON for the model to read.
    pub(crate) fn open_blob(&self, wrapped_cek: &str, envelope: &str) -> Result<serde_json::Value> {
        let sealed = self
            .key
            .unseal(wrapped_cek, envelope, SealedAs::VaultItem)
            .map_err(crypto_error("could not open an item's sealed contents"))?;
        let sealed = cbor::decode(&sealed).map_err(|_| unreadable_contents())?;
        item_contents(&sealed)
    }

    /// Decrypts a file attached to the item.
    ///
    /// Attachments made by current clients have a key of their own, wrapped with the item's
    /// key. Older ones have none and are encrypted with the item's key directly.
    pub(crate) fn decrypt_file(
        &self,
        attachment_key: Option<&str>,
        contents: &[u8],
    ) -> Result<Vec<u8>> {
        let own_key;
        let key = match attachment_key {
            Some(wrapped) => {
                own_key = self
                    .key
                    .unwrap_key(wrapped)
                    .map_err(crypto_error("could not decrypt the attachment's key"))?;
                &own_key
            }
            None => &*self.key,
        };
        key.decrypt_file(contents)
            .map(|contents| contents.to_vec())
            .map_err(crypto_error("could not decrypt the attachment"))
    }

    /// A key for a new item to be kept under, as current clients give every item one: the
    /// key wrapped with this one, which is the user's, for the server to keep, and what
    /// encrypts the item's fields with it.
    pub(crate) fn new_item_key(&self) -> Result<(String, Self)> {
        let key =
            SymmetricKey::generate().map_err(crypto_error("could not make a key for the item"))?;
        let wrapped = self
            .key
            .wrap_key(&key)
            .map_err(crypto_error("could not encrypt the item's key"))?;
        Ok((
            wrapped,
            Self {
                key: Arc::new(key),
                ring: PhantomData,
            },
        ))
    }

    /// What a new attachment is encrypted with: a key of its own, as current clients give
    /// one, wrapped with the item's key for the server to keep, and what encrypts the file
    /// with it.
    pub(crate) fn new_attachment(&self) -> Result<(String, FileSealer)> {
        let key = SymmetricKey::generate()
            .map_err(crypto_error("could not make a key for the attachment"))?;
        let wrapped = self
            .key
            .wrap_key(&key)
            .map_err(crypto_error("could not encrypt the attachment's key"))?;
        Ok((wrapped, FileSealer(Arc::new(key))))
    }

    /// Encrypts a text field with the item's key.
    pub(crate) fn encrypt(&self, text: &str) -> Result<String> {
        self.key
            .encrypt(text.as_bytes())
            .map_err(|error| match error {
                nw_crypto::Error::ReadOnlyKey => Error::Unsupported(
                    "changing an item that is under a key of Bitwarden's newer encryption".into(),
                ),
                other => Error::Crypto(format!("could not encrypt a field: {other}")),
            })
    }

    /// Decrypts a text field that may be absent. An empty string counts as absent.
    pub(crate) fn optional(&self, encrypted: Option<&str>) -> Result<Option<String>> {
        match encrypted {
            Some(value) if !value.is_empty() => {
                Ok(Some(self.text(value)?).filter(|text| !text.is_empty()))
            }
            _ => Ok(None),
        }
    }
}

impl KeyRing {
    /// Starts reading or changing one Send, from the owner's copy of its secret, which is
    /// stored with the Send, encrypted with the user key.
    pub(crate) fn for_send(&self, wrapped_secret: &str) -> Result<SendCrypto<'_>> {
        let secret = self
            .user
            .unwrap_send_secret(wrapped_secret)
            .map_err(crypto_error("could not decrypt the Send's key"))?;
        SendCrypto::new(secret)
    }

    /// Makes the secret of a new Send. Returns it ready to encrypt with, and the copy of it
    /// to store with the Send, encrypted with the user key.
    pub(crate) fn for_new_send(&self) -> Result<(SendCrypto<'_>, String)> {
        // Asked first, so that an account this client only reads is told so in those words.
        self.check_writable()?;
        let secret =
            SendSecret::generate().map_err(crypto_error("could not make a key for the Send"))?;
        let wrapped = self
            .user
            .wrap_send_secret(&secret)
            .map_err(crypto_error("could not encrypt the Send's key"))?;
        Ok((SendCrypto::new(secret)?, wrapped))
    }
}

/// The secret of one Send, and the key made from it.
///
/// A Send is not encrypted with any of the account's keys, because the people it is shared
/// with have none of them. It has a secret of its own, which goes into the link they are
/// given, and its name, notes, text and file are encrypted with a key derived from that.
pub(crate) struct SendCrypto<'a> {
    secret: SendSecret,
    fields: ItemCrypto<'a>,
}

impl<'a> SendCrypto<'a> {
    fn new(secret: SendSecret) -> Result<Self> {
        let key = secret
            .key()
            .map_err(crypto_error("could not derive the Send's key"))?;
        Ok(Self {
            secret,
            fields: ItemCrypto {
                key: Arc::new(key),
                ring: PhantomData,
            },
        })
    }

    /// Reads and writes the Send's text fields.
    pub(crate) fn fields(&self) -> &ItemCrypto<'a> {
        &self.fields
    }

    /// The secret as it is written at the end of the link the Send is shared by.
    pub(crate) fn link_secret(&self) -> String {
        self.secret.to_link_text()
    }

    /// What the server is given in place of a password that is to be asked for before the
    /// Send is handed over. This takes a noticeable fraction of a second, on purpose.
    pub(crate) fn password_proof(&self, password: &str) -> String {
        self.secret.password_proof(password)
    }

    /// Something that encrypts a file with this Send's key and can be taken to another
    /// thread, away from the lock the keys are kept under: encrypting a large file takes
    /// seconds, and nothing else should have to wait for it. It is to be used at once and
    /// dropped.
    pub(crate) fn file_sealer(&self) -> FileSealer {
        FileSealer(self.fields.key.clone())
    }
}

/// Encrypts one file: that of a Send, or one attached to an item. See
/// [`SendCrypto::file_sealer`] and [`ItemCrypto::new_attachment`].
pub(crate) struct FileSealer(Arc<SymmetricKey>);

impl FileSealer {
    /// Encrypts the contents of the file into the bytes that are uploaded for it.
    pub(crate) fn seal(&self, contents: &[u8]) -> Result<Vec<u8>> {
        self.0
            .encrypt_file(contents)
            .map_err(crypto_error("could not encrypt the file"))
    }
}

fn crypto_error(context: &'static str) -> impl Fn(nw_crypto::Error) -> Error + 'static {
    move |error| Error::Crypto(format!("{context}: {error}"))
}

fn unreadable_contents() -> Error {
    Error::Crypto("an item's sealed contents are not in the expected shape".into())
}

/// The contents of an item out of what was sealed for it, which is the contents and the
/// version of their layout: `{"version": "1", "content": …}`. Version 1 is the one there is.
/// Another is said to be that, rather than read as if it were the one this client knows.
fn item_contents(sealed: &cbor::Value) -> Result<serde_json::Value> {
    let Some(serde_json::Value::Object(mut sealed)) = json_from(sealed) else {
        return Err(unreadable_contents());
    };
    match sealed.get("version").and_then(|version| version.as_str()) {
        Some("1") => sealed.remove("content").ok_or_else(unreadable_contents),
        Some(other) => Err(Error::Unsupported(format!(
            "an item's sealed contents are of version {other}"
        ))),
        None => Err(unreadable_contents()),
    }
}

/// What was read from CBOR, as JSON, which is what the model reads items from.
///
/// CBOR can say things JSON cannot. Of those, bytes become a list of numbers, the way they
/// would be written to JSON, and a tag is dropped in favour of what it is on. The rest has
/// no JSON to become and makes the whole value unreadable: a map with a key that is not
/// text, or with the same key twice, a whole number too large for JSON, and a fraction that
/// is not a number. The value is at most as deep as the CBOR reader lets it be.
fn json_from(value: &cbor::Value) -> Option<serde_json::Value> {
    use serde_json::Value as Json;
    Some(match value {
        cbor::Value::Null => Json::Null,
        cbor::Value::Bool(bool) => Json::Bool(*bool),
        cbor::Value::Integer(integer) => match u64::try_from(*integer) {
            Ok(positive) => Json::from(positive),
            Err(_) => Json::from(i64::try_from(*integer).ok()?),
        },
        cbor::Value::Float(float) => Json::Number(serde_json::Number::from_f64(*float)?),
        cbor::Value::Text(text) => Json::String(text.clone()),
        cbor::Value::Bytes(bytes) => bytes.iter().copied().map(Json::from).collect(),
        cbor::Value::Array(items) => {
            Json::Array(items.iter().map(json_from).collect::<Option<_>>()?)
        }
        cbor::Value::Map(pairs) => {
            let mut object = serde_json::Map::with_capacity(pairs.len());
            for (key, value) in pairs {
                let cbor::Value::Text(key) = key else {
                    return None;
                };
                if object.insert(key.clone(), json_from(value)?).is_some() {
                    return None;
                }
            }
            Json::Object(object)
        }
        cbor::Value::Tagged(_, value) => json_from(value)?,
    })
}

/// Thirty-two bytes from the operating system's secure random number generator.
pub(crate) fn random_block() -> [u8; 32] {
    // There is nothing to fall back on, and nothing sensible to do without it.
    nw_crypto::random_bytes().expect("the operating system's random number generator")
}

fn device_error(error: nw_crypto::Error) -> Error {
    match error {
        nw_crypto::Error::KeyLength(length) => Error::InvalidInput(format!(
            "a device's secret has to be at least {} bytes, and this one is {length}",
            nw_crypto::DeviceKey::SHORTEST_SECRET
        )),
        other => Error::Crypto(format!(
            "could not make a key from the device's secret: {other}"
        )),
    }
}

/// A key for what this program keeps on this machine for itself. See
/// [`KeyRing::local_key`].
pub(crate) struct LocalKey(nw_crypto::LocalKey);

impl LocalKey {
    /// A file name for `what` that does not say what it is.
    pub(crate) fn name(&self, what: &str) -> String {
        self.0.name(what)
    }

    /// A code that says `contents` were written down with this key and are as they were.
    pub(crate) fn tag(&self, contents: &[u8]) -> [u8; 32] {
        self.0.tag(contents)
    }

    pub(crate) fn is_tag_of(&self, tag: &[u8], contents: &[u8]) -> bool {
        self.0.is_tag_of(tag, contents)
    }

    pub(crate) fn seal(&self, contents: &[u8]) -> Result<Vec<u8>> {
        self.0
            .seal(contents)
            .map_err(|error| Error::Crypto(error.to_string()))
    }

    pub(crate) fn open(&self, kept: &[u8]) -> Result<Vec<u8>> {
        self.0
            .open(kept)
            .map(|contents| contents.to_vec())
            .map_err(|error| Error::Crypto(error.to_string()))
    }
}

/// Makes a new SSH key, as the three texts an item keeps.
pub fn generate_ssh_key() -> Result<SshKeyInput> {
    nw_crypto::ssh::SshKey::generate()
        .map(ssh_key_input)
        .map_err(|error| Error::Crypto(error.to_string()))
}

/// Reads a private SSH key someone already has, and works out the other two texts. The
/// error says what is wrong with a key that cannot be used.
pub fn read_ssh_key(private_key: &str) -> Result<SshKeyInput> {
    nw_crypto::ssh::SshKey::read(private_key)
        .map(ssh_key_input)
        .map_err(|error| Error::InvalidInput(error.to_string()))
}

/// The public key of a private SSH key, as SSH sends it and as an agent lists it.
pub(crate) fn ssh_public_blob(private_key: &str) -> Result<Vec<u8>> {
    nw_crypto::ssh::public_blob_of(private_key)
        .map_err(|error| Error::InvalidInput(error.to_string()))
}

/// The fingerprint of a public key, as `ssh-keygen -l` prints it.
pub(crate) fn ssh_fingerprint(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "SHA256:{}",
        data_encoding::BASE64_NOPAD.encode(&Sha256::digest(blob))
    )
}

/// Signs `data` with a private SSH key, as an agent does, if it is the key that `blob` says.
/// What comes back is the signature as SSH sends it.
pub(crate) fn ssh_sign(private_key: &str, blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
    let refused = |error: nw_crypto::Error| Error::InvalidInput(error.to_string());
    let signer = nw_crypto::ssh::SshSigner::read(private_key).map_err(refused)?;
    if signer.public_blob() != blob {
        return Err(Error::NotFound("the SSH key that was asked for".into()));
    }
    signer.sign(data, flags).map_err(refused)
}

fn ssh_key_input(key: nw_crypto::ssh::SshKey) -> SshKeyInput {
    SshKeyInput {
        private_key: key.private_key.to_string(),
        public_key: key.public_key,
        fingerprint: key.fingerprint,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sealed_contents_are_read_in_the_version_that_is_known_and_no_other() {
        use nw_crypto::cbor::Value as Cbor;
        let text = |text: &str| Cbor::Text(text.to_owned());
        let contents = || Cbor::Map(vec![(text("name"), text("An item"))]);
        let sealed = |version: Cbor| {
            item_contents(&Cbor::Map(vec![
                (text("version"), version),
                (text("content"), contents()),
            ]))
        };

        assert_eq!(sealed(text("1")).unwrap(), json!({ "name": "An item" }));
        // The order the two are written in does not matter.
        let reversed = Cbor::Map(vec![
            (text("content"), contents()),
            (text("version"), text("1")),
        ]);
        assert_eq!(
            item_contents(&reversed).unwrap(),
            json!({ "name": "An item" })
        );

        for version in ["2", "0", "1.0", "", " 1"] {
            match sealed(text(version)) {
                Err(Error::Unsupported(what)) => {
                    assert!(what.ends_with(&format!("version {version}")), "{what}");
                }
                other => panic!("version {version:?} was read: {other:?}"),
            }
        }
        // A version is a word, as Bitwarden writes it, and without one there is no telling.
        for unreadable in [
            sealed(Cbor::Integer(1)),
            sealed(Cbor::Null),
            item_contents(&Cbor::Map(vec![(text("content"), contents())])),
            item_contents(&Cbor::Map(vec![(text("version"), text("1"))])),
            item_contents(&contents()),
            item_contents(&Cbor::Array(vec![text("1"), contents()])),
            item_contents(&text("1")),
        ] {
            assert!(
                matches!(unreadable, Err(Error::Crypto(_))),
                "{unreadable:?}"
            );
        }
    }

    #[test]
    fn what_is_read_from_cbor_becomes_json_or_nothing() {
        use nw_crypto::cbor::Value as Cbor;
        let text = |text: &str| Cbor::Text(text.to_owned());

        let contents = Cbor::Map(vec![
            (text("name"), text("An item")),
            (text("notes"), Cbor::Null),
            (text("reprompt"), Cbor::Integer(0)),
            (text("favorite"), Cbor::Bool(true)),
            (text("score"), Cbor::Float(1.5)),
            (text("large"), Cbor::Integer(i128::from(u64::MAX))),
            (text("negative"), Cbor::Integer(i128::from(i64::MIN))),
            (text("raw"), Cbor::Bytes(vec![1, 2, 255])),
            (
                text("when"),
                Cbor::Tagged(0, Box::new(text("2024-01-08T00:00:00Z"))),
            ),
            (
                text("uris"),
                Cbor::Array(vec![Cbor::Map(vec![(
                    text("uri"),
                    text("https://a.example"),
                )])]),
            ),
        ]);
        assert_eq!(
            json_from(&contents),
            Some(json!({
                "name": "An item",
                "notes": null,
                "reprompt": 0,
                "favorite": true,
                "score": 1.5,
                "large": u64::MAX,
                "negative": i64::MIN,
                "raw": [1, 2, 255],
                "when": "2024-01-08T00:00:00Z",
                "uris": [{ "uri": "https://a.example" }],
            }))
        );

        // What JSON has no way of saying is not made to fit.
        for unsayable in [
            Cbor::Map(vec![(Cbor::Integer(1), text("a numbered field"))]),
            Cbor::Map(vec![(text("twice"), text("a")), (text("twice"), text("b"))]),
            Cbor::Integer(i128::from(u64::MAX) + 1),
            Cbor::Integer(i128::from(i64::MIN) - 1),
            Cbor::Float(f64::NAN),
            Cbor::Float(f64::INFINITY),
            Cbor::Array(vec![text("fine"), Cbor::Float(f64::NAN)]),
        ] {
            assert_eq!(json_from(&unsayable), None, "{unsayable:?}");
        }
    }
}
