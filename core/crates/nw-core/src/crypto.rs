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

use nw_crypto::{Kdf, PrivateKey, SymmetricKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};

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
    pub(crate) fn unlock(master_key: &MasterKey, protected_user_key: &str) -> Result<Self> {
        let user =
            master_key
                .0
                .unwrap_user_key(protected_user_key)
                .map_err(|error| match error {
                    nw_crypto::Error::NotAuthentic => Error::WrongPassword,
                    nw_crypto::Error::NewerEncryption => Error::Unsupported(
                        "this account uses Bitwarden's newer encryption, which this client cannot \
                     read yet"
                            .into(),
                    ),
                    // Half a key, with nothing to authenticate with, or a value of a kind
                    // that never carried an authentication code.
                    nw_crypto::Error::KeyLength(32) | nw_crypto::Error::UnsupportedType(_) => {
                        Error::Unsupported(
                            "this account's key is still in an old format that carries no \
                     authentication; logging in to the web vault once brings it up to date"
                                .into(),
                        )
                    }
                    other => Error::Crypto(format!("could not decrypt the user key: {other}")),
                })?;
        Ok(Self {
            user: Arc::new(user),
            private: RwLock::default(),
            organizations: RwLock::default(),
        })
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
    /// That format belongs to Bitwarden's newer encryption, which is not implemented yet. An
    /// account of that kind does not unlock at all, so this is only reached by an item that
    /// claims the format inside an account that does not use it.
    pub(crate) fn open_blob(
        &self,
        _wrapped_cek: &str,
        _envelope: &str,
    ) -> Result<serde_json::Value> {
        Err(Error::Unsupported(
            "an item sealed with Bitwarden's newer encryption".into(),
        ))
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

    /// Encrypts a text field with the item's key.
    pub(crate) fn encrypt(&self, text: &str) -> Result<String> {
        self.key
            .encrypt(text.as_bytes())
            .map_err(crypto_error("could not encrypt a field"))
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

fn crypto_error(context: &'static str) -> impl Fn(nw_crypto::Error) -> Error + 'static {
    move |error| Error::Crypto(format!("{context}: {error}"))
}

/// Thirty-two bytes from the operating system's secure random number generator.
pub(crate) fn random_block() -> [u8; 32] {
    // There is nothing to fall back on, and nothing sensible to do without it.
    nw_crypto::random_bytes().expect("the operating system's random number generator")
}
