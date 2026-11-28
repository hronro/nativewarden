//! Key handling and decryption.
//!
//! This is the only module that names `bitwarden_crypto` types. The rest of the core speaks in
//! [`KdfParams`], [`MasterKey`], [`KeyRing`] and plain strings, so a change in Bitwarden's crate
//! stays inside this file.

use std::num::NonZeroU32;

use bitwarden_crypto::{
    Decryptable, EncString, HashPurpose, Kdf, KeyStore, PrimitiveEncryptable, UnsignedSharedKey,
    generate_versioned_sealable, key_slot_ids,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};

key_slot_ids! {
    #[symmetric]
    pub enum SymmetricKeyId {
        User,
        Organization(Uuid),
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum PrivateKeyId {
        User,
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum SigningKeyId {
        User,
        #[local]
        Local(LocalId),
    }

    pub KeyIds => SymmetricKeyId, PrivateKeyId, SigningKeyId;
}

/// The contents of a version 1 item blob, kept generic. Interpreting it is the model's job; this
/// module only opens the envelope.
#[derive(PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
struct ItemBlobV1(serde_json::Value);

impl SealableData for ItemBlobV1 {}

impl std::fmt::Debug for ItemBlobV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The contents are an item's secrets.
        f.write_str("ItemBlobV1(..)")
    }
}

// Bitwarden versions the blob's contents inside the envelope. This generates the enum that
// reads the version tag; a version this client does not know fails to open.
generate_versioned_sealable!(
    ItemBlob,
    DataEnvelopeNamespace::VaultItem,
    [ItemBlobV1 => "1"]
);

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
    fn to_bitwarden(&self) -> Result<Kdf> {
        let non_zero = |value: u32, what: &str| {
            NonZeroU32::new(value)
                .ok_or_else(|| Error::Server(format!("the account's KDF has a zero {what}")))
        };
        Ok(match *self {
            KdfParams::Pbkdf2 { iterations } => Kdf::PBKDF2 {
                iterations: non_zero(iterations, "iteration count")?,
            },
            KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Kdf::Argon2id {
                iterations: non_zero(iterations, "iteration count")?,
                memory: non_zero(memory_mib, "memory cost")?,
                parallelism: non_zero(parallelism, "parallelism")?,
            },
        })
    }
}

/// The key derived from the master password. It proves the password to the server and unwraps
/// the user key; it never encrypts vault data itself.
pub(crate) struct MasterKey(bitwarden_crypto::MasterKey);

impl MasterKey {
    /// Runs the account's KDF. This is deliberately slow, so call it off the async executor.
    pub(crate) fn derive(password: &str, email: &str, kdf: &KdfParams) -> Result<Self> {
        bitwarden_crypto::MasterKey::derive(password, email, &kdf.to_bitwarden()?)
            .map(Self)
            .map_err(|error| Error::Crypto(format!("could not derive the master key: {error}")))
    }

    /// The value sent to the server as the "password" at login.
    pub(crate) fn server_hash(&self, password: &str) -> String {
        self.0
            .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization)
            .to_string()
    }
}

/// The unlocked keys of one account: the user key, the private key and one key per organisation.
///
/// Key material stays inside Bitwarden's `KeyStore`; callers only ever name a key by id.
pub(crate) struct KeyRing {
    store: KeyStore<KeyIds>,
}

impl KeyRing {
    /// Unwraps the user key with the master key. A wrong master password fails here, with
    /// [`Error::WrongPassword`], because the wrapped key is authenticated.
    pub(crate) fn unlock(master_key: &MasterKey, protected_user_key: &str) -> Result<Self> {
        let wrapped = parse_enc_string(protected_user_key)?;
        let user_key = master_key
            .0
            .decrypt_user_key(wrapped)
            .map_err(|_| Error::WrongPassword)?;

        let store = KeyStore::<KeyIds>::default();
        {
            let mut ctx = store.context_mut();
            let local = ctx.add_local_symmetric_key(user_key);
            ctx.persist_symmetric_key(local, SymmetricKeyId::User)
                .map_err(crypto_error("could not store the user key"))?;
        }
        Ok(Self { store })
    }

    /// Unwraps the account's private key, which is needed to unwrap organisation keys.
    pub(crate) fn add_private_key(&self, protected_private_key: &str) -> Result<()> {
        let wrapped = parse_enc_string(protected_private_key)?;
        let mut ctx = self.store.context_mut();
        let local = ctx
            .unwrap_private_key(SymmetricKeyId::User, &wrapped)
            .map_err(crypto_error("could not decrypt the private key"))?;
        ctx.persist_private_key(local, PrivateKeyId::User)
            .map_err(crypto_error("could not store the private key"))
    }

    /// Unwraps an organisation's key, which the server stores encrypted to our public key.
    pub(crate) fn add_organization_key(&self, organization: Uuid, shared_key: &str) -> Result<()> {
        let shared: UnsignedSharedKey = shared_key
            .parse()
            .map_err(crypto_error("could not parse the organisation key"))?;
        let mut ctx = self.store.context_mut();
        let local = shared
            .decapsulate(PrivateKeyId::User, &mut ctx)
            .map_err(crypto_error("could not decrypt the organisation key"))?;
        ctx.persist_symmetric_key(local, SymmetricKeyId::Organization(organization))
            .map_err(crypto_error("could not store the organisation key"))
    }

    /// Whether the account's own key is of the classic kind (AES-CBC with an HMAC), as opposed
    /// to the newer kind whose items are sealed blobs.
    pub(crate) fn is_classic(&self) -> bool {
        self.store
            .context()
            .is_v1_symmetric_key(SymmetricKeyId::User)
            .unwrap_or(false)
    }

    /// Whether the key for this organisation has been added.
    pub(crate) fn has_organization_key(&self, organization: Uuid) -> bool {
        self.store
            .context()
            .has_symmetric_key(SymmetricKeyId::Organization(organization))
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
        let mut ctx = self.store.context();
        let mut key = match organization {
            Some(id) => SymmetricKeyId::Organization(id),
            None => SymmetricKeyId::User,
        };
        if !ctx.has_symmetric_key(key) {
            return Err(Error::Crypto(
                "the key for the item's organisation is missing".into(),
            ));
        }
        if let Some(item_key) = item_key {
            key = ctx
                .unwrap_symmetric_key(key, &parse_enc_string(item_key)?)
                .map_err(crypto_error("could not decrypt the item's key"))?;
        }
        Ok(ItemCrypto { ctx, key })
    }
}

/// Decrypts the fields of one item, or of anything else encrypted with a single key.
pub(crate) struct ItemCrypto<'a> {
    ctx: bitwarden_crypto::KeyStoreContext<'a, KeyIds>,
    key: SymmetricKeyId,
}

impl ItemCrypto<'_> {
    /// Decrypts a text field.
    pub(crate) fn text(&mut self, encrypted: &str) -> Result<String> {
        parse_enc_string(encrypted)?
            .decrypt(&mut self.ctx, self.key)
            .map_err(crypto_error("could not decrypt a field"))
    }

    /// Opens an item whose contents are sealed as one blob, the format newer accounts use.
    ///
    /// `wrapped_cek` is the blob's content key, wrapped with this decryptor's key, and
    /// `envelope` is the sealed data. Returns the contents as generic JSON.
    pub(crate) fn open_blob(
        &mut self,
        wrapped_cek: &str,
        envelope: &str,
    ) -> Result<serde_json::Value> {
        let wrapped_cek = parse_enc_string(wrapped_cek)?;
        let envelope: DataEnvelope = envelope
            .parse()
            .map_err(|_| Error::Crypto("could not parse an item's sealed contents".into()))?;
        let blob: ItemBlob = envelope
            .unseal_with_wrapping_key(&self.key, &wrapped_cek, &mut self.ctx)
            .map_err(|error| {
                Error::Crypto(format!("could not open an item's sealed contents: {error}"))
            })?;
        let ItemBlob::ItemBlobV1(ItemBlobV1(contents)) = blob;
        Ok(contents)
    }

    /// Decrypts a file attached to the item.
    ///
    /// Attachments made by current clients have a key of their own, wrapped with the item's
    /// key. Older ones have none and are encrypted with the item's key directly.
    pub(crate) fn decrypt_file(
        &mut self,
        attachment_key: Option<&str>,
        contents: &[u8],
    ) -> Result<Vec<u8>> {
        let key = match attachment_key {
            Some(wrapped) => self
                .ctx
                .unwrap_symmetric_key(self.key, &parse_enc_string(wrapped)?)
                .map_err(crypto_error("could not decrypt the attachment's key"))?,
            None => self.key,
        };
        EncString::from_buffer(contents)
            .map_err(crypto_error(
                "the attachment is not in a format this client reads",
            ))?
            .decrypt(&mut self.ctx, key)
            .map_err(crypto_error("could not decrypt the attachment"))
    }

    /// Encrypts a text field with the item's key.
    pub(crate) fn encrypt(&mut self, text: &str) -> Result<String> {
        text.encrypt(&mut self.ctx, self.key)
            .map(|encrypted| encrypted.to_string())
            .map_err(crypto_error("could not encrypt a field"))
    }

    /// Decrypts a text field that may be absent. An empty string counts as absent.
    pub(crate) fn optional(&mut self, encrypted: Option<&str>) -> Result<Option<String>> {
        match encrypted {
            Some(value) if !value.is_empty() => {
                Ok(Some(self.text(value)?).filter(|text| !text.is_empty()))
            }
            _ => Ok(None),
        }
    }
}

fn parse_enc_string(value: &str) -> Result<EncString> {
    value
        .parse()
        .map_err(crypto_error("could not parse an encrypted value"))
}

fn crypto_error(
    context: &'static str,
) -> impl Fn(bitwarden_crypto::CryptoError) -> Error + 'static {
    move |error| Error::Crypto(format!("{context}: {error}"))
}

/// Thirty-two bytes from the operating system's secure random number generator.
pub(crate) fn random_block() -> [u8; 32] {
    *bitwarden_crypto::generate_random_bytes::<[u8; 32]>()
}
