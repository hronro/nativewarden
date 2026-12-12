//! Symmetric keys and authenticated encryption/decryption.

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    Error, PrivateKey, SendSecret,
    cose::{self, Holds},
    format::{self, IV_LENGTH, Parsed, Sealed, Stored},
    random_bytes,
};

/// A symmetric authenticated-encryption key.
///
/// Used for user keys, organization keys, item keys, and attachment keys. Supports two
/// formats:
///
/// - **Classic**: 64 bytes — 32 bytes for AES-256-CBC and 32 bytes for HMAC-SHA256.
///   Unauthenticated 32-byte keys are not supported. This crate both reads and writes with
///   classic keys.
/// - **Newer (COSE)**: 32-byte AEAD key bundled with its COSE algorithm ID and key ID. This
///   crate currently only decrypts with these keys (see [`SymmetricKey::can_encrypt`]).
///
/// A key only decrypts ciphertexts of its own format, though keys of either format can wrap
/// each other (e.g., a COSE user key wrapped under a classic master key, or a classic item
/// key wrapped under a COSE user key).
///
/// Key material is zeroized on drop and redacted in `Debug` output.
pub struct SymmetricKey(Kind);

enum Kind {
    Classic(Classic),
    Newer(cose::Key),
}

/// Expected purpose of a sealed CBOR payload. A payload sealed for one purpose cannot be
/// opened as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealedAs {
    /// Vault item contents.
    VaultItem = 1,
}

impl SymmetricKey {
    /// Byte length of a classic symmetric key (32-byte encryption key + 32-byte MAC key).
    pub const CLASSIC_LENGTH: usize = 64;

    /// Generates a new random classic symmetric key.
    pub fn generate() -> Result<Self, Error> {
        let bytes = Zeroizing::new(random_bytes::<64>()?);
        Self::from_bytes(&*bytes)
    }

    /// Parses a symmetric key from its stored or wrapped byte representation.
    ///
    /// 64 bytes represent a classic key (encryption key followed by MAC key). Longer buffers
    /// represent a padded `COSE_Key` (padded above 64 bytes so the two formats are unambiguous).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() == Self::CLASSIC_LENGTH {
            let mut encryption = Zeroizing::new([0; 32]);
            let mut authentication = Zeroizing::new([0; 32]);
            encryption.copy_from_slice(&bytes[..32]);
            authentication.copy_from_slice(&bytes[32..]);
            Ok(Self(Kind::Classic(Classic {
                encryption,
                authentication,
            })))
        } else if bytes.len() > Self::CLASSIC_LENGTH {
            let mut described = Zeroizing::new(bytes.to_vec());
            cose::unpad(&mut described).map_err(|_| Error::Malformed("invalid key padding"))?;
            cose::Key::decode(&described).map(|key| Self(Kind::Newer(key)))
        } else {
            Err(Error::KeyLength(bytes.len()))
        }
    }

    /// Serializes the key in the format accepted by [`SymmetricKey::from_bytes`].
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match &self.0 {
            Kind::Classic(key) => {
                let mut bytes = Zeroizing::new(Vec::with_capacity(Self::CLASSIC_LENGTH));
                bytes.extend_from_slice(&*key.encryption);
                bytes.extend_from_slice(&*key.authentication);
                bytes
            }
            Kind::Newer(key) => {
                // PKCS#7-style pad to at least 65 bytes (one byte longer than a classic key),
                // always adding at least one byte of padding.
                let described = key.encoded();
                let padded = (Self::CLASSIC_LENGTH + 1).max(described.len() + 1);
                let mut bytes = Zeroizing::new(Vec::with_capacity(padded));
                bytes.extend_from_slice(described);
                let padding = (padded - described.len()) as u8;
                bytes.resize(padded, padding);
                bytes
            }
        }
    }

    /// Compares two keys for equality in constant time (when lengths match).
    pub fn is_same_as(&self, other: &SymmetricKey) -> bool {
        let (mine, theirs) = (self.to_bytes(), other.to_bytes());
        if mine.len() != theirs.len() {
            return false;
        }
        let differing = mine
            .iter()
            .zip(theirs.iter())
            .fold(0_u8, |so_far, (one, other)| so_far | (one ^ other));
        std::hint::black_box(differing) == 0
    }

    /// Returns whether this key supports encryption. Classic keys do; COSE keys are
    /// read-only and return [`Error::ReadOnlyKey`] on encryption operations.
    pub fn can_encrypt(&self) -> bool {
        matches!(self.0, Kind::Classic(_))
    }

    /// Encrypts `plaintext` as a Bitwarden cipher string.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        Ok(self.classic()?.seal(plaintext)?.to_text())
    }

    /// Decrypts a Bitwarden cipher string after verifying its authentication tag.
    pub fn decrypt(&self, encrypted: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.open(format::parse(encrypted)?)
            .map(|(plaintext, _)| plaintext)
    }

    /// Decrypts a Bitwarden cipher string as UTF-8 text.
    pub fn decrypt_text(&self, encrypted: &str) -> Result<String, Error> {
        let plaintext = self.decrypt(encrypted)?;
        std::str::from_utf8(&plaintext)
            .map(str::to_owned)
            .map_err(|_| Error::NotText)
    }

    /// Encrypts another symmetric key (classic or COSE) with this key.
    pub fn wrap_key(&self, key: &SymmetricKey) -> Result<String, Error> {
        self.encrypt(&key.to_bytes())
    }

    /// Decrypts a wrapped symmetric key (classic or COSE).
    ///
    /// For COSE ciphertexts, rejects payloads whose content type does not indicate a key.
    pub fn unwrap_key(&self, wrapped: &str) -> Result<SymmetricKey, Error> {
        let (bytes, holds) = self.open(format::parse(wrapped)?)?;
        match holds {
            None | Some(Holds::LegacyKey) => SymmetricKey::from_bytes(&bytes),
            Some(Holds::CoseKey) => cose::Key::decode(&bytes).map(|key| Self(Kind::Newer(key))),
            Some(_) => Err(Error::WrongKind),
        }
    }

    /// Encrypts an account's RSA private key (as PKCS#8 DER) with this key.
    pub fn wrap_private_key(&self, key: &PrivateKey) -> Result<String, Error> {
        self.encrypt(&key.to_pkcs8_der()?)
    }

    /// Decrypts a wrapped RSA private key.
    ///
    /// For COSE ciphertexts, requires the payload content type to be a private key.
    pub fn unwrap_private_key(&self, wrapped: &str) -> Result<PrivateKey, Error> {
        let (der, holds) = self.open(format::parse(wrapped)?)?;
        match holds {
            None | Some(Holds::PrivateKey) => PrivateKey::from_pkcs8_der(&der),
            Some(_) => Err(Error::WrongKind),
        }
    }

    /// Encrypts a [`SendSecret`] with this key for storage on the server.
    pub fn wrap_send_secret(&self, secret: &SendSecret) -> Result<String, Error> {
        self.encrypt(&secret.to_bytes())
    }

    /// Decrypts a wrapped [`SendSecret`].
    ///
    /// For COSE ciphertexts, requires the payload content type to be raw bytes.
    pub fn unwrap_send_secret(&self, wrapped: &str) -> Result<SendSecret, Error> {
        let (bytes, holds) = self.open(format::parse(wrapped)?)?;
        match holds {
            None | Some(Holds::Bytes) => SendSecret::from_bytes(&bytes),
            Some(_) => Err(Error::WrongKind),
        }
    }

    /// Encrypts file contents into Bitwarden's binary attachment format.
    pub fn encrypt_file(&self, contents: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.classic()?.seal(contents)?.to_buffer())
    }

    /// Decrypts file contents from Bitwarden's binary attachment format.
    pub fn decrypt_file(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        match (&self.0, format::parse_buffer(stored)?) {
            (Kind::Classic(key), Stored::Sealed(sealed)) => key.open(&sealed),
            (Kind::Newer(key), Stored::Cose(message)) => {
                key.open_value(&message).map(|(contents, _)| contents)
            }
            _ => Err(Error::WrongKind),
        }
    }

    /// Decrypts a sealed COSE document, such as a v2 vault item stored as a single CBOR blob
    /// instead of individually encrypted fields.
    ///
    /// `wrapped_content_key` is the per-document COSE content key (as a cipher string wrapped
    /// with `self`), `sealed` is the base64-encoded COSE envelope, and `sealed_as` is the
    /// expected authenticated purpose. Returns the unpadded CBOR payload (see [`cbor::decode`]).
    ///
    /// [`cbor::decode`]: crate::cbor::decode
    pub fn unseal(
        &self,
        wrapped_content_key: &str,
        sealed: &str,
        sealed_as: SealedAs,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let content_key = self.unwrap_key(wrapped_content_key)?;
        // Sealed envelopes always use a COSE content key, regardless of how that key is wrapped.
        let Kind::Newer(content_key) = &content_key.0 else {
            return Err(Error::WrongKind);
        };
        content_key.open_sealed(&format::decode(sealed)?, sealed_as as i128)
    }

    /// Decrypts a parsed cipher string, also returning the COSE content type when present.
    fn open(&self, value: Parsed) -> Result<(Zeroizing<Vec<u8>>, Option<Holds>), Error> {
        match (&self.0, value) {
            (Kind::Classic(key), Parsed::Sealed(sealed)) => Ok((key.open(&sealed)?, None)),
            (Kind::Newer(key), Parsed::Cose(message)) => {
                let (plaintext, holds) = key.open_value(&message)?;
                Ok((plaintext, Some(holds)))
            }
            _ => Err(Error::WrongKind),
        }
    }

    fn classic(&self) -> Result<&Classic, Error> {
        match &self.0 {
            Kind::Classic(key) => Ok(key),
            Kind::Newer(_) => Err(Error::ReadOnlyKey),
        }
    }
}

/// Classic 64-byte symmetric key: AES-256-CBC + HMAC-SHA256.
struct Classic {
    encryption: Zeroizing<[u8; 32]>,
    authentication: Zeroizing<[u8; 32]>,
}

impl Classic {
    /// Encrypts with AES-256-CBC and computes HMAC-SHA256 over `iv || ciphertext`.
    fn seal(&self, plaintext: &[u8]) -> Result<Sealed, Error> {
        let iv = random_bytes::<IV_LENGTH>()?;
        let data = cbc::Encryptor::<Aes256>::new((&*self.encryption).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(plaintext);
        let mac = self.code_for(&iv, &data).finalize().into_bytes().into();
        Ok(Sealed { iv, mac, data })
    }

    /// Verifies the HMAC in constant time before decrypting.
    fn open(&self, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.code_for(&sealed.iv, &sealed.data)
            .verify_slice(&sealed.mac)
            .map_err(|_| Error::NotAuthentic)?;
        cbc::Decryptor::<Aes256>::new((&*self.encryption).into(), (&sealed.iv).into())
            .decrypt_padded_vec::<Pkcs7>(&sealed.data)
            .map(Zeroizing::new)
            // The MAC verified, so only someone with the key produced this ciphertext; invalid
            // padding here indicates a buggy writer rather than an attacker's padding oracle.
            .map_err(|_| Error::Decrypt)
    }

    fn code_for(&self, iv: &[u8], data: &[u8]) -> Hmac<Sha256> {
        let mut code = <Hmac<Sha256> as KeyInit>::new_from_slice(&*self.authentication)
            .expect("HMAC accepts keys of any length");
        code.update(iv);
        code.update(data);
        code
    }
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey(..)")
    }
}
