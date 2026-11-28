//! Symmetric keys, and what is encrypted with them.

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    Error, PrivateKey,
    format::{self, IV_LENGTH, Parsed, Sealed},
    random_bytes,
};

/// A key that encrypts and authenticates: thirty-two bytes for AES-256 in CBC mode, and
/// thirty-two more for an HMAC-SHA256 over what was encrypted.
///
/// The user key is one of these, and so are an organisation's key, an item's own key and the
/// key of an attachment. There is no key without the second half: a key that could not
/// authenticate would have to take ciphertext on trust.
///
/// The bytes are wiped when the key is dropped, and `Debug` does not show them.
pub struct SymmetricKey {
    encryption: Zeroizing<[u8; 32]>,
    authentication: Zeroizing<[u8; 32]>,
}

impl SymmetricKey {
    /// How long a key is, in bytes.
    pub const LENGTH: usize = 64;

    /// A new random key.
    pub fn generate() -> Result<Self, Error> {
        let bytes = Zeroizing::new(random_bytes::<64>()?);
        Self::from_bytes(&*bytes)
    }

    /// A key from its sixty-four bytes: the encryption half, then the authentication half.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::LENGTH {
            return Err(Error::KeyLength(bytes.len()));
        }
        let mut encryption = Zeroizing::new([0; 32]);
        let mut authentication = Zeroizing::new([0; 32]);
        encryption.copy_from_slice(&bytes[..32]);
        authentication.copy_from_slice(&bytes[32..]);
        Ok(Self {
            encryption,
            authentication,
        })
    }

    /// The key's sixty-four bytes, in a buffer that wipes itself.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut bytes = Zeroizing::new([0; 64]);
        bytes[..32].copy_from_slice(&*self.encryption);
        bytes[32..].copy_from_slice(&*self.authentication);
        bytes
    }

    /// Encrypts `plaintext`, and returns it in the text form used in JSON.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        Ok(self.seal(plaintext)?.to_text())
    }

    /// Decrypts a value in text form. The authentication code is checked first, and nothing
    /// is decrypted if it does not match.
    pub fn decrypt(&self, encrypted: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        match format::parse(encrypted)? {
            Parsed::Sealed(sealed) => self.open(&sealed),
            Parsed::Encapsulated(_) => Err(Error::WrongKind),
        }
    }

    /// Decrypts a value that holds text.
    pub fn decrypt_text(&self, encrypted: &str) -> Result<String, Error> {
        let plaintext = self.decrypt(encrypted)?;
        std::str::from_utf8(&plaintext)
            .map(str::to_owned)
            .map_err(|_| Error::NotText)
    }

    /// Encrypts another key with this one, for storing next to what that key protects.
    pub fn wrap_key(&self, key: &SymmetricKey) -> Result<String, Error> {
        self.encrypt(&*key.to_bytes())
    }

    /// Decrypts a key that was encrypted with this one.
    ///
    /// A key of Bitwarden's newer kind can be wrapped this way too: an account that has moved
    /// to the newer encryption still keeps its user key under the master key as before. Such
    /// a key does not travel as bare bytes but with a description of itself, which makes it
    /// longer than a key of this kind can be, and that is how it is told apart here.
    pub fn unwrap_key(&self, wrapped: &str) -> Result<SymmetricKey, Error> {
        let bytes = self.decrypt(wrapped)?;
        if bytes.len() > Self::LENGTH {
            return Err(Error::NewerEncryption);
        }
        SymmetricKey::from_bytes(&bytes)
    }

    /// Encrypts a private key with this key, which is how an account's private key is kept.
    pub fn wrap_private_key(&self, key: &PrivateKey) -> Result<String, Error> {
        self.encrypt(&key.to_pkcs8_der()?)
    }

    /// Decrypts a private key that was encrypted with this key.
    pub fn unwrap_private_key(&self, wrapped: &str) -> Result<PrivateKey, Error> {
        PrivateKey::from_pkcs8_der(&self.decrypt(wrapped)?)
    }

    /// Encrypts the contents of a file, into the bytes that are stored for it.
    pub fn encrypt_file(&self, contents: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.seal(contents)?.to_buffer())
    }

    /// Decrypts the stored bytes of a file.
    pub fn decrypt_file(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.open(&Sealed::from_buffer(stored)?)
    }

    /// Encrypts, then authenticates the IV and the ciphertext together.
    fn seal(&self, plaintext: &[u8]) -> Result<Sealed, Error> {
        let iv = random_bytes::<IV_LENGTH>()?;
        let data = cbc::Encryptor::<Aes256>::new((&*self.encryption).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(plaintext);
        let mac = self.code_for(&iv, &data).finalize().into_bytes().into();
        Ok(Sealed { iv, mac, data })
    }

    /// Checks the authentication code, in constant time, and only then decrypts.
    fn open(&self, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.code_for(&sealed.iv, &sealed.data)
            .verify_slice(&sealed.mac)
            .map_err(|_| Error::NotAuthentic)?;
        cbc::Decryptor::<Aes256>::new((&*self.encryption).into(), (&sealed.iv).into())
            .decrypt_padded_vec::<Pkcs7>(&sealed.data)
            .map(Zeroizing::new)
            // Whoever made the value had the key, so this is not something an outsider can
            // probe for: it means a client wrote padding that is not padding.
            .map_err(|_| Error::Decrypt)
    }

    fn code_for(&self, iv: &[u8], data: &[u8]) -> Hmac<Sha256> {
        let mut code = <Hmac<Sha256> as KeyInit>::new_from_slice(&*self.authentication)
            .expect("HMAC takes a key of any length");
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
