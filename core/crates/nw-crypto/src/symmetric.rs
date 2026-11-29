//! Symmetric keys, and what is encrypted with them.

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

/// A key that encrypts and authenticates.
///
/// The user key is one of these, and so are an organisation's key, an item's own key and the
/// key of an attachment. There are two kinds, and a key knows which it is:
///
/// - The **classic** kind is sixty-four bytes: thirty-two for AES-256 in CBC mode, and
///   thirty-two more for an HMAC-SHA256 over what was encrypted. There is no key without the
///   second half: a key that could not authenticate would have to take ciphertext on trust.
///   This crate reads and writes with these.
/// - The **newer** kinds are thirty-two bytes for a cipher that authenticates by itself, and
///   they travel with the name of that cipher and an identifier of their own. This crate
///   reads with these and does not write: see [`SymmetricKey::can_encrypt`].
///
/// A value says which kind of key it was made with, and a key reads no value of the other
/// kind. Which key encrypts which is not fixed, though: a newer user key is kept under a
/// classic master key, and a classic item key under a newer user key.
///
/// The bytes are wiped when the key is dropped, and `Debug` does not show them.
pub struct SymmetricKey(Kind);

enum Kind {
    Classic(Classic),
    Newer(cose::Key),
}

/// What sealed data was sealed as. Data sealed as one thing does not open as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealedAs {
    /// The contents of a vault item.
    VaultItem = 1,
}

impl SymmetricKey {
    /// How long a key of the classic kind is, in bytes.
    pub const CLASSIC_LENGTH: usize = 64;

    /// A new random key, of the classic kind.
    pub fn generate() -> Result<Self, Error> {
        let bytes = Zeroizing::new(random_bytes::<64>()?);
        Self::from_bytes(&*bytes)
    }

    /// A key from the bytes it is stored and wrapped as.
    ///
    /// Sixty-four bytes are a key of the classic kind: the encryption half, then the
    /// authentication half. Anything longer is a key of a newer kind, which describes
    /// itself, and is padded so that it cannot be sixty-four bytes long by accident.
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
            // Padding that is not padding means these bytes are not a key.
            cose::unpad(&mut described)
                .map_err(|_| Error::Malformed("the key's padding is not padding"))?;
            cose::Key::decode(&described).map(|key| Self(Kind::Newer(key)))
        } else {
            Err(Error::KeyLength(bytes.len()))
        }
    }

    /// The key's bytes as [`SymmetricKey::from_bytes`] takes them, in a buffer that wipes
    /// itself.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match &self.0 {
            Kind::Classic(key) => {
                let mut bytes = Zeroizing::new(Vec::with_capacity(Self::CLASSIC_LENGTH));
                bytes.extend_from_slice(&*key.encryption);
                bytes.extend_from_slice(&*key.authentication);
                bytes
            }
            Kind::Newer(key) => {
                // Padded to one byte more than a classic key at the least, and by at least
                // one byte, each byte of padding saying how many there are.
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

    /// Whether `other` is this very key. The answer takes as long whether or not it is, and
    /// wherever the two first differ.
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

    /// Whether this key can be encrypted with here. A key of the classic kind can. One of
    /// the newer kinds is read with only, and everything that would encrypt with it answers
    /// [`Error::ReadOnlyKey`].
    pub fn can_encrypt(&self) -> bool {
        matches!(self.0, Kind::Classic(_))
    }

    /// Encrypts `plaintext`, and returns it in the text form used in JSON.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        Ok(self.classic()?.seal(plaintext)?.to_text())
    }

    /// Decrypts a value in text form. Whether the value is authentic is settled first, and
    /// nothing of a value that is not is given back.
    pub fn decrypt(&self, encrypted: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.open(format::parse(encrypted)?)
            .map(|(plaintext, _)| plaintext)
    }

    /// Decrypts a value that holds text.
    pub fn decrypt_text(&self, encrypted: &str) -> Result<String, Error> {
        let plaintext = self.decrypt(encrypted)?;
        std::str::from_utf8(&plaintext)
            .map(str::to_owned)
            .map_err(|_| Error::NotText)
    }

    /// Encrypts another key, of either kind, with this one, for storing next to what that
    /// key protects.
    pub fn wrap_key(&self, key: &SymmetricKey) -> Result<String, Error> {
        self.encrypt(&key.to_bytes())
    }

    /// Decrypts a key that was encrypted with this one. The key that comes out can be of
    /// either kind.
    ///
    /// A value of the newer encryption says what it holds, and one that does not say it
    /// holds a key is not taken for one.
    pub fn unwrap_key(&self, wrapped: &str) -> Result<SymmetricKey, Error> {
        let (bytes, holds) = self.open(format::parse(wrapped)?)?;
        match holds {
            None | Some(Holds::LegacyKey) => SymmetricKey::from_bytes(&bytes),
            Some(Holds::CoseKey) => cose::Key::decode(&bytes).map(|key| Self(Kind::Newer(key))),
            Some(_) => Err(Error::WrongKind),
        }
    }

    /// Encrypts a private key with this key, which is how an account's private key is kept.
    pub fn wrap_private_key(&self, key: &PrivateKey) -> Result<String, Error> {
        self.encrypt(&key.to_pkcs8_der()?)
    }

    /// Decrypts a private key that was encrypted with this key.
    ///
    /// As with [`SymmetricKey::unwrap_key`], a value of the newer encryption has to say that
    /// a private key is what it holds.
    pub fn unwrap_private_key(&self, wrapped: &str) -> Result<PrivateKey, Error> {
        let (der, holds) = self.open(format::parse(wrapped)?)?;
        match holds {
            None | Some(Holds::PrivateKey) => PrivateKey::from_pkcs8_der(&der),
            Some(_) => Err(Error::WrongKind),
        }
    }

    /// Encrypts the secret of a Send with this key, which is how the owner of a Send keeps
    /// the secret that the people it is shared with get in a link.
    pub fn wrap_send_secret(&self, secret: &SendSecret) -> Result<String, Error> {
        self.encrypt(&secret.to_bytes())
    }

    /// Decrypts the secret of a Send that was encrypted with this key.
    ///
    /// A value of the newer encryption says what it holds, and the secret of a Send is
    /// plain bytes: one that says it holds a key, or text, is not taken for one.
    pub fn unwrap_send_secret(&self, wrapped: &str) -> Result<SendSecret, Error> {
        let (bytes, holds) = self.open(format::parse(wrapped)?)?;
        match holds {
            None | Some(Holds::Bytes) => SendSecret::from_bytes(&bytes),
            Some(_) => Err(Error::WrongKind),
        }
    }

    /// Encrypts the contents of a file, into the bytes that are stored for it.
    pub fn encrypt_file(&self, contents: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.classic()?.seal(contents)?.to_buffer())
    }

    /// Decrypts the stored bytes of a file.
    pub fn decrypt_file(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        match (&self.0, format::parse_buffer(stored)?) {
            (Kind::Classic(key), Stored::Sealed(sealed)) => key.open(&sealed),
            (Kind::Newer(key), Stored::Cose(message)) => {
                key.open_value(&message).map(|(contents, _)| contents)
            }
            _ => Err(Error::WrongKind),
        }
    }

    /// Opens data that was sealed as a whole, which is how the newer encryption keeps the
    /// contents of a vault item: not field by field, but as one encrypted document.
    ///
    /// Such data has a key of its own, used for nothing else, and that key is stored next to
    /// it, wrapped with this one. `wrapped_content_key` is that, in text form, and `sealed`
    /// is the data itself, in base64. `sealed_as` is what the data is expected to be, which
    /// it says itself, under the same authentication as its contents.
    ///
    /// What comes back is CBOR, with the padding taken off: see [`cbor::decode`].
    ///
    /// [`cbor::decode`]: crate::cbor::decode
    pub fn unseal(
        &self,
        wrapped_content_key: &str,
        sealed: &str,
        sealed_as: SealedAs,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let content_key = self.unwrap_key(wrapped_content_key)?;
        // Sealed data is always of the newer encryption, whatever its key is wrapped with.
        let Kind::Newer(content_key) = &content_key.0 else {
            return Err(Error::WrongKind);
        };
        content_key.open_sealed(&format::decode(sealed)?, sealed_as as i128)
    }

    /// Decrypts a value that has been taken apart, and says what it holds if it says so
    /// itself, which only values of the newer encryption do.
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

/// A key of the classic kind: AES-256 in CBC mode, and an HMAC-SHA256.
struct Classic {
    encryption: Zeroizing<[u8; 32]>,
    authentication: Zeroizing<[u8; 32]>,
}

impl Classic {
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
