//! The account's RSA key pair, which is how a key is handed from one account to another.

use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    traits::PublicKeyParts,
};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    Error, SymmetricKey,
    format::{self, OaepHash, Parsed},
};

/// Bitwarden's accounts have 2048-bit RSA keys. Nothing shorter is accepted.
const KEY_BITS: usize = 2048;

/// An account's private key. An organisation's key is stored encrypted to the matching
/// public key, once for each member, and this is what decrypts it.
///
/// The key is wiped when it is dropped, and `Debug` does not show it.
pub struct PrivateKey(rsa::PrivateKey);

impl PrivateKey {
    /// A new key pair. This takes a moment.
    pub fn generate() -> Result<Self, Error> {
        rsa::PrivateKey::new(&mut getrandom::SysRng, KEY_BITS)
            .map(Self)
            .map_err(|_| Error::Random)
    }

    /// A private key from its PKCS #8 encoding, which is what is stored, encrypted, for an
    /// account.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let key = rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| Error::RsaKey("private"))?;
        key.validate().map_err(|_| Error::RsaKey("private"))?;
        long_enough(key.size(), "private")?;
        Ok(Self(key))
    }

    /// The key in PKCS #8 encoding, in a buffer that wipes itself.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0
            .to_pkcs8_der()
            .map(|document| document.to_bytes())
            .map_err(|_| Error::RsaKey("private"))
    }

    /// The public half.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.to_public_key())
    }

    /// Decrypts a symmetric key that was encrypted to this key pair's public key.
    pub fn unwrap_key(&self, encapsulated: &str) -> Result<SymmetricKey, Error> {
        let Parsed::Encapsulated(encapsulated) = format::parse(encapsulated)? else {
            return Err(Error::WrongKind);
        };
        let bytes = match encapsulated.hash {
            OaepHash::Sha1 => self.0.oaep_decrypt::<Sha1>(&encapsulated.data),
            OaepHash::Sha256 => self.0.oaep_decrypt::<Sha256>(&encapsulated.data),
        }
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)?;
        SymmetricKey::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

/// An account's public key. Anyone may have it; it encrypts a key so that only the account
/// can read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(rsa::PublicKey);

impl PublicKey {
    /// A public key from its SubjectPublicKeyInfo encoding, which is what a server hands out.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        let key = rsa::PublicKey::from_public_key_der(der).map_err(|_| Error::RsaKey("public"))?;
        long_enough(key.size(), "public")?;
        Ok(Self(key))
    }

    /// The key in SubjectPublicKeyInfo encoding.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.0
            .to_public_key_der()
            .map(|document| document.into_vec())
            .map_err(|_| Error::RsaKey("public"))
    }

    /// Encrypts a symmetric key to this public key, with RSA-OAEP and SHA-1, which is what
    /// every client writes and reads for this.
    pub fn wrap_key(&self, key: &SymmetricKey) -> Result<String, Error> {
        self.0
            .oaep_encrypt::<Sha1>(&*key.to_bytes())
            .map(|data| format::encapsulated_to_text(&data))
            .map_err(|_| Error::Random)
    }
}

fn long_enough(size_in_bytes: usize, which: &'static str) -> Result<(), Error> {
    if size_in_bytes * 8 < KEY_BITS {
        return Err(Error::RsaKey(which));
    }
    Ok(())
}
