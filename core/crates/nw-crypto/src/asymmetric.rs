//! Account RSA key pair used to share symmetric keys (such as organization keys) between
//! accounts.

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

/// Minimum RSA key size in bits. Bitwarden accounts use 2048-bit RSA keys.
const KEY_BITS: usize = 2048;

/// An account's RSA private key, used to unwrap organization keys encrypted to the matching
/// public key.
///
/// Key material is zeroized on drop and redacted in `Debug` output.
pub struct PrivateKey(rsa::PrivateKey);

impl PrivateKey {
    /// Generates a new 2048-bit RSA key pair.
    pub fn generate() -> Result<Self, Error> {
        rsa::PrivateKey::new(&mut getrandom::SysRng, KEY_BITS)
            .map(Self)
            .map_err(|_| Error::Random)
    }

    /// Parses an RSA private key from PKCS#8 DER bytes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let key = rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| Error::RsaKey("private"))?;
        key.validate().map_err(|_| Error::RsaKey("private"))?;
        long_enough(key.size(), "private")?;
        Ok(Self(key))
    }

    /// Serializes the private key to PKCS#8 DER in a zeroizing buffer.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0
            .to_pkcs8_der()
            .map(|document| document.to_bytes())
            .map_err(|_| Error::RsaKey("private"))
    }

    /// Returns the corresponding public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.to_public_key())
    }

    /// Decrypts a symmetric key encapsulated with this key pair's public key.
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

/// An account's RSA public key, used to wrap symmetric keys for that account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(rsa::PublicKey);

impl PublicKey {
    /// Parses an RSA public key from SubjectPublicKeyInfo (SPKI) DER bytes.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        let key = rsa::PublicKey::from_public_key_der(der).map_err(|_| Error::RsaKey("public"))?;
        long_enough(key.size(), "public")?;
        Ok(Self(key))
    }

    /// Serializes the public key to SubjectPublicKeyInfo (SPKI) DER bytes.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.0
            .to_public_key_der()
            .map(|document| document.into_vec())
            .map_err(|_| Error::RsaKey("public"))
    }

    /// Encrypts a symmetric key to this public key using RSA-OAEP with SHA-1 (the format all
    /// Bitwarden clients emit).
    pub fn wrap_key(&self, key: &SymmetricKey) -> Result<String, Error> {
        self.0
            .oaep_encrypt::<Sha1>(&key.to_bytes())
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
