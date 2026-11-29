//! The secret a Send is shared with.

use data_encoding::{BASE64, BASE64URL_NOPAD};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey, random_bytes};

/// The secret of one Send: sixteen random bytes.
///
/// A Send is something handed to a person who has no account: they are given a link, and
/// the link has to be enough. So what a Send is encrypted with is not kept under any of the
/// account's keys alone. It is this secret, which goes into the link after the `#`, the part
/// of an address that a browser does not send to the server. The owner's copy is stored with
/// the Send, encrypted with the user key: see [`SymmetricKey::wrap_send_secret`].
///
/// The secret itself encrypts nothing. Two things are made from it:
///
/// - [`SendSecret::key`], the key the Send's name, notes, text and file are encrypted with;
/// - [`SendSecret::password_proof`], which is what the server is given when a Send is to be
///   opened with a password as well.
///
/// The bytes are wiped when it is dropped, and `Debug` does not show them.
pub struct SendSecret(Zeroizing<[u8; SendSecret::LENGTH]>);

impl SendSecret {
    /// How long the secret is, in bytes.
    pub const LENGTH: usize = 16;

    /// How many rounds of PBKDF2 a password proof takes. Every client has to use the same
    /// number, since the server only compares what it is given.
    pub const PASSWORD_ITERATIONS: u32 = 100_000;

    /// A new random secret, for a new Send.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(Zeroizing::new(random_bytes()?)))
    }

    /// The secret from its bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut secret = Zeroizing::new([0; Self::LENGTH]);
        if bytes.len() != secret.len() {
            return Err(Error::KeyLength(bytes.len()));
        }
        secret.copy_from_slice(bytes);
        Ok(Self(secret))
    }

    /// The secret's bytes, in a buffer that wipes itself.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_vec())
    }

    /// The secret as it is written into a link: base64 in the alphabet that is safe in an
    /// address, without padding.
    pub fn to_link_text(&self) -> String {
        BASE64URL_NOPAD.encode(&*self.0)
    }

    /// The key the Send's contents are encrypted with: HKDF-SHA256 over the secret, with a
    /// fixed salt and purpose, stretched to the sixty-four bytes of a classic key. Whoever
    /// has the link derives the same key from the secret in it.
    pub fn key(&self) -> Result<SymmetricKey, Error> {
        let mut bytes = Zeroizing::new([0; SymmetricKey::CLASSIC_LENGTH]);
        Hkdf::<Sha256>::new(Some(b"bitwarden-send"), &*self.0)
            .expand(b"send", &mut *bytes)
            .map_err(|_| Error::KeyLength(SymmetricKey::CLASSIC_LENGTH))?;
        SymmetricKey::from_bytes(&*bytes)
    }

    /// What the server is given as the password of a Send that needs one to be opened:
    /// PBKDF2-HMAC-SHA256 of the password, salted with the secret, in base64.
    ///
    /// The password is therefore never sent, and it protects nothing by itself: it is the
    /// server that asks for this before it hands the encrypted Send over. What the proof
    /// adds is that only someone who has the link as well can make it.
    pub fn password_proof(&self, password: &str) -> String {
        let mut proof = Zeroizing::new([0; 32]);
        pbkdf2_hmac::<Sha256>(
            password.as_bytes(),
            &*self.0,
            Self::PASSWORD_ITERATIONS,
            &mut *proof,
        );
        BASE64.encode(&*proof)
    }
}

impl std::fmt::Debug for SendSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SendSecret(..)")
    }
}
