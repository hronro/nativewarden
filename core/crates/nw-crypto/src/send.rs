//! Per-Send random secrets and derived keys.

use data_encoding::{BASE64, BASE64URL_NOPAD};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey, random_bytes};

/// A random 16-byte secret for a Bitwarden Send.
///
/// Recipients without a Bitwarden account receive this secret in the URL fragment (`#...`),
/// which browsers do not send to the server. The sender's copy is stored on the server
/// encrypted with the user key (see [`SymmetricKey::wrap_send_secret`]).
///
/// Two values are derived from this secret:
///
/// - [`SendSecret::key`]: the symmetric key that encrypts the Send's name, notes, text, and
///   attached file.
/// - [`SendSecret::password_proof`]: the password hash verified by the server for
///   password-protected Sends.
///
/// Zeroized on drop and redacted in `Debug` output.
pub struct SendSecret(Zeroizing<[u8; SendSecret::LENGTH]>);

impl SendSecret {
    /// Byte length of a Send secret.
    pub const LENGTH: usize = 16;

    /// Fixed PBKDF2 iteration count for Send password hashes (must match all Bitwarden
    /// clients because the server compares hashes directly).
    pub const PASSWORD_ITERATIONS: u32 = 100_000;

    /// Generates a new random secret for a Send.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(Zeroizing::new(random_bytes()?)))
    }

    /// Constructs a `SendSecret` from raw bytes (must be [`SendSecret::LENGTH`] bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut secret = Zeroizing::new([0; Self::LENGTH]);
        if bytes.len() != secret.len() {
            return Err(Error::KeyLength(bytes.len()));
        }
        secret.copy_from_slice(bytes);
        Ok(Self(secret))
    }

    /// Returns the raw secret bytes in a zeroizing buffer.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_vec())
    }

    /// Encodes the secret as unpadded URL-safe base64 for use in a Send link.
    pub fn to_link_text(&self) -> String {
        BASE64URL_NOPAD.encode(&*self.0)
    }

    /// Derives the 64-byte classic symmetric key used to encrypt the Send's contents via
    /// HKDF-SHA256.
    pub fn key(&self) -> Result<SymmetricKey, Error> {
        let mut bytes = Zeroizing::new([0; SymmetricKey::CLASSIC_LENGTH]);
        Hkdf::<Sha256>::new(Some(b"bitwarden-send"), &*self.0)
            .expand(b"send", &mut *bytes)
            .map_err(|_| Error::KeyLength(SymmetricKey::CLASSIC_LENGTH))?;
        SymmetricKey::from_bytes(&*bytes)
    }

    /// Computes the base64-encoded PBKDF2-HMAC-SHA256 hash of a Send's access password,
    /// salted with this secret.
    ///
    /// The password is verified by the server before returning the encrypted Send; it is not
    /// used to encrypt the payload itself, though computing the proof requires the link secret.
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
