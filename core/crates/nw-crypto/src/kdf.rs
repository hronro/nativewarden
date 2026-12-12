//! Master key derivation and master password hashing.

use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey};

/// Key derivation settings used to derive the master key from the master password.
/// Provided per account by the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kdf {
    /// PBKDF2-HMAC-SHA256.
    Pbkdf2 {
        /// Number of iterations.
        iterations: u32,
    },
    /// Argon2id.
    Argon2id {
        /// Number of passes (time cost).
        iterations: u32,
        /// Memory size in MiB.
        memory_mib: u32,
        /// Degree of parallelism (lanes).
        parallelism: u32,
    },
}

impl Kdf {
    /// Minimum accepted PBKDF2 iteration count.
    pub const MIN_PBKDF2_ITERATIONS: u32 = 5_000;
    /// Maximum accepted PBKDF2 iteration count (50x Bitwarden's server maximum, a few seconds
    /// of CPU work).
    pub const MAX_PBKDF2_ITERATIONS: u32 = 100_000_000;
    /// Minimum accepted Argon2id pass count.
    pub const MIN_ARGON2_ITERATIONS: u32 = 2;
    /// Maximum accepted Argon2id pass count (10x Bitwarden's server maximum).
    pub const MAX_ARGON2_ITERATIONS: u32 = 100;
    /// Minimum accepted Argon2id memory in MiB.
    pub const MIN_ARGON2_MEMORY_MIB: u32 = 16;
    /// Maximum accepted Argon2id memory in MiB.
    pub const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
    /// Maximum accepted Argon2id parallelism (lanes).
    pub const MAX_ARGON2_PARALLELISM: u32 = 16;

    /// Rejects parameters that are dangerously weak or excessively expensive.
    ///
    /// Because KDF parameters come from the server before authentication, floors prevent a
    /// malicious server from forcing a weak password hash, and ceilings prevent a DoS via
    /// excessive memory allocation or unbounded CPU work.
    fn check(&self) -> Result<(), Error> {
        match *self {
            Kdf::Pbkdf2 { iterations } => {
                if iterations < Self::MIN_PBKDF2_ITERATIONS {
                    return Err(Error::Kdf("too few PBKDF2 iterations"));
                }
                if iterations > Self::MAX_PBKDF2_ITERATIONS {
                    return Err(Error::Kdf("PBKDF2 iteration count exceeds maximum"));
                }
            }
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                if iterations < Self::MIN_ARGON2_ITERATIONS {
                    return Err(Error::Kdf("too few Argon2id iterations"));
                }
                if iterations > Self::MAX_ARGON2_ITERATIONS {
                    return Err(Error::Kdf("Argon2id iteration count exceeds maximum"));
                }
                if memory_mib < Self::MIN_ARGON2_MEMORY_MIB {
                    return Err(Error::Kdf("Argon2id memory is below minimum"));
                }
                if memory_mib > Self::MAX_ARGON2_MEMORY_MIB {
                    return Err(Error::Kdf("Argon2id memory exceeds maximum"));
                }
                if parallelism < 1 {
                    return Err(Error::Kdf("Argon2id parallelism must be at least 1"));
                }
                if parallelism > Self::MAX_ARGON2_PARALLELISM {
                    return Err(Error::Kdf("Argon2id parallelism exceeds maximum"));
                }
            }
        }
        Ok(())
    }
}

/// Key derived from the master password.
///
/// Used only to authenticate to the server and wrap/unwrap the user key — never to encrypt
/// vault data directly. Zeroized on drop.
pub struct MasterKey {
    key: Zeroizing<[u8; 32]>,
}

impl MasterKey {
    /// Derives the master key from `password` and `email`. Intentionally slow (~1s with
    /// standard settings).
    ///
    /// The email address is trimmed and lowercased before use as the salt so all Bitwarden
    /// clients derive the same key.
    pub fn derive(password: &str, email: &str, kdf: &Kdf) -> Result<Self, Error> {
        kdf.check()?;
        let email = email.trim().to_lowercase();
        let mut key = Zeroizing::new([0; 32]);
        match *kdf {
            Kdf::Pbkdf2 { iterations } => {
                pbkdf2_hmac::<Sha256>(password.as_bytes(), email.as_bytes(), iterations, &mut *key);
            }
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                // Argon2 requires a salt of at least 8 bytes, so hash the email first.
                let salt = Sha256::digest(email.as_bytes());
                let params = Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
                    .map_err(|_| Error::Kdf("invalid Argon2id parameters"))?;
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into(password.as_bytes(), &salt, &mut *key)
                    .map_err(|_| Error::Kdf("Argon2id key derivation failed"))?;
            }
        }
        Ok(Self { key })
    }

    /// Computes the base64-encoded master password hash sent to the server: one iteration of
    /// PBKDF2-HMAC-SHA256 over the master key, salted with the password. The server cannot
    /// recover the master key from this hash.
    pub fn server_hash(&self, password: &str) -> String {
        let mut hash = Zeroizing::new([0; 32]);
        pbkdf2_hmac::<Sha256>(&*self.key, password.as_bytes(), 1, &mut *hash);
        BASE64.encode(&*hash)
    }

    /// Decrypts the server-stored user key using this master key.
    ///
    /// Because the wrapped key is authenticated, a wrong master password reliably returns
    /// [`Error::NotAuthentic`].
    pub fn unwrap_user_key(&self, protected: &str) -> Result<SymmetricKey, Error> {
        self.stretched()?.unwrap_key(protected)
    }

    /// Encrypts a user key with this master key (used during account creation or password
    /// changes).
    pub fn wrap_user_key(&self, user_key: &SymmetricKey) -> Result<String, Error> {
        self.stretched()?.wrap_key(user_key)
    }

    /// Expands the 32-byte master key into a 64-byte classic symmetric key via HKDF-Expand.
    fn stretched(&self) -> Result<SymmetricKey, Error> {
        let expander =
            Hkdf::<Sha256>::from_prk(&*self.key).map_err(|_| Error::KeyLength(self.key.len()))?;
        let mut bytes = Zeroizing::new([0; 64]);
        let (encryption, authentication) = bytes.split_at_mut(32);
        expander
            .expand(b"enc", encryption)
            .and_then(|()| expander.expand(b"mac", authentication))
            .map_err(|_| Error::KeyLength(SymmetricKey::CLASSIC_LENGTH))?;
        SymmetricKey::from_bytes(&*bytes)
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(..)")
    }
}
