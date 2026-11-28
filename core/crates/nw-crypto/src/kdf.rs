//! From the master password to the keys that depend on it.

use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey};

/// How the master key is derived from the master password. A server says which, per account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kdf {
    /// PBKDF2 with HMAC-SHA256.
    Pbkdf2 {
        /// Number of iterations.
        iterations: u32,
    },
    /// Argon2id.
    Argon2id {
        /// Number of passes.
        iterations: u32,
        /// Memory, in mebibytes.
        memory_mib: u32,
        /// Number of lanes.
        parallelism: u32,
    },
}

impl Kdf {
    /// The fewest PBKDF2 iterations accepted.
    pub const MIN_PBKDF2_ITERATIONS: u32 = 5_000;
    /// The fewest Argon2id passes accepted.
    pub const MIN_ARGON2_ITERATIONS: u32 = 2;
    /// The least Argon2id memory accepted, in mebibytes.
    pub const MIN_ARGON2_MEMORY_MIB: u32 = 16;
    /// The most Argon2id memory accepted, in mebibytes.
    pub const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
    /// The most Argon2id lanes accepted.
    pub const MAX_ARGON2_PARALLELISM: u32 = 16;

    /// Refuses settings that are too weak, or that no server would hand out.
    ///
    /// The settings come from the server, before the client has proved anything to it. A
    /// server that named one iteration would be sent a hash of the master password that is
    /// cheap to guess passwords against, so there is a floor under each setting. The ceilings
    /// on memory and lanes are what servers themselves allow; without them a server could
    /// ask for more memory than the machine has.
    fn check(&self) -> Result<(), Error> {
        match *self {
            Kdf::Pbkdf2 { iterations } => {
                if iterations < Self::MIN_PBKDF2_ITERATIONS {
                    return Err(Error::Kdf("too few PBKDF2 iterations"));
                }
            }
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                if iterations < Self::MIN_ARGON2_ITERATIONS {
                    return Err(Error::Kdf("too few Argon2id passes"));
                }
                if memory_mib < Self::MIN_ARGON2_MEMORY_MIB {
                    return Err(Error::Kdf("too little Argon2id memory"));
                }
                if memory_mib > Self::MAX_ARGON2_MEMORY_MIB {
                    return Err(Error::Kdf("more Argon2id memory than any server allows"));
                }
                if parallelism < 1 {
                    return Err(Error::Kdf("no Argon2id lanes"));
                }
                if parallelism > Self::MAX_ARGON2_PARALLELISM {
                    return Err(Error::Kdf("more Argon2id lanes than any server allows"));
                }
            }
        }
        Ok(())
    }
}

/// The key derived from the master password.
///
/// It does two things and neither is encrypting the vault: it proves the password to the
/// server, and it unwraps the user key. The bytes are wiped when it is dropped.
pub struct MasterKey {
    key: Zeroizing<[u8; 32]>,
}

impl MasterKey {
    /// Derives the master key. This is slow on purpose: a second or so with usual settings.
    ///
    /// The email address is the salt, in lower case and without surrounding space, which is
    /// how every client has to treat it for them all to arrive at the same key.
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
                // Argon2 wants a salt of at least eight bytes, so the address is hashed.
                let salt = Sha256::digest(email.as_bytes());
                let params = Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
                    .map_err(|_| Error::Kdf("Argon2id does not take these settings"))?;
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into(password.as_bytes(), &salt, &mut *key)
                    .map_err(|_| Error::Kdf("Argon2id could not run with these settings"))?;
            }
        }
        Ok(Self { key })
    }

    /// What the server is sent in place of the password: one round of PBKDF2 over the master
    /// key, salted with the password, in base64. The server cannot go from this to the key.
    pub fn server_hash(&self, password: &str) -> String {
        let mut hash = Zeroizing::new([0; 32]);
        pbkdf2_hmac::<Sha256>(&*self.key, password.as_bytes(), 1, &mut *hash);
        BASE64.encode(&*hash)
    }

    /// Decrypts the user key, which the server keeps encrypted with this key.
    ///
    /// The wrapped key is authenticated, so a wrong master password is told apart from every
    /// other failure: it is [`Error::NotAuthentic`].
    pub fn unwrap_user_key(&self, protected: &str) -> Result<SymmetricKey, Error> {
        self.stretched()?.unwrap_key(protected)
    }

    /// Encrypts a user key with this key, as is done when an account is made or its password
    /// changed.
    pub fn wrap_user_key(&self, user_key: &SymmetricKey) -> Result<String, Error> {
        self.stretched()?.wrap_key(user_key)
    }

    /// The master key is thirty-two bytes, and encrypting takes sixty-four: HKDF's expand
    /// step makes the two halves from it.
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
