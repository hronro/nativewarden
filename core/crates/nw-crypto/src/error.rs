/// Why an operation failed. None of these carries key material or plaintext.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The value is not laid out the way an encrypted value is.
    #[error("the encrypted value is malformed: {0}")]
    Malformed(&'static str),

    /// The value or the key names a cipher this crate does not have, by the number COSE
    /// knows it under.
    #[error("cipher {0} is not one this crate decrypts with")]
    UnsupportedAlgorithm(i64),

    /// The value uses an encryption type that is obsolete or unknown. The obsolete ones carry
    /// no authentication code, and are refused for that reason rather than for want of code.
    #[error("encryption type {0} is obsolete or unknown, and is not accepted")]
    UnsupportedType(u32),

    /// The value is not of a kind that this key, or this operation, reads: a value encrypted
    /// to a public key where a symmetric one was expected, a value of the newer encryption
    /// under a key of the classic kind, a value that holds text where a key was asked for,
    /// data sealed as one thing where another was asked for, and each of those the other way
    /// round.
    #[error("the value is not of the kind this key decrypts")]
    WrongKind,

    /// The value names the key it was encrypted with, and it is not this one.
    #[error("the value was encrypted with another key")]
    WrongKey,

    /// The key is of one of the newer kinds, which this crate reads with and does not write
    /// with.
    #[error("this crate does not encrypt with keys of the newer kinds")]
    ReadOnlyKey,

    /// The authentication code does not match: the value was altered, or the key is not the
    /// one it was encrypted with. Nothing is decrypted in that case.
    #[error("the value does not match its authentication code")]
    NotAuthentic,

    /// The value passed authentication, or has none to pass, and still did not decrypt.
    #[error("the value could not be decrypted")]
    Decrypt,

    /// Key material of a length that is no key.
    #[error("a key of {0} bytes is not one this crate uses")]
    KeyLength(usize),

    /// Key derivation settings that would make the master password easy to guess, or that no
    /// server hands out.
    #[error("the key derivation settings are not acceptable: {0}")]
    Kdf(&'static str),

    /// A private or public key that is not a usable RSA key in its standard encoding.
    #[error("the {0} key is not a usable RSA key")]
    RsaKey(&'static str),

    /// A private SSH key that is not one a vault takes, or that contradicts itself.
    #[error("the SSH key cannot be used: {0}")]
    SshKey(&'static str),

    /// A decrypted value that was meant to be text and is not UTF-8.
    #[error("the decrypted value is not text")]
    NotText,

    /// The operating system gave no random bytes.
    #[error("the system's random number generator failed")]
    Random,
}
