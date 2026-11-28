/// Why an operation failed. None of these carries key material or plaintext.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The value is not laid out the way an encrypted value is.
    #[error("the encrypted value is malformed: {0}")]
    Malformed(&'static str),

    /// The value uses Bitwarden's newer encryption (encryption type 7), which this crate does
    /// not implement yet.
    #[error("the value uses Bitwarden's newer encryption, which is not supported yet")]
    NewerEncryption,

    /// The value uses an encryption type that is obsolete or unknown. The obsolete ones carry
    /// no authentication code, and are refused for that reason rather than for want of code.
    #[error("encryption type {0} is obsolete or unknown, and is not accepted")]
    UnsupportedType(u32),

    /// A symmetric value was given where one encrypted to a public key was expected, or the
    /// other way round.
    #[error("the value is not of the kind this key decrypts")]
    WrongKind,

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

    /// A decrypted value that was meant to be text and is not UTF-8.
    #[error("the decrypted value is not text")]
    NotText,

    /// The operating system gave no random bytes.
    #[error("the system's random number generator failed")]
    Random,
}
