//! Bitwarden's encryption, as far as a client needs it: from the master password to the keys,
//! and from the keys to what is in the vault and back.
//!
//! # What this is, and is not
//!
//! Nothing here is a cipher. AES, HMAC, PBKDF2, Argon2, HKDF and RSA come from the RustCrypto
//! crates, the same ones Bitwarden's own Rust implementation is built on. What this crate
//! adds is the layer above them: which key encrypts what, how the result is written down, and
//! in what order things are checked. That layer is small, and it is where the mistakes that
//! matter are made, so it is written to be read.
//!
//! It was written from the formats as Bitwarden documents them and as [rbw], an independent
//! client under the MIT licence, implements them, and it is checked against Bitwarden's own
//! implementation: see `tests/against_bitwarden.rs`. It has not been audited by anyone.
//!
//! # The keys
//!
//! - The **master key** ([`MasterKey`]) is derived from the master password, slowly, with
//!   settings the server names ([`Kdf`]). It proves the password to the server and decrypts
//!   the user key. It encrypts nothing else.
//! - The **user key** is a [`SymmetricKey`] made at random when the account was. It encrypts
//!   the vault, the account's [`PrivateKey`], and the keys of single items and attachments.
//! - An **organisation's key** is another [`SymmetricKey`], stored for each member encrypted
//!   to that member's [`PublicKey`].
//!
//! # The rules it keeps
//!
//! - **Nothing unauthenticated is decrypted.** A symmetric value carries an HMAC over its IV
//!   and ciphertext. The code is checked first, in constant time, and a value whose code does
//!   not match is not decrypted at all. The two obsolete encryption types that have no code
//!   are refused outright, whatever key is at hand: accepting them would let whoever stores
//!   the vault swap an authenticated value for one that is not.
//! - **Settings from a server are not taken on trust.** Key derivation settings below a floor
//!   are refused, because the server names them before the client has proved anything.
//! - **Keys do not linger.** Key material is wiped from memory when it is dropped, and none
//!   of the key types can be printed. It is not locked into memory, so a key can still reach
//!   swap or a core dump.
//!
//! # What it does not do yet
//!
//! Bitwarden's newer encryption (encryption type 7, which wraps everything in COSE objects)
//! is recognised and answered with [`Error::NewerEncryption`].
//!
//! [rbw]: https://github.com/doy/rbw

#![warn(missing_docs)]

mod asymmetric;
mod error;
mod format;
mod kdf;
mod symmetric;

pub use asymmetric::{PrivateKey, PublicKey};
pub use error::Error;
pub use kdf::{Kdf, MasterKey};
pub use symmetric::SymmetricKey;

/// Random bytes from the operating system's generator, which is the only source of
/// randomness this crate uses.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}
