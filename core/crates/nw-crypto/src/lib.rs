//! Bitwarden's encryption, as far as a client needs it: from the master password to the keys,
//! and from the keys to what is in the vault and back.
//!
//! # What this is, and is not
//!
//! Nothing here is a cipher. AES, HMAC, PBKDF2, Argon2, HKDF, RSA, AES-GCM and
//! XChaCha20-Poly1305 come from the RustCrypto crates, the same ones Bitwarden's own Rust
//! implementation is built on. What this crate adds is the layer above them: which key
//! encrypts what, how the result is written down, and in what order things are checked. That
//! layer is small, and it is where the mistakes that matter are made, so it is written to be
//! read.
//!
//! The one thing put together here that a crate could have supplied is XAES-256-GCM, which is
//! AES-256-GCM with a key derived for each value. No finished crate for it has been released,
//! and it is a dozen lines over AES, checked against the answers in its specification.
//!
//! The classic encryption was written from the formats as Bitwarden documents them and as
//! [rbw], an independent client under the MIT licence, implements them. For the newer
//! encryption there is no such second source: its layout was learned from Bitwarden's own
//! implementation and test vectors, and written down here anew, in this crate's own terms.
//! Both are checked against Bitwarden's implementation: see `tests/against_bitwarden.rs`.
//! None of it has been audited by anyone.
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
//! - A **Send** has a secret of its own ([`SendSecret`]), because it is read by people who
//!   have no account: the secret travels in the link they are given, and the key the Send is
//!   encrypted with is derived from it.
//!
//! # The two encryptions
//!
//! The **classic** encryption is AES-256 in CBC mode with an HMAC-SHA256 over the result,
//! under keys of sixty-four bytes. It is what most accounts use, and this crate reads and
//! writes it.
//!
//! The **newer** encryption wraps keys and values in COSE objects. A key names its cipher
//! and has an identifier; a value names the cipher and the key that made it, and says what
//! it holds; and the contents of a vault item are no longer encrypted field by field but
//! sealed as one document ([`SymmetricKey::unseal`]). This crate **reads** all of that and
//! writes none of it: a key of a newer kind answers [`Error::ReadOnlyKey`] when asked to
//! encrypt. Signatures, which the newer accounts also have, are not checked, and are not
//! needed to read a vault.
//!
//! # The rules it keeps
//!
//! - **Nothing unauthenticated is decrypted.** A classic value carries an HMAC over its IV
//!   and ciphertext. The code is checked first, in constant time, and a value whose code does
//!   not match is not decrypted at all. The newer ciphers authenticate as they decrypt, and
//!   give nothing back for a value that was altered. The two obsolete encryption types that
//!   have no code are refused outright, whatever key is at hand: accepting them would let
//!   whoever stores the vault swap an authenticated value for one that is not.
//! - **A value is taken for what it says it is.** A value of the newer encryption says, under
//!   authentication, which key made it and what it holds. One that names another key is not
//!   tried, a key is only taken out of a value that says it holds a key, and data sealed as
//!   one thing does not open as another.
//! - **Settings from a server are not taken on trust.** Key derivation settings below a floor
//!   are refused, because the server names them before the client has proved anything.
//! - **Keys do not linger.** Key material is wiped from memory when it is dropped, and none
//!   of the key types can be printed. It is not locked into memory, so a key can still reach
//!   swap or a core dump.
//!
//! [rbw]: https://github.com/doy/rbw

#![warn(missing_docs)]
// Nothing here needs it, and nothing here is to start needing it unnoticed.
#![forbid(unsafe_code)]

mod asymmetric;
pub mod cbor;
mod cose;
mod error;
mod format;
mod kdf;
mod local;
mod send;
pub mod ssh;
mod symmetric;

pub use asymmetric::{PrivateKey, PublicKey};
pub use error::Error;
pub use kdf::{Kdf, MasterKey};
pub use local::{DeviceKey, LocalKey};
pub use send::SendSecret;
pub use symmetric::{SealedAs, SymmetricKey};

/// Random bytes from the operating system's generator, which is the only source of
/// randomness this crate uses.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}
