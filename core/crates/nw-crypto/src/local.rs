//! Keys for what this program keeps on the machine for itself.
//!
//! Nothing here is part of Bitwarden's formats, and nothing made with these keys is sent
//! anywhere. They exist so that a cache on disk can be as unreadable as the vault next to it:
//! what is in it, and what each file in it is about, can only be told with the user key.

use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey};

/// A key derived from another for one purpose of this program's own.
///
/// It encrypts and authenticates what is kept under it, like the key it comes from, and it
/// gives each thing kept a name that says nothing about the thing. The key it comes from
/// cannot be worked out from it, and neither can a key derived for another purpose.
pub struct LocalKey {
    key: SymmetricKey,
    naming: Zeroizing<[u8; 32]>,
}

impl LocalKey {
    /// The key for `purpose` under `parent`: always the same one for the same two.
    pub fn derive(parent: &SymmetricKey, purpose: &str) -> Result<Self, Error> {
        let material = parent.to_bytes();
        let derivation = Hkdf::<Sha256>::new(Some(b"nativewarden local key"), &material);
        let mut bytes = Zeroizing::new([0_u8; 96]);
        derivation
            .expand(purpose.as_bytes(), &mut *bytes)
            .map_err(|_| Error::KeyLength(bytes.len()))?;
        let mut naming = Zeroizing::new([0_u8; 32]);
        naming.copy_from_slice(&bytes[64..]);
        Ok(Self {
            key: SymmetricKey::from_bytes(&bytes[..64])?,
            naming,
        })
    }

    /// A name to keep `what` under, such as a file name: thirty-two hexadecimal digits that
    /// are the same for the same `what` and tell nobody without the key what it is.
    pub fn name(&self, what: &str) -> String {
        // An HMAC key can be of any length, so this cannot fail.
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.naming).expect("any length is a key");
        mac.update(what.as_bytes());
        HEXLOWER.encode(&mac.finalize().into_bytes()[..16])
    }

    /// Encrypts `contents` for keeping.
    pub fn seal(&self, contents: &[u8]) -> Result<Vec<u8>, Error> {
        self.key.encrypt_file(contents)
    }

    /// Decrypts what [`LocalKey::seal`] made, and nothing that was altered since.
    pub fn open(&self, kept: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.key.decrypt_file(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_key_depends_on_its_parent_and_on_its_purpose() {
        let parent = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        let other_parent = SymmetricKey::from_bytes(&[8; 64]).unwrap();
        let key = LocalKey::derive(&parent, "icons").unwrap();
        let again = LocalKey::derive(&parent, "icons").unwrap();
        let other_purpose = LocalKey::derive(&parent, "something else").unwrap();
        let other_owner = LocalKey::derive(&other_parent, "icons").unwrap();

        // The same key every time, which is what lets a cache outlive the process.
        assert_eq!(key.name("example.com"), again.name("example.com"));
        let kept = key.seal(b"an icon").unwrap();
        assert_eq!(&**again.open(&kept).unwrap(), b"an icon");

        // And no other key reads it or names things alike.
        for other in [&other_purpose, &other_owner] {
            assert_ne!(key.name("example.com"), other.name("example.com"));
            assert_eq!(other.open(&kept).unwrap_err(), Error::NotAuthentic);
        }
        assert_eq!(parent.decrypt_file(&kept).unwrap_err(), Error::NotAuthentic);

        // A name is thirty-two digits whatever it is a name for, and differs with it.
        let name = key.name("example.com");
        assert_eq!(name.len(), 32);
        assert!(name.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(name, key.name("example.org"));
        assert_eq!(key.name("").len(), 32);

        // What is kept is not what was given, and is refused once altered.
        assert!(!kept.windows(7).any(|window| window == b"an icon"));
        let mut altered = kept.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(key.open(&altered).unwrap_err(), Error::NotAuthentic);
    }

    /// The derivation is fixed: a cache written by one version is read by the next.
    #[test]
    fn the_derivation_does_not_change() {
        let parent = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        let key = LocalKey::derive(&parent, "icons").unwrap();
        assert_eq!(key.name("example.com"), "fe4dcb1212c86618c0a35ea526f73cf9");
    }
}
