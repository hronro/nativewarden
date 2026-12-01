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

    /// A code that says `contents` were written down by whoever has this key, and are as
    /// they were written: for what is kept in the open, to be read by anyone, and must not
    /// be changed by anyone else. The same code for the same contents every time.
    pub fn tag(&self, contents: &[u8]) -> [u8; 32] {
        self.tagging(contents).finalize().into_bytes().into()
    }

    /// Whether `tag` is the code [`LocalKey::tag`] gives for `contents`. Held against it
    /// in a time that does not depend on where the two differ.
    pub fn is_tag_of(&self, tag: &[u8], contents: &[u8]) -> bool {
        self.tagging(contents).verify_slice(tag).is_ok()
    }

    fn tagging(&self, contents: &[u8]) -> Hmac<Sha256> {
        // An HMAC key can be of any length, so this cannot fail. What is tagged is told
        // from what is named by what goes before it.
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.naming).expect("any length is a key");
        mac.update(b"nativewarden tag\0");
        mac.update(contents);
        mac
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

/// A key made from a secret that only this device can produce, and then only once its owner
/// has proved to be there: with a fingerprint, for one.
///
/// It keeps one thing, the user key, so that a vault can be opened without the master
/// password being typed. How the device comes by the secret is the platform's business: a
/// key agreed with the Mac's Secure Enclave, which answers to Touch ID. What matters here is
/// that the secret is long and random, and that nobody else can have it made.
///
/// The user key is wrapped the way any key is, authentication code and all, so a secret
/// that is not the right one opens nothing, and says so.
pub struct DeviceKey(SymmetricKey);

impl DeviceKey {
    /// The fewest bytes a device secret can have: as many as the keys it stands in for.
    pub const SHORTEST_SECRET: usize = 32;

    /// The key for this secret. `account` names whose user key it is for, so that a secret
    /// cannot be made to open another account's.
    pub fn derive(secret: &[u8], account: &str) -> Result<Self, Error> {
        if secret.len() < Self::SHORTEST_SECRET {
            return Err(Error::KeyLength(secret.len()));
        }
        let derivation = Hkdf::<Sha256>::new(Some(b"nativewarden device unlock"), secret);
        let mut bytes = Zeroizing::new([0_u8; SymmetricKey::CLASSIC_LENGTH]);
        derivation
            .expand(account.as_bytes(), &mut *bytes)
            .map_err(|_| Error::KeyLength(bytes.len()))?;
        SymmetricKey::from_bytes(&*bytes).map(Self)
    }

    /// The user key, wrapped for keeping until the device next produces the secret.
    pub fn wrap(&self, user_key: &SymmetricKey) -> Result<String, Error> {
        self.0.wrap_key(user_key)
    }

    /// The user key back out of what [`DeviceKey::wrap`] made. With a key from another
    /// secret this is [`Error::NotAuthentic`].
    pub fn unwrap(&self, wrapped: &str) -> Result<SymmetricKey, Error> {
        self.0.unwrap_key(wrapped)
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

        // What is tagged is as it was written by whoever has the key, and by nobody else.
        let tag = key.tag(b"the settings");
        assert_eq!(tag, again.tag(b"the settings"));
        assert!(again.is_tag_of(&tag, b"the settings"));
        assert!(!key.is_tag_of(&tag, b"the settings, altered"));
        assert!(!key.is_tag_of(&tag[..31], b"the settings"));
        assert!(!key.is_tag_of(&[], b"the settings"));
        for other in [&other_purpose, &other_owner] {
            assert!(!other.is_tag_of(&tag, b"the settings"));
        }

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

    #[test]
    fn a_device_key_opens_what_it_wrapped_and_nothing_else_does() {
        let user_key = SymmetricKey::generate().unwrap();
        let secret = [5_u8; 32];
        let key = DeviceKey::derive(&secret, "someone@example.com").unwrap();
        let wrapped = key.wrap(&user_key).unwrap();
        assert!(
            wrapped.starts_with("2."),
            "wrapped like any key, authenticated"
        );

        // The same secret makes the same key, which is the point of it.
        let again = DeviceKey::derive(&secret, "someone@example.com").unwrap();
        assert_eq!(
            again.unwrap(&wrapped).unwrap().to_bytes(),
            user_key.to_bytes()
        );

        // Another secret, or the same one for another account, opens nothing.
        for other in [
            DeviceKey::derive(&[6_u8; 32], "someone@example.com").unwrap(),
            DeviceKey::derive(&secret, "someone-else@example.com").unwrap(),
        ] {
            assert_eq!(other.unwrap(&wrapped).unwrap_err(), Error::NotAuthentic);
        }
        // Nor does what was altered open.
        let mut altered = wrapped.clone().into_bytes();
        let last = altered.len() - 2;
        altered[last] = if altered[last] == b'A' { b'B' } else { b'A' };
        assert!(key.unwrap(&String::from_utf8(altered).unwrap()).is_err());

        // A secret has to be as long as what it protects.
        assert_eq!(
            DeviceKey::derive(&[5_u8; 31], "a").err(),
            Some(Error::KeyLength(31))
        );
        assert_eq!(DeviceKey::derive(&[], "a").err(), Some(Error::KeyLength(0)));
        // A longer one is taken whole.
        let longer = DeviceKey::derive(&[5_u8; 64], "someone@example.com").unwrap();
        assert_eq!(longer.unwrap(&wrapped).unwrap_err(), Error::NotAuthentic);

        // A user key of the newer kind is kept the same way.
        let newer = SymmetricKey::from_bytes(&user_key_of_a_newer_kind()).unwrap();
        let wrapped = key.wrap(&newer).unwrap();
        assert_eq!(key.unwrap(&wrapped).unwrap().to_bytes(), newer.to_bytes());
    }

    /// A key of the newer kind as it is stored: described in COSE, then padded.
    fn user_key_of_a_newer_kind() -> Vec<u8> {
        // {1: 4 (symmetric), 2: h'000102…0f' (its id), 3: -70000 (XChaCha20-Poly1305),
        //  4: [3, 4] (encrypt, decrypt), -1: 32 bytes}
        let mut key = vec![0xa5, 0x01, 0x04, 0x02, 0x50];
        key.extend(0_u8..16);
        key.extend([
            0x03, 0x3a, 0x00, 0x01, 0x11, 0x6f, 0x04, 0x82, 0x03, 0x04, 0x20, 0x58, 0x20,
        ]);
        key.extend([9_u8; 32]);
        let padding = (SymmetricKey::CLASSIC_LENGTH + 1).max(key.len() + 1) - key.len();
        key.extend(std::iter::repeat_n(padding as u8, padding));
        key
    }

    /// The derivation is fixed: a cache written by one version is read by the next.
    #[test]
    fn the_derivation_does_not_change() {
        let parent = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        let key = LocalKey::derive(&parent, "icons").unwrap();
        assert_eq!(key.name("example.com"), "fe4dcb1212c86618c0a35ea526f73cf9");
        // And so is the one for a device's secret: what a fingerprint opened yesterday, it
        // opens tomorrow.
        let device = DeviceKey::derive(&[5_u8; 32], "someone@example.com").unwrap();
        let kept = "2.ZUmm8LoRSpOJf9RXt2lloQ==|psdlgSdw4e/xlxc3tlD4O9YMd7f8AGwagXkpU6BMa1We/j7OVlRbYAcEKbE5y7/JGrPMr0/zfGtipgXV+2KSuB+EGe4d56sufttI+XoUcQM=|kak3XpKpQia7KnnvmVFgy3Dg7bBE2EnRSNe0piZThPw=";
        assert_eq!(*device.unwrap(kept).unwrap().to_bytes(), [3_u8; 64]);
    }
}
