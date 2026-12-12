//! Local-only keys for data NativeWarden stores on disk (such as encrypted caches,
//! authenticated settings, and device-unlock key wrapping).
//!
//! Nothing here is part of Bitwarden's wire formats, and nothing encrypted with these keys
//! is ever sent to a server.

use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey};

/// A purpose-scoped subkey derived from a parent [`SymmetricKey`] for local storage.
///
/// Provides authenticated encryption, deterministic opaque filenames, and HMAC integrity tags.
/// Keys derived for different purposes are cryptographically independent, and the parent key
/// cannot be recovered from a `LocalKey`.
pub struct LocalKey {
    key: SymmetricKey,
    naming: Zeroizing<[u8; 32]>,
}

impl LocalKey {
    /// Deterministically derives a `LocalKey` for `purpose` from `parent` via HKDF-SHA256.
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

    /// Derives a deterministic 32-character hex identifier (e.g., for an opaque cache
    /// filename) from `what` without revealing `what` to anyone lacking the key.
    pub fn name(&self, what: &str) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&*self.naming).expect("HMAC accepts keys of any length");
        mac.update(what.as_bytes());
        HEXLOWER.encode(&mac.finalize().into_bytes()[..16])
    }

    /// Computes a deterministic 32-byte HMAC-SHA256 tag over `contents`, used to authenticate
    /// plaintext local files (such as settings) against tampering.
    pub fn tag(&self, contents: &[u8]) -> [u8; 32] {
        self.tagging(contents).finalize().into_bytes().into()
    }

    /// Verifies in constant time that `tag` matches [`LocalKey::tag`] for `contents`.
    pub fn is_tag_of(&self, tag: &[u8], contents: &[u8]) -> bool {
        self.tagging(contents).verify_slice(tag).is_ok()
    }

    fn tagging(&self, contents: &[u8]) -> Hmac<Sha256> {
        // Domain-separate tags from names with a fixed prefix.
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&*self.naming).expect("HMAC accepts keys of any length");
        mac.update(b"nativewarden tag\0");
        mac.update(contents);
        mac
    }

    /// Encrypts and authenticates `contents` for local storage.
    pub fn seal(&self, contents: &[u8]) -> Result<Vec<u8>, Error> {
        self.key.encrypt_file(contents)
    }

    /// Verifies and decrypts bytes produced by [`LocalKey::seal`].
    pub fn open(&self, kept: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.key.decrypt_file(kept)
    }
}

/// A wrapping key derived from a hardware- or OS-gated device secret (such as a Secure
/// Enclave key agreement gated by Touch ID or Windows Hello).
///
/// Used exclusively to wrap the account's user key for biometric/device unlock. Because the
/// wrapped key is authenticated, a wrong secret reliably returns [`Error::NotAuthentic`].
pub struct DeviceKey(SymmetricKey);

impl DeviceKey {
    /// Minimum byte length required for a device secret.
    pub const SHORTEST_SECRET: usize = 32;

    /// Derives a `DeviceKey` bound to `account` from `secret` via HKDF-SHA256.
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

    /// Encrypts `user_key` for local storage until the next device unlock.
    pub fn wrap(&self, user_key: &SymmetricKey) -> Result<String, Error> {
        self.0.wrap_key(user_key)
    }

    /// Decrypts a user key previously wrapped by [`DeviceKey::wrap`]. Returns
    /// [`Error::NotAuthentic`] if derived from a different secret or account.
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

        // Deterministic across invocations so on-disk caches survive restarts.
        assert_eq!(key.name("example.com"), again.name("example.com"));
        let kept = key.seal(b"an icon").unwrap();
        assert_eq!(&**again.open(&kept).unwrap(), b"an icon");

        // Keys for other purposes or parents cannot open the ciphertext or match names.
        for other in [&other_purpose, &other_owner] {
            assert_ne!(key.name("example.com"), other.name("example.com"));
            assert_eq!(other.open(&kept).unwrap_err(), Error::NotAuthentic);
        }
        assert_eq!(parent.decrypt_file(&kept).unwrap_err(), Error::NotAuthentic);

        // Tags authenticate contents and are scoped to the derived key.
        let tag = key.tag(b"the settings");
        assert_eq!(tag, again.tag(b"the settings"));
        assert!(again.is_tag_of(&tag, b"the settings"));
        assert!(!key.is_tag_of(&tag, b"the settings, altered"));
        assert!(!key.is_tag_of(&tag[..31], b"the settings"));
        assert!(!key.is_tag_of(&[], b"the settings"));
        for other in [&other_purpose, &other_owner] {
            assert!(!other.is_tag_of(&tag, b"the settings"));
        }

        // Names are always 32 hex digits and vary by input.
        let name = key.name("example.com");
        assert_eq!(name.len(), 32);
        assert!(name.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(name, key.name("example.org"));
        assert_eq!(key.name("").len(), 32);

        // Ciphertext hides plaintext and rejects tampering.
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
            "wrapped key should use authenticated type 2 format"
        );

        // Same secret and account reproduce the key.
        let again = DeviceKey::derive(&secret, "someone@example.com").unwrap();
        assert_eq!(
            again.unwrap(&wrapped).unwrap().to_bytes(),
            user_key.to_bytes()
        );

        // Different secret or account fails authentication.
        for other in [
            DeviceKey::derive(&[6_u8; 32], "someone@example.com").unwrap(),
            DeviceKey::derive(&secret, "someone-else@example.com").unwrap(),
        ] {
            assert_eq!(other.unwrap(&wrapped).unwrap_err(), Error::NotAuthentic);
        }
        // Tampered ciphertext fails.
        let mut altered = wrapped.clone().into_bytes();
        let last = altered.len() - 2;
        altered[last] = if altered[last] == b'A' { b'B' } else { b'A' };
        assert!(key.unwrap(&String::from_utf8(altered).unwrap()).is_err());

        // Secrets shorter than 32 bytes are rejected.
        assert_eq!(
            DeviceKey::derive(&[5_u8; 31], "a").err(),
            Some(Error::KeyLength(31))
        );
        assert_eq!(DeviceKey::derive(&[], "a").err(), Some(Error::KeyLength(0)));
        // Full secret length is incorporated into the derivation.
        let longer = DeviceKey::derive(&[5_u8; 64], "someone@example.com").unwrap();
        assert_eq!(longer.unwrap(&wrapped).unwrap_err(), Error::NotAuthentic);

        // COSE user keys wrap and unwrap the same way.
        let newer = SymmetricKey::from_bytes(&user_key_of_a_newer_kind()).unwrap();
        let wrapped = key.wrap(&newer).unwrap();
        assert_eq!(key.unwrap(&wrapped).unwrap().to_bytes(), newer.to_bytes());
    }

    /// Minimal padded `COSE_Key` fixture.
    fn user_key_of_a_newer_kind() -> Vec<u8> {
        // {1: 4 (symmetric), 2: h'000102…0f' (key ID), 3: -70000 (XChaCha20-Poly1305),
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

    /// Pin HKDF outputs so caches and device-unlock blobs stay readable across upgrades.
    #[test]
    fn the_derivation_does_not_change() {
        let parent = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        let key = LocalKey::derive(&parent, "icons").unwrap();
        assert_eq!(key.name("example.com"), "fe4dcb1212c86618c0a35ea526f73cf9");
        let device = DeviceKey::derive(&[5_u8; 32], "someone@example.com").unwrap();
        let kept = "2.ZUmm8LoRSpOJf9RXt2lloQ==|psdlgSdw4e/xlxc3tlD4O9YMd7f8AGwagXkpU6BMa1We/j7OVlRbYAcEKbE5y7/JGrPMr0/zfGtipgXV+2KSuB+EGe4d56sufttI+XoUcQM=|kak3XpKpQia7KnnvmVFgy3Dg7bBE2EnRSNe0piZThPw=";
        assert_eq!(*device.unwrap(kept).unwrap().to_bytes(), [3_u8; 64]);
    }
}
