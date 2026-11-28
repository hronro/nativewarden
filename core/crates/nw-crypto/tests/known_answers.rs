//! Answers worked out without this crate, and without anyone else's code for Bitwarden's
//! formats: with Python's standard library (PBKDF2, HMAC, and HKDF's expand step written out
//! by hand) and the OpenSSL command line (AES-256-CBC). They pin the formats down from the
//! outside. Whether the formats are the ones Bitwarden uses is `against_bitwarden.rs`'s job.

use data_encoding::BASE64;
use nw_crypto::{Error, Kdf, MasterKey, SymmetricKey};

const PASSWORD: &str = "correct horse battery staple";
const KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

/// What the server is sent as proof of the password.
const SERVER_HASH: &str = "YZ61g3hwZLGW+P8q5NHHfBQ1PuOyftjlLtebjwsGHAs=";
/// The bytes 0 to 63 as a user key, encrypted with the master key's two derived halves.
const PROTECTED_USER_KEY: &str = "2.AAECAwQFBgcICQoLDA0ODw==|WI/0pDjI9BL2wUBe++umkATenYs2FwiimBOokgbF6JEzyhLhS6Zs5yaJXTGpD1x0Fwi3Ofn3yl2FIXD6ixvsPpNJUOMf1Q//N+FX68Jc0OA=|H6gpwIxo+dtS2b7L5MeJAp36pnytZi++W2KjfcH56ds=";
/// "naïve café ☕", encrypted with that user key.
const FIELD: &str = "2.8ODQwLCgkIBwYFBAMCAQAA==|JmTUWB6xn3RAMPSq+nRl8y592wCrylh2XIIEBpqIx7w=|WsN+0Q4sSlCfRfjkxVEGvvlq7dljcpAZ1Kr+aFNcQHU=";
/// Nothing at all, which is one block of padding.
const EMPTY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|nzt1BJJvi9NuMRjpA6TNSg==|TGFslJtk+LLXCj58uY6LslMNAp3TMTsjTdTQpv41ziA=";
/// Exactly one block, which is followed by a second one of padding.
const ONE_BLOCK: &str = "2./////////////////////w==|nah3+sMfINKi7ZW9gxBdLg8HJOGbOfdemWVJhO5m8Fs=|p+DzqQFaEPUGuQ9zzgr8LAwShEfFKESqDYCBeLLiypA=";
/// The field again, as a file is stored.
const ATTACHMENT: &str = "AvDg0MCwoJCAcGBQQDAgEABaw37RDixKUJ9F+OTFUQa++Wrt2WNykBnUqv5oU1xAdSZk1FgesZ90QDD0qvp0ZfMufdsAq8pYdlyCBAaaiMe8";

fn user_key() -> SymmetricKey {
    let bytes: Vec<u8> = (0..64).collect();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

#[test]
fn the_master_key_proves_the_password_and_opens_the_user_key() {
    // The address is the salt whatever its case and whatever is around it.
    for email in [
        "someone@example.com",
        "  Someone@Example.COM ",
        "SOMEONE@EXAMPLE.COM",
    ] {
        let master_key = MasterKey::derive(PASSWORD, email, &KDF).unwrap();
        assert_eq!(master_key.server_hash(PASSWORD), SERVER_HASH, "{email:?}");
        let user_key = master_key.unwrap_user_key(PROTECTED_USER_KEY).unwrap();
        assert_eq!(*user_key.to_bytes(), *user_key_bytes(), "{email:?}");
    }
}

fn user_key_bytes() -> Box<[u8; 64]> {
    let mut bytes = Box::new([0; 64]);
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    bytes
}

#[test]
fn a_wrong_password_is_told_apart_from_everything_else() {
    let master_key = MasterKey::derive("not the password", "someone@example.com", &KDF).unwrap();
    assert_ne!(master_key.server_hash("not the password"), SERVER_HASH);
    assert_eq!(
        master_key.unwrap_user_key(PROTECTED_USER_KEY).unwrap_err(),
        Error::NotAuthentic
    );
    // So is the right password for another address.
    let master_key = MasterKey::derive(PASSWORD, "someone.else@example.com", &KDF).unwrap();
    assert_eq!(
        master_key.unwrap_user_key(PROTECTED_USER_KEY).unwrap_err(),
        Error::NotAuthentic
    );
}

#[test]
fn values_decrypt_to_what_was_encrypted() {
    let key = user_key();
    assert_eq!(key.decrypt_text(FIELD).unwrap(), "naïve café ☕");
    assert_eq!(key.decrypt_text(EMPTY).unwrap(), "");
    assert_eq!(key.decrypt_text(ONE_BLOCK).unwrap(), "0123456789abcdef");
    assert_eq!(*key.decrypt(ONE_BLOCK).unwrap(), b"0123456789abcdef");
}

#[test]
fn a_file_is_the_same_value_laid_out_as_bytes() {
    let stored = BASE64.decode(ATTACHMENT.as_bytes()).unwrap();
    let contents = user_key().decrypt_file(&stored).unwrap();
    assert_eq!(*contents, "naïve café ☕".as_bytes());
}

#[test]
fn what_this_crate_writes_it_also_reads() {
    let key = SymmetricKey::generate().unwrap();
    for plaintext in [
        &b""[..],
        b"x",
        b"fifteen bytes!!",
        b"sixteen bytes!!!",
        &[0u8; 1000],
    ] {
        let encrypted = key.encrypt(plaintext).unwrap();
        assert!(encrypted.starts_with("2."), "{encrypted}");
        assert_eq!(*key.decrypt(&encrypted).unwrap(), plaintext);
        // Every encryption has an IV of its own, so the same value never looks the same twice.
        assert_ne!(encrypted, key.encrypt(plaintext).unwrap());

        let stored = key.encrypt_file(plaintext).unwrap();
        assert_eq!(*key.decrypt_file(&stored).unwrap(), plaintext);
    }
}

#[test]
fn keys_wrap_keys() {
    let master_key = MasterKey::derive(PASSWORD, "someone@example.com", &KDF).unwrap();
    let user_key = SymmetricKey::generate().unwrap();
    let protected = master_key.wrap_user_key(&user_key).unwrap();
    let unwrapped = master_key.unwrap_user_key(&protected).unwrap();
    assert_eq!(*unwrapped.to_bytes(), *user_key.to_bytes());

    let item_key = SymmetricKey::generate().unwrap();
    let wrapped = user_key.wrap_key(&item_key).unwrap();
    let unwrapped = user_key.unwrap_key(&wrapped).unwrap();
    assert_eq!(*unwrapped.to_bytes(), *item_key.to_bytes());
    // A key of one of the newer kinds is wrapped in the same way, and is longer, having a
    // description of itself around it. What is longer and is no such key is no key at all.
    for not_a_key in [&[0xA5; 69][..], &[0x01; 65], &[0x00; 128]] {
        let wrapped = user_key.encrypt(not_a_key).unwrap();
        assert!(matches!(
            user_key.unwrap_key(&wrapped),
            Err(Error::Malformed(_))
        ));
    }
    let protected = master_key
        .wrap_user_key(&SymmetricKey::generate().unwrap())
        .unwrap();
    assert!(master_key.unwrap_user_key(&protected).is_ok());
    // Half a key is the old kind that could not authenticate. It is not a key here.
    let half = user_key.encrypt(&[0xA5; 32]).unwrap();
    assert_eq!(
        user_key.unwrap_key(&half).unwrap_err(),
        Error::KeyLength(32)
    );
    // A value that is not a key does not become one.
    let not_a_key = user_key
        .encrypt(b"sixty-three bytes would be a strange length for a key")
        .unwrap();
    assert!(matches!(
        user_key.unwrap_key(&not_a_key).unwrap_err(),
        Error::KeyLength(_)
    ));
}

#[test]
fn argon2id_runs_and_depends_on_every_setting() {
    let derive = |iterations, memory_mib, parallelism| {
        let kdf = Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        };
        MasterKey::derive(PASSWORD, "someone@example.com", &kdf)
            .unwrap()
            .server_hash(PASSWORD)
    };
    let usual = derive(3, 64, 4);
    assert_eq!(usual, derive(3, 64, 4));
    assert_ne!(usual, derive(2, 64, 4));
    assert_ne!(usual, derive(3, 32, 4));
    assert_ne!(usual, derive(3, 64, 2));
    assert_ne!(usual, SERVER_HASH);
}

#[test]
fn settings_a_server_should_never_name_are_refused() {
    let refused = |kdf: Kdf| {
        matches!(
            MasterKey::derive(PASSWORD, "someone@example.com", &kdf),
            Err(Error::Kdf(_))
        )
    };
    // One iteration would make the hash sent to the server cheap to guess passwords against.
    assert!(refused(Kdf::Pbkdf2 { iterations: 1 }));
    assert!(refused(Kdf::Pbkdf2 { iterations: 0 }));
    assert!(refused(Kdf::Pbkdf2 { iterations: 4_999 }));
    assert!(!refused(Kdf::Pbkdf2 { iterations: 5_000 }));

    let argon2 = |iterations, memory_mib, parallelism| Kdf::Argon2id {
        iterations,
        memory_mib,
        parallelism,
    };
    assert!(!refused(argon2(2, 16, 1)));
    assert!(refused(argon2(1, 16, 1)));
    assert!(refused(argon2(2, 15, 1)));
    assert!(refused(argon2(2, 16, 0)));
    // More memory than the machine has would not be a slow login but a crash.
    assert!(refused(argon2(2, 1025, 1)));
    assert!(refused(argon2(2, u32::MAX, 1)));
    assert!(refused(argon2(2, 16, 17)));
}
