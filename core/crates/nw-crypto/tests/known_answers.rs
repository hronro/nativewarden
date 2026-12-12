//! Known-answer tests computed independently using Python's standard library (PBKDF2, HMAC,
//! and HKDF) and the OpenSSL CLI (AES-256-CBC). Compatibility with Bitwarden's official
//! implementation is tested separately in `against_bitwarden.rs`.

use data_encoding::BASE64;
use nw_crypto::{Error, Kdf, MasterKey, SendSecret, SymmetricKey};

const PASSWORD: &str = "correct horse battery staple";
const KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

/// Base64 master password hash sent to the server.
const SERVER_HASH: &str = "YZ61g3hwZLGW+P8q5NHHfBQ1PuOyftjlLtebjwsGHAs=";
/// User key (`0..64`) encrypted with the stretched master key.
const PROTECTED_USER_KEY: &str = "2.AAECAwQFBgcICQoLDA0ODw==|WI/0pDjI9BL2wUBe++umkATenYs2FwiimBOokgbF6JEzyhLhS6Zs5yaJXTGpD1x0Fwi3Ofn3yl2FIXD6ixvsPpNJUOMf1Q//N+FX68Jc0OA=|H6gpwIxo+dtS2b7L5MeJAp36pnytZi++W2KjfcH56ds=";
/// `"naïve café ☕"` encrypted with that user key.
const FIELD: &str = "2.8ODQwLCgkIBwYFBAMCAQAA==|JmTUWB6xn3RAMPSq+nRl8y592wCrylh2XIIEBpqIx7w=|WsN+0Q4sSlCfRfjkxVEGvvlq7dljcpAZ1Kr+aFNcQHU=";
/// Empty plaintext (one full block of PKCS#7 padding).
const EMPTY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|nzt1BJJvi9NuMRjpA6TNSg==|TGFslJtk+LLXCj58uY6LslMNAp3TMTsjTdTQpv41ziA=";
/// Exact 16-byte plaintext (followed by a second block of PKCS#7 padding).
const ONE_BLOCK: &str = "2./////////////////////w==|nah3+sMfINKi7ZW9gxBdLg8HJOGbOfdemWVJhO5m8Fs=|p+DzqQFaEPUGuQ9zzgr8LAwShEfFKESqDYCBeLLiypA=";
/// Same ciphertext as `FIELD`, encoded in binary attachment format.
const ATTACHMENT: &str = "AvDg0MCwoJCAcGBQQDAgEABaw37RDixKUJ9F+OTFUQa++Wrt2WNykBnUqv5oU1xAdSZk1FgesZ90QDD0qvp0ZfMufdsAq8pYdlyCBAaaiMe8";

fn user_key() -> SymmetricKey {
    let bytes: Vec<u8> = (0..64).collect();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

#[test]
fn the_master_key_proves_the_password_and_opens_the_user_key() {
    // Email salt is normalized by trimming whitespace and lowercasing.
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
    // Right password with a different email also fails authentication.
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
        // Fresh random IV per encryption ensures identical plaintexts produce different ciphertexts.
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
    // Buffers longer than 64 bytes must be valid padded COSE keys; arbitrary bytes fail.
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
    // Legacy 32-byte unauthenticated keys are rejected.
    let half = user_key.encrypt(&[0xA5; 32]).unwrap();
    assert_eq!(
        user_key.unwrap_key(&half).unwrap_err(),
        Error::KeyLength(32)
    );
    // Arbitrary plaintext of invalid length is rejected.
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
    // Reject dangerously low iteration counts.
    assert!(refused(Kdf::Pbkdf2 { iterations: 1 }));
    assert!(refused(Kdf::Pbkdf2 { iterations: 0 }));
    assert!(refused(Kdf::Pbkdf2 { iterations: 4_999 }));
    assert!(!refused(Kdf::Pbkdf2 { iterations: 5_000 }));
    // Reject excessively high iteration counts immediately before doing any work.
    assert!(refused(Kdf::Pbkdf2 {
        iterations: 100_000_001
    }));
    assert!(refused(Kdf::Pbkdf2 {
        iterations: u32::MAX
    }));

    let argon2 = |iterations, memory_mib, parallelism| Kdf::Argon2id {
        iterations,
        memory_mib,
        parallelism,
    };
    assert!(!refused(argon2(2, 16, 1)));
    assert!(refused(argon2(1, 16, 1)));
    assert!(refused(argon2(2, 15, 1)));
    assert!(refused(argon2(2, 16, 0)));
    // Reject excessive Argon2id memory, parallelism, and pass counts.
    assert!(refused(argon2(2, 1025, 1)));
    assert!(refused(argon2(2, u32::MAX, 1)));
    assert!(refused(argon2(2, 16, 17)));
    assert!(refused(argon2(101, 16, 1)));
    assert!(refused(argon2(u32::MAX, 16, 1)));
}

#[test]
fn a_key_is_told_from_another_and_from_itself() {
    let one = SymmetricKey::generate().unwrap();
    let other = SymmetricKey::generate().unwrap();
    let one_again = SymmetricKey::from_bytes(&one.to_bytes()).unwrap();
    assert!(one.is_same_as(&one));
    assert!(one.is_same_as(&one_again));
    assert!(!one.is_same_as(&other));
    // Differing by a single bit at either end.
    for at in [0, SymmetricKey::CLASSIC_LENGTH - 1] {
        let mut bytes = one.to_bytes().to_vec();
        bytes[at] ^= 1;
        assert!(!one.is_same_as(&SymmetricKey::from_bytes(&bytes).unwrap()));
    }
}

/// Test vectors for Send secrets: raw hex, URL-safe base64, HKDF-derived 64-byte key, and
/// PBKDF2 password proofs for `SEND_PASSWORDS`.
const SEND_SECRETS: [(&str, &str, &str, [&str; 2]); 2] = [
    (
        "000102030405060708090a0b0c0d0e0f",
        "AAECAwQFBgcICQoLDA0ODw",
        "063a955a1c01b4e1aacb7cd359c919b2cb61041c0c05c94c0eb76fb9a9e144b3\
         fbeca074de1437a1a2330ad2833138abf3be2561a3a30ae1f33e15e1a2f7ca04",
        [
            "V/LC8HOXSNUWQZsGKohGZjI8WD6krhZVBKgfe1PGKgk=",
            "+fxKa7xyjYuBULL/p66yeSXLEJR9kAE76uKoMS58c2Q=",
        ],
    ),
    (
        "3e0ba2d052bce5c36104658702504707",
        "Pgui0FK85cNhBGWHAlBHBw",
        "8095dae8f4a3850bad7357e635f40f03e787447eccfe78241308017f4b573096\
         022bf7a7e3fed19b0561cef5947c815c6ae5eb4ef116bd9c301be24f2b623480",
        [
            "LrUiU+1D4SYJbuIAkUNxTnLOK1WYThaFvdo2ZXCFYgw=",
            "EJuDYAHdrGWdzcsUe99JHVM74n7ebZ4gzZK4oLODk0k=",
        ],
    ),
];
const SEND_PASSWORDS: [&str; 2] = ["correct horse", "pässwörd ✓"];

fn bytes_of(hex: &str) -> Vec<u8> {
    data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap()
}

#[test]
fn the_secret_of_a_send_gives_its_key_its_link_and_its_password_proof() {
    for (secret, in_a_link, key, proofs) in SEND_SECRETS {
        let secret = SendSecret::from_bytes(&bytes_of(secret)).unwrap();
        assert_eq!(secret.to_link_text(), in_a_link);
        assert_eq!(*secret.key().unwrap().to_bytes(), bytes_of(key));
        for (password, proof) in SEND_PASSWORDS.into_iter().zip(proofs) {
            assert_eq!(secret.password_proof(password), proof, "{password:?}");
        }
    }
}

#[test]
fn the_secret_of_a_send_is_sixteen_bytes_and_nothing_else() {
    for length in [0, 15, 17, 32, 64] {
        assert_eq!(
            SendSecret::from_bytes(&vec![7; length]).unwrap_err(),
            Error::KeyLength(length)
        );
    }
    let made = SendSecret::generate().unwrap();
    assert_eq!(made.to_bytes().len(), SendSecret::LENGTH);
    assert_ne!(
        *made.to_bytes(),
        *SendSecret::generate().unwrap().to_bytes()
    );
    assert_eq!(format!("{made:?}"), "SendSecret(..)");
}

#[test]
fn the_owner_keeps_the_secret_of_a_send_under_the_user_key() {
    let user_key = user_key();
    let secret = SendSecret::from_bytes(&bytes_of(SEND_SECRETS[0].0)).unwrap();
    let wrapped = user_key.wrap_send_secret(&secret).unwrap();
    assert!(wrapped.starts_with("2."));
    let opened = user_key.unwrap_send_secret(&wrapped).unwrap();
    assert_eq!(*opened.to_bytes(), *secret.to_bytes());

    // Both the owner and a recipient with the link derive the same key to decrypt Send data.
    let said = secret.key().unwrap().encrypt("hello".as_bytes()).unwrap();
    let from_the_link = SendSecret::from_bytes(
        &data_encoding::BASE64URL_NOPAD
            .decode(secret.to_link_text().as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        from_the_link.key().unwrap().decrypt_text(&said).unwrap(),
        "hello"
    );
    // The user key cannot decrypt Send contents, and another key cannot unwrap the secret.
    assert_eq!(user_key.decrypt(&said).unwrap_err(), Error::NotAuthentic);
    assert_eq!(
        SymmetricKey::generate()
            .unwrap()
            .unwrap_send_secret(&wrapped)
            .unwrap_err(),
        Error::NotAuthentic
    );
    // Classic ciphertexts do not carry a content type, so only length distinguishes a Send secret.
    assert_eq!(
        user_key.unwrap_send_secret(EMPTY).unwrap_err(),
        Error::KeyLength(0)
    );
}
