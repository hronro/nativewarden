//! The account's RSA key pair: handing a key to another account, and keeping the private key.

use std::sync::LazyLock;

use data_encoding::BASE64;
use nw_crypto::{Error, PrivateKey, PublicKey, SymmetricKey};
use rsa::{
    pkcs8::{DecodePublicKey, EncodePrivateKey},
    sha2::Sha256,
};
use sha1::Sha1;

// Making a key pair takes a moment, so the tests share two.
static OURS: LazyLock<PrivateKey> = LazyLock::new(|| PrivateKey::generate().unwrap());
static THEIRS: LazyLock<PrivateKey> = LazyLock::new(|| PrivateKey::generate().unwrap());

#[test]
fn a_key_encrypted_to_a_public_key_is_read_by_its_private_key_alone() {
    let organization_key = SymmetricKey::generate().unwrap();
    let encapsulated = OURS.public_key().wrap_key(&organization_key).unwrap();
    assert!(encapsulated.starts_with("4."), "{encapsulated}");

    let unwrapped = OURS.unwrap_key(&encapsulated).unwrap();
    assert_eq!(*unwrapped.to_bytes(), *organization_key.to_bytes());
    assert_eq!(
        THEIRS.unwrap_key(&encapsulated).unwrap_err(),
        Error::Decrypt
    );
    // Twice the same key does not look the same twice.
    assert_ne!(
        encapsulated,
        OURS.public_key().wrap_key(&organization_key).unwrap()
    );
}

#[test]
fn an_altered_encapsulated_key_does_not_decrypt() {
    let encapsulated = OURS
        .public_key()
        .wrap_key(&SymmetricKey::generate().unwrap())
        .unwrap();
    let mut data = BASE64
        .decode(encapsulated.strip_prefix("4.").unwrap().as_bytes())
        .unwrap();
    for byte in [0, 1, data.len() / 2, data.len() - 1] {
        data[byte] ^= 1;
        let changed = format!("4.{}", BASE64.encode(&data));
        assert_eq!(
            OURS.unwrap_key(&changed).unwrap_err(),
            Error::Decrypt,
            "byte {byte}"
        );
        data[byte] ^= 1;
    }
    // Read with the other hash, it is not the same value either.
    let relabelled = encapsulated.replacen("4.", "3.", 1);
    assert_eq!(OURS.unwrap_key(&relabelled).unwrap_err(), Error::Decrypt);
}

#[test]
fn the_other_kinds_that_clients_have_written_are_read_too() {
    let key = SymmetricKey::generate().unwrap();
    // The same public key as the RSA library sees it, to make what this crate only reads.
    let public =
        rsa::PublicKey::from_public_key_der(&OURS.public_key().to_spki_der().unwrap()).unwrap();
    let with_sha256 = BASE64.encode(&public.oaep_encrypt::<Sha256>(&key.to_bytes()).unwrap());
    let with_sha1 = BASE64.encode(&public.oaep_encrypt::<Sha1>(&key.to_bytes()).unwrap());

    for encapsulated in [
        format!("3.{with_sha256}"),
        format!("4.{with_sha1}"),
        // The two kinds with a code after the ciphertext, which is not looked at.
        format!("5.{with_sha256}|AAAA"),
        format!("6.{with_sha1}|AAAA"),
    ] {
        let unwrapped = OURS.unwrap_key(&encapsulated).unwrap();
        assert_eq!(*unwrapped.to_bytes(), *key.to_bytes(), "{encapsulated}");
    }
}

#[test]
fn only_a_whole_key_comes_out() {
    let public =
        rsa::PublicKey::from_public_key_der(&OURS.public_key().to_spki_der().unwrap()).unwrap();
    let unwrapped = |bytes: &[u8]| {
        let encapsulated = BASE64.encode(&public.oaep_encrypt::<Sha1>(bytes).unwrap());
        OURS.unwrap_key(&format!("4.{encapsulated}")).unwrap_err()
    };
    for length in [0, 16, 32, 63] {
        assert_eq!(unwrapped(&vec![7; length]), Error::KeyLength(length));
    }
    // What is longer than a key of the classic kind has to be one of a newer kind, which
    // describes itself, and bytes that describe nothing are not one.
    for length in [65, 100] {
        assert!(matches!(unwrapped(&vec![7; length]), Error::Malformed(_)));
    }
}

#[test]
fn values_of_the_wrong_kind_are_turned_away() {
    let symmetric = SymmetricKey::generate().unwrap();
    let sealed = symmetric.encrypt(b"not for a private key").unwrap();
    assert_eq!(OURS.unwrap_key(&sealed).unwrap_err(), Error::WrongKind);
    assert!(matches!(OURS.unwrap_key("4."), Err(Error::Malformed(_))));
    assert!(matches!(
        OURS.unwrap_key("4.!!!!"),
        Err(Error::Malformed(_))
    ));
    // Nor is a value of the newer encryption, which is always symmetric.
    assert_eq!(OURS.unwrap_key("7.AAAA").unwrap_err(), Error::WrongKind);
    assert_eq!(
        OURS.unwrap_key("9.AAAA").unwrap_err(),
        Error::UnsupportedType(9)
    );
}

#[test]
fn the_private_key_is_kept_encrypted_with_the_user_key() {
    let user_key = SymmetricKey::generate().unwrap();
    let protected = user_key.wrap_private_key(&OURS).unwrap();
    assert!(protected.starts_with("2."));

    let unwrapped = user_key.unwrap_private_key(&protected).unwrap();
    assert_eq!(unwrapped.public_key(), OURS.public_key());
    // And it is the working key, not just one that looks the same from outside.
    let key = SymmetricKey::generate().unwrap();
    let encapsulated = OURS.public_key().wrap_key(&key).unwrap();
    assert_eq!(
        *unwrapped.unwrap_key(&encapsulated).unwrap().to_bytes(),
        *key.to_bytes()
    );

    let other = SymmetricKey::generate().unwrap();
    assert_eq!(
        other.unwrap_private_key(&protected).unwrap_err(),
        Error::NotAuthentic
    );
    // A value that is not a private key does not become one.
    let not_a_key = user_key.encrypt(b"not a private key").unwrap();
    assert_eq!(
        user_key.unwrap_private_key(&not_a_key).unwrap_err(),
        Error::RsaKey("private")
    );
}

#[test]
fn keys_survive_their_standard_encodings() {
    let der = OURS.to_pkcs8_der().unwrap();
    assert_eq!(
        PrivateKey::from_pkcs8_der(&der).unwrap().public_key(),
        OURS.public_key()
    );

    let spki = OURS.public_key().to_spki_der().unwrap();
    assert_eq!(PublicKey::from_spki_der(&spki).unwrap(), OURS.public_key());
    assert_ne!(OURS.public_key(), THEIRS.public_key());

    assert_eq!(
        PrivateKey::from_pkcs8_der(&spki).unwrap_err(),
        Error::RsaKey("private")
    );
    assert_eq!(
        PublicKey::from_spki_der(&der).unwrap_err(),
        Error::RsaKey("public")
    );
    assert_eq!(
        PublicKey::from_spki_der(b"").unwrap_err(),
        Error::RsaKey("public")
    );
}

#[test]
fn a_short_key_is_not_accepted() {
    // 1024 bits was once a usual length, and is no longer one to trust.
    let short = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
    let der = short.to_pkcs8_der().unwrap();
    assert_eq!(
        PrivateKey::from_pkcs8_der(der.as_bytes()).unwrap_err(),
        Error::RsaKey("private")
    );
    let spki = rsa::pkcs8::EncodePublicKey::to_public_key_der(&short.to_public_key()).unwrap();
    assert_eq!(
        PublicKey::from_spki_der(spki.as_bytes()).unwrap_err(),
        Error::RsaKey("public")
    );
}

#[test]
fn a_private_key_does_not_print_itself() {
    assert_eq!(format!("{:?}", *OURS), "PrivateKey(..)");
}
