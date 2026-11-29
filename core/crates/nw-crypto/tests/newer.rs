//! Bitwarden's newer encryption, which this crate reads and does not write.
//!
//! There are three sources of things to read. Bitwarden's test vectors: whole accounts,
//! written out with what everything in them decrypts to. Values the tests write themselves,
//! with what is in `support`, which is what lets them write the values that must *not* be
//! read. And Bitwarden's implementation, run next to this one, in `against_bitwarden.rs`.

use data_encoding::BASE64;
use nw_crypto::{
    Error, Kdf, MasterKey, PrivateKey, SealedAs, SendSecret, SymmetricKey, cbor::Value,
};

mod support;
use support::*;

fn classic() -> SymmetricKey {
    SymmetricKey::from_bytes(&fresh::<64>()).unwrap()
}

// ---------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------

#[test]
fn each_kind_of_key_reads_what_was_written_with_it() {
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();

        // Text of every length around the edges of the padding, which goes up in steps of
        // thirty-two.
        for length in [0, 1, 30, 31, 32, 33, 63, 64, 65, 1000] {
            let text: String = "päßwörd ".chars().cycle().take(length).collect();
            let encrypted = made.text(&text);
            assert_eq!(key.decrypt_text(&encrypted).unwrap(), text, "{cipher:?}");
            assert_eq!(*key.decrypt(&encrypted).unwrap(), text.as_bytes());
        }

        // Bytes are not padded, and come back as they went in, padding-like endings and all.
        for plaintext in [&b""[..], &[0], &[1], &[7, 2, 2], &[0xff; 300]] {
            let encrypted = made.value(holds::bytes(), plaintext);
            assert_eq!(*key.decrypt(&encrypted).unwrap(), plaintext, "{cipher:?}");
        }

        // A file is the same value with the type in a byte in front.
        let contents = [0xA5; 5000];
        let message = made.message(&made.header(holds::bytes()), &contents);
        let stored_file = [&[7][..], &message.written()].concat();
        assert_eq!(*key.decrypt_file(&stored_file).unwrap(), contents);
    }
}

#[test]
fn keys_come_out_of_the_values_that_hold_them() {
    let item_key = classic();
    let secret = item_key.encrypt(b"under the inner key").unwrap();

    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();

        // A key of the classic kind under one of a newer kind, which is how an item's key
        // is kept in an account that has moved.
        let wrapped = made.value(holds::legacy_key(), &item_key.to_bytes());
        let unwrapped = key.unwrap_key(&wrapped).unwrap();
        assert_eq!(*unwrapped.to_bytes(), *item_key.to_bytes());
        assert_eq!(*unwrapped.decrypt(&secret).unwrap(), b"under the inner key");

        for inner_cipher in Cipher::FOR_VALUES {
            let inner = Made::new(inner_cipher);
            let secret = inner.text("under the inner key");
            for wrapped in [
                // A newer key under a newer key, in the old way of writing keys and in the
                // new one,
                made.value(holds::legacy_key(), &inner.stored()),
                made.value(holds::cose_key(), &inner.described()),
                // and under a key of the classic kind, which is how the user key of an
                // account that has moved is still kept under the master key.
                item_key.encrypt(&inner.stored()).unwrap(),
            ] {
                let unwrapping_key = if wrapped.starts_with("2.") {
                    &item_key
                } else {
                    &key
                };
                let unwrapped = unwrapping_key.unwrap_key(&wrapped).unwrap();
                assert_eq!(
                    unwrapped.decrypt_text(&secret).unwrap(),
                    "under the inner key"
                );
                // Written again, it is the bytes it was read from.
                assert_eq!(*unwrapped.to_bytes(), inner.stored());
            }
        }
    }
}

#[test]
fn a_key_is_written_back_as_it_was_read() {
    for cipher in Cipher::ALL {
        let made = Made::new(cipher);
        assert_eq!(*made.key().to_bytes(), made.stored());

        // With more fields than these tests write, in another order, it is still the same
        // bytes that come back.
        let mut fields = made.fields();
        fields.reverse();
        fields.push((write::text("comment"), write::text("for testing")));
        fields.push((write::int(5), write::bytes(&[0; 12])));
        let described = write::map(&fields);
        let key = SymmetricKey::from_bytes(&stored(&described)).unwrap();
        assert_eq!(*key.to_bytes(), stored(&described));
    }
    // A key that describes itself in fewer bytes than a classic key has is padded up to
    // one more, so that the two can never be confused. None that Bitwarden writes is that
    // short, and none that short is a key here either, but the padding is the rule.
    assert_eq!(stored(&[0xa0]).len(), 65);
    assert_eq!(stored(&[0xa0])[1..], [64; 64]);
}

#[test]
fn a_private_key_is_kept_under_a_newer_key_too() {
    let private_key = PrivateKey::generate().unwrap();
    let der = private_key.to_pkcs8_der().unwrap();
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let wrapped = made.value(holds::private_key(), &der);
        let unwrapped = made.key().unwrap_private_key(&wrapped).unwrap();
        assert_eq!(unwrapped.public_key(), private_key.public_key());

        // The same bytes in a value that does not say they are a private key are not one.
        for holds in [holds::bytes(), holds::text(), holds::legacy_key()] {
            let wrapped = made.value(holds, &padded(&der, 32));
            assert_eq!(
                made.key().unwrap_private_key(&wrapped).unwrap_err(),
                Error::WrongKind
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// Sealed data
// ---------------------------------------------------------------------------------------

/// The contents of a sealed item, in miniature, as CBOR and as what it reads as.
#[test]
fn the_secret_of_a_send_is_kept_under_a_newer_key_too() {
    let secret = SendSecret::generate().unwrap();
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();

        // The owner's copy of the secret is plain bytes, and says so.
        let kept = made.value(holds::bytes(), &secret.to_bytes());
        assert_eq!(
            *key.unwrap_send_secret(&kept).unwrap().to_bytes(),
            *secret.to_bytes()
        );
        // The same bytes in a value that says it holds something else are not a secret.
        let as_text = made.value(holds::text(), &padded(&secret.to_bytes(), 32));
        assert_eq!(
            key.unwrap_send_secret(&as_text).unwrap_err(),
            Error::WrongKind
        );
        for holds in [
            holds::legacy_key(),
            holds::cose_key(),
            holds::cbor(),
            holds::private_key(),
            holds::public_key(),
        ] {
            let value = made.value(holds, &secret.to_bytes());
            assert_eq!(
                key.unwrap_send_secret(&value).unwrap_err(),
                Error::WrongKind
            );
        }
        // Bytes that are not sixteen are not a secret either.
        let short = made.value(holds::bytes(), &secret.to_bytes()[..15]);
        assert_eq!(
            key.unwrap_send_secret(&short).unwrap_err(),
            Error::KeyLength(15)
        );

        // And a newer key is read with only: it does not put a secret away.
        assert_eq!(
            key.wrap_send_secret(&secret).unwrap_err(),
            Error::ReadOnlyKey
        );
    }
}

fn contents() -> (Vec<u8>, Value) {
    let text = |text: &str| Value::Text(text.to_owned());
    let written = write::map(&[
        (write::text("version"), write::text("1")),
        (
            write::text("content"),
            write::map(&[
                (write::text("name"), write::text("An item")),
                (write::text("reprompt"), write::int(0)),
            ]),
        ),
    ]);
    let read = Value::Map(vec![
        (text("version"), text("1")),
        (
            text("content"),
            Value::Map(vec![
                (text("name"), text("An item")),
                (text("reprompt"), Value::Integer(0)),
            ]),
        ),
    ]);
    (written, read)
}

#[test]
fn sealed_data_opens_with_its_own_key_wrapped_by_the_items() {
    let (written, read) = contents();
    for cipher in Cipher::ALL {
        let content_key = Made::new(cipher);
        let sealed = content_key
            .message(&sealing(&content_key), &padded(&written, 64))
            .as_base64();

        // The content key under a classic key, which is what Bitwarden writes today,
        let classic = classic();
        let wrapped = classic.encrypt(&content_key.stored()).unwrap();
        let opened = classic
            .unseal(&wrapped, &sealed, SealedAs::VaultItem)
            .unwrap();
        assert_eq!(*opened, written, "{cipher:?}");
        assert_eq!(nw_crypto::cbor::decode(&opened).unwrap(), read);

        // and under each newer kind, written both ways.
        for wrapping in Cipher::FOR_VALUES {
            let wrapping = Made::new(wrapping);
            for wrapped in [
                wrapping.value(holds::legacy_key(), &content_key.stored()),
                wrapping.value(holds::cose_key(), &content_key.described()),
            ] {
                let opened = wrapping
                    .key()
                    .unseal(&wrapped, &sealed, SealedAs::VaultItem)
                    .unwrap();
                assert_eq!(*opened, written, "{cipher:?}");
            }
        }

        // Data sealed before it said what it was sealed as still opens.
        for header in [
            sealing(&content_key).without(OBJECT),
            sealing(&content_key).without(PURPOSE),
            sealing(&content_key).without(OBJECT).without(PURPOSE),
        ] {
            let sealed = content_key
                .message(&header, &padded(&written, 64))
                .as_base64();
            assert_eq!(
                *classic
                    .unseal(&wrapped, &sealed, SealedAs::VaultItem)
                    .unwrap(),
                written
            );
        }
    }
}

#[test]
fn sealed_data_opens_as_nothing_but_what_it_was_sealed_as() {
    let (written, _) = contents();
    let wrapping = classic();
    for cipher in Cipher::ALL {
        let content_key = Made::new(cipher);
        let wrapped = wrapping.encrypt(&content_key.stored()).unwrap();
        let unseal = |header: &Header, plaintext: &[u8]| {
            let sealed = content_key.message(header, plaintext).as_base64();
            wrapping
                .unseal(&wrapped, &sealed, SealedAs::VaultItem)
                .map(|opened| opened.to_vec())
        };
        let padded = padded(&written, 64);
        assert_eq!(unseal(&sealing(&content_key), &padded), Ok(written.clone()));

        // Sealed as something other than a vault item, or as an object of another kind
        // altogether, or not sealed data at all: all properly encrypted, with the right key.
        for (header, why) in [
            (
                sealing(&content_key).with(PURPOSE, write::int(2)),
                "an invitation",
            ),
            (
                sealing(&content_key).with(PURPOSE, write::int(0)),
                "nothing known",
            ),
            (
                sealing(&content_key).with(PURPOSE, write::int(-1)),
                "nothing known",
            ),
            (
                sealing(&content_key).with(OBJECT, write::int(1)),
                "a key under a password",
            ),
            (
                sealing(&content_key).with(OBJECT, write::int(3)),
                "a wrapped key",
            ),
            (
                sealing(&content_key).with(CONTENT_TYPE, holds::cbor()),
                "CBOR that was never sealed",
            ),
            (
                sealing(&content_key).with(CONTENT_TYPE, holds::bytes()),
                "bytes",
            ),
            (
                sealing(&content_key).with(CONTENT_TYPE, holds::text()),
                "text",
            ),
        ] {
            assert_eq!(unseal(&header, &padded), Err(Error::WrongKind), "{why}");
        }

        // What it was sealed as has to be a number.
        for field in [OBJECT, PURPOSE] {
            for not_a_number in [write::text("1"), write::bytes(&[1]), vec![0xf6]] {
                let header = sealing(&content_key).with(field, not_a_number);
                assert!(matches!(unseal(&header, &padded), Err(Error::Malformed(_))));
            }
        }

        // Padding that is not padding, in data that is otherwise as it should be.
        for plaintext in [&written[..], &[][..], &[&written[..], &[0]].concat()] {
            assert_eq!(
                unseal(&sealing(&content_key), plaintext),
                Err(Error::Decrypt)
            );
        }

        // Sealed with another key than the one wrapped next to it.
        let other = Made::new(cipher);
        let sealed = other.message(&sealing(&other), &padded).as_base64();
        assert_eq!(
            wrapping
                .unseal(&wrapped, &sealed, SealedAs::VaultItem)
                .unwrap_err(),
            Error::WrongKey
        );
        // Or with a key of the same name and another secret.
        let mut impostor = content_key.clone();
        impostor.secret = fresh();
        let sealed = impostor.message(&sealing(&impostor), &padded).as_base64();
        assert_eq!(
            wrapping
                .unseal(&wrapped, &sealed, SealedAs::VaultItem)
                .unwrap_err(),
            Error::NotAuthentic
        );

        let sealed = content_key
            .message(&sealing(&content_key), &padded)
            .as_base64();
        // A content key of the classic kind seals nothing.
        let wrapped_classic = wrapping.wrap_key(&classic()).unwrap();
        assert_eq!(
            wrapping
                .unseal(&wrapped_classic, &sealed, SealedAs::VaultItem)
                .unwrap_err(),
            Error::WrongKind
        );
        // The wrapped key is under another key.
        assert_eq!(
            classic()
                .unseal(&wrapped, &sealed, SealedAs::VaultItem)
                .unwrap_err(),
            Error::NotAuthentic
        );
        // Sealed data is base64 and nothing else.
        for not_base64 in [
            "",
            "!!!!",
            &format!("7.{sealed}"),
            sealed.trim_end_matches('='),
        ] {
            if not_base64 == sealed {
                continue;
            }
            assert!(matches!(
                wrapping.unseal(&wrapped, not_base64, SealedAs::VaultItem),
                Err(Error::Malformed(_))
            ));
        }
    }
}

#[test]
fn sealed_data_and_values_are_not_read_as_each_other() {
    let (written, _) = contents();
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();
        let wrapping = classic();
        let wrapped = wrapping.encrypt(&made.stored()).unwrap();

        // Sealed data, read as a value with the very key that sealed it.
        let sealed = made.message(&sealing(&made), &padded(&written, 64));
        assert_eq!(
            key.decrypt(&sealed.as_text()).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            key.unwrap_key(&sealed.as_text()).unwrap_err(),
            Error::WrongKind
        );
        let as_file = [&[7][..], &sealed.written()].concat();
        assert_eq!(key.decrypt_file(&as_file).unwrap_err(), Error::WrongKind);

        // A value, opened as sealed data.
        for holds in [holds::text(), holds::bytes(), holds::cbor()] {
            let value = made.message(&made.header(holds), &padded(&written, 64));
            assert_eq!(
                wrapping
                    .unseal(&wrapped, &value.as_base64(), SealedAs::VaultItem)
                    .unwrap_err(),
                Error::WrongKind
            );
        }
    }

    // A key that only seals does not read values, whatever they say they hold.
    let sealing_key = Made::new(Cipher::Aes256Gcm);
    for holds in [holds::text(), holds::bytes(), holds::legacy_key()] {
        let value = sealing_key.value(holds, &padded(b"text", 32));
        assert_eq!(
            sealing_key.key().decrypt(&value).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            sealing_key.key().unwrap_key(&value).unwrap_err(),
            Error::WrongKind
        );
    }
}

// ---------------------------------------------------------------------------------------
// What must not work
// ---------------------------------------------------------------------------------------

#[test]
fn a_value_is_taken_for_what_it_says_it_holds() {
    let inner = classic();
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();

        // The bytes of a key, in values that say they hold something else.
        for holds in [
            holds::text(),
            holds::bytes(),
            holds::cbor(),
            holds::private_key(),
            holds::public_key(),
        ] {
            let value = made.value(holds, &padded(&inner.to_bytes(), 32));
            assert_eq!(key.unwrap_key(&value).unwrap_err(), Error::WrongKind);
        }
        // A key written the new way is not padded, and one written the old way is, and
        // neither is read the other's way.
        let newer = Made::new(cipher);
        assert!(
            key.unwrap_key(&made.value(holds::cose_key(), &newer.stored()))
                .is_err()
        );
        assert!(
            key.unwrap_key(&made.value(holds::legacy_key(), &newer.described()))
                .is_err()
        );

        // A value that does not say what it holds, or says something unheard of, is not
        // read at all.
        let unsaid = made.header(holds::text()).without(CONTENT_TYPE);
        let message = made.message(&unsaid, &padded(b"text", 32));
        assert_eq!(
            key.decrypt(&message.as_text()).unwrap_err(),
            Error::Malformed("the value does not say what it holds")
        );
        for unheard_of in [
            write::text("application/json"),
            write::text("application/x.bitwarden.utf8-padded "),
            write::text(""),
            write::int(0),
            write::int(16),
            write::int(18),
            write::int(-284),
            write::bytes(b"application/x.bitwarden.utf8-padded"),
            vec![0xf6],
        ] {
            let value = made.value(unheard_of, &padded(b"text", 32));
            assert_eq!(
                key.decrypt(&value).unwrap_err(),
                Error::Malformed("the value holds something this crate does not know")
            );
        }

        // Text that is not text.
        let value = made.value(holds::text(), &padded(&[0xff, 0xfe], 32));
        assert_eq!(key.decrypt_text(&value).unwrap_err(), Error::NotText);
    }
}

#[test]
fn a_value_is_read_by_the_key_it_names_and_no_other() {
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();
        let value = made.text("for one key only");
        assert_eq!(key.decrypt_text(&value).unwrap(), "for one key only");

        // Another key of the same kind.
        assert_eq!(
            Made::new(cipher).key().decrypt(&value).unwrap_err(),
            Error::WrongKey
        );
        // The same secret under another name.
        let mut renamed = made.clone();
        renamed.id = fresh();
        assert_eq!(renamed.key().decrypt(&value).unwrap_err(), Error::WrongKey);
        // The same name on another secret. The name is not what protects the value.
        let mut impostor = made.clone();
        impostor.secret = fresh();
        assert_eq!(
            impostor.key().decrypt(&value).unwrap_err(),
            Error::NotAuthentic
        );
        // The same name and secret for another cipher.
        for other in Cipher::ALL {
            if other != cipher {
                let mut other_kind = made.clone();
                other_kind.cipher = other;
                assert_eq!(
                    other_kind.key().decrypt(&value).unwrap_err(),
                    Error::WrongKind
                );
            }
        }

        // A value that names no key, or names one in a way that is no name.
        let header = made.header(holds::text());
        let plaintext = padded(b"text", 32);
        let unnamed = made.message(&header.clone().without(KEY_ID), &plaintext);
        assert_eq!(
            key.decrypt(&unnamed.as_text()).unwrap_err(),
            Error::WrongKey
        );
        for (name, error) in [
            (write::bytes(&made.id[..15]), Error::WrongKey),
            (
                write::bytes(&[&made.id[..], &[0]].concat()),
                Error::WrongKey,
            ),
            (write::bytes(&[]), Error::WrongKey),
            (
                write::text("the key"),
                Error::Malformed("a field that has to be bytes is not"),
            ),
        ] {
            let message = made.message(&header.clone().with(KEY_ID, name), &plaintext);
            assert_eq!(key.decrypt(&message.as_text()).unwrap_err(), error);
        }

        // A value that names no cipher, another one, or one this crate does not have. Each
        // is encrypted properly, under a header that says so.
        let message = made.message(&header.clone().without(ALGORITHM), &plaintext);
        assert_eq!(
            key.decrypt(&message.as_text()).unwrap_err(),
            Error::Malformed("the value does not name its cipher")
        );
        for (named, error) in [
            (write::int(-70_011), Error::UnsupportedAlgorithm(-70_011)),
            (write::int(1), Error::UnsupportedAlgorithm(1)),
            (write::int(0), Error::UnsupportedAlgorithm(0)),
            (write::int(24), Error::UnsupportedAlgorithm(24)),
            (write::int(i64::MIN), Error::UnsupportedAlgorithm(i64::MIN)),
            (
                write::text("A256GCM"),
                Error::Malformed("a field that has to be a number is not"),
            ),
        ] {
            let message = made.message(&header.clone().with(ALGORITHM, named), &plaintext);
            assert_eq!(key.decrypt(&message.as_text()).unwrap_err(), error);
        }
        for other in Cipher::ALL {
            if other != cipher {
                let named = write::int(other.number());
                let message = made.message(&header.clone().with(ALGORITHM, named), &plaintext);
                assert_eq!(
                    key.decrypt(&message.as_text()).unwrap_err(),
                    Error::WrongKind
                );
            }
        }

        // A value that says there is something its reader has to understand. Nothing of
        // the kind is known here.
        let demanding = header
            .clone()
            .with(CRITICAL, write::array(&[write::int(3)]));
        let message = made.message(&demanding, &plaintext);
        assert!(matches!(
            key.decrypt(&message.as_text()),
            Err(Error::Malformed(_))
        ));

        // Fields this crate does not know are passed over, by number or by name, as long as
        // the value does not insist on them. They are authenticated like the rest.
        let roomy = Header(
            [
                header.0.clone(),
                vec![(6, write::bytes(&[0; 8])), (-99_999, write::text("extra"))],
            ]
            .concat(),
        );
        let message = made.message(&roomy, &plaintext);
        assert_eq!(key.decrypt_text(&message.as_text()).unwrap(), "text");
    }
}

#[test]
fn the_two_encryptions_do_not_read_each_others_values() {
    let classic = classic();
    let classic_value = classic.encrypt(b"classic").unwrap();
    let classic_file = classic.encrypt_file(b"classic").unwrap();
    for cipher in Cipher::ALL {
        let made = Made::new(cipher);
        let key = made.key();
        let newer_value = made.text("newer");
        let newer_file = [
            &[7][..],
            &BASE64.decode(&newer_value.as_bytes()[2..]).unwrap(),
        ]
        .concat();

        assert_eq!(key.decrypt(&classic_value).unwrap_err(), Error::WrongKind);
        assert_eq!(
            key.unwrap_key(&classic_value).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            key.unwrap_private_key(&classic_value).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            key.decrypt_file(&classic_file).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(classic.decrypt(&newer_value).unwrap_err(), Error::WrongKind);
        assert_eq!(
            classic.unwrap_key(&newer_value).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            classic.decrypt_file(&newer_file).unwrap_err(),
            Error::WrongKind
        );
        // A value encrypted to a public key is neither's.
        assert_eq!(key.decrypt("4.AAAA").unwrap_err(), Error::WrongKind);
    }
}

#[test]
fn a_newer_key_is_read_with_and_not_written_with() {
    let classic = classic();
    assert!(classic.can_encrypt());
    let private_key = PrivateKey::generate().unwrap();
    for cipher in Cipher::ALL {
        let made = Made::new(cipher);
        let key = made.key();
        assert!(!key.can_encrypt());
        assert_eq!(key.encrypt(b"text").unwrap_err(), Error::ReadOnlyKey);
        assert_eq!(key.encrypt_file(b"file").unwrap_err(), Error::ReadOnlyKey);
        assert_eq!(key.wrap_key(&classic).unwrap_err(), Error::ReadOnlyKey);
        assert_eq!(
            key.wrap_private_key(&private_key).unwrap_err(),
            Error::ReadOnlyKey
        );

        // It can itself be wrapped by a key that writes, and by a public key, and comes
        // back the same.
        let wrapped = classic.wrap_key(&key).unwrap();
        assert_eq!(
            *classic.unwrap_key(&wrapped).unwrap().to_bytes(),
            made.stored()
        );
        let shared = private_key.public_key().wrap_key(&key).unwrap();
        assert_eq!(
            *private_key.unwrap_key(&shared).unwrap().to_bytes(),
            made.stored()
        );

        assert_eq!(format!("{key:?}"), "SymmetricKey(..)");
    }
}

#[test]
fn bytes_that_do_not_describe_a_key_are_not_one() {
    let made = Made::new(Cipher::XAes256Gcm);
    let from_fields = |fields: &[(Vec<u8>, Vec<u8>)]| {
        SymmetricKey::from_bytes(&stored(&write::map(fields))).map(|_| ())
    };
    let with = |field: i64, value: Vec<u8>| {
        let mut fields = made.fields();
        fields.retain(|(number, _)| *number != write::int(field));
        fields.push((write::int(field), value));
        from_fields(&fields)
    };
    let without = |field: i64| {
        let mut fields = made.fields();
        fields.retain(|(number, _)| *number != write::int(field));
        from_fields(&fields)
    };
    assert_eq!(from_fields(&made.fields()), Ok(()));

    let malformed = |result: Result<(), Error>| matches!(result, Err(Error::Malformed(_)));
    // Not a shared secret: one half of a pair, say, as a signing key is.
    assert!(malformed(with(1, write::int(1))));
    assert!(malformed(with(1, write::int(2))));
    assert!(malformed(with(1, write::text("Symmetric"))));
    assert!(malformed(without(1)));
    // No name, or one that is not sixteen bytes.
    assert!(malformed(without(2)));
    assert!(malformed(with(2, write::bytes(&[1; 15]))));
    assert!(malformed(with(2, write::bytes(&[1; 17]))));
    assert!(malformed(with(2, write::text("0123456789abcdef"))));
    // No cipher, or one this crate does not have.
    assert!(malformed(without(3)));
    assert!(malformed(with(3, write::text("A256GCM"))));
    assert_eq!(
        with(3, write::int(-70_011)),
        Err(Error::UnsupportedAlgorithm(-70_011))
    );
    assert_eq!(with(3, write::int(1)), Err(Error::UnsupportedAlgorithm(1)));
    // A key for signing, or for anything that is not encryption. A key that does not say
    // what it is for is taken for one that decrypts.
    assert!(malformed(with(4, write::array(&[write::int(1)]))));
    assert!(malformed(with(
        4,
        write::array(&[write::int(4), write::int(7)])
    )));
    assert!(malformed(with(4, write::array(&[write::text("decrypt")]))));
    assert!(malformed(with(4, write::int(4))));
    assert_eq!(with(4, write::array(&[write::int(4)])), Ok(()));
    assert_eq!(with(4, write::array(&[])), Ok(()));
    assert_eq!(without(4), Ok(()));
    // No secret, or one of the wrong length.
    assert!(malformed(without(-1)));
    assert!(malformed(with(-1, write::text("secret"))));
    for length in [0, 16, 31, 33, 64] {
        assert_eq!(
            with(-1, write::bytes(&vec![1; length])),
            Err(Error::KeyLength(length))
        );
    }

    // A field that is there twice.
    for field in made.fields() {
        let mut fields = made.fields();
        fields.push(field);
        assert_eq!(
            from_fields(&fields),
            Err(Error::Malformed("a field is there twice"))
        );
    }
    // More fields than a key has any use for.
    let mut fields = made.fields();
    fields.extend((100..130).map(|number| (write::int(number), write::int(0))));
    assert!(malformed(from_fields(&fields)));
    // A field with neither a number nor a name.
    let mut fields = made.fields();
    fields.push((write::bytes(b"1"), write::int(0)));
    assert!(malformed(from_fields(&fields)));

    // Not a map at all, or more than one.
    let described = made.described();
    for not_a_key in [
        write::array(&[write::bytes(&made.secret)]),
        write::bytes(&described),
        [&described[..], &described[..]].concat(),
        [&described[..], &[0][..]].concat(),
        described[..described.len() - 1].to_vec(),
    ] {
        assert!(malformed(
            SymmetricKey::from_bytes(&stored(&not_a_key)).map(|_| ())
        ));
    }

    // Padding that is not padding: none, too much, and bytes that do not agree.
    let padded_wrongly =
        |padding: &[u8]| SymmetricKey::from_bytes(&[&described[..], padding].concat()).map(|_| ());
    assert_eq!(padded_wrongly(&[1]), Ok(()));
    assert_eq!(padded_wrongly(&[3, 3, 3]), Ok(()));
    assert!(malformed(padded_wrongly(&[])));
    assert!(malformed(padded_wrongly(&[0])));
    assert!(malformed(padded_wrongly(&[2])));
    assert!(malformed(padded_wrongly(&[1, 2])));
    assert!(malformed(padded_wrongly(&[3, 0, 3])));
    assert!(malformed(padded_wrongly(&[255])));
}

#[test]
fn what_is_not_an_encrypted_value_is_said_to_be_malformed() {
    let made = Made::new(Cipher::XChaCha20Poly1305);
    let key = made.key();
    let message = made.message(&made.header(holds::text()), &padded(b"text", 32));
    let written = message.written();
    assert_eq!(key.decrypt_text(&as_text(&written)).unwrap(), "text");

    let header = write::bytes(&message.header);
    let nonce = write::map(&[(write::int(NONCE), write::bytes(&message.nonce))]);
    let ciphertext = write::bytes(&message.ciphertext);
    let no_nonce = write::map(&[]);
    let malformed: Vec<(Vec<u8>, &str)> = vec![
        (vec![], "nothing"),
        (write::map(&[]), "a map"),
        (write::bytes(&written), "bytes"),
        (write::array(&[header.clone(), nonce.clone()]), "two parts"),
        (
            write::array(&[
                header.clone(),
                nonce.clone(),
                ciphertext.clone(),
                write::array(&[]),
            ]),
            "four parts, as a value for several recipients has",
        ),
        (
            [&[0xd0][..], &written[..]].concat(),
            "a value with its kind marked in front",
        ),
        (
            [&written[..], &[0][..]].concat(),
            "a value with something after it",
        ),
        (
            write::array(&[write::map(&[]), nonce.clone(), ciphertext.clone()]),
            "a header that is not bytes",
        ),
        (
            write::array(&[write::bytes(&[]), nonce.clone(), ciphertext.clone()]),
            "an empty header",
        ),
        (
            write::array(&[write::bytes(&[0x01]), nonce.clone(), ciphertext.clone()]),
            "a header that is not a map",
        ),
        (
            write::array(&[
                header.clone(),
                write::bytes(&message.nonce),
                ciphertext.clone(),
            ]),
            "a nonce on its own",
        ),
        (
            write::array(&[header.clone(), no_nonce, ciphertext.clone()]),
            "no nonce",
        ),
        (
            write::array(&[
                header.clone(),
                write::map(&[(write::int(NONCE), write::text("nonce"))]),
                ciphertext.clone(),
            ]),
            "a nonce that is not bytes",
        ),
        (
            write::array(&[header.clone(), nonce.clone(), vec![0xf6]]),
            "no ciphertext, as a value has whose ciphertext is kept elsewhere",
        ),
        (
            write::array(&[header.clone(), nonce.clone(), write::text("ciphertext")]),
            "a ciphertext that is not bytes",
        ),
    ];
    for (bytes, why) in malformed {
        assert!(
            matches!(key.decrypt(&as_text(&bytes)), Err(Error::Malformed(_))),
            "{why}"
        );
        let as_file = [&[7][..], &bytes[..]].concat();
        assert!(
            matches!(key.decrypt_file(&as_file), Err(Error::Malformed(_))),
            "{why}"
        );
    }

    // A nonce of a length the cipher does not take.
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let message = made.message(&made.header(holds::text()), &padded(b"text", 32));
        for length in [0, 12, 23, 25, 48] {
            let mut wrong = message.clone();
            wrong.nonce = vec![7; length];
            assert_eq!(
                made.key().decrypt(&wrong.as_text()).unwrap_err(),
                Error::Malformed("the nonce is not of the length the cipher takes")
            );
        }
        // A header with a field in it twice.
        let twice = Header(
            [
                made.header(holds::text()).0,
                vec![(CONTENT_TYPE, holds::bytes())],
            ]
            .concat(),
        );
        let message = made.message(&twice, &padded(b"text", 32));
        assert_eq!(
            made.key().decrypt(&message.as_text()).unwrap_err(),
            Error::Malformed("a field is there twice")
        );
    }

    // The text form has one part, in base64 with one spelling.
    let value = made.text("text");
    for not_a_value in [
        "7.".to_owned(),
        format!("{value}|"),
        format!("{value}|{}", &value[2..]),
        value.trim_end_matches('=').to_owned() + "!",
        format!("7. {}", &value[2..]),
    ] {
        assert!(
            matches!(key.decrypt(&not_a_value), Err(Error::Malformed(_))),
            "{not_a_value}"
        );
    }
    assert!(matches!(key.decrypt_file(&[7]), Err(Error::Malformed(_))));
}

#[test]
fn the_nonce_is_protected_by_the_cipher_and_not_by_how_it_is_written() {
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();
        let message = made.message(&made.header(holds::text()), &padded(b"text", 32));
        let header = write::bytes(&message.header);
        let nonce = write::bytes(&message.nonce);
        let ciphertext = write::bytes(&message.ciphertext);

        // The nonce is written next to the authenticated header, not in it. That part of a
        // value can be spelled in more than one way, and can carry things this crate does
        // not know, and none of it is authenticated: the same value, written differently.
        for around_the_nonce in [
            // The field's number written the long way.
            [&[0xa1, 0x18, 0x05][..], &nonce[..]].concat(),
            // Something else next to it, before and after.
            write::map(&[
                (write::int(NONCE), nonce.clone()),
                (write::int(99), write::text("a note")),
            ]),
            write::map(&[
                (write::text("note"), write::int(1)),
                (write::int(NONCE), nonce.clone()),
            ]),
            // A map that is ended by a marker instead of counted.
            [&[0xbf, 0x05][..], &nonce[..], &[0xff][..]].concat(),
        ] {
            let respelled = write::array(&[header.clone(), around_the_nonce, ciphertext.clone()]);
            assert_ne!(respelled, message.written());
            assert_eq!(key.decrypt_text(&as_text(&respelled)).unwrap(), "text");
        }

        // What cannot be done is to change the nonce itself, or anything that is said in
        // that part to override what the authenticated header says.
        let mut other_nonce = message.clone();
        other_nonce.nonce = fresh::<24>().to_vec();
        assert_eq!(
            key.decrypt(&other_nonce.as_text()).unwrap_err(),
            Error::NotAuthentic
        );
        let stranger = Made::new(cipher);
        let overriding = write::array(&[
            header.clone(),
            write::map(&[
                (write::int(NONCE), nonce.clone()),
                (write::int(KEY_ID), write::bytes(&stranger.id)),
                (write::int(ALGORITHM), write::int(3)),
                (write::int(CONTENT_TYPE), holds::legacy_key()),
            ]),
            ciphertext.clone(),
        ]);
        // Read by the key the authenticated header names, as what that header says it is.
        assert_eq!(key.decrypt_text(&as_text(&overriding)).unwrap(), "text");
        assert_eq!(
            key.unwrap_key(&as_text(&overriding)).unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            stranger.key().decrypt(&as_text(&overriding)).unwrap_err(),
            Error::WrongKey
        );
    }
}

#[test]
fn text_with_padding_that_is_not_padding_is_not_read() {
    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();
        // Authentic, every one, and none of them text that was padded.
        for plaintext in [
            &b""[..],
            b"text",
            b"text\0",
            b"text\x05",
            b"text\x02\x01\x02",
            &[b'x'; 32],
            &[0; 32],
        ] {
            let value = made.value(holds::text(), plaintext);
            assert_eq!(key.decrypt(&value).unwrap_err(), Error::Decrypt);
        }
        // Padding is not held to a block: any amount that says how much it is will do.
        for (plaintext, text) in [
            (&b"text\x01"[..], "text"),
            (b"text\x03\x03\x03", "text"),
            (b"\x01", ""),
            (&[40; 40], ""),
        ] {
            let value = made.value(holds::text(), plaintext);
            assert_eq!(key.decrypt_text(&value).unwrap(), text);
        }
    }
}

/// Something that reads a value and gives back what was in it.
type Reader<'a> = Box<dyn Fn(&Message) -> Result<Vec<u8>, Error> + 'a>;

#[test]
fn changing_any_bit_of_a_value_is_noticed() {
    let (written, _) = contents();
    for cipher in Cipher::ALL {
        let made = Made::new(cipher);
        let key = made.key();
        let wrapping = classic();
        let wrapped = wrapping.encrypt(&made.stored()).unwrap();

        // A value for the kinds of key that read values, and sealed data for all three.
        let mut readers: Vec<(Message, Reader<'_>)> = vec![(
            made.message(&sealing(&made), &padded(&written, 64)),
            Box::new(|message: &Message| {
                wrapping
                    .unseal(&wrapped, &message.as_base64(), SealedAs::VaultItem)
                    .map(|opened| opened.to_vec())
            }),
        )];
        if Cipher::FOR_VALUES.contains(&cipher) {
            readers.push((
                made.message(&made.header(holds::text()), &padded(b"a secret", 32)),
                Box::new(|message: &Message| {
                    key.decrypt(&message.as_text())
                        .map(|opened| opened.to_vec())
                }),
            ));
        }

        for (message, read) in &readers {
            let plaintext = read(message).expect("unchanged, it is read");

            // In the nonce and in the ciphertext, a changed bit is a failed authentication
            // and nothing else.
            for byte in 0..message.nonce.len() {
                for bit in 0..8 {
                    let mut changed = message.clone();
                    changed.nonce[byte] ^= 1 << bit;
                    assert_eq!(read(&changed), Err(Error::NotAuthentic), "{cipher:?}");
                }
            }
            for byte in 0..message.ciphertext.len() {
                for bit in 0..8 {
                    let mut changed = message.clone();
                    changed.ciphertext[byte] ^= 1 << bit;
                    assert_eq!(read(&changed), Err(Error::NotAuthentic), "{cipher:?}");
                }
            }
            // In the header, it may make the header say something else, or nothing that
            // can be read. Whatever it says then, the value is not read.
            for byte in 0..message.header.len() {
                for bit in 0..8 {
                    let mut changed = message.clone();
                    changed.header[byte] ^= 1 << bit;
                    assert!(
                        read(&changed).is_err(),
                        "{cipher:?}, header byte {byte}, bit {bit}"
                    );
                }
            }
            // A ciphertext cut short, by a byte and by its whole authentication tag, or
            // with something added.
            for length in [
                message.ciphertext.len() - 1,
                message.ciphertext.len() - 16,
                16,
                15,
                0,
            ] {
                let mut changed = message.clone();
                changed.ciphertext.truncate(length);
                assert_eq!(read(&changed), Err(Error::NotAuthentic), "{cipher:?}");
            }
            let mut changed = message.clone();
            changed.ciphertext.push(0);
            assert_eq!(read(&changed), Err(Error::NotAuthentic), "{cipher:?}");

            // A header that says the same in other bytes is another header: it is the
            // bytes that are authenticated. Here the same fields, in another order.
            let reordered = {
                let decoded = nw_crypto::cbor::decode(&message.header).unwrap();
                let Value::Map(pairs) = &decoded else {
                    panic!("a header is a map")
                };
                assert!(pairs.len() >= 3);
                // Taken apart field by field, after the one byte that opens the map.
                let mut rest = &message.header[1..];
                let mut fields = Vec::new();
                for _ in 0..pairs.len() {
                    let (field, after_field) = one_value(rest);
                    let (value, after_value) = one_value(after_field);
                    fields.push((field.to_vec(), value.to_vec()));
                    rest = after_value;
                }
                fields.reverse();
                write::map(&fields)
            };
            assert_ne!(reordered, message.header);
            assert_eq!(reordered.len(), message.header.len());
            let mut changed = message.clone();
            changed.header = reordered;
            assert_eq!(read(&changed), Err(Error::NotAuthentic), "{cipher:?}");

            assert_eq!(read(message), Ok(plaintext));
        }
    }
}

/// Splits the bytes of one CBOR value off the front. Only for what the writer above writes:
/// numbers, bytes and text.
fn one_value(bytes: &[u8]) -> (&[u8], &[u8]) {
    let (kind, short) = (bytes[0] >> 5, bytes[0] & 0x1f);
    let (head, argument) = match short {
        0..=23 => (1, u64::from(short)),
        24 => (2, u64::from(bytes[1])),
        25 => (3, u64::from(u16::from_be_bytes([bytes[1], bytes[2]]))),
        26 => (
            5,
            u64::from(u32::from_be_bytes(bytes[1..5].try_into().unwrap())),
        ),
        _ => (9, u64::from_be_bytes(bytes[1..9].try_into().unwrap())),
    };
    let length = match kind {
        0 | 1 => head,
        2 | 3 => head + argument as usize,
        _ => panic!("not something the tests write into a header"),
    };
    bytes.split_at(length)
}

/// A small generator of repeatable noise.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

#[test]
fn scrambled_values_never_decrypt_and_never_panic() {
    let (written, _) = contents();
    let wrapping = classic();
    let mut noise = Noise(0x2545_F491_4F6C_DD1D);

    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let key = made.key();
        let padded_secret = padded(b"a secret", 32);
        let value = made
            .message(&made.header(holds::text()), &padded_secret)
            .written();
        // How many scrambled values still read, as what they were. Next to none do.
        let mut respelled = 0;
        let content_key = Made::new(Cipher::Aes256Gcm);
        let wrapped = wrapping.encrypt(&content_key.stored()).unwrap();
        let sealed = content_key
            .message(&sealing(&content_key), &padded(&written, 64))
            .written();
        let stored_key = made.stored();

        for round in 0..10_000 {
            let mut scramble = |original: &[u8]| {
                let mut bytes = original.to_vec();
                for _ in 0..=noise.below(3) {
                    let at = noise.below(bytes.len().max(1));
                    match noise.below(4) {
                        0 if !bytes.is_empty() => bytes[at] ^= 1 << noise.below(8),
                        1 if !bytes.is_empty() => {
                            bytes.remove(at);
                        }
                        2 => bytes.insert(at.min(bytes.len()), noise.next() as u8),
                        _ => bytes.truncate(at),
                    }
                }
                bytes
            };

            // A scrambled value is not read, with one exception that changes nothing: the
            // nonce travels in a part of the value that is not authenticated, and that
            // part can be spelled differently around the same nonce. So what is held to
            // here is that nothing but what was encrypted ever comes out.
            let scrambled = scramble(&value);
            if let Ok(read) = key.decrypt(&as_text(&scrambled)) {
                assert_eq!(*read, padded_secret[..8], "round {round}");
                respelled += 1;
            }
            assert!(key.unwrap_key(&as_text(&scrambled)).is_err());
            let as_file = [&[7][..], &scrambled[..]].concat();
            if let Ok(read) = key.decrypt_file(&as_file) {
                assert_eq!(*read, padded_secret[..8], "round {round}");
            }
            let scrambled = scramble(&sealed);
            if let Ok(opened) =
                wrapping.unseal(&wrapped, &BASE64.encode(&scrambled), SealedAs::VaultItem)
            {
                assert_eq!(*opened, written, "round {round}");
                respelled += 1;
            }
            // A key that has been scrambled is no key, or another key, or now and then the
            // same key written differently, with more padding for one. Which of those it
            // is cannot be seen from here. What can be is that nothing panics.
            let scrambled = scramble(&stored_key);
            if let Ok(other) = SymmetricKey::from_bytes(&scrambled) {
                let _ = other.decrypt(&as_text(&value));
            }

            // And bytes that were never anything.
            let mut garbage = vec![0u8; noise.below(200)];
            garbage.fill_with(|| noise.next() as u8);
            let _ = nw_crypto::cbor::decode(&garbage);
            let _ = SymmetricKey::from_bytes(&garbage);
            assert!(key.decrypt(&as_text(&garbage)).is_err());
        }
        assert!(respelled < 20, "{respelled} scrambled values were read");
    }
}

// ---------------------------------------------------------------------------------------
// Bitwarden's vectors
// ---------------------------------------------------------------------------------------

/// The accounts on the newer encryption among Bitwarden's test vectors. They are kept with
/// the core's tests, which read whole vaults out of them; here they are read key by key.
const VECTORS: [&str; 2] = [
    include_str!("../../nw-core/tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"),
    include_str!("../../nw-core/tests/vectors/bitwarden/users/v2-argon2id-blob.json"),
];

fn base64(value: &serde_json::Value) -> Vec<u8> {
    BASE64
        .decode(value.as_str().expect("a string").as_bytes())
        .expect("base64")
}

/// Looks a field up in a map that was read from CBOR.
fn field<'a>(map: &'a Value, name: &str) -> &'a Value {
    let Value::Map(pairs) = map else {
        panic!("not a map");
    };
    let mut found = pairs
        .iter()
        .filter(|(key, _)| *key == Value::Text(name.to_owned()));
    let (_, value) = found.next().unwrap_or_else(|| panic!("no {name}"));
    assert!(found.next().is_none(), "{name} is there twice");
    value
}

#[test]
fn bitwardens_own_accounts_on_the_newer_encryption_are_read() {
    for vector in VECTORS {
        let vector: serde_json::Value = serde_json::from_str(vector).unwrap();
        let name = vector["name"].as_str().unwrap();
        let account = &vector["account"];
        let state = &account["accountCryptographicState"]["V2"];
        let raw = &vector["rawCryptographicState"];
        let number = |value: &serde_json::Value| value.as_u64().unwrap() as u32;
        let kdf = if let Some(pbkdf2) = account["kdf"].get("pBKDF2") {
            Kdf::Pbkdf2 {
                iterations: number(&pbkdf2["iterations"]),
            }
        } else {
            let argon2id = &account["kdf"]["argon2id"];
            Kdf::Argon2id {
                iterations: number(&argon2id["iterations"]),
                memory_mib: number(&argon2id["memory"]),
                parallelism: number(&argon2id["parallelism"]),
            }
        };
        let password = account["password"].as_str().unwrap();
        let email = account["email"].as_str().unwrap();
        let wrapped_user_key = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
            .and_then(|key| key.as_str())
            .expect("a user key wrapped with the master key");

        // The user key is of a newer kind, and is kept under the master key as ever.
        let master_key = MasterKey::derive(password, email, &kdf).unwrap();
        let user_key = master_key.unwrap_user_key(wrapped_user_key).unwrap();
        assert!(!user_key.can_encrypt(), "{name}");
        assert_eq!(*user_key.to_bytes(), base64(&raw["userKey"]), "{name}");
        assert_eq!(
            MasterKey::derive("not the password", email, &kdf)
                .unwrap()
                .unwrap_user_key(wrapped_user_key)
                .unwrap_err(),
            Error::NotAuthentic
        );

        // The private key is under the user key, in a value that says it is one.
        let private_key = user_key
            .unwrap_private_key(state["private_key"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            private_key.public_key().to_spki_der().unwrap(),
            base64(&raw["publicKey"]),
            "{name}"
        );
        assert_eq!(
            *private_key.to_pkcs8_der().unwrap(),
            base64(&raw["privateKey"]),
            "{name}"
        );
        // The key the account signs with is kept the same way. It decrypts, and it is not
        // taken for a key that encrypts.
        let signing_key = state["signing_key"].as_str().unwrap();
        assert!(user_key.decrypt(signing_key).is_ok(), "{name}");
        assert!(
            matches!(user_key.unwrap_key(signing_key), Err(Error::Malformed(_))),
            "{name}"
        );
        assert_eq!(
            user_key.unwrap_private_key(signing_key).unwrap_err(),
            Error::WrongKind,
            "{name}"
        );

        // Text, which is what a folder's name is.
        for folder in vector["vault"]["folders"].as_array().unwrap() {
            assert_eq!(
                user_key
                    .decrypt_text(folder["encrypted"]["name"].as_str().unwrap())
                    .unwrap(),
                folder["decrypted"]["name"].as_str().unwrap(),
                "{name}"
            );
        }

        // Items: each has a key of its own, of the classic kind, under the user key, and
        // its contents sealed with a key that is under the item's.
        let items = vector["vault"]["ciphers"].as_array().unwrap();
        assert!(!items.is_empty());
        for item in items {
            let encrypted = &item["encrypted"];
            let decrypted = &item["decrypted"];
            let item_key = user_key
                .unwrap_key(encrypted["key"].as_str().unwrap())
                .unwrap();
            assert!(item_key.can_encrypt(), "{name}");
            assert_eq!(
                *item_key.to_bytes(),
                base64(&item["keys"]["cipherKey"]),
                "{name}"
            );

            let sealed: serde_json::Value =
                serde_json::from_str(encrypted["data"].as_str().unwrap()).unwrap();
            assert_eq!(sealed["format_version"], 1);
            let wrapped_content_key = sealed["wrapped_cek"].as_str().unwrap();
            let envelope = sealed["envelope"].as_str().unwrap();
            let opened = item_key
                .unseal(wrapped_content_key, envelope, SealedAs::VaultItem)
                .unwrap();
            let contents = nw_crypto::cbor::decode(&opened).unwrap();
            assert_eq!(*field(&contents, "version"), Value::Text("1".into()));
            let contents = field(&contents, "content");
            // What is not there is written as nothing, not left out.
            let text = |value: &serde_json::Value| match value.as_str() {
                Some(text) => Value::Text(text.to_owned()),
                None => Value::Null,
            };
            assert_eq!(*field(contents, "name"), text(&decrypted["name"]), "{name}");
            assert_eq!(
                *field(contents, "notes"),
                text(&decrypted["notes"]),
                "{name}"
            );
            let login = field(contents, "typeData");
            assert_eq!(*field(login, "type"), Value::Text("login".into()));
            for part in ["username", "password", "totp"] {
                assert_eq!(
                    *field(login, part),
                    text(&decrypted["login"][part]),
                    "{name}: {part}"
                );
            }

            // The user key does not open what the item's key sealed, and the item's key
            // does not open another item's.
            assert!(
                user_key
                    .unseal(wrapped_content_key, envelope, SealedAs::VaultItem)
                    .is_err()
            );
            for other in items {
                if other["id"] != item["id"] {
                    let other: serde_json::Value =
                        serde_json::from_str(other["encrypted"]["data"].as_str().unwrap()).unwrap();
                    assert_eq!(
                        item_key
                            .unseal(
                                wrapped_content_key,
                                other["envelope"].as_str().unwrap(),
                                SealedAs::VaultItem
                            )
                            .unwrap_err(),
                        Error::WrongKey,
                        "{name}"
                    );
                }
            }

            // Attachments keep their own keys under the item's key, as before.
            for (attachment, keys) in encrypted["attachments"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|attachment| {
                    let id = attachment["id"].as_str().unwrap();
                    (attachment, &item["keys"]["attachments"][id])
                })
            {
                let attachment_key = item_key
                    .unwrap_key(attachment["key"].as_str().unwrap())
                    .unwrap();
                assert_eq!(*attachment_key.to_bytes(), base64(&keys["key"]), "{name}");
                assert_eq!(
                    item_key
                        .decrypt_text(attachment["fileName"].as_str().unwrap())
                        .unwrap(),
                    "secret.txt"
                );
            }
        }
    }
}
