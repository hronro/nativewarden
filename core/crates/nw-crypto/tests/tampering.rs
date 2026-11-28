//! What must not work: values that were altered, cut short, stripped of their authentication
//! code, relabelled as another type, or simply made up.

use data_encoding::BASE64;
use nw_crypto::{Error, SymmetricKey};

fn key() -> SymmetricKey {
    let bytes: Vec<u8> = (0..64).collect();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

/// A value in text form, taken apart into its three parts.
fn parts(encrypted: &str) -> [Vec<u8>; 3] {
    let rest = encrypted.strip_prefix("2.").expect("a type 2 value");
    let mut parts = rest
        .split('|')
        .map(|part| BASE64.decode(part.as_bytes()).unwrap());
    [
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    ]
}

/// The three parts put back together: the IV, the ciphertext, the code.
fn text(iv: &[u8], data: &[u8], mac: &[u8]) -> String {
    format!(
        "2.{}|{}|{}",
        BASE64.encode(iv),
        BASE64.encode(data),
        BASE64.encode(mac)
    )
}

#[test]
fn changing_any_bit_of_a_value_is_noticed() {
    let key = key();
    let encrypted = key
        .encrypt(b"a secret that is longer than one block")
        .unwrap();
    let original = parts(&encrypted);

    for part in 0..3 {
        for byte in 0..original[part].len() {
            for bit in 0..8 {
                let mut changed = original.clone();
                changed[part][byte] ^= 1 << bit;
                let changed = text(&changed[0], &changed[1], &changed[2]);
                assert_eq!(
                    key.decrypt(&changed).unwrap_err(),
                    Error::NotAuthentic,
                    "part {part}, byte {byte}, bit {bit}"
                );
            }
        }
    }
}

#[test]
fn a_value_cannot_be_cut_short_or_spliced_from_two() {
    let key = key();
    let first = parts(&key.encrypt(&[1; 48]).unwrap());
    let second = parts(&key.encrypt(&[2; 48]).unwrap());

    // Fewer blocks, more blocks, or blocks in another order.
    let [iv, data, mac] = &first;
    assert_eq!(
        key.decrypt(&text(iv, &data[..data.len() - 16], mac))
            .unwrap_err(),
        Error::NotAuthentic
    );
    assert_eq!(
        key.decrypt(&text(iv, &[&data[..], &data[..16]].concat(), mac))
            .unwrap_err(),
        Error::NotAuthentic
    );
    assert_eq!(
        key.decrypt(&text(iv, &[&data[16..], &data[..16]].concat(), mac))
            .unwrap_err(),
        Error::NotAuthentic
    );
    // The parts of two values, each genuine, do not make a third.
    for (iv, data, mac) in [
        (&second[0], &first[1], &first[2]),
        (&first[0], &second[1], &first[2]),
        (&first[0], &first[1], &second[2]),
    ] {
        assert_eq!(
            key.decrypt(&text(iv, data, mac)).unwrap_err(),
            Error::NotAuthentic
        );
    }
}

#[test]
fn a_value_is_only_read_with_the_key_that_wrote_it() {
    let encrypted = key().encrypt(b"for one key only").unwrap();
    let other = SymmetricKey::generate().unwrap();
    assert_eq!(other.decrypt(&encrypted).unwrap_err(), Error::NotAuthentic);

    // The same encryption half with another authentication half is another key.
    let mut bytes = key().to_bytes();
    bytes[63] ^= 1;
    let near = SymmetricKey::from_bytes(&bytes).unwrap();
    assert_eq!(near.decrypt(&encrypted).unwrap_err(), Error::NotAuthentic);
}

#[test]
fn a_value_without_its_authentication_code_is_not_read() {
    let key = key();
    let encrypted = key.encrypt(b"authenticated").unwrap();
    let [iv, data, _mac] = parts(&encrypted);
    let (iv, data) = (BASE64.encode(&iv), BASE64.encode(&data));

    // The code left off, with the type as it was. Some clients read this.
    assert!(matches!(
        key.decrypt(&format!("2.{iv}|{data}")).unwrap_err(),
        Error::Malformed(_)
    ));
    assert!(matches!(
        key.decrypt(&format!("2.{iv}|{data}|")).unwrap_err(),
        Error::Malformed(_)
    ));
    // The code left off, and the type changed to the old one that never had a code. This is
    // the swap whoever stores the vault could make, and the reason that type is refused.
    assert_eq!(
        key.decrypt(&format!("0.{iv}|{data}")).unwrap_err(),
        Error::UnsupportedType(0)
    );
    // The oldest spelling of the same thing, with no type in front.
    assert!(matches!(
        key.decrypt(&format!("{iv}|{data}")).unwrap_err(),
        Error::Malformed(_)
    ));
}

#[test]
fn types_this_crate_does_not_implement_are_named_not_guessed_at() {
    let key = key();
    let encrypted = key.encrypt(b"x").unwrap();
    let rest = encrypted.strip_prefix("2.").unwrap();

    assert_eq!(
        key.decrypt(&format!("1.{rest}")).unwrap_err(),
        Error::UnsupportedType(1)
    );
    assert_eq!(
        key.decrypt(&format!("8.{rest}")).unwrap_err(),
        Error::UnsupportedType(8)
    );
    assert_eq!(
        key.decrypt(&format!("4294967295.{rest}")).unwrap_err(),
        Error::UnsupportedType(u32::MAX)
    );
    // A value of Bitwarden's newer encryption is not one this kind of key made.
    assert_eq!(
        key.decrypt("7.g1gcowEYQAN6ZXhhbXBsZaEFWBgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFggAAAA")
            .unwrap_err(),
        Error::WrongKind
    );
    // A value for a private key is not one for a symmetric key.
    assert_eq!(key.decrypt("4.AAAA").unwrap_err(), Error::WrongKind);
}

#[test]
fn what_is_not_an_encrypted_value_is_said_to_be_malformed() {
    let key = key();
    let encrypted = key.encrypt(b"sixteen bytes!!!").unwrap();
    let [iv, data, mac] = parts(&encrypted);

    let malformed = [
        String::new(),
        "2".to_owned(),
        "2.".to_owned(),
        ".".to_owned(),
        "hello".to_owned(),
        "two.words".to_owned(),
        // A sign, a space or a fraction in front is not a type.
        encrypted.replacen("2.", "+2.", 1),
        encrypted.replacen("2.", " 2.", 1),
        encrypted.replacen("2.", "-2.", 1),
        encrypted.replacen("2.", "2.0.", 1),
        encrypted.replacen("2.", "99999999999999999999.", 1),
        // A fourth part.
        format!("{encrypted}|"),
        format!("{encrypted}|AAAA"),
        // Parts of the wrong length.
        text(&iv[..15], &data, &mac),
        text(&[&iv[..], &[0]].concat(), &data, &mac),
        text(&iv, &data, &mac[..31]),
        text(&iv, &data, &[&mac[..], &[0]].concat()),
        text(&iv, &data[..data.len() - 1], &mac),
        text(&iv, &[], &mac),
        // Parts that are not base64, or not in its one proper spelling.
        encrypted.replace('|', "!"),
        encrypted.replacen("==", "", 1),
        encrypted.replacen("==", "=", 1),
        format!(
            "2.{}|{}|{}",
            BASE64.encode(&iv).replace("==", "\n=="),
            BASE64.encode(&data),
            BASE64.encode(&mac)
        ),
    ];
    for value in malformed {
        assert!(
            matches!(key.decrypt(&value), Err(Error::Malformed(_))),
            "{value:?} gave {:?}",
            key.decrypt(&value).map(|_| "a value")
        );
    }
}

#[test]
fn base64_has_one_spelling_for_each_value() {
    // Sixteen bytes leave four spare bits at the end of their base64. A decoder that ignored
    // them would read sixteen different texts as the same IV.
    let key = key();
    let encrypted = key.encrypt(b"x").unwrap();
    let [iv, _, _] = parts(&encrypted);
    let proper = BASE64.encode(&iv);
    let mut spelled = proper.clone().into_bytes();
    let last = spelled.len() - 3;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let position = alphabet.iter().position(|&c| c == spelled[last]).unwrap();
    // Same top two bits, other spare bits.
    spelled[last] = alphabet[position ^ 1];
    let other = String::from_utf8(spelled).unwrap();
    assert_ne!(proper, other);
    assert!(matches!(
        key.decrypt(&encrypted.replacen(&proper, &other, 1)),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn files_are_held_to_the_same_rules() {
    let key = key();
    let stored = key
        .encrypt_file(b"the contents of a file, more than a block of them")
        .unwrap();
    assert_eq!(stored[0], 2);

    for byte in 1..stored.len() {
        let mut changed = stored.clone();
        changed[byte] ^= 0x80;
        assert_eq!(
            key.decrypt_file(&changed).unwrap_err(),
            Error::NotAuthentic,
            "byte {byte}"
        );
    }
    let relabelled = |kind: u8| {
        let mut changed = stored.clone();
        changed[0] = kind;
        key.decrypt_file(&changed).unwrap_err()
    };
    assert_eq!(relabelled(0), Error::UnsupportedType(0));
    assert_eq!(relabelled(1), Error::UnsupportedType(1));
    assert_eq!(relabelled(7), Error::WrongKind);
    assert_eq!(relabelled(255), Error::UnsupportedType(255));

    assert!(matches!(key.decrypt_file(&[]), Err(Error::Malformed(_))));
    assert!(matches!(key.decrypt_file(&[2]), Err(Error::Malformed(_))));
    assert!(matches!(
        key.decrypt_file(&stored[..48]),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        key.decrypt_file(&stored[..49]),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        key.decrypt_file(&stored[..stored.len() - 1]),
        Err(Error::Malformed(_))
    ));
    assert_eq!(
        key.decrypt_file(&stored[..stored.len() - 16]).unwrap_err(),
        Error::NotAuthentic
    );
}

#[test]
fn key_material_of_another_length_is_not_a_key() {
    for length in [0, 1, 16, 31, 32, 33, 63] {
        assert_eq!(
            SymmetricKey::from_bytes(&vec![7; length]).unwrap_err(),
            Error::KeyLength(length)
        );
    }
    assert!(SymmetricKey::from_bytes(&[7; 64]).is_ok());
    // Anything longer has to be a key of a newer kind, which is more than bytes of the
    // right number: `tests/newer.rs` has those.
    for length in [65, 128] {
        assert!(matches!(
            SymmetricKey::from_bytes(&vec![7; length]),
            Err(Error::Malformed(_))
        ));
    }
}

#[test]
fn keys_do_not_print_themselves() {
    let key = key();
    assert_eq!(format!("{key:?}"), "SymmetricKey(..)");
}

/// A small generator of repeatable noise: xorshift, which is plenty for scrambling text.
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
    let key = key();
    let genuine: Vec<String> = [&b""[..], b"short", &[9; 100]]
        .iter()
        .map(|plaintext| key.encrypt(plaintext).unwrap())
        .collect();
    let stored = key.encrypt_file(&[9; 100]).unwrap();
    let mut noise = Noise(0x9E37_79B9_7F4A_7C15);

    for round in 0..20_000 {
        let original = &genuine[round % genuine.len()];
        let mut scrambled: Vec<char> = original.chars().collect();
        for _ in 0..=noise.below(3) {
            let at = noise.below(scrambled.len().max(1));
            match noise.below(4) {
                0 if !scrambled.is_empty() => {
                    scrambled[at] = char::from(32 + noise.below(95) as u8);
                }
                1 if !scrambled.is_empty() => {
                    scrambled.remove(at);
                }
                2 => scrambled.insert(
                    at.min(scrambled.len()),
                    char::from(32 + noise.below(95) as u8),
                ),
                _ => scrambled.truncate(at),
            }
        }
        let scrambled: String = scrambled.into_iter().collect();
        if scrambled != *original {
            assert!(
                key.decrypt(&scrambled).is_err(),
                "round {round}: {scrambled:?} decrypted"
            );
        }

        let mut bytes = stored.clone();
        let at = noise.below(bytes.len());
        match noise.below(3) {
            0 => bytes[at] ^= 1 << noise.below(8),
            1 => bytes.truncate(at),
            _ => bytes.insert(at, noise.next() as u8),
        }
        if bytes != stored {
            assert!(key.decrypt_file(&bytes).is_err(), "round {round}");
        }
    }
}
