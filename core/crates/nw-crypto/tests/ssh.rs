//! SSH keys: what this crate makes, OpenSSH reads, and what OpenSSH makes, this crate reads.
//!
//! The keys under `tests/vectors/ssh` were made with `ssh-keygen` for these tests and are used
//! for nothing else.

use nw_crypto::{Error, ssh::SshKey};

const ED25519: &str = include_str!("vectors/ssh/ed25519");
const RSA: &str = include_str!("vectors/ssh/rsa");

/// A public key as `ssh-keygen` wrote it, without the comment it puts after the key.
fn without_comment(public: &str) -> String {
    public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_key_made_by_openssh_is_read() {
    for (private, public, fingerprint) in [
        (
            ED25519,
            include_str!("vectors/ssh/ed25519.pub"),
            include_str!("vectors/ssh/ed25519.fingerprint"),
        ),
        (
            RSA,
            include_str!("vectors/ssh/rsa.pub"),
            include_str!("vectors/ssh/rsa.fingerprint"),
        ),
    ] {
        let key = SshKey::read(private).unwrap();
        assert_eq!(key.public_key, without_comment(public));
        assert_eq!(key.fingerprint, fingerprint.trim());
        assert_eq!(key.private_key.trim(), private.trim());
    }
}

#[test]
fn a_key_is_read_however_it_was_pasted() {
    let expected = SshKey::read(ED25519).unwrap().public_key;
    let windows = ED25519.replace('\n', "\r\n");
    let indented = format!("\n\n   {}   \n", ED25519.trim());
    for pasted in [windows, indented] {
        assert_eq!(SshKey::read(&pasted).unwrap().public_key, expected);
    }
}

#[test]
fn a_new_key_reads_back_as_itself() {
    let made = SshKey::generate().unwrap();
    assert!(
        made.public_key
            .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI")
    );
    assert!(made.fingerprint.starts_with("SHA256:"));
    assert_eq!(made.fingerprint.len(), "SHA256:".len() + 43);
    let read = SshKey::read(&made.private_key).unwrap();
    assert_eq!(read.public_key, made.public_key);
    assert_eq!(read.fingerprint, made.fingerprint);
    assert_eq!(*read.private_key, *made.private_key);

    let other = SshKey::generate().unwrap();
    assert_ne!(other.public_key, made.public_key);
}

/// OpenSSH is asked what the public key and the fingerprint of a key made here are. Where
/// there is no `ssh-keygen` to ask, there is nothing to compare with. Not on Windows, where
/// OpenSSH refuses a key file by the permissions a temporary directory hands down to it.
#[cfg(unix)]
#[test]
fn openssh_agrees_about_a_new_key() {
    use std::{io::Write, process::Command};

    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("no ssh-keygen here: skipped");
        return;
    }
    let made = SshKey::generate().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("key");
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&path).unwrap();
        file.write_all(made.private_key.as_bytes()).unwrap();
    }
    let ask = |option: &str| {
        let output = Command::new("ssh-keygen")
            .args([option, "-f"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "ssh-keygen {option}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(without_comment(&ask("-y")), made.public_key);
    assert_eq!(
        ask("-l").split_whitespace().nth(1),
        Some(made.fingerprint.as_str())
    );
}

#[test]
fn what_a_vault_does_not_take_is_refused_and_says_why() {
    let reason = |text: &str| match SshKey::read(text) {
        Err(Error::SshKey(reason)) => reason,
        Err(other) => panic!("an unexpected error: {other}"),
        Ok(_) => panic!("it was read"),
    };
    assert!(reason(include_str!("vectors/ssh/protected")).contains("passphrase"));
    assert!(reason(include_str!("vectors/ssh/ecdsa")).contains("Ed25519 and RSA"));
    assert!(
        reason("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----")
            .contains("OpenSSH's own format")
    );
    assert!(reason("hunter2").contains("not a private key"));
    assert!(reason("").contains("not a private key"));
    assert!(reason(include_str!("vectors/ssh/ed25519.pub")).contains("not a private key"));
}

/// Takes a key file apart into its lines of base64 and puts it back with some bytes changed.
fn altered(private: &str, change: impl FnOnce(&mut Vec<u8>)) -> String {
    use data_encoding::BASE64;
    let body: String = private
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let mut bytes = BASE64.decode(body.as_bytes()).unwrap();
    change(&mut bytes);
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        BASE64.encode(&bytes)
    )
}

#[test]
fn a_file_that_contradicts_itself_is_refused() {
    // Unchanged, the file reads: the taking apart and putting together is not what fails.
    assert!(SshKey::read(&altered(ED25519, |_| {})).is_ok());

    // Any one bit changed, anywhere in the file, and it no longer agrees with itself. This
    // key has no comment, which is the one part of a file that nothing vouches for.
    let length = altered(ED25519, |_| {}).len();
    let mut tried = 0;
    for position in 0..length {
        let mut changed = false;
        let text = altered(ED25519, |bytes| {
            if let Some(byte) = bytes.get_mut(position) {
                *byte ^= 0x01;
                changed = true;
            }
        });
        if !changed {
            break;
        }
        tried += 1;
        assert!(
            matches!(SshKey::read(&text), Err(Error::SshKey(_))),
            "the file was read with byte {position} changed"
        );
    }
    assert!(tried > 200);

    // An RSA file whose public half was swapped for another key's.
    let swapped = altered(RSA, |bytes| {
        // The public half's modulus ends well before the private part begins; its last
        // byte is at a fixed place for a key of this size.
        let position = 15 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 7 + 4 + 3 + 4 + 200;
        bytes[position] ^= 0x01;
    });
    assert!(matches!(SshKey::read(&swapped), Err(Error::SshKey(_))));

    // Cut short anywhere, it is refused and nothing panics.
    let whole = ED25519.trim_end();
    for keep in 0..whole.len() {
        assert!(SshKey::read(&whole[..keep]).is_err(), "cut to {keep} bytes");
    }
}

/// The strings of an SSH message, in order.
fn strings(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut strings = Vec::new();
    while !bytes.is_empty() {
        let (length, rest) = bytes.split_at(4);
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        let (string, rest) = rest.split_at(length);
        strings.push(string);
        bytes = rest;
    }
    strings
}

/// What follows the type's name in a public key line, out of base64.
fn blob_of(public: &str) -> Vec<u8> {
    let encoded = public.split_whitespace().nth(1).unwrap();
    data_encoding::BASE64.decode(encoded.as_bytes()).unwrap()
}

#[test]
fn an_ed25519_key_signs_what_its_public_key_verifies() {
    use ed25519_dalek::{Signature, VerifyingKey};
    use nw_crypto::ssh::SshSigner;

    let signer = SshSigner::read(ED25519).unwrap();
    let blob = blob_of(include_str!("vectors/ssh/ed25519.pub"));
    assert_eq!(signer.public_blob(), blob);
    assert_eq!(nw_crypto::ssh::public_blob_of(ED25519).unwrap(), blob);
    assert_eq!(
        nw_crypto::ssh::public_blob_of(RSA).unwrap(),
        blob_of(include_str!("vectors/ssh/rsa.pub"))
    );
    assert!(nw_crypto::ssh::public_blob_of(include_str!("vectors/ssh/ecdsa")).is_err());
    let public = VerifyingKey::from_bytes(strings(&blob)[1].try_into().unwrap()).unwrap();

    // The flags are for RSA, and change nothing here.
    for flags in [0, 2, 4] {
        let signature = signer.sign(b"what is signed", flags).unwrap();
        let parts = strings(&signature);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], b"ssh-ed25519");
        let signature = Signature::from_bytes(parts[1].try_into().unwrap());
        public.verify_strict(b"what is signed", &signature).unwrap();
        assert!(public.verify_strict(b"something else", &signature).is_err());
    }

    // A key this crate made signs as well as one OpenSSH made.
    let made = SshKey::generate().unwrap();
    let signer = SshSigner::read(&made.private_key).unwrap();
    assert_eq!(signer.public_blob(), blob_of(&made.public_key));
    let public =
        VerifyingKey::from_bytes(strings(signer.public_blob())[1].try_into().unwrap()).unwrap();
    let signature = signer.sign(b"", 0).unwrap();
    let signature = Signature::from_bytes(strings(&signature)[1].try_into().unwrap());
    public.verify_strict(b"", &signature).unwrap();
}

#[test]
fn an_rsa_key_signs_with_sha_256_or_sha_512_and_never_with_sha_1() {
    use nw_crypto::ssh::{RSA_SHA2_256, RSA_SHA2_512, SshSigner};
    use rsa::{BoxedUint, sha2::Sha256, sha2::Sha512};

    let signer = SshSigner::read(RSA).unwrap();
    let blob = blob_of(include_str!("vectors/ssh/rsa.pub"));
    assert_eq!(signer.public_blob(), blob);
    let [kind, exponent, modulus] = strings(&blob)[..] else {
        panic!("an RSA public key is three strings");
    };
    assert_eq!(kind, b"ssh-rsa");
    let number = |bytes: &[u8]| {
        let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
        BoxedUint::from_be_slice_vartime(&bytes[zeros..])
    };
    let public = rsa::PublicKey::new(number(modulus), number(exponent)).unwrap();

    let signature = signer.sign(b"what is signed", RSA_SHA2_256).unwrap();
    let parts = strings(&signature);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], b"rsa-sha2-256");
    public
        .pkcs1v15_verify::<Sha256>(b"what is signed", parts[1])
        .unwrap();
    assert!(
        public
            .pkcs1v15_verify::<Sha256>(b"something else", parts[1])
            .is_err()
    );
    assert!(
        public
            .pkcs1v15_verify::<Sha512>(b"what is signed", parts[1])
            .is_err()
    );

    let signature = signer.sign(b"what is signed", RSA_SHA2_512).unwrap();
    let parts = strings(&signature);
    assert_eq!(parts[0], b"rsa-sha2-512");
    public
        .pkcs1v15_verify::<Sha512>(b"what is signed", parts[1])
        .unwrap();
    // Asked for both, it is the stronger.
    let signature = signer
        .sign(b"what is signed", RSA_SHA2_256 | RSA_SHA2_512)
        .unwrap();
    assert_eq!(strings(&signature)[0], b"rsa-sha2-512");

    // With neither flag the request is for the original `ssh-rsa`, with SHA-1.
    assert!(matches!(
        signer.sign(b"what is signed", 0),
        Err(Error::SshKey(_))
    ));
    assert!(matches!(
        signer.sign(b"what is signed", 1),
        Err(Error::SshKey(_))
    ));
}

#[test]
fn what_cannot_be_kept_cannot_sign_and_nor_can_an_rsa_key_that_contradicts_itself() {
    use nw_crypto::ssh::SshSigner;

    for unreadable in [
        include_str!("vectors/ssh/protected"),
        include_str!("vectors/ssh/ecdsa"),
        "not a key",
    ] {
        assert!(matches!(SshSigner::read(unreadable), Err(Error::SshKey(_))));
    }

    // One bit of the second prime is changed. The file still says the same public key, which
    // is all that reading it for a vault compares, so it reads; but its numbers no longer
    // belong together, and it does not sign.
    let body: String = RSA
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let mut file = data_encoding::BASE64.decode(body.as_bytes()).unwrap();
    let within_the_prime = file.len() - 64;
    file[within_the_prime] ^= 1;
    let encoded = data_encoding::BASE64.encode(&file);
    let mut meddled = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(70) {
        meddled.push_str(std::str::from_utf8(line).unwrap());
        meddled.push('\n');
    }
    meddled.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    assert!(SshKey::read(&meddled).is_ok());
    assert!(matches!(
        SshSigner::read(&meddled),
        Err(Error::SshKey("its RSA numbers do not belong together"))
    ));
}
