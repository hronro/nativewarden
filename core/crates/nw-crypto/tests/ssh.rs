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
