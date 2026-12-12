//! SSH key generation, parsing, and signing for vault SSH key items and the SSH agent.
//!
//! Bitwarden stores SSH keys as three strings: the unencrypted OpenSSH private key, the
//! `authorized_keys`-format public key, and the SHA-256 fingerprint (`ssh-keygen -l`).
//!
//! Only unencrypted OpenSSH-format Ed25519 and RSA private keys are accepted. All copies of
//! the public key inside the file (and, for Ed25519, the public key derived from the seed)
//! are cross-checked so inconsistent key files are rejected.
//!
//! See [`SshSigner`] for signing requests from the SSH agent.

use data_encoding::{BASE64, BASE64_NOPAD};
use ed25519_dalek::{Signer, SigningKey};
use rsa::BoxedUint;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{Error, random_bytes};

const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";
const ED25519: &[u8] = b"ssh-ed25519";
const RSA: &[u8] = b"ssh-rsa";
/// Block size for OpenSSH private key padding (1, 2, 3, …).
const BLOCK: usize = 8;
/// Line width for base64 body lines in the armored key file.
const LINE: usize = 70;

/// SSH agent signature flag requesting `rsa-sha2-256` (SHA-256).
pub const RSA_SHA2_256: u32 = 2;
/// SSH agent signature flag requesting `rsa-sha2-512` (SHA-512).
pub const RSA_SHA2_512: u32 = 4;

/// An SSH key pair formatted for storage in a Bitwarden vault.
///
/// Contains secret key material and intentionally does not implement `Debug`.
pub struct SshKey {
    /// OpenSSH-format private key.
    pub private_key: Zeroizing<String>,
    /// Public key in `authorized_keys` format (`<type> <base64>`).
    pub public_key: String,
    /// SHA-256 public key fingerprint (`SHA256:...`).
    pub fingerprint: String,
}

impl SshKey {
    /// Generates a new Ed25519 SSH key pair.
    pub fn generate() -> Result<Self, Error> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let blob = public_blob(&[ED25519, &public]);

        // OpenSSH repeats a 4-byte checkint so readers can detect bad decryption of
        // passphrase-protected keys.
        let check = random_bytes::<4>()?;
        let mut pair = Zeroizing::new([0_u8; 64]);
        pair[..32].copy_from_slice(&*seed);
        pair[32..].copy_from_slice(&public);
        let mut private = Zeroizing::new(Vec::with_capacity(144));
        private.extend_from_slice(&check);
        private.extend_from_slice(&check);
        for part in [ED25519, &public, &*pair, b""] {
            put(&mut private, part);
        }
        for padding in 1..=BLOCK {
            if private.len().is_multiple_of(BLOCK) {
                break;
            }
            private.push(padding as u8);
        }

        let mut file = Zeroizing::new(Vec::with_capacity(256));
        file.extend_from_slice(MAGIC);
        for part in [&b"none"[..], b"none", b""] {
            put(&mut file, part);
        }
        file.extend_from_slice(&1_u32.to_be_bytes());
        put(&mut file, &blob);
        put(&mut file, &private);

        let encoded = Zeroizing::new(BASE64.encode(&file));
        let mut text = Zeroizing::new(String::with_capacity(encoded.len() + 96));
        text.push_str(BEGIN);
        text.push('\n');
        let mut rest = encoded.as_str();
        while !rest.is_empty() {
            let (line, after) = rest.split_at(rest.len().min(LINE));
            text.push_str(line);
            text.push('\n');
            rest = after;
        }
        text.push_str(END);
        text.push('\n');
        Ok(Self::of(text, ED25519, &blob))
    }

    /// Parses an unencrypted OpenSSH private key and derives its public key and fingerprint.
    pub fn read(text: &str) -> Result<Self, Error> {
        let parsed = parse(text)?;
        let text = text.trim();
        let mut kept = Zeroizing::new(String::with_capacity(text.len() + 1));
        kept.push_str(text);
        kept.push('\n');
        Ok(Self::of(kept, parsed.kind, &parsed.blob))
    }

    fn of(private_key: Zeroizing<String>, kind: &[u8], blob: &[u8]) -> Self {
        Self {
            private_key,
            public_key: format!("{} {}", String::from_utf8_lossy(kind), BASE64.encode(blob)),
            fingerprint: format!("SHA256:{}", BASE64_NOPAD.encode(&Sha256::digest(blob))),
        }
    }
}

/// Extracts the wire-format SSH public key blob from an OpenSSH private key without
/// constructing a full [`SshSigner`]. Useful when listing keys in an SSH agent.
pub fn public_blob_of(private_key: &str) -> Result<Vec<u8>, Error> {
    parse(private_key).map(|parsed| parsed.blob)
}

/// A parsed SSH private key ready to produce SSH agent signatures.
///
/// Key material is zeroized on drop and does not implement `Debug`.
pub struct SshSigner {
    blob: Vec<u8>,
    key: SigningWith,
}

enum SigningWith {
    Ed25519(Box<SigningKey>),
    Rsa(Box<rsa::PrivateKey>),
}

impl SshSigner {
    /// Parses an unencrypted OpenSSH private key for signing, performing all [`SshKey::read`]
    /// checks plus full RSA key component validation.
    pub fn read(text: &str) -> Result<Self, Error> {
        let parsed = parse(text)?;
        let key = match parsed.secret {
            Secret::Ed25519(seed) => SigningWith::Ed25519(Box::new(SigningKey::from_bytes(&seed))),
            Secret::Rsa {
                modulus,
                exponent,
                private_exponent,
                primes,
            } => {
                let [first, second] = primes;
                let key = rsa::PrivateKey::from_components(
                    number(&modulus),
                    number(&exponent),
                    number(&private_exponent),
                    vec![number(&first), number(&second)],
                )
                .map_err(|_| Error::SshKey("RSA key components are invalid"))?;
                SigningWith::Rsa(Box::new(key))
            }
        };
        Ok(Self {
            blob: parsed.blob,
            key,
        })
    }

    /// Returns the wire-format SSH public key blob (the base64-decoded second field of an
    /// `authorized_keys` entry).
    pub fn public_blob(&self) -> &[u8] {
        &self.blob
    }

    /// Signs `data` and returns an SSH wire-format signature (`<algorithm> <signature>`).
    ///
    /// For RSA keys, `flags` selects `rsa-sha2-512` ([`RSA_SHA2_512`]) or `rsa-sha2-256`
    /// ([`RSA_SHA2_256`]). Legacy SHA-1 (`ssh-rsa`, neither flag set) is rejected.
    pub fn sign(&self, data: &[u8], flags: u32) -> Result<Vec<u8>, Error> {
        match &self.key {
            SigningWith::Ed25519(key) => Ok(public_blob(&[ED25519, &key.sign(data).to_bytes()])),
            SigningWith::Rsa(key) => {
                let (name, signature) = if flags & RSA_SHA2_512 != 0 {
                    (&b"rsa-sha2-512"[..], key.pkcs1v15_sign::<Sha512>(data))
                } else if flags & RSA_SHA2_256 != 0 {
                    (&b"rsa-sha2-256"[..], key.pkcs1v15_sign::<Sha256>(data))
                } else {
                    return Err(Error::SshKey(
                        "RSA SHA-1 signatures are no longer supported",
                    ));
                };
                let signature = signature.map_err(|_| Error::SshKey("RSA signing failed"))?;
                Ok(public_blob(&[name, &signature]))
            }
        }
    }
}

/// Parsed OpenSSH private key components.
struct Parsed {
    kind: &'static [u8],
    blob: Vec<u8>,
    secret: Secret,
}

enum Secret {
    Ed25519(Zeroizing<[u8; 32]>),
    /// Big-endian SSH mpint bytes (may include a leading zero sign byte).
    Rsa {
        modulus: Zeroizing<Vec<u8>>,
        exponent: Zeroizing<Vec<u8>>,
        private_exponent: Zeroizing<Vec<u8>>,
        primes: [Zeroizing<Vec<u8>>; 2],
    },
}

/// Converts an SSH mpint byte slice into an unsigned big integer.
fn number(bytes: &[u8]) -> BoxedUint {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    BoxedUint::from_be_slice_vartime(&bytes[zeros..])
}

/// Parses an unencrypted OpenSSH private key.
fn parse(text: &str) -> Result<Parsed, Error> {
    let text = text.trim();
    let Some(body) = text
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
    else {
        return Err(Error::SshKey(if text.starts_with("-----BEGIN ") {
            "not in OpenSSH format (convert with `ssh-keygen -p -f <file>`)"
        } else {
            "not a private key"
        }));
    };
    let body: Zeroizing<String> = Zeroizing::new(
        body.chars()
            .filter(|character| !character.is_whitespace())
            .collect(),
    );
    let file = Zeroizing::new(
        BASE64
            .decode(body.as_bytes())
            .map_err(|_| Error::SshKey("invalid base64 encoding"))?,
    );

    let mut file = Reader(&file);
    if file.take(MAGIC.len())? != MAGIC {
        return Err(damaged());
    }
    let (cipher, kdf, _kdf_options) = (file.string()?, file.string()?, file.string()?);
    if cipher != b"none" || kdf != b"none" {
        return Err(Error::SshKey(
            "passphrase-protected keys are not supported (remove with `ssh-keygen -p -f <file>`)",
        ));
    }
    if file.number()? != 1 {
        return Err(Error::SshKey("key file must contain exactly one key"));
    }
    let blob = file.string()?;
    let mut private = Reader(file.string()?);
    if !file.0.is_empty() || private.number()? != private.number()? {
        return Err(damaged());
    }

    let kind = private.string()?;
    let (kind, expected, secret) = if kind == ED25519 {
        let public = private.string()?;
        let pair = private.string()?;
        let (Ok(public), Ok(pair)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(pair))
        else {
            return Err(damaged());
        };
        let pair = Zeroizing::new(pair);
        let seed = Zeroizing::new(<[u8; 32]>::try_from(&pair[..32]).map_err(|_| damaged())?);
        if pair[32..] != public
            || SigningKey::from_bytes(&seed).verifying_key().to_bytes() != public
        {
            return Err(Error::SshKey("private and public keys do not match"));
        }
        (
            ED25519,
            public_blob(&[ED25519, &public]),
            Secret::Ed25519(seed),
        )
    } else if kind == RSA {
        let (modulus, exponent) = (private.string()?, private.string()?);
        // Followed by private exponent, CRT coefficient (iqmp), and primes p and q.
        let private_exponent = private.string()?;
        let _coefficient = private.string()?;
        let primes = [private.string()?, private.string()?];
        (
            RSA,
            public_blob(&[RSA, exponent, modulus]),
            Secret::Rsa {
                modulus: Zeroizing::new(modulus.to_vec()),
                exponent: Zeroizing::new(exponent.to_vec()),
                private_exponent: Zeroizing::new(private_exponent.to_vec()),
                primes: primes.map(|prime| Zeroizing::new(prime.to_vec())),
            },
        )
    } else {
        return Err(Error::SshKey("only Ed25519 and RSA keys are supported"));
    };
    let _comment = private.string()?;
    let padded_as_written = private
        .0
        .iter()
        .zip(1..=BLOCK)
        .all(|(byte, expected)| usize::from(*byte) == expected);
    if private.0.len() >= BLOCK || !padded_as_written {
        return Err(damaged());
    }
    if blob != expected {
        return Err(Error::SshKey("private and public keys do not match"));
    }
    Ok(Parsed {
        kind,
        blob: expected,
        secret,
    })
}

fn damaged() -> Error {
    Error::SshKey("key file is corrupted or incomplete")
}

/// Appends an SSH wire-format string (4-byte big-endian length prefix + bytes).
fn put(to: &mut Vec<u8>, bytes: &[u8]) {
    // Payloads written here are small (well below 4 GiB).
    to.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    to.extend_from_slice(bytes);
}

/// Encodes an SSH wire-format key or signature blob as concatenated length-prefixed parts.
fn public_blob(parts: &[&[u8]]) -> Vec<u8> {
    let mut blob = Vec::new();
    for part in parts {
        put(&mut blob, part);
    }
    blob
}

/// Cursor for reading big-endian integers and length-prefixed strings from SSH binary data.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or_else(damaged)?;
        self.0 = rest;
        Ok(taken)
    }

    fn number(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| damaged())?))
    }

    fn string(&mut self) -> Result<&'a [u8], Error> {
        let length = self.number()?;
        self.take(usize::try_from(length).map_err(|_| damaged())?)
    }
}
