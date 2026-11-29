//! SSH keys, as a vault keeps them.
//!
//! An SSH key in a vault is three texts: the private key in OpenSSH's own format, the public
//! key as it goes into `authorized_keys`, and the fingerprint `ssh-keygen -l` prints. This
//! module makes a new key, and reads a private key someone already has in order to say what
//! its public key and fingerprint are.
//!
//! Only what a vault takes is read: Ed25519 and RSA keys, in OpenSSH's format, without a
//! passphrase. Everything in a private key file that says what the public key is gets
//! compared with everything else that does, and for Ed25519 with the public key worked out
//! from the secret, so that a file that contradicts itself is refused instead of being stored
//! under a public key that is not its own.
//!
//! A key that has been read can also sign, which is what an SSH agent does with it: see
//! [`SshSigner`].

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
/// The private part of a key file is padded to a multiple of this, with the bytes 1, 2, 3, …
const BLOCK: usize = 8;
/// How long a line of the armoured file is.
const LINE: usize = 70;

/// In the flags of a request to sign: an RSA key is to sign with SHA-256, as `rsa-sha2-256`.
pub const RSA_SHA2_256: u32 = 2;
/// In the flags of a request to sign: an RSA key is to sign with SHA-512, as `rsa-sha2-512`.
pub const RSA_SHA2_512: u32 = 4;

/// An SSH key pair, as three texts.
///
/// It holds the private key, so it cannot be printed.
pub struct SshKey {
    /// The private key, in OpenSSH's format.
    pub private_key: Zeroizing<String>,
    /// The public key: its type and the key itself in base64, as in `authorized_keys`.
    pub public_key: String,
    /// The SHA-256 fingerprint of the public key, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

impl SshKey {
    /// Makes a new Ed25519 key.
    pub fn generate() -> Result<Self, Error> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let blob = public_blob(&[ED25519, &public]);

        // The same number twice, which is how a reader knows it has decrypted the private
        // part of a protected file. It has no other meaning in one that is not protected.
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

    /// Reads a private key in OpenSSH's format and works out its public key and fingerprint.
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

/// The public key of a private key in OpenSSH's format, as SSH sends it: the same bytes as
/// [`SshSigner::public_blob`], without the work of making the key ready to sign. For an
/// agent that lists many keys and signs with one.
pub fn public_blob_of(private_key: &str) -> Result<Vec<u8>, Error> {
    parse(private_key).map(|parsed| parsed.blob)
}

/// A private SSH key that can sign: what an SSH agent holds for the moment it is asked to.
///
/// The key is wiped when this is dropped, and it cannot be printed.
pub struct SshSigner {
    blob: Vec<u8>,
    key: SigningWith,
}

enum SigningWith {
    Ed25519(Box<SigningKey>),
    Rsa(Box<rsa::PrivateKey>),
}

impl SshSigner {
    /// Reads a private key in OpenSSH's format, as [`SshKey::read`] does and with the same
    /// checks, and for an RSA key also that its numbers belong together.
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
                .map_err(|_| Error::SshKey("its RSA numbers do not belong together"))?;
                SigningWith::Rsa(Box::new(key))
            }
        };
        Ok(Self {
            blob: parsed.blob,
            key,
        })
    }

    /// The public key as SSH sends it: what an agent lists, and what a request to sign names
    /// the key by. It is what follows the type's name in `authorized_keys`, out of base64.
    pub fn public_blob(&self) -> &[u8] {
        &self.blob
    }

    /// Signs `data`, and gives the signature as SSH sends it: the name of the algorithm, then
    /// the signature itself.
    ///
    /// `flags` are those of the request, and matter for RSA only, which signs with SHA-256
    /// or SHA-512 as they say. With neither it would be SHA-1, the original `ssh-rsa`, which
    /// is not made: servers stopped taking it, and a client that still asks for it is better
    /// told no.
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
                        "a signature with RSA and SHA-1 was asked for, which is not made any more",
                    ));
                };
                let signature =
                    signature.map_err(|_| Error::SshKey("the RSA key could not sign"))?;
                Ok(public_blob(&[name, &signature]))
            }
        }
    }
}

/// What a private key file comes to: the type, the public key, and the secret.
struct Parsed {
    kind: &'static [u8],
    blob: Vec<u8>,
    secret: Secret,
}

enum Secret {
    Ed25519(Zeroizing<[u8; 32]>),
    /// The numbers as the file has them: big-endian, perhaps with a zero in front.
    Rsa {
        modulus: Zeroizing<Vec<u8>>,
        exponent: Zeroizing<Vec<u8>>,
        private_exponent: Zeroizing<Vec<u8>>,
        primes: [Zeroizing<Vec<u8>>; 2],
    },
}

/// A number as SSH writes one, for the RSA arithmetic.
fn number(bytes: &[u8]) -> BoxedUint {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    BoxedUint::from_be_slice_vartime(&bytes[zeros..])
}

/// Reads a private key in OpenSSH's format.
fn parse(text: &str) -> Result<Parsed, Error> {
    let text = text.trim();
    let Some(body) = text
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
    else {
        return Err(Error::SshKey(if text.starts_with("-----BEGIN ") {
            "it is not in OpenSSH's own format, which `ssh-keygen -p -f <file>` converts to"
        } else {
            "it is not a private key"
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
            .map_err(|_| Error::SshKey("it is not written in base64"))?,
    );

    let mut file = Reader(&file);
    if file.take(MAGIC.len())? != MAGIC {
        return Err(damaged());
    }
    let (cipher, kdf, _kdf_options) = (file.string()?, file.string()?, file.string()?);
    if cipher != b"none" || kdf != b"none" {
        return Err(Error::SshKey(
            "it is protected by a passphrase, which `ssh-keygen -p -f <file>` removes",
        ));
    }
    if file.number()? != 1 {
        return Err(Error::SshKey("the file holds more than one key"));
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
            return Err(Error::SshKey(
                "its private and public halves do not belong together",
            ));
        }
        (
            ED25519,
            public_blob(&[ED25519, &public]),
            Secret::Ed25519(seed),
        )
    } else if kind == RSA {
        let (modulus, exponent) = (private.string()?, private.string()?);
        // Then the private exponent, a coefficient that follows from the rest, and the two
        // primes.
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
        return Err(Error::SshKey(
            "only Ed25519 and RSA keys are kept in a vault",
        ));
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
        return Err(Error::SshKey(
            "its private and public halves do not belong together",
        ));
    }
    Ok(Parsed {
        kind,
        blob: expected,
        secret,
    })
}

fn damaged() -> Error {
    Error::SshKey("the file is damaged or incomplete")
}

/// Appends a string as the SSH formats write one: its length in four bytes, then its bytes.
fn put(to: &mut Vec<u8>, bytes: &[u8]) {
    // Nothing written here comes near four gigabytes.
    to.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    to.extend_from_slice(bytes);
}

/// A public key as SSH encodes it: the name of its type, then what the type is made of.
fn public_blob(parts: &[&[u8]]) -> Vec<u8> {
    let mut blob = Vec::new();
    for part in parts {
        put(&mut blob, part);
    }
    blob
}

/// Reads the SSH formats' numbers and strings from the front of some bytes.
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
