//! Test helpers for constructing Bitwarden's newer COSE encryption format.
//!
//! Because `nw-crypto` only decrypts COSE payloads, tests use these helpers to build valid
//! and intentionally malformed messages using the same underlying primitives. Format
//! compatibility with Bitwarden's reference implementation is verified in
//! `against_bitwarden.rs`.

// Each integration test binary uses a subset of these helpers.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};

use aes::Aes256;
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::XChaCha20Poly1305;
use cmac::{Cmac, Mac};
use data_encoding::BASE64;
use nw_crypto::SymmetricKey;

/// Minimal CBOR encoder for tests. Each function returns the encoded bytes of one value.
pub mod write {
    pub fn head(kind: u8, argument: u64) -> Vec<u8> {
        let kind = kind << 5;
        match argument {
            0..=23 => vec![kind | argument as u8],
            24..=0xff => vec![kind | 24, argument as u8],
            0x100..=0xffff => [&[kind | 25][..], &(argument as u16).to_be_bytes()].concat(),
            0x1_0000..=0xffff_ffff => [&[kind | 26][..], &(argument as u32).to_be_bytes()].concat(),
            _ => [&[kind | 27][..], &argument.to_be_bytes()].concat(),
        }
    }

    pub fn int(number: i64) -> Vec<u8> {
        if number >= 0 {
            head(0, number as u64)
        } else {
            // CBOR encodes negative integer `n` as major type 1 with argument `-1 - n`.
            head(1, !(number as u64))
        }
    }

    pub fn bytes(bytes: &[u8]) -> Vec<u8> {
        [&head(2, bytes.len() as u64), bytes].concat()
    }

    pub fn text(text: &str) -> Vec<u8> {
        [&head(3, text.len() as u64), text.as_bytes()].concat()
    }

    pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
        [head(4, items.len() as u64), items.concat()].concat()
    }

    pub fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut map = head(5, pairs.len() as u64);
        for (key, value) in pairs {
            map.extend_from_slice(key);
            map.extend_from_slice(value);
        }
        map
    }
}

/// Encoded COSE content-type header values.
pub mod holds {
    use super::write;

    pub fn text() -> Vec<u8> {
        write::text("application/x.bitwarden.utf8-padded")
    }
    pub fn legacy_key() -> Vec<u8> {
        write::text("application/x.bitwarden.legacy-key")
    }
    pub fn public_key() -> Vec<u8> {
        write::text("application/x.bitwarden.spki-public-key")
    }
    pub fn sealed_data() -> Vec<u8> {
        write::text("application/x.bitwarden.cbor-padded")
    }
    pub fn private_key() -> Vec<u8> {
        write::int(284)
    }
    pub fn cose_key() -> Vec<u8> {
        write::int(101)
    }
    pub fn bytes() -> Vec<u8> {
        write::int(42)
    }
    pub fn cbor() -> Vec<u8> {
        write::int(60)
    }
}

/// COSE header integer labels.
pub const ALGORITHM: i64 = 1;
pub const CRITICAL: i64 = 2;
pub const CONTENT_TYPE: i64 = 3;
pub const KEY_ID: i64 = 4;
pub const NONCE: i64 = 5;
pub const OBJECT: i64 = -80_002;
pub const PURPOSE: i64 = -80_001;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cipher {
    XChaCha20Poly1305,
    XAes256Gcm,
    Aes256Gcm,
}

impl Cipher {
    /// Ciphers used for general values. AES-256-GCM is only used for single-use sealed data.
    pub const FOR_VALUES: [Cipher; 2] = [Cipher::XChaCha20Poly1305, Cipher::XAes256Gcm];
    pub const ALL: [Cipher; 3] = [
        Cipher::XChaCha20Poly1305,
        Cipher::XAes256Gcm,
        Cipher::Aes256Gcm,
    ];

    pub fn number(self) -> i64 {
        match self {
            Cipher::XChaCha20Poly1305 => -70_000,
            Cipher::XAes256Gcm => -70_010,
            Cipher::Aes256Gcm => 3,
        }
    }

    pub fn nonce_length(self) -> usize {
        match self {
            Cipher::XChaCha20Poly1305 | Cipher::XAes256Gcm => 24,
            Cipher::Aes256Gcm => 12,
        }
    }
}

/// Deterministic pseudo-random bytes, distinct on every call within a run.
pub fn fresh<const N: usize>() -> [u8; N] {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut state = COUNTER
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    std::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    })
}

/// Test fixture representing a symmetric COSE key.
#[derive(Clone)]
pub struct Made {
    pub cipher: Cipher,
    pub id: [u8; 16],
    pub secret: [u8; 32],
}

impl Made {
    pub fn new(cipher: Cipher) -> Self {
        Self {
            cipher,
            id: fresh(),
            secret: fresh(),
        }
    }

    /// Raw CBOR map entries of the `COSE_Key`.
    pub fn fields(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let may = [3, 4, 5, 6].map(write::int);
        vec![
            (write::int(1), write::int(4)),
            (write::int(2), write::bytes(&self.id)),
            (write::int(3), write::int(self.cipher.number())),
            (write::int(4), write::array(&may)),
            (write::int(-1), write::bytes(&self.secret)),
        ]
    }

    pub fn described(&self) -> Vec<u8> {
        write::map(&self.fields())
    }

    /// Key serialized for storage/wrapping: CBOR-encoded and padded past 64 bytes.
    pub fn stored(&self) -> Vec<u8> {
        stored(&self.described())
    }

    pub fn key(&self) -> SymmetricKey {
        SymmetricKey::from_bytes(&self.stored()).expect("fixture key should decode")
    }

    /// Standard protected header for a payload encrypted with this key.
    pub fn header(&self, holds: Vec<u8>) -> Header {
        Header(vec![
            (ALGORITHM, write::int(self.cipher.number())),
            (CONTENT_TYPE, holds),
            (KEY_ID, write::bytes(&self.id)),
        ])
    }

    /// Encrypts `plaintext` with the given raw protected header and nonce per COSE_Encrypt0.
    pub fn ciphertext(&self, header: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let authenticated = write::array(&[
            write::text("Encrypt0"),
            write::bytes(header),
            write::bytes(&[]),
        ]);
        let payload = Payload {
            msg: plaintext,
            aad: &authenticated,
        };
        match self.cipher {
            Cipher::XChaCha20Poly1305 => {
                let nonce: &[u8; 24] = nonce.try_into().unwrap();
                XChaCha20Poly1305::new((&self.secret).into()).encrypt(nonce.into(), payload)
            }
            Cipher::XAes256Gcm => {
                // Reference per-message key derivation via AES-CMAC over the two counter blocks.
                let mut key = [0u8; 32];
                let (halves, _) = key.as_chunks_mut::<16>();
                for (counter, half) in [1, 2].into_iter().zip(halves) {
                    let mut cmac = <Cmac<Aes256> as KeyInit>::new((&self.secret).into());
                    cmac.update(&[0, counter, b'X', 0]);
                    cmac.update(&nonce[..12]);
                    half.copy_from_slice(&cmac.finalize().into_bytes());
                }
                let nonce: &[u8; 12] = nonce[12..].try_into().unwrap();
                Aes256Gcm::new((&key).into()).encrypt(nonce.into(), payload)
            }
            Cipher::Aes256Gcm => {
                let nonce: &[u8; 12] = nonce.try_into().unwrap();
                Aes256Gcm::new((&self.secret).into()).encrypt(nonce.into(), payload)
            }
        }
        .expect("encryption should not fail")
    }

    /// Encrypts `plaintext` under `header` and returns the assembled `Message`.
    pub fn message(&self, header: &Header, plaintext: &[u8]) -> Message {
        let header = header.written();
        let nonce = fresh::<24>()[..self.cipher.nonce_length()].to_vec();
        let ciphertext = self.ciphertext(&header, &nonce, plaintext);
        Message {
            header,
            nonce,
            ciphertext,
        }
    }

    /// Encrypts `plaintext` as a type 7 cipher string with the given content type.
    pub fn value(&self, holds: Vec<u8>, plaintext: &[u8]) -> String {
        self.message(&self.header(holds), plaintext).as_text()
    }

    /// Encrypts UTF-8 text with 32-byte block padding as a type 7 cipher string.
    pub fn text(&self, text: &str) -> String {
        self.value(holds::text(), &padded(text.as_bytes(), 32))
    }
}

/// Mutable COSE protected header map with pre-encoded CBOR field values for negative testing.
#[derive(Clone)]
pub struct Header(pub Vec<(i64, Vec<u8>)>);

impl Header {
    pub fn with(mut self, field: i64, value: Vec<u8>) -> Self {
        self = self.without(field);
        self.0.push((field, value));
        self
    }

    pub fn without(mut self, field: i64) -> Self {
        self.0.retain(|(number, _)| *number != field);
        self
    }

    pub fn written(&self) -> Vec<u8> {
        let fields: Vec<_> = self
            .0
            .iter()
            .map(|(number, value)| (write::int(*number), value.clone()))
            .collect();
        write::map(&fields)
    }
}

/// Parts of a `COSE_Encrypt0` message.
#[derive(Clone)]
pub struct Message {
    pub header: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl Message {
    pub fn written(&self) -> Vec<u8> {
        write::array(&[
            write::bytes(&self.header),
            write::map(&[(write::int(NONCE), write::bytes(&self.nonce))]),
            write::bytes(&self.ciphertext),
        ])
    }

    pub fn as_text(&self) -> String {
        as_text(&self.written())
    }

    pub fn as_base64(&self) -> String {
        BASE64.encode(&self.written())
    }
}

pub fn as_text(message: &[u8]) -> String {
    format!("7.{}", BASE64.encode(message))
}

/// Applies PKCS#7-style padding to the next multiple of `block` (at least 1 byte).
pub fn padded(bytes: &[u8], block: usize) -> Vec<u8> {
    let length = block * (1 + bytes.len() / block);
    let mut padded = bytes.to_vec();
    padded.resize(length, (length - bytes.len()) as u8);
    padded
}

/// Pads a CBOR-encoded `COSE_Key` to at least 65 bytes for storage.
pub fn stored(described: &[u8]) -> Vec<u8> {
    let length = 65.max(described.len() + 1);
    let mut stored = described.to_vec();
    stored.resize(length, (length - described.len()) as u8);
    stored
}

/// Standard protected header for a sealed vault item.
pub fn sealing(content_key: &Made) -> Header {
    content_key
        .header(holds::sealed_data())
        .with(OBJECT, write::int(2))
        .with(PURPOSE, write::int(1))
}
