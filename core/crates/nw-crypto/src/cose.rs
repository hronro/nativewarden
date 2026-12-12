//! COSE (RFC 9052) decryption for Bitwarden's newer encryption format.
//!
//! - A **key** is a `COSE_Key`: a 32-byte symmetric secret, its algorithm ID, and a 16-byte
//!   random key ID.
//! - An **encrypted value** is a `COSE_Encrypt0`: protected header bytes, an unprotected
//!   header holding the nonce, and ciphertext. The raw protected header bytes are bound into
//!   the AEAD additional authenticated data (AAD), so the algorithm, key ID, and content type
//!   cannot be tampered with.
//!
//! Three AEAD ciphers are supported for decryption:
//!
//! - XChaCha20-Poly1305
//! - XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>), which derives a per-message AES-256-GCM
//!   key from the long-term key and the first 12 bytes of a 24-byte nonce
//! - AES-256-GCM, restricted to single-use content keys for sealed documents
//!
//! This module is read-only and does not encrypt.

use aes::{
    Aes256,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Payload},
};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use crate::{
    Error,
    cbor::{self, Value},
};

/// COSE algorithm IDs: AES-256-GCM is IANA-registered; the other two are Bitwarden's
/// private-use IDs.
const AES_256_GCM: i128 = 3;
const XCHACHA20_POLY1305: i128 = -70_000;
const XAES_256_GCM: i128 = -70_010;

/// COSE_Key map labels.
mod key_field {
    pub(super) const KIND: i128 = 1;
    pub(super) const ID: i128 = 2;
    pub(super) const ALGORITHM: i128 = 3;
    pub(super) const OPERATIONS: i128 = 4;
    pub(super) const SECRET: i128 = -1;
}
/// COSE key type for symmetric keys.
const SYMMETRIC: i128 = 4;
/// Allowed COSE key_ops for symmetric encryption/wrapping (encrypt, decrypt, wrap, unwrap).
const OPERATIONS: std::ops::RangeInclusive<i128> = 3..=6;

/// COSE_Encrypt0 header labels.
mod header {
    pub(super) const ALGORITHM: i128 = 1;
    pub(super) const CRITICAL: i128 = 2;
    pub(super) const CONTENT_TYPE: i128 = 3;
    pub(super) const KEY_ID: i128 = 4;
    pub(super) const NONCE: i128 = 5;
    /// Bitwarden private headers identifying the object type and sealed purpose. Optional
    /// for compatibility with older sealed payloads that predate these headers.
    pub(super) const OBJECT: i128 = -80_002;
    pub(super) const PURPOSE: i128 = -80_001;
}
/// Object type value for sealed CBOR documents.
const SEALED_DATA: i128 = 2;

/// Maximum fields allowed in a COSE header or key map (parsed before authentication).
const MOST_FIELDS: usize = 32;

/// Byte length of a COSE key ID.
pub(crate) const ID_LENGTH: usize = 16;

/// Supported COSE AEAD ciphers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    XChaCha20Poly1305,
    XAes256Gcm,
    Aes256Gcm,
}

impl Algorithm {
    fn named(number: i128) -> Result<Self, Error> {
        match number {
            XCHACHA20_POLY1305 => Ok(Algorithm::XChaCha20Poly1305),
            XAES_256_GCM => Ok(Algorithm::XAes256Gcm),
            AES_256_GCM => Ok(Algorithm::Aes256Gcm),
            other => Err(Error::UnsupportedAlgorithm(
                i64::try_from(other).unwrap_or(i64::MIN),
            )),
        }
    }
}

/// Content type declared in a COSE_Encrypt0 protected header. Payloads with a missing or
/// unknown content type are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holds {
    /// Padded UTF-8 text.
    Text,
    /// Legacy-wrapped key bytes (raw 64-byte classic key or padded `COSE_Key`).
    LegacyKey,
    /// Unpadded `COSE_Key`.
    CoseKey,
    /// PKCS#8 private key.
    PrivateKey,
    /// SPKI public key.
    PublicKey,
    /// Raw bytes (such as file attachments or Send secrets).
    Bytes,
    /// Unpadded CBOR.
    Cbor,
    /// Padded CBOR for a sealed document.
    SealedData,
}

impl Holds {
    fn named(content_type: &Value) -> Result<Self, Error> {
        let unknown = Error::Malformed("unsupported COSE content type");
        // Bitwarden-specific types use string MIME types; standard types use CoAP numbers.
        if let Some(name) = content_type.as_text() {
            return match name {
                "application/x.bitwarden.utf8-padded" => Ok(Holds::Text),
                "application/x.bitwarden.legacy-key" => Ok(Holds::LegacyKey),
                "application/x.bitwarden.spki-public-key" => Ok(Holds::PublicKey),
                "application/x.bitwarden.cbor-padded" => Ok(Holds::SealedData),
                _ => Err(unknown),
            };
        }
        match content_type.as_integer() {
            Some(284) => Ok(Holds::PrivateKey),
            Some(101) => Ok(Holds::CoseKey),
            Some(42) => Ok(Holds::Bytes),
            Some(60) => Ok(Holds::Cbor),
            _ => Err(unknown),
        }
    }
}

/// A decoded symmetric `COSE_Key`.
pub(crate) struct Key {
    id: [u8; ID_LENGTH],
    algorithm: Algorithm,
    secret: Zeroizing<[u8; 32]>,
    /// Original CBOR bytes preserved for lossless re-serialization.
    encoded: Zeroizing<Vec<u8>>,
}

impl Key {
    /// Decodes a `COSE_Key` from CBOR bytes.
    pub(crate) fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let mut fields = Fields::of(&mut cbor::decode(encoded)?)?;

        if fields.integer(key_field::KIND)? != Some(SYMMETRIC) {
            return Err(Error::Malformed("COSE key is not symmetric"));
        }
        let id = fields
            .bytes(key_field::ID)?
            .and_then(|id| <[u8; ID_LENGTH]>::try_from(id.as_slice()).ok())
            .ok_or(Error::Malformed("COSE key missing 16-byte key ID"))?;
        let algorithm = Algorithm::named(
            fields
                .integer(key_field::ALGORITHM)?
                .ok_or(Error::Malformed("COSE key missing algorithm"))?,
        )?;
        // Like Bitwarden's implementation, we don't enforce individual key_ops for
        // decryption, but we reject keys that declare non-encryption operations (e.g. signing).
        if let Some(mut operations) = fields.take(key_field::OPERATIONS) {
            let known = operations.take_array().is_some_and(|operations| {
                operations.iter().all(|operation| {
                    operation
                        .as_integer()
                        .is_some_and(|operation| OPERATIONS.contains(&operation))
                })
            });
            if !known {
                return Err(Error::Malformed("COSE key has unsupported key operations"));
            }
        }
        let secret = fields
            .bytes(key_field::SECRET)?
            .ok_or(Error::Malformed("COSE key missing secret bytes"))?;
        let mut key = Zeroizing::new([0; 32]);
        if secret.len() != key.len() {
            return Err(Error::KeyLength(secret.len()));
        }
        key.copy_from_slice(&secret);

        Ok(Self {
            id,
            algorithm,
            secret: key,
            encoded: Zeroizing::new(encoded.to_vec()),
        })
    }

    /// Returns the original CBOR-encoded key bytes.
    pub(crate) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// Decrypts a regular COSE_Encrypt0 value and returns the plaintext (with text padding
    /// removed) along with its content type.
    ///
    /// Rejects sealed documents; use [`Key::open_sealed`] for those.
    pub(crate) fn open_value(&self, message: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Holds), Error> {
        // Plain AES-256-GCM keys are restricted to single-use sealed documents.
        if self.algorithm == Algorithm::Aes256Gcm {
            return Err(Error::WrongKind);
        }
        let message = Message::parse(message)?;
        if message.holds == Holds::SealedData {
            return Err(Error::WrongKind);
        }
        let mut plaintext = self.decrypt(&message)?;
        if message.holds == Holds::Text {
            unpad(&mut plaintext)?;
        }
        Ok((plaintext, message.holds))
    }

    /// Decrypts and unpads a sealed CBOR document, verifying its declared `purpose`.
    pub(crate) fn open_sealed(
        &self,
        message: &[u8],
        purpose: i128,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let message = Message::parse(message)?;
        // Older sealed payloads omit object/purpose headers; accept them if absent, but
        // reject any mismatch if present.
        let fits = |named: Option<i128>, expected| named.is_none_or(|named| named == expected);
        if message.holds != Holds::SealedData
            || !fits(message.object, SEALED_DATA)
            || !fits(message.purpose, purpose)
        {
            return Err(Error::WrongKind);
        }
        let mut plaintext = self.decrypt(&message)?;
        unpad(&mut plaintext)?;
        Ok(plaintext)
    }

    /// Verifies the algorithm and key ID, then decrypts and authenticates the message.
    fn decrypt(&self, message: &Message) -> Result<Zeroizing<Vec<u8>>, Error> {
        let named = message
            .algorithm
            .ok_or(Error::Malformed("COSE header missing algorithm"))?;
        if Algorithm::named(named)? != self.algorithm {
            return Err(Error::WrongKind);
        }
        if message.key_id.as_deref().map(Vec::as_slice) != Some(self.id.as_slice()) {
            return Err(Error::WrongKey);
        }

        let authenticated = authenticated_with(&message.protected);
        let payload = Payload {
            msg: &message.ciphertext,
            aad: &authenticated,
        };
        let wrong_nonce = Error::Malformed("invalid nonce length for cipher");
        let plaintext = match self.algorithm {
            Algorithm::XChaCha20Poly1305 => {
                let nonce: &[u8; 24] = message.nonce[..].try_into().map_err(|_| wrong_nonce)?;
                XChaCha20Poly1305::new((&*self.secret).into()).decrypt(nonce.into(), payload)
            }
            Algorithm::XAes256Gcm => {
                let nonce: &[u8; 24] = message.nonce[..].try_into().map_err(|_| wrong_nonce)?;
                let (for_the_key, for_the_cipher) = nonce.split_at(12);
                let for_the_cipher: &[u8; 12] = for_the_cipher
                    .try_into()
                    .expect("12-byte slice from 24-byte nonce");
                let key = xaes_key(&self.secret, for_the_key);
                Aes256Gcm::new((&*key).into()).decrypt(for_the_cipher.into(), payload)
            }
            Algorithm::Aes256Gcm => {
                let nonce: &[u8; 12] = message.nonce[..].try_into().map_err(|_| wrong_nonce)?;
                Aes256Gcm::new((&*self.secret).into()).decrypt(nonce.into(), payload)
            }
        };
        plaintext
            .map(Zeroizing::new)
            .map_err(|_| Error::NotAuthentic)
    }
}

/// Parsed, unauthenticated `COSE_Encrypt0` message.
struct Message {
    /// Raw protected header bytes authenticated verbatim in `Enc_structure`.
    protected: Zeroizing<Vec<u8>>,
    algorithm: Option<i128>,
    holds: Holds,
    key_id: Option<Zeroizing<Vec<u8>>>,
    object: Option<i128>,
    purpose: Option<i128>,
    nonce: Zeroizing<Vec<u8>>,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl Message {
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let not_a_value = Error::Malformed("COSE_Encrypt0 must be a 3-element array");
        let mut parts = cbor::decode(bytes)?
            .take_array()
            .ok_or(not_a_value.clone())?;
        let [protected, unprotected, ciphertext] = parts.as_mut_slice() else {
            return Err(not_a_value);
        };
        let protected = protected.take_bytes().ok_or(not_a_value.clone())?;
        let ciphertext = ciphertext.take_bytes().ok_or(not_a_value)?;

        let mut header = Fields::of(&mut cbor::decode(&protected)?)?;
        // Reject messages with critical headers, as this decoder implements none.
        if header.take(header::CRITICAL).is_some() {
            return Err(Error::Malformed("unsupported critical COSE header"));
        }
        let holds = Holds::named(
            &header
                .take(header::CONTENT_TYPE)
                .ok_or(Error::Malformed("COSE header missing content type"))?,
        )?;

        // The nonce lives in the unprotected header; AEAD decryption fails if it is modified.
        let nonce = Fields::of(unprotected)?
            .bytes(header::NONCE)?
            .ok_or(Error::Malformed("COSE header missing nonce"))?;

        Ok(Self {
            algorithm: header.integer(header::ALGORITHM)?,
            holds,
            key_id: header.bytes(header::KEY_ID)?,
            object: header.integer(header::OBJECT)?,
            purpose: header.integer(header::PURPOSE)?,
            protected,
            nonce,
            ciphertext,
        })
    }
}

/// Integer-labeled entries of a COSE CBOR map. Duplicate integer labels are rejected.
struct Fields(Vec<(i128, Value)>);

impl Fields {
    fn of(map: &mut Value) -> Result<Self, Error> {
        let pairs = map
            .take_map()
            .ok_or(Error::Malformed("expected a CBOR map"))?;
        if pairs.len() > MOST_FIELDS {
            return Err(Error::Malformed("COSE map has too many fields"));
        }
        let mut fields: Vec<(i128, Value)> = Vec::with_capacity(pairs.len());
        for (label, value) in pairs {
            match label.as_integer() {
                Some(number) if fields.iter().any(|(seen, _)| *seen == number) => {
                    return Err(Error::Malformed("duplicate COSE map field"));
                }
                Some(number) => fields.push((number, value)),
                // Ignore string-labeled extension fields; none of the fields we read use them.
                None if label.as_text().is_some() => {}
                None => {
                    return Err(Error::Malformed(
                        "COSE map label must be an integer or string",
                    ));
                }
            }
        }
        Ok(Self(fields))
    }

    fn take(&mut self, field: i128) -> Option<Value> {
        let position = self.0.iter().position(|(number, _)| *number == field)?;
        Some(self.0.swap_remove(position).1)
    }

    /// Takes an optional integer field, returning an error if present with a non-integer type.
    fn integer(&mut self, field: i128) -> Result<Option<i128>, Error> {
        self.take(field)
            .map(|value| {
                value
                    .as_integer()
                    .ok_or(Error::Malformed("expected integer COSE field"))
            })
            .transpose()
    }

    /// Takes an optional byte-string field, returning an error if present with a non-bytes type.
    fn bytes(&mut self, field: i128) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        self.take(field)
            .map(|mut value| {
                value
                    .take_bytes()
                    .ok_or(Error::Malformed("expected byte-string COSE field"))
            })
            .transpose()
    }
}

/// Builds the COSE `Enc_structure` AAD: `["Encrypt0", protected, h'']`.
fn authenticated_with(protected: &[u8]) -> Vec<u8> {
    let mut structure = Vec::with_capacity(protected.len() + 20);
    structure.push(0x83); // 3-element array
    structure.push(0x68); // 8-byte text string
    structure.extend_from_slice(b"Encrypt0");
    // Minimal-length CBOR byte string header.
    let length = protected.len() as u64;
    match length {
        0..=23 => structure.push(0x40 | length as u8),
        24..=0xff => structure.extend_from_slice(&[0x58, length as u8]),
        0x100..=0xffff => {
            structure.push(0x59);
            structure.extend_from_slice(&(length as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            structure.push(0x5a);
            structure.extend_from_slice(&(length as u32).to_be_bytes());
        }
        _ => {
            structure.push(0x5b);
            structure.extend_from_slice(&length.to_be_bytes());
        }
    }
    structure.extend_from_slice(protected);
    structure.push(0x40); // empty external_aad byte string
    structure
}

/// Derives the per-message AES-256-GCM key for XAES-256-GCM via single-block AES-CMAC over
/// two counter-prefixed blocks containing the first 12 bytes of the nonce.
fn xaes_key(key: &[u8; 32], nonce_half: &[u8]) -> Zeroizing<[u8; 32]> {
    let aes = Aes256::new(key.into());

    let mut subkey = Zeroizing::new([0u8; 16]);
    aes.encrypt_block((&mut *subkey).into());
    // Constant-time GF(2^128) doubling of AES_K(0^128) to produce CMAC subkey K1.
    let fell_off = subkey[0] >> 7;
    for index in 0..15 {
        subkey[index] = subkey[index] << 1 | subkey[index + 1] >> 7;
    }
    subkey[15] = subkey[15] << 1 ^ (0x87 & fell_off.wrapping_neg());

    let mut derived = Zeroizing::new([0u8; 32]);
    let (halves, _) = derived.as_chunks_mut::<16>();
    for (counter, half) in [1, 2].into_iter().zip(halves) {
        half[..4].copy_from_slice(&[0, counter, b'X', 0]);
        half[4..].copy_from_slice(nonce_half);
        for (byte, mask) in half.iter_mut().zip(subkey.iter()) {
            *byte ^= mask;
        }
        aes.encrypt_block(half.into());
    }
    derived
}

/// Validates and strips PKCS#7-style padding: the last byte gives the padding length `n >= 1`,
/// and all `n` trailing bytes must equal `n`.
///
/// Bitwarden's reference implementation only checks the last byte, but valid writers always
/// fill every padding byte with `n`, and this runs only on already-authenticated plaintext.
pub(crate) fn unpad(padded: &mut Zeroizing<Vec<u8>>) -> Result<(), Error> {
    let count = usize::from(*padded.last().ok_or(Error::Decrypt)?);
    if count == 0 || count > padded.len() {
        return Err(Error::Decrypt);
    }
    let kept = padded.len() - count;
    if padded[kept..]
        .iter()
        .any(|&byte| usize::from(byte) != count)
    {
        return Err(Error::Decrypt);
    }
    padded.truncate(kept);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(hex: &str) -> Vec<u8> {
        data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap()
    }

    /// Test vectors from the XAES-256-GCM specification, including the derived keys.
    #[test]
    fn xaes_256_gcm_gives_the_answers_in_its_specification() {
        let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        for (key, derived, authenticated, ciphertext) in [
            (
                [1u8; 32],
                "c8612c9ed53fe43e8e005b828a1631a0bbcb6ab2f46514ec4f439fcfd0fa969b",
                "",
                "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            ),
            (
                [3u8; 32],
                "e9c621d4cdd9b11b00a6427ad7e559aeedd66b3857646677748f8ca796cb3fd8",
                "c2sp.org/XAES-256-GCM",
                "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            ),
        ] {
            let key_for_the_value = xaes_key(&key, &nonce[..12]);
            assert_eq!(*key_for_the_value, *hex(derived));

            let nonce: &[u8; 12] = nonce[12..].try_into().unwrap();
            let plaintext = Aes256Gcm::new((&*key_for_the_value).into())
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: &hex(ciphertext),
                        aad: authenticated.as_bytes(),
                    },
                )
                .expect("test vector decrypts");
            assert_eq!(plaintext, b"XAES-256-GCM");
        }
    }

    #[test]
    fn padding_is_held_to_the_whole_rule() {
        let unpadded = |bytes: &[u8]| {
            let mut bytes = Zeroizing::new(bytes.to_vec());
            unpad(&mut bytes).map(|()| bytes.to_vec())
        };
        assert_eq!(unpadded(&[7, 7, 2, 2]), Ok(vec![7, 7]));
        assert_eq!(unpadded(&[7, 1]), Ok(vec![7]));
        assert_eq!(unpadded(&[1]), Ok(vec![]));
        assert_eq!(unpadded(&[3, 3, 3]), Ok(vec![]));
        assert_eq!(unpadded(&[0xff; 255]), Ok(vec![]));

        for wrong in [
            &[][..],
            // Zero-length padding is invalid.
            &[7, 7, 0],
            // Padding length exceeds buffer length.
            &[7, 7, 4],
            &[2],
            // Trailing byte does not match preceding padding bytes.
            &[7, 1, 2],
            &[7, 0, 3, 3],
        ] {
            assert_eq!(unpadded(wrong), Err(Error::Decrypt), "{wrong:?}");
        }
    }

    #[test]
    fn what_is_authenticated_is_written_the_one_way_cbor_allows() {
        // 3-element array: "Encrypt0", protected header bytes, and empty external AAD.
        assert_eq!(authenticated_with(&[]), hex("8368456e6372797074304040"));
        assert_eq!(
            authenticated_with(&[0xa0]),
            hex("8368456e63727970743041a040")
        );
        let lengths = [
            (23, "57"),
            (24, "5818"),
            (255, "58ff"),
            (256, "590100"),
            (65_535, "59ffff"),
            (65_536, "5a00010000"),
        ];
        for (length, written) in lengths {
            let structure = authenticated_with(&vec![0; length]);
            let start = hex(&format!("8368456e637279707430{written}"));
            assert_eq!(structure[..start.len()], start, "{length}");
            assert_eq!(structure.len(), start.len() + length + 1);
            assert_eq!(structure.last(), Some(&0x40));
        }
    }
}
