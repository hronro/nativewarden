//! Serialization and parsing of Bitwarden cipher strings (JSON text) and encrypted file
//! buffers.
//!
//! Cipher strings have the form `<type>.<part>|<part>|…` with standard base64 parts. This
//! module handles framing and type filtering; key compatibility checks happen in the key
//! modules.

use data_encoding::BASE64;

use crate::Error;

/// AES-256-CBC with HMAC-SHA256 over the IV and ciphertext.
const AES_CBC_HMAC: u32 = 2;
/// RSA-OAEP with SHA-256, plus the deprecated variant with an ignored trailing MAC.
const RSA_OAEP_SHA256: u32 = 3;
const RSA_OAEP_SHA256_HMAC: u32 = 5;
/// RSA-OAEP with SHA-1, plus the deprecated variant with an ignored trailing MAC.
const RSA_OAEP_SHA1: u32 = 4;
const RSA_OAEP_SHA1_HMAC: u32 = 6;
/// COSE Encrypt0 payload (Bitwarden's newer encryption format), parsed in [`crate::cose`].
const COSE: u32 = 7;

pub(crate) const IV_LENGTH: usize = 16;
pub(crate) const MAC_LENGTH: usize = 32;
const BLOCK_LENGTH: usize = 16;

/// Parsed components of an encryption type 2 (AES-256-CBC + HMAC-SHA256) payload.
pub(crate) struct Sealed {
    pub(crate) iv: [u8; IV_LENGTH],
    pub(crate) mac: [u8; MAC_LENGTH],
    pub(crate) data: Vec<u8>,
}

/// Hash algorithm used with RSA-OAEP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OaepHash {
    Sha1,
    Sha256,
}

/// A payload encrypted to an RSA public key.
pub(crate) struct Encapsulated {
    pub(crate) hash: OaepHash,
    pub(crate) data: Vec<u8>,
}

/// Parsed Bitwarden cipher string.
pub(crate) enum Parsed {
    Sealed(Sealed),
    Encapsulated(Encapsulated),
    /// Raw COSE_Encrypt0 bytes from a type 7 cipher string.
    Cose(Vec<u8>),
}

/// Parsed encrypted file buffer.
pub(crate) enum Stored {
    Sealed(Sealed),
    Cose(Vec<u8>),
}

/// Parses a Bitwarden cipher string without verifying keys or decrypting.
pub(crate) fn parse(text: &str) -> Result<Parsed, Error> {
    // Legacy cipher strings without a type prefix used unauthenticated types that we reject.
    let Some((kind, parts)) = text.split_once('.') else {
        return Err(Error::Malformed("missing encryption type prefix"));
    };
    // Require ASCII digits only; `str::parse` would also accept a leading `+`.
    if kind.is_empty() || !kind.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Malformed("encryption type is not a valid number"));
    }
    let kind: u32 = kind
        .parse()
        .map_err(|_| Error::Malformed("encryption type is not a valid number"))?;

    match kind {
        AES_CBC_HMAC => {
            let mut parts = parts.split('|');
            let (Some(iv), Some(data), Some(mac), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(Error::Malformed(
                    "type 2 cipher string must have three parts",
                ));
            };
            Ok(Parsed::Sealed(Sealed::from_parts(
                &decode(iv)?,
                &decode(mac)?,
                decode(data)?,
            )?))
        }
        RSA_OAEP_SHA256 | RSA_OAEP_SHA256_HMAC | RSA_OAEP_SHA1 | RSA_OAEP_SHA1_HMAC => {
            // Types 5 and 6 include a deprecated trailing MAC that we ignore (matching rbw).
            // RSA-OAEP padding validation rejects tampered or wrong-key ciphertexts.
            let data = decode(parts.split('|').next().unwrap_or_default())?;
            if data.is_empty() {
                return Err(Error::Malformed("missing ciphertext"));
            }
            let hash = match kind {
                RSA_OAEP_SHA256 | RSA_OAEP_SHA256_HMAC => OaepHash::Sha256,
                _ => OaepHash::Sha1,
            };
            Ok(Parsed::Encapsulated(Encapsulated { hash, data }))
        }
        COSE => {
            if parts.contains('|') {
                return Err(Error::Malformed("type 7 cipher string must have one part"));
            }
            Ok(Parsed::Cose(decode(parts)?))
        }
        other => Err(Error::UnsupportedType(other)),
    }
}

/// Parses an encrypted file buffer: a 1-byte encryption type followed by the payload.
pub(crate) fn parse_buffer(buffer: &[u8]) -> Result<Stored, Error> {
    let (&kind, rest) = buffer
        .split_first()
        .ok_or(Error::Malformed("file buffer is empty"))?;
    match u32::from(kind) {
        AES_CBC_HMAC => {
            if rest.len() < IV_LENGTH + MAC_LENGTH {
                return Err(Error::Malformed("file buffer is truncated"));
            }
            let (iv, rest) = rest.split_at(IV_LENGTH);
            let (mac, data) = rest.split_at(MAC_LENGTH);
            Sealed::from_parts(iv, mac, data.to_vec()).map(Stored::Sealed)
        }
        COSE => Ok(Stored::Cose(rest.to_vec())),
        other => Err(Error::UnsupportedType(other)),
    }
}

impl Sealed {
    fn from_parts(iv: &[u8], mac: &[u8], data: Vec<u8>) -> Result<Self, Error> {
        let iv = iv
            .try_into()
            .map_err(|_| Error::Malformed("IV must be 16 bytes"))?;
        let mac = mac
            .try_into()
            .map_err(|_| Error::Malformed("HMAC must be 32 bytes"))?;
        if data.is_empty() || !data.len().is_multiple_of(BLOCK_LENGTH) {
            return Err(Error::Malformed(
                "ciphertext length must be a non-zero multiple of 16 bytes",
            ));
        }
        Ok(Self { iv, mac, data })
    }

    /// Formats the payload as a Bitwarden cipher string.
    pub(crate) fn to_text(&self) -> String {
        format!(
            "{AES_CBC_HMAC}.{}|{}|{}",
            BASE64.encode(&self.iv),
            BASE64.encode(&self.data),
            BASE64.encode(&self.mac)
        )
    }

    /// Serializes the payload in Bitwarden's binary attachment format: type, IV, MAC, ciphertext.
    pub(crate) fn to_buffer(&self) -> Vec<u8> {
        let mut buffer = Vec::with_capacity(1 + IV_LENGTH + MAC_LENGTH + self.data.len());
        buffer.push(AES_CBC_HMAC as u8);
        buffer.extend_from_slice(&self.iv);
        buffer.extend_from_slice(&self.mac);
        buffer.extend_from_slice(&self.data);
        buffer
    }
}

/// Formats an RSA-OAEP-SHA1 ciphertext as a type 4 cipher string. Bitwarden clients always
/// write SHA-1 (type 4) and only read SHA-256 (type 3).
pub(crate) fn encapsulated_to_text(data: &[u8]) -> String {
    format!("{RSA_OAEP_SHA1}.{}", BASE64.encode(data))
}

/// Decodes strict padded standard base64 (matching what Bitwarden clients emit).
pub(crate) fn decode(part: &str) -> Result<Vec<u8>, Error> {
    BASE64
        .decode(part.as_bytes())
        .map_err(|_| Error::Malformed("invalid base64"))
}
