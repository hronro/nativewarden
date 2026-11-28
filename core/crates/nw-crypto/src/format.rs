//! How encrypted values are written down: as text, in JSON, and as bytes, for files.
//!
//! Text is `<type>.<part>|<part>|…`, each part in base64. This module only takes values apart
//! and puts them together. It decides which types are accepted at all; what a key may be used
//! with is the key's to say.

use data_encoding::BASE64;

use crate::Error;

/// AES-256 in CBC mode with an HMAC-SHA256 over the IV and the ciphertext.
const AES_CBC_HMAC: u32 = 2;
/// RSA-OAEP with SHA-256, and the same followed by a code nobody checks any more.
const RSA_OAEP_SHA256: u32 = 3;
const RSA_OAEP_SHA256_HMAC: u32 = 5;
/// RSA-OAEP with SHA-1, and the same followed by a code nobody checks any more.
const RSA_OAEP_SHA1: u32 = 4;
const RSA_OAEP_SHA1_HMAC: u32 = 6;
/// A COSE object: Bitwarden's newer encryption. What is in it is the `cose` module's to read.
const COSE: u32 = 7;

pub(crate) const IV_LENGTH: usize = 16;
pub(crate) const MAC_LENGTH: usize = 32;
const BLOCK_LENGTH: usize = 16;

/// A value encrypted with a symmetric key: the parts of an encryption type 2 value.
pub(crate) struct Sealed {
    pub(crate) iv: [u8; IV_LENGTH],
    pub(crate) mac: [u8; MAC_LENGTH],
    pub(crate) data: Vec<u8>,
}

/// Which hash RSA-OAEP was used with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OaepHash {
    Sha1,
    Sha256,
}

/// A value encrypted to a public key.
pub(crate) struct Encapsulated {
    pub(crate) hash: OaepHash,
    pub(crate) data: Vec<u8>,
}

/// An encrypted value in its text form, taken apart.
pub(crate) enum Parsed {
    Sealed(Sealed),
    Encapsulated(Encapsulated),
    /// A value of the newer encryption, still as the bytes of its COSE object.
    Cose(Vec<u8>),
}

/// An encrypted file, taken apart.
pub(crate) enum Stored {
    Sealed(Sealed),
    Cose(Vec<u8>),
}

/// Takes a text value apart. Nothing is decrypted or checked against a key here.
pub(crate) fn parse(text: &str) -> Result<Parsed, Error> {
    // The oldest values were written with no type in front. They are of the kinds that are
    // not accepted anyway.
    let Some((kind, parts)) = text.split_once('.') else {
        return Err(Error::Malformed(
            "the value does not start with an encryption type",
        ));
    };
    // Digits and nothing else: `str::parse` alone would also take a sign.
    if kind.is_empty() || !kind.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Malformed("the encryption type is not a number"));
    }
    let kind: u32 = kind
        .parse()
        .map_err(|_| Error::Malformed("the encryption type is not a number"))?;

    match kind {
        AES_CBC_HMAC => {
            let mut parts = parts.split('|');
            let (Some(iv), Some(data), Some(mac), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(Error::Malformed("an authenticated value has three parts"));
            };
            Ok(Parsed::Sealed(Sealed::from_parts(
                &decode(iv)?,
                &decode(mac)?,
                decode(data)?,
            )?))
        }
        RSA_OAEP_SHA256 | RSA_OAEP_SHA256_HMAC | RSA_OAEP_SHA1 | RSA_OAEP_SHA1_HMAC => {
            // Two of these kinds carry a code after the ciphertext. They are deprecated, and
            // the code is ignored here as it is in rbw. What rejects a value that was not
            // made with the public key is RSA-OAEP's own padding check.
            let data = decode(parts.split('|').next().unwrap_or_default())?;
            if data.is_empty() {
                return Err(Error::Malformed("there is no ciphertext"));
            }
            let hash = match kind {
                RSA_OAEP_SHA256 | RSA_OAEP_SHA256_HMAC => OaepHash::Sha256,
                _ => OaepHash::Sha1,
            };
            Ok(Parsed::Encapsulated(Encapsulated { hash, data }))
        }
        COSE => {
            if parts.contains('|') {
                return Err(Error::Malformed(
                    "a value of the newer encryption has one part",
                ));
            }
            Ok(Parsed::Cose(decode(parts)?))
        }
        other => Err(Error::UnsupportedType(other)),
    }
}

/// Takes a file's bytes apart: the type in the first byte, and the value after it.
pub(crate) fn parse_buffer(buffer: &[u8]) -> Result<Stored, Error> {
    let (&kind, rest) = buffer
        .split_first()
        .ok_or(Error::Malformed("the file is empty"))?;
    match u32::from(kind) {
        AES_CBC_HMAC => {
            if rest.len() < IV_LENGTH + MAC_LENGTH {
                return Err(Error::Malformed("the file is cut short"));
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
            .map_err(|_| Error::Malformed("the IV is not sixteen bytes"))?;
        let mac = mac
            .try_into()
            .map_err(|_| Error::Malformed("the authentication code is not thirty-two bytes"))?;
        if data.is_empty() || !data.len().is_multiple_of(BLOCK_LENGTH) {
            return Err(Error::Malformed(
                "the ciphertext is not a whole number of blocks",
            ));
        }
        Ok(Self { iv, mac, data })
    }

    /// The value as text.
    pub(crate) fn to_text(&self) -> String {
        format!(
            "{AES_CBC_HMAC}.{}|{}|{}",
            BASE64.encode(&self.iv),
            BASE64.encode(&self.data),
            BASE64.encode(&self.mac)
        )
    }

    /// The value as bytes, the way a file is stored: the type, the IV, the code, the data.
    pub(crate) fn to_buffer(&self) -> Vec<u8> {
        let mut buffer = Vec::with_capacity(1 + IV_LENGTH + MAC_LENGTH + self.data.len());
        buffer.push(AES_CBC_HMAC as u8);
        buffer.extend_from_slice(&self.iv);
        buffer.extend_from_slice(&self.mac);
        buffer.extend_from_slice(&self.data);
        buffer
    }
}

/// A value encrypted to a public key with RSA-OAEP and SHA-1, as text. That is the kind every
/// client writes; SHA-256 is only ever read.
pub(crate) fn encapsulated_to_text(data: &[u8]) -> String {
    format!("{RSA_OAEP_SHA1}.{}", BASE64.encode(data))
}

/// Reads base64 as it is written by every client: the standard alphabet, padded, and
/// nothing else.
pub(crate) fn decode(part: &str) -> Result<Vec<u8>, Error> {
    BASE64
        .decode(part.as_bytes())
        .map_err(|_| Error::Malformed("a part is not base64"))
}
